//! The runner the Python runtime's worker loops share (`Engine._delivery`,
//! `Engine._events` and the supervisor around each, `Engine._supervised`),
//! for any kind of work split into one worker per key: the deliveries
//! ([`crate::delivery::Deliveries`]) and the events ([`Events`]).
//!
//! - On each wake the runner asks the work which keys need a worker that
//!   has none ([`Jobs::start`]), and starts one for each. A worker ends when
//!   nothing is left that it can do now; the next wake starts another.
//! - A worker that ended is reaped before the next start, so one that just
//!   found nothing doesn't keep a key that has work since from getting a
//!   new worker.
//! - A worker that fails, or a start that fails, ends every worker (after
//!   [`Jobs::ending`]: the deliveries let their hand-overs under way end as
//!   a timeout does). The supervisor starts again after its backoff, 1 s up
//!   to 60 s.

use std::collections::HashSet;
use std::hash::Hash;
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::rng::Rng;
use tokio::sync::{Notify, mpsc, watch};

use crate::backoff::Backoff;
use crate::inbound::{BoxFuture, Failure};
use crate::notify::{self, Notifying};
use crate::platform::Spawn;

/// The supervisor's backoff after the workers failed, 1 s up to 60 s
/// (`Engine._supervised`).
const SUPERVISOR_BASE: f64 = 1.0;
const SUPERVISOR_CAP: f64 = 60.0;

/// The work a runner splits into workers.
pub trait Jobs: Send + Sync + Sized + 'static {
    /// What a worker is for: a (group, adapter).
    type Key: Clone + Eq + Hash + Send + Sync + 'static;

    /// What [`Jobs::start`] keeps between wakes.
    type Settled: Default + Send;

    /// Start a worker, in `table`, for each key that needs one and has
    /// none.
    fn start<'a>(
        &'a self,
        settled: &'a mut Self::Settled,
        table: &'a mut Table<Self>,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// A worker for `key`, waiting out `backoff` between tries.
    fn work(
        self: Arc<Self>,
        key: Self::Key,
        backoff: Backoff,
    ) -> BoxFuture<'static, Result<(), Failure>>;

    /// A worker's backoff, its jitter from `rng`.
    fn backoff(&self, rng: Rng) -> Backoff;

    /// Wait out `delay`.
    fn sleep(&self, delay: Duration) -> BoxFuture<'_, ()>;

    /// Resolves once close cancels every worker.
    fn cancelled(&self) -> BoxFuture<'_, ()>;

    /// The workers are about to end after a failure: let what they do end
    /// first.
    fn ending(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// The workers have ended after a failure.
    fn ended(&self) {}
}

/// A worker's own jitter: seeded from the runtime's random source, or, if
/// that fails, fixed (the jitter spreads retries; it guards nothing).
fn worker_rng(rng: &Rng) -> Rng {
    let mut seed = [0_u8; 32];
    let _ = rng.fill(&mut seed);
    Rng::seeded(seed)
}

type Done<K> = (K, Result<(), Failure>);

/// The runner's workers, one per key (the Python loops' `workers`).
pub struct Table<J: Jobs> {
    jobs: Arc<J>,
    spawn: Arc<dyn Spawn>,
    rng: Arc<Rng>,
    running: HashSet<J::Key>,
    done: mpsc::UnboundedSender<Done<J::Key>>,
    /// Ends every worker of this run.
    end: watch::Sender<bool>,
}

impl<J: Jobs> Table<J> {
    /// Whether `key` has a worker.
    #[must_use]
    pub fn running(&self, key: &J::Key) -> bool {
        self.running.contains(key)
    }

    /// Start a worker for `key`.
    pub fn start(&mut self, key: J::Key) {
        self.running.insert(key.clone());
        let jobs = self.jobs.clone();
        let backoff = jobs.backoff(worker_rng(&self.rng));
        let (mut end, done) = (self.end.subscribe(), self.done.clone());
        self.spawn.spawn(Box::pin(async move {
            let work = jobs.clone().work(key.clone(), backoff);
            let result = tokio::select! {
                r = work => r,
                // Only when told: the runner's end of the channel goes away
                // when close stops the runner, and its workers finish what
                // they do until close cancels them.
                Ok(_) = end.wait_for(|e| *e) => Ok(()),
                () = jobs.cancelled() => Ok(()),
            };
            let _ = done.send((key, result));
        }));
    }
}

/// Runs the runner until `stop`; after a failure, again after a backoff
/// (`Engine._supervised`).
pub(crate) async fn supervise<J: Jobs>(
    jobs: Arc<J>,
    spawn: Arc<dyn Spawn>,
    wake: Arc<Notify>,
    mut stop: watch::Receiver<bool>,
    rng: Arc<Rng>,
) {
    let mut backoff = Backoff::new(
        SUPERVISOR_BASE,
        SUPERVISOR_CAP,
        Backoff::DEFAULT_FACTOR,
        worker_rng(&rng),
    )
    .expect("constant settings");
    loop {
        tokio::select! {
            _ = runner(&jobs, &spawn, &wake, &rng) => {}
            _ = stop.wait_for(|s| *s) => return,
        }
        tokio::select! {
            () = jobs.sleep(backoff.next_duration()) => {}
            _ = stop.wait_for(|s| *s) => return,
        }
    }
}

/// Start workers on each wake until one fails or [`Jobs::start`] does;
/// then end every worker, and return the failure.
async fn runner<J: Jobs>(
    jobs: &Arc<J>,
    spawn: &Arc<dyn Spawn>,
    wake: &Notify,
    rng: &Arc<Rng>,
) -> Failure {
    let (done, mut finished) = mpsc::unbounded_channel::<Done<J::Key>>();
    let mut table = Table {
        jobs: jobs.clone(),
        spawn: spawn.clone(),
        rng: rng.clone(),
        running: HashSet::new(),
        done,
        end: watch::Sender::new(false),
    };
    let mut settled = J::Settled::default();
    let mut woken = true;
    // A worker that ended while the runner waited: reaped with the rest.
    let mut ended: Option<Done<J::Key>> = None;
    let failure = loop {
        // Reap first: a worker that just found nothing must not keep a key
        // with work since from getting a new worker. A failed one ends
        // every worker.
        let mut failed = None;
        let more = std::iter::from_fn(|| finished.try_recv().ok());
        for (key, result) in ended.take().into_iter().chain(more) {
            table.running.remove(&key);
            failed = failed.or(result.err());
        }
        if let Some(failure) = failed {
            break failure;
        }
        if woken && let Err(failure) = jobs.start(&mut settled, &mut table).await {
            break failure;
        }
        tokio::select! {
            () = wake.notified() => woken = true,
            Some(done) = finished.recv() => {
                ended = Some(done);
                woken = false;
            }
        }
    };
    jobs.ending().await;
    table.end.send_replace(true);
    // The table keeps a sender, so this ends once every worker reported.
    while !table.running.is_empty()
        && let Some((key, _)) = finished.recv().await
    {
        table.running.remove(&key);
    }
    jobs.ended();
    failure
}

/// The events work: a worker per (group, adapter) with events it hasn't
/// accepted ([`notify`]).
struct EventJobs<H> {
    host: Arc<H>,
    /// Close cancels every worker.
    cancel: watch::Sender<bool>,
}

impl<H: Notifying + Send + 'static> notify::Workers for Table<EventJobs<H>> {
    fn running(&self, group_id: Option<&str>, adapter: &str) -> bool {
        Table::running(self, &(group_id.map(str::to_owned), adapter.to_owned()))
    }

    fn start(&mut self, group_id: Option<&str>, adapter: &str) {
        Table::start(self, (group_id.map(str::to_owned), adapter.to_owned()));
    }
}

impl<H: Notifying + Send + 'static> Jobs for EventJobs<H> {
    type Key = (Option<String>, String);
    type Settled = notify::Settled;

    fn start<'a>(
        &'a self,
        settled: &'a mut Self::Settled,
        table: &'a mut Table<Self>,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move { notify::start(&*self.host, settled, table) })
    }

    fn work(
        self: Arc<Self>,
        key: Self::Key,
        mut backoff: Backoff,
    ) -> BoxFuture<'static, Result<(), Failure>> {
        Box::pin(async move {
            notify::notify_group(&*self.host, key.0.as_deref(), &key.1, &mut backoff).await
        })
    }

    fn backoff(&self, rng: Rng) -> Backoff {
        // A worker's backoff, 1 s up to 300 s (`_notify_group`).
        Backoff::new(1.0, 300.0, Backoff::DEFAULT_FACTOR, rng).expect("constant settings")
    }

    fn sleep(&self, delay: Duration) -> BoxFuture<'_, ()> {
        self.host.sleep(delay)
    }

    fn cancelled(&self) -> BoxFuture<'_, ()> {
        let mut cancel = self.cancel.subscribe();
        Box::pin(async move {
            let _ = cancel.wait_for(|c| *c).await;
        })
    }
}

/// The events workers of one runtime over `host`, and their supervisor
/// (`Engine._events`).
///
/// The Python runtime awaits an adapter's `on_event` directly, with no
/// handler timeout, and cancels it when the events loop ends; so does this.
/// An adapter behind the Python boundary that gets events goes through the
/// delivery boundary's cancellation rules ([`crate::delivery::Handlers`])
/// when it is wired.
pub struct Events<H> {
    jobs: Arc<EventJobs<H>>,
    wake: Arc<Notify>,
    stop: watch::Sender<bool>,
    rng: Arc<Rng>,
}

impl<H> std::fmt::Debug for Events<H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Events")
    }
}

impl<H: Notifying + Send + 'static> Events<H> {
    /// The events workers over `host`; their backoff jitter is seeded from
    /// `rng`.
    #[must_use]
    pub fn new(host: Arc<H>, rng: Rng) -> Self {
        Self {
            jobs: Arc::new(EventJobs {
                host,
                cancel: watch::Sender::new(false),
            }),
            wake: Arc::new(Notify::new()),
            stop: watch::Sender::new(false),
            rng: Arc::new(rng),
        }
    }

    /// Start the supervisor on `spawn`; the workers it starts run there
    /// too.
    pub fn start(&self, spawn: Arc<dyn Spawn>) {
        let spawner = spawn.clone();
        let task = supervise(
            self.jobs.clone(),
            spawn,
            self.wake.clone(),
            self.stop.subscribe(),
            self.rng.clone(),
        );
        spawner.spawn(Box::pin(task));
    }

    /// A recorded event waits: wake the runner (`_event_wake.set`).
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// Stop starting workers, and end every worker: an adapter's
    /// `on_event` under way is cancelled, as the Python's are.
    pub fn close(&self) {
        self.stop.send_replace(true);
        self.jobs.cancel.send_replace(true);
    }
}

#[cfg(test)]
mod tests;
