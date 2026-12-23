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
//! - A wake while a key's worker runs is looked at again once that worker
//!   ends: it may have read for the last time before the work came. A look
//!   that a worker's end caused asks for no other, so workers that find
//!   nothing they can do now don't start each other.
//! - A worker that fails, or a start that fails, ends every worker (after
//!   [`Jobs::ending`]: the deliveries let their hand-overs under way end as
//!   a timeout does). The supervisor starts again after its backoff, 1 s up
//!   to 60 s.

use std::collections::HashSet;
use std::hash::Hash;
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::clock::Clock;
use agentconnect_core::rng::Rng;
use tokio::sync::{Notify, mpsc, watch};

use crate::backoff::Backoff;
use crate::delivery::Gate;
use crate::inbound::{BoxFuture, Failure};
use crate::notify::{self, Notifying};
use crate::platform::{Spawn, Timer};

/// The supervisor's backoff after the workers failed, 1 s up to 60 s
/// (`Engine._supervised`).
pub(crate) const SUPERVISOR_BASE: f64 = 1.0;
pub(crate) const SUPERVISOR_CAP: f64 = 60.0;

/// The work a runner splits into workers.
pub trait Jobs: Send + Sync + Sized + 'static {
    /// The worker's name in the logs (`_supervised`'s name).
    const NAME: &'static str;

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

    /// The workers are about to end after a failure: let the hand-overs
    /// they have under way end the timeout's way first.
    fn ending(&self) -> BoxFuture<'_, ()>;

    /// The workers have ended after a failure.
    fn ended(&self);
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
                // The work first: a hand-over under way sees the cancel
                // itself and keeps its handler for close to wait on, before
                // the worker ends.
                biased;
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
            failure = runner(&jobs, &spawn, &wake, &rng) => {
                // The kind only: a failure's reason may name what it handled.
                tracing::error!(worker = J::NAME, reason = ?failure.kind, "worker_died");
            }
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
    // The keys whose worker was running at a wake, which that worker may
    // have missed: looked at again when it ends.
    let mut missed: HashSet<J::Key> = HashSet::new();
    // A worker that ended while the runner waited: reaped with the rest.
    let mut ended: Option<Done<J::Key>> = None;
    let failure = loop {
        // Reap first: a worker that just found nothing must not keep a key
        // with work since from getting a new worker. A failed one ends
        // every worker.
        let mut failed = None;
        let mut again = false;
        let more = std::iter::from_fn(|| finished.try_recv().ok());
        for (key, result) in ended.take().into_iter().chain(more) {
            table.running.remove(&key);
            again |= missed.remove(&key);
            failed = failed.or(result.err());
        }
        if let Some(failure) = failed {
            break failure;
        }
        if woken {
            missed.extend(table.running.iter().cloned());
        }
        if (woken || again)
            && let Err(failure) = jobs.start(&mut settled, &mut table).await
        {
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
/// accepted ([`notify`]), its hand-overs behind `gate`.
struct EventJobs<H, C, T> {
    host: Arc<H>,
    gate: Arc<Gate<C, T>>,
}

impl<H, C, T> notify::Workers for Table<EventJobs<H, C, T>>
where
    H: Notifying + Send + 'static,
    C: Clock + Send + Sync + 'static,
    T: Timer + 'static,
{
    fn running(&self, group_id: Option<&str>, adapter: &str) -> bool {
        Table::running(self, &(group_id.map(str::to_owned), adapter.to_owned()))
    }

    fn start(&mut self, group_id: Option<&str>, adapter: &str) {
        Table::start(self, (group_id.map(str::to_owned), adapter.to_owned()));
    }
}

impl<H, C, T> Jobs for EventJobs<H, C, T>
where
    H: Notifying + Send + 'static,
    C: Clock + Send + Sync + 'static,
    T: Timer + 'static,
{
    const NAME: &'static str = "events";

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
        self.gate.cancelled_boxed()
    }

    fn ending(&self) -> BoxFuture<'_, ()> {
        self.gate.begin_ending()
    }

    fn ended(&self) {
        self.gate.end_ending();
    }
}

/// The events workers of one runtime over `host`, and their supervisor
/// (`Engine._events`).
///
/// Every event reaches an adapter through `gate`'s [`Handlers`]
/// ([`Handlers::hand_over_event`]), the host's `on_event`, by the same
/// rules as a delivery: the handler timeout, the cancel grace, at most two
/// handlers left running per group, each reported. A failure ends the
/// hand-overs under way the timeout's way before the workers end, and
/// [`Gate::close`] closes the events as it closes the deliveries. The events
/// have a gate of their own, so the two runners end and restart apart.
///
/// [`Handlers`]: crate::delivery::Handlers
/// [`Handlers::hand_over_event`]: crate::delivery::Handlers::hand_over_event
pub struct Events<H, C, T> {
    jobs: Arc<EventJobs<H, C, T>>,
    wake: Arc<Notify>,
    rng: Arc<Rng>,
}

impl<H, C, T> std::fmt::Debug for Events<H, C, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Events")
    }
}

impl<H, C, T> Events<H, C, T>
where
    H: Notifying + Send + 'static,
    C: Clock + Send + Sync + 'static,
    T: Timer + 'static,
{
    /// The events workers over `host`, behind `gate`; their backoff jitter
    /// is seeded from `rng`.
    #[must_use]
    pub fn new(host: Arc<H>, gate: Arc<Gate<C, T>>, rng: Rng) -> Self {
        Self {
            jobs: Arc::new(EventJobs { host, gate }),
            wake: Arc::new(Notify::new()),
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
            self.jobs.gate.stopping(),
            self.rng.clone(),
        );
        spawner.spawn(Box::pin(task));
    }

    /// A recorded event waits: wake the runner (`_event_wake.set`).
    pub fn wake(&self) {
        self.wake.notify_one();
    }
}

#[cfg(test)]
pub(crate) mod last_read;
#[cfg(test)]
mod tests;
