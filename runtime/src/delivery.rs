//! Running the delivery workers (ADR-005, ADR-011 §3): [`Deliveries`]
//! drives [`crate::deliver`]'s ported Python logic, and [`Handlers`] is the
//! adapter boundary every hand-over goes through, with the handler timeout
//! and the cancellation spike A tested.
//!
//! **The runner** is `Engine._delivery` and the supervisor around it
//! (`Engine._supervised`):
//!
//! - On each wake it runs [`deliver::start`], which starts a worker
//!   ([`deliver::deliver_group`]) for every group and adapter with rows it
//!   can take and none yet. A worker ends when nothing is left that its
//!   adapter can take now; the next wake starts another.
//! - A worker that fails (the store's failure) ends every worker, and the
//!   supervisor starts again after its backoff, 1 s up to 60 s, as the
//!   Python's does. The hand-overs under way end as a timed-out one does
//!   (below), and the workers end only once they have: a handler that
//!   ignores its cancellation is kept and reported, never left untracked
//!   while the restarted worker hands its delivery over again.
//!
//! **The boundary** is what the Python adapters do for themselves
//! (`agentconnect.callback`):
//!
//! - **Timeouts.** A handler that hasn't reported within
//!   [`Settings::timeout`] is cancelled (its outcome dropped) and gets
//!   [`Settings::cancel_grace`] to stop; the delivery is retried. One that
//!   ignores the cancellation is left running and the adapter told
//!   ([`Adapter::ignored_cancel`]). A group keeps at most one such handler
//!   per adapter, and otherwise waits for the handler to stop; at most two
//!   when the runner ends its workers during that wait (the newer one is
//!   kept and reported too, never left untracked). While a group has two
//!   still running, its next hand-over waits for one of them to stop.
//! - **Close waits.** [`Deliveries::close`] stops handing deliveries over
//!   (a hand-over checks under the lock close sets it under, so none
//!   starts after close returned), gives the handlers still running the
//!   grace to finish, cancels those that haven't and waits up to the cancel
//!   grace for them to stop (spike A, condition 4). It returns whether
//!   every handler stopped. A handler that closes the runtime and then
//!   returns is never cancelled for it.
//!
//! `delivery::memory` is the boundary's stand-in engine until the Rust
//! engine is assembled: the in-memory inbox the Python hosts drive through
//! core-py. It is behind the `stand-in` feature, which only core-py
//! enables, so no engine picks it up by accident.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use agentconnect_core::clock::Clock;
use agentconnect_core::rng::Rng;
use serde_json::Value;
use tokio::sync::{Notify, mpsc, watch};

use crate::backoff::{Backoff, BackoffError};
use crate::deliver::{self, Handed, Host, Settled, Workers};
use crate::inbound::Failure;
use crate::platform::{Spawn, Timer};
use crate::pyjson::Json;

#[cfg(any(test, feature = "stand-in"))]
pub mod memory;

/// What an adapter learns about a group (`GroupView`), as JSON.
pub type View = Value;

/// A future the adapter boundary hands back.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// What an adapter's handler made of a delivery (`DeliveryResult`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The adapter has it.
    Ack,
    /// Not now: hand it over again after a backoff.
    Retry,
}

/// One handler started for a delivery.
pub struct Handover {
    /// The handler's outcome. Dropping it cancels the handler.
    pub outcome: BoxFuture<Outcome>,
    /// Resolves once the handler has stopped, whether it reported or was
    /// cancelled.
    pub stopped: BoxFuture<()>,
}

impl std::fmt::Debug for Handover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Handover")
    }
}

/// What runs the agent's handler for a delivery.
pub trait Adapter: Send + Sync + 'static {
    /// Its name, as the group's adapter list names it.
    fn name(&self) -> &str;

    /// Hand `delivery` (framed, `Delivery.to_json`'s shape) in the group
    /// `view` describes over to a new handler.
    fn deliver(&self, view: &View, delivery: &Json) -> Handover;

    /// Resolves when no handler of this adapter is running (one cancelled
    /// included, until it has stopped).
    fn idle(&self) -> BoxFuture<()>;

    /// A handler of `group` ignored its cancellation past the cancel grace
    /// and is left running: the host logs `handler_ignored_cancel`.
    fn ignored_cancel(&self, group: &str) {
        let _ = group;
    }
}

/// How the workers retry and time out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// How long a handler may take before it is cancelled and retried.
    pub timeout: Duration,
    /// A worker's first backoff after a retry; it doubles, jittered, up to
    /// `retry_cap` ([`Backoff`]).
    pub retry_base: Duration,
    /// The longest backoff.
    pub retry_cap: Duration,
    /// How long a cancelled handler gets to stop: after a timeout, before
    /// it is left running, and in close, before close gives up on it.
    pub cancel_grace: Duration,
}

impl Default for Settings {
    /// The Python runtime's defaults: `daemon.handler_timeout_secs` (120),
    /// a delivery worker's backoff, 1 s up to 300 s, and the callback
    /// adapter's 5 s grace for a cancelled handler (`agentconnect.callback`).
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(120),
            retry_base: Duration::from_secs(1),
            retry_cap: Duration::from_secs(300),
            cancel_grace: Duration::from_secs(5),
        }
    }
}

impl Settings {
    fn backoff(self, rng: Rng) -> Result<Backoff, BackoffError> {
        Backoff::new(
            self.retry_base.as_secs_f64(),
            self.retry_cap.as_secs_f64(),
            Backoff::DEFAULT_FACTOR,
            rng,
        )
    }
}

/// The supervisor's backoff after the workers failed, 1 s up to 60 s
/// (`Engine._supervised`).
const SUPERVISOR_BASE: f64 = 1.0;
const SUPERVISOR_CAP: f64 = 60.0;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the boundary and the runner share: the clock and timer, the
/// settings, and close's state.
pub struct Gate<C, T> {
    clock: C,
    timer: T,
    settings: Settings,
    /// No new hand-over, and no new worker.
    stop: watch::Sender<bool>,
    /// Drop the hand-overs still running (their handlers are cancelled),
    /// and every worker.
    cancel: watch::Sender<bool>,
    /// The runner is ending its workers after a failure: the hand-overs
    /// under way end as a timed-out one does, and none starts.
    ending: watch::Sender<bool>,
    /// Whether close began, and how many hand-overs are under way: one
    /// lock, so a hand-over either sees close or close sees it.
    busy: Mutex<Busy>,
    /// Woken when `busy.count` drops to zero.
    quiet: Notify,
}

impl<C, T> std::fmt::Debug for Gate<C, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gate")
    }
}

#[derive(Default)]
struct Busy {
    closing: bool,
    count: usize,
}

/// A hand-over under way; close waits for it.
struct Handing<'a> {
    busy: &'a Mutex<Busy>,
    quiet: &'a Notify,
}

impl Drop for Handing<'_> {
    fn drop(&mut self) {
        let mut busy = lock(self.busy);
        busy.count -= 1;
        if busy.count == 0 {
            self.quiet.notify_waiters();
        }
    }
}

impl<C: Clock, T: Timer> Gate<C, T> {
    /// The gate of one runtime.
    ///
    /// # Errors
    ///
    /// [`BackoffError`] for settings [`Backoff`] refuses (a zero base, or
    /// a cap below it).
    pub fn new(clock: C, timer: T, settings: Settings) -> Result<Arc<Self>, BackoffError> {
        settings.backoff(Rng::seeded([0; 32]))?;
        Ok(Arc::new(Self {
            clock,
            timer,
            settings,
            stop: watch::Sender::new(false),
            cancel: watch::Sender::new(false),
            ending: watch::Sender::new(false),
            busy: Mutex::new(Busy::default()),
            quiet: Notify::new(),
        }))
    }

    /// Start a hand-over, unless close began.
    fn begin(&self) -> Option<Handing<'_>> {
        let mut busy = lock(&self.busy);
        if busy.closing {
            return None;
        }
        busy.count += 1;
        Some(Handing {
            busy: &self.busy,
            quiet: &self.quiet,
        })
    }

    /// No hand-over is under way.
    async fn quiet(&self) {
        loop {
            let quiet = self.quiet.notified();
            if lock(&self.busy).count == 0 {
                return;
            }
            quiet.await;
        }
    }

    /// Wait out `delay` by the timer.
    pub async fn sleep(&self, delay: Duration) {
        self.timer.sleep_until(self.clock.now() + delay).await;
    }

    /// Resolves once close cancels what is still running.
    async fn cancelled(&self) {
        let mut cancel = self.cancel.subscribe();
        let _ = cancel.wait_for(|c| *c).await;
    }

    /// Resolves once the runner ends its workers after a failure.
    async fn ending(&self) {
        let mut ending = self.ending.subscribe();
        let _ = ending.wait_for(|e| *e).await;
    }
}

/// One adapter behind the boundary: every hand-over to it goes through
/// [`Handlers::hand_over`], with the handler timeout and the cancellation.
pub struct Handlers<C, T> {
    adapter: Arc<dyn Adapter>,
    gate: Arc<Gate<C, T>>,
    /// Each group's handlers left running after they ignored their
    /// cancellation: at most [`MAX_ABANDONED`].
    abandoned: Mutex<HashMap<String, Vec<BoxFuture<()>>>>,
}

impl<C, T> std::fmt::Debug for Handlers<C, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Handlers")
    }
}

/// A group's handlers left running that ignored their cancellation: one
/// after a timeout, two when the runner ended its workers while the group
/// waited for a second.
pub const MAX_ABANDONED: usize = 2;

impl<C: Clock, T: Timer> Handlers<C, T> {
    /// `adapter` behind `gate`.
    #[must_use]
    pub fn new(adapter: Arc<dyn Adapter>, gate: Arc<Gate<C, T>>) -> Arc<Self> {
        Arc::new(Self {
            adapter,
            gate,
            abandoned: Mutex::new(HashMap::new()),
        })
    }

    /// The adapter's name.
    #[must_use]
    pub fn name(&self) -> &str {
        self.adapter.name()
    }

    /// Hand `delivery` of `group` over: [`Handed::Ack`] or
    /// [`Handed::Retry`] as the handler reported; a retry too when it timed
    /// out or the runner ended its workers (both cancel the handler, give
    /// it the cancel grace, and keep or report one that ignores it), when
    /// close or the runner's ending began before it started, and when
    /// close cancelled it.
    pub async fn hand_over(&self, group: &str, view: &Value, delivery: &Json) -> Handed {
        let gate = &*self.gate;
        if *gate.ending.borrow() {
            return Handed::Retry;
        }
        if self.still_running(group).await >= MAX_ABANDONED {
            // As many left running as a group keeps: none more until one
            // of them stops.
            tokio::select! {
                () = self.one_stops(group) => {}
                () = gate.ending() => return Handed::Retry,
                () = gate.cancelled() => return Handed::Retry,
            }
        }
        let Some(_handing) = gate.begin() else {
            return Handed::Retry;
        };
        let deadline = gate.clock.now() + gate.settings.timeout;
        let Handover {
            outcome: mut handler,
            mut stopped,
        } = self.adapter.deliver(view, delivery);
        let outcome = tokio::select! {
            outcome = &mut handler => Some(outcome),
            () = gate.timer.sleep_until(deadline) => None,
            // The runner's workers end: as a timeout, so a handler that
            // ignores it is kept and reported, never left untracked.
            () = gate.ending() => None,
            () = gate.cancelled() => return Handed::Retry,
        };
        match outcome {
            Some(Outcome::Ack) => return Handed::Ack,
            Some(Outcome::Retry) => return Handed::Retry,
            None => drop(handler), // the handler is cancelled
        }
        let others = self.still_running(group).await;
        let grace = gate.clock.now() + gate.settings.cancel_grace;
        let stopped_in_time = tokio::select! {
            () = &mut stopped => true,
            () = gate.timer.sleep_until(grace) => false,
            () = gate.cancelled() => return Handed::Retry,
        };
        if !stopped_in_time {
            let keep = if others == 0 {
                true
            } else {
                // One left running already: wait for this one, unless the
                // runner ends its workers meanwhile; then it is kept too.
                tokio::select! {
                    () = &mut stopped => false,
                    () = gate.ending() => true,
                    () = gate.cancelled() => false,
                }
            };
            if keep {
                self.adapter.ignored_cancel(group);
                lock(&self.abandoned)
                    .entry(group.to_owned())
                    .or_default()
                    .push(stopped);
            }
        }
        Handed::Retry
    }

    // The handlers left running stay in `abandoned` throughout, polled in
    // place under its lock (never across an await): a hand-over dropped
    // while it waits can't take them with it.

    /// How many of the group's handlers left running haven't stopped yet;
    /// those that have are forgotten.
    async fn still_running(&self, group: &str) -> usize {
        std::future::poll_fn(|cx| {
            let mut abandoned = lock(&self.abandoned);
            let left = abandoned.get_mut(group).map_or(0, |held| {
                held.retain_mut(|h| h.as_mut().poll(cx).is_pending());
                held.len()
            });
            if left == 0 {
                abandoned.remove(group);
            }
            Poll::Ready(left)
        })
        .await
    }

    /// Resolves once one of the group's handlers left running has stopped.
    async fn one_stops(&self, group: &str) {
        std::future::poll_fn(|cx| {
            let mut abandoned = lock(&self.abandoned);
            let Some(held) = abandoned.get_mut(group) else {
                return Poll::Ready(());
            };
            let before = held.len();
            held.retain_mut(|h| h.as_mut().poll(cx).is_pending());
            if held.len() < before {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

/// The delivery workers of one runtime over `host`, and their supervisor.
pub struct Deliveries<H, C, T> {
    run: Arc<Run<H, C, T>>,
}

struct Run<H, C, T> {
    host: Arc<H>,
    gate: Arc<Gate<C, T>>,
    adapters: Vec<Arc<dyn Adapter>>,
    /// Something new to deliver (`_delivery_wake`): a stored permit, so a
    /// wake while the runner reads still wakes it.
    wake: Notify,
    /// Seeds each worker's and the supervisor's backoff jitter.
    rng: Rng,
}

impl<H, C, T> std::fmt::Debug for Deliveries<H, C, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Deliveries")
    }
}

impl<H, C, T> Deliveries<H, C, T>
where
    H: Host + Send + Sync + 'static,
    C: Clock + Send + Sync + 'static,
    T: Timer + 'static,
{
    /// The workers over `host`, behind `gate`; close waits for `adapters`'
    /// handlers. Their backoff jitter is seeded from `rng`.
    #[must_use]
    pub fn new(
        host: Arc<H>,
        gate: Arc<Gate<C, T>>,
        adapters: Vec<Arc<dyn Adapter>>,
        rng: Rng,
    ) -> Self {
        Self {
            run: Arc::new(Run {
                host,
                gate,
                adapters,
                wake: Notify::new(),
                rng,
            }),
        }
    }

    /// Start the supervisor on `spawn`; the workers it starts run there
    /// too.
    pub fn start(&self, spawn: Arc<dyn Spawn>) {
        let run = self.run.clone();
        spawn.clone().spawn(Box::pin(supervise(run, spawn)));
    }

    /// Something new waits: wake the runner.
    pub fn wake(&self) {
        self.run.wake.notify_one();
    }

    /// Stop handing deliveries over and give the handlers still running
    /// `grace` (by the timer) to finish; cancel those that haven't, and
    /// wait up to [`Settings::cancel_grace`] for them to stop: spike A's
    /// condition 4. Returns whether every handler stopped; `false` leaves
    /// one running that ignored its cancellation. Every worker ends.
    pub async fn close(&self, grace: Duration) -> bool {
        let gate = &self.run.gate;
        lock(&gate.busy).closing = true;
        gate.stop.send_replace(true);
        let stopped = self.stopped_within(grace).await || {
            gate.cancel.send_replace(true);
            self.stopped_within(gate.settings.cancel_grace).await
        };
        // Workers waiting out a backoff end too.
        gate.cancel.send_replace(true);
        stopped
    }

    /// Whether no hand-over is under way and every adapter is idle,
    /// waiting up to `within` by the timer.
    async fn stopped_within(&self, within: Duration) -> bool {
        let gate = &self.run.gate;
        let deadline = gate.clock.now() + within;
        let stopped = async {
            gate.quiet().await;
            for adapter in &self.run.adapters {
                adapter.idle().await;
            }
        };
        tokio::select! {
            biased;
            () = stopped => true,
            () = gate.timer.sleep_until(deadline) => false,
        }
    }
}

/// Runs the runner until close; after a failure, again after a backoff
/// (`Engine._supervised`).
async fn supervise<H, C, T>(run: Arc<Run<H, C, T>>, spawn: Arc<dyn Spawn>)
where
    H: Host + Send + Sync + 'static,
    C: Clock + Send + Sync + 'static,
    T: Timer + 'static,
{
    let mut backoff = Backoff::new(
        SUPERVISOR_BASE,
        SUPERVISOR_CAP,
        Backoff::DEFAULT_FACTOR,
        worker_rng(&run.rng),
    )
    .expect("constant settings");
    let mut stop = run.gate.stop.subscribe();
    loop {
        tokio::select! {
            _ = runner(&run, &spawn) => {}
            _ = stop.wait_for(|s| *s) => return,
        }
        tokio::select! {
            () = run.host.sleep(backoff.next_duration()) => {}
            _ = stop.wait_for(|s| *s) => return,
        }
    }
}

/// A worker's own jitter: seeded from the runtime's random source, or, if
/// that fails, fixed (the jitter spreads retries; it guards nothing).
fn worker_rng(rng: &Rng) -> Rng {
    let mut seed = [0_u8; 32];
    let _ = rng.fill(&mut seed);
    Rng::seeded(seed)
}

type Done = ((String, String), Result<(), Failure>);

/// The runner's workers, one per (group, adapter) (`Engine._delivery`'s
/// `workers`).
struct Table<'a, H, C, T> {
    run: &'a Arc<Run<H, C, T>>,
    spawn: &'a Arc<dyn Spawn>,
    running: HashSet<(String, String)>,
    done: mpsc::UnboundedSender<Done>,
    /// Ends every worker of this run.
    end: watch::Sender<bool>,
}

impl<H, C, T> Workers for Table<'_, H, C, T>
where
    H: Host + Send + Sync + 'static,
    C: Clock + Send + Sync + 'static,
    T: Timer + 'static,
{
    fn running(&self, group: &str, adapter: &str) -> bool {
        self.running
            .contains(&(group.to_owned(), adapter.to_owned()))
    }

    fn start(&mut self, group: &str, adapter: &str) {
        let key = (group.to_owned(), adapter.to_owned());
        self.running.insert(key.clone());
        let host = self.run.host.clone();
        let gate = self.run.gate.clone();
        let mut backoff = gate
            .settings
            .backoff(worker_rng(&self.run.rng))
            .expect("checked by Gate::new");
        let (mut end, done) = (self.end.subscribe(), self.done.clone());
        self.spawn.spawn(Box::pin(async move {
            let (group, adapter) = (&key.0, &key.1);
            let result = tokio::select! {
                r = deliver::deliver_group(&*host, group, adapter, &mut backoff) => r,
                // Only when told: the runner's end of the channel goes away
                // when close stops the runner, and its workers finish what
                // they hand over within the grace.
                Ok(_) = end.wait_for(|e| *e) => Ok(()),
                () = gate.cancelled() => Ok(()),
            };
            let _ = done.send((key, result));
        }));
    }
}

/// Start workers on each wake until one fails or [`deliver::start`] does;
/// then end every worker, and return the failure.
async fn runner<H, C, T>(run: &Arc<Run<H, C, T>>, spawn: &Arc<dyn Spawn>) -> Failure
where
    H: Host + Send + Sync + 'static,
    C: Clock + Send + Sync + 'static,
    T: Timer + 'static,
{
    let (done, mut finished) = mpsc::unbounded_channel::<Done>();
    let mut table = Table {
        run,
        spawn,
        running: HashSet::new(),
        done,
        end: watch::Sender::new(false),
    };
    let mut settled = Settled::new();
    let mut woken = true;
    // A worker that ended while the runner waited: reaped with the rest.
    let mut ended: Option<Done> = None;
    let failure = loop {
        // Reap first: a worker that just found its group empty must not
        // keep a row that arrived since from getting a new worker. A
        // failed one ends every worker.
        let mut failed = None;
        let more = std::iter::from_fn(|| finished.try_recv().ok());
        for (key, result) in ended.take().into_iter().chain(more) {
            table.running.remove(&key);
            failed = failed.or(result.err());
        }
        if let Some(failure) = failed {
            break failure;
        }
        if woken && let Err(failure) = deliver::start(&*run.host, &mut settled, &mut table).await {
            break failure;
        }
        tokio::select! {
            () = run.wake.notified() => woken = true,
            Some(done) = finished.recv() => {
                ended = Some(done);
                woken = false;
            }
        }
    };
    // The hand-overs under way end as a timed-out one does; then the
    // workers end, and the next run may hand over again.
    run.gate.ending.send_replace(true);
    run.gate.quiet().await;
    table.end.send_replace(true);
    // The table keeps a sender, so this ends once every worker reported.
    while !table.running.is_empty()
        && let Some((key, _)) = finished.recv().await
    {
        table.running.remove(&key);
    }
    run.gate.ending.send_replace(false);
    failure
}

#[cfg(test)]
mod tests;
