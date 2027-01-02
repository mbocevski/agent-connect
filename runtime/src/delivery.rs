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

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use agentconnect_core::clock::Clock;
use agentconnect_core::rng::Rng;
use tokio::sync::{Notify, watch};

use crate::backoff::{Backoff, BackoffError};
use crate::deliver::{self, Handed, Host, Settled, Workers};
use crate::emit::Event;
use crate::inbound::{BoxFuture as BoxFuture2, Failure};
use crate::platform::{Spawn, Timer};
use crate::pyjson::Json;
use crate::runner::{self, Jobs, Table};

#[cfg(any(test, feature = "testing"))]
pub mod conformance;
#[cfg(any(test, feature = "stand-in"))]
pub mod memory;

/// What an adapter learns about a group (`GroupView`), as JSON.
pub type View = Json;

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

/// One handler started for a delivery or an event.
pub struct Handover {
    /// The handler's outcome, once it has stopped (the [`Adapter`]
    /// contract: never before). Dropping it cancels the handler.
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

/// The longest a person's status waits for a try to load an adapter's card
/// ([`Adapter::try_card`]).
pub const CARD_WAIT: Duration = Duration::from_secs(1);

/// What runs the agent's handler for a delivery or an event.
///
/// **The contract.** A [`Handover`]'s outcome means its handler has
/// stopped: an implementer reports [`Outcome::Ack`] or [`Outcome::Retry`]
/// only once the handler is done, never early while it goes on running.
/// The boundary relies on it: a gate's close waits only for the handlers
/// under way or kept after a cancellation ([`Handlers::idle`]), so a handler
/// that reported and kept running would outlive the close unseen. One
/// cancelled (its outcome dropped) resolves `stopped` once it has stopped.
/// core-py's adapter reports from its task's done callback, so it keeps the
/// contract.
pub trait Adapter: Send + Sync + 'static {
    /// Its name, as the group's adapter list names it.
    fn name(&self) -> &str;

    /// It is one of the restricted tier's endpoints (`Adapter.restricted`):
    /// a tier group's messages and events go to these only, and no other
    /// group's ever do (ADR-007 Decision 6).
    fn restricted(&self) -> bool {
        false
    }

    /// Hand `delivery` (framed, `Delivery.to_json`'s shape) in the group
    /// `view` describes over to a new handler.
    fn deliver(&self, view: &View, delivery: &Json) -> Handover;

    /// Hand `event` (about the group `view` describes, if any) over to a
    /// new handler: [`Outcome::Ack`] once the adapter accepted it,
    /// [`Outcome::Retry`] if it raised (`Adapter.on_event`). It reaches the
    /// adapter only through [`Handlers::hand_over_event`], with the same
    /// timeout and cancellation as a delivery.
    fn on_event(&self, view: Option<&View>, event: &Event) -> Handover;

    /// Resolves when no handler of this adapter is running (one cancelled
    /// included, until it has stopped).
    fn idle(&self) -> BoxFuture<()>;

    /// It times its deliveries' handlers itself, so [`Settings::timeout`]
    /// doesn't cancel them (an event's still does): its own timer couldn't
    /// tell that from the runtime stopping. One that never answers holds its
    /// group until close, as an adapter's own `deliver` does on the Python
    /// runtime.
    fn times_deliveries(&self) -> bool {
        false
    }

    /// A handler of `group` ignored its cancellation past the cancel grace
    /// and is left running (logged as `handler_ignored_cancel`).
    fn ignored_cancel(&self, group: &str) {
        let _ = group;
    }

    /// What it accepts and its Agent Card, as they stand now
    /// (`Adapter.capabilities`): the node reads them where the Python
    /// runtime calls `capabilities()`, so an adapter whose card loads later
    /// answers it from then on. Python's defaults unless it says otherwise.
    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    /// The status was asked for while its Agent Card isn't loaded: have it try
    /// to load the card, at once if `now`, as a person waits for it, and else
    /// after the pause it keeps between tries. The try begins whether or not
    /// what this returns is awaited; that resolves once the try has ended, and
    /// after [`CARD_WAIT`] at the latest. `None`, the default, for an adapter
    /// that has nothing to try.
    fn try_card(&self, now: bool) -> Option<BoxFuture<()>> {
        let _ = now;
        None
    }

    /// What it would give back of what `identity` (only its `instances`,
    /// when given) sent in `group` that the agent may still get, each one
    /// for the audit log, and how to forget them (`Withdraws.withdraw`). The
    /// node asks inside the transaction that ends the sender's connection,
    /// after that sender's pending deliveries are dropped, so nothing it kept
    /// reaches the agent after the connection ends. It forgets nothing here:
    /// the node asks every adapter first, so one that refuses leaves all of
    /// them as they were, and runs each [`Withdrawal::forget`] once the step
    /// commits, never if it rolls back. An adapter whose agent could take one
    /// of them before that holds them back here, and registers their release
    /// with [`crate::after_commit::on_rollback`], so a rolled-back step leaves
    /// it holding what it held. It has no default: an adapter that keeps a
    /// message after acknowledging it (a queue a tool call takes from, a feed
    /// consumers resume from, context for a later message) can't forget to
    /// give it back, and one that keeps nothing says so.
    ///
    /// # Errors
    ///
    /// [`WithdrawRefused`]: it can't withdraw there; the step that ends the
    /// connection rolls back, and nothing is dropped or forgotten.
    fn withdraw(
        &self,
        group: &str,
        identity: &str,
        instances: Option<&BTreeSet<String>>,
    ) -> Result<Withdrawal, WithdrawRefused>;

    /// [`Adapter::withdraw`], given `tx`, the transaction of the step that
    /// ends the connection: what the node calls. An adapter whose messages
    /// are rows of the runtime's store (the delivery queue) takes them off
    /// in `tx`, so the step's commit takes them away and its rollback puts
    /// them back, and the agent can't take one in between (ADR-011,
    /// amended). Every other adapter keeps them itself, and gives the plain
    /// [`Adapter::withdraw`]: the default.
    ///
    /// # Errors
    ///
    /// [`WithdrawRefused`], as [`Adapter::withdraw`].
    fn withdraw_in(
        &self,
        tx: &mut dyn crate::platform::Tx,
        group: &str,
        identity: &str,
        instances: Option<&BTreeSet<String>>,
    ) -> Result<Withdrawal, WithdrawRefused> {
        let _ = tx;
        self.withdraw(group, identity, instances)
    }

    /// Start releasing what it holds beyond its handlers (a worker, a
    /// connection, a server), as the node stops (`Adapter.close`): `None`,
    /// the default, for an adapter that holds nothing. The node asks once
    /// its workers have ended and no handler is awaited, while its store is
    /// still open, and stops whatever the answer is: anything but
    /// [`Outcome::Ack`] failed, and one that takes too long is cancelled.
    fn close(&self) -> Option<Handover> {
        None
    }
}

/// What an adapter gives back of a sender's messages when its connection
/// ends ([`Adapter::withdraw`]).
pub struct Withdrawal {
    /// Each message, for the audit log.
    pub gone: Vec<Withdrawn>,
    /// Forgets them: run once the step that ends the connection commits,
    /// never if it rolls back. `None`: nothing to forget.
    pub forget: Option<crate::after_commit::Action>,
}

impl Withdrawal {
    /// Nothing kept, nothing to forget.
    #[must_use]
    pub fn none() -> Self {
        Self {
            gone: Vec::new(),
            forget: None,
        }
    }
}

impl std::fmt::Debug for Withdrawal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Withdrawal")
            .field("gone", &self.gone)
            .field("forget", &self.forget.is_some())
            .finish()
    }
}

/// A message an adapter gave back when its sender's connection ended: what
/// the audit log records of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withdrawn {
    /// The message's id.
    pub msg_id: String,
    /// Its kind.
    pub kind: String,
    /// Its size, in characters of its JSON (as the Python's `len`).
    pub size: usize,
}

/// An adapter that can't withdraw inside the step that ends a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct WithdrawRefused(pub &'static str);

/// What an adapter accepts and the Agent Card it speaks for its groups with
/// (`agentconnect.adapter.Capabilities`, the fields the node sends).
#[derive(Clone, Debug, PartialEq)]
pub struct Capabilities {
    /// The message kinds it accepts; a word that isn't a control word stays
    /// out of `control.capabilities`.
    pub accepts: Vec<String>,
    /// Its Agent Card, if it has one: checked against the card's schema
    /// when it is sent, never when it is set.
    pub agent_card: Option<Json>,
    /// Whether it is set up to have an Agent Card, loaded or not: a name card
    /// never stands in for one whose agent can't be reached now.
    pub card_expected: bool,
    /// Why an expected Agent Card hasn't loaded yet, with its sanitized
    /// configured endpoint.
    pub card_unavailable: Option<crate::capabilities::CardUnavailable>,
    /// Whether an agent behind it answers the messages that trigger it: of
    /// a group's adapters, a triggering message goes to the one that sent
    /// what it replies to, else the first that answers.
    pub answers: bool,
}

impl Default for Capabilities {
    /// Python's: `text` and `data`, no card, and it answers.
    fn default() -> Self {
        Self {
            accepts: vec!["text".into(), "data".into()],
            agent_card: None,
            card_expected: false,
            card_unavailable: None,
            answers: true,
        }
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
    /// The Python runtime's defaults: `sdk.handler_timeout_secs` (120),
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

    /// Stop handing over and give the handlers still running `grace` (by
    /// the timer) to finish; cancel those that haven't, and wait up to
    /// [`Settings::cancel_grace`] for them to stop: spike A's condition 4.
    /// Returns whether every handler stopped; `false` leaves one running
    /// that ignored its cancellation. The runner on this gate stops, and
    /// every worker ends. `handlers` are this gate's: their handlers are
    /// the ones it waits for, not another gate's on the same adapters.
    pub async fn close(&self, grace: Duration, handlers: &[Arc<Handlers<C, T>>]) -> bool {
        lock(&self.busy).closing = true;
        self.stop.send_replace(true);
        let stopped = self.stopped_within(grace, handlers).await || {
            self.cancel.send_replace(true);
            self.stopped_within(self.settings.cancel_grace, handlers)
                .await
        };
        // Workers waiting out a backoff end too.
        self.cancel.send_replace(true);
        stopped
    }

    /// Whether no hand-over is under way and every handler of `handlers`
    /// has stopped,
    /// waiting up to `within` by the timer.
    async fn stopped_within(&self, within: Duration, handlers: &[Arc<Handlers<C, T>>]) -> bool {
        let deadline = self.clock.now() + within;
        let stopped = async {
            self.quiet().await;
            for h in handlers {
                h.idle().await;
            }
        };
        tokio::select! {
            biased;
            () = stopped => true,
            () = self.timer.sleep_until(deadline) => false,
        }
    }

    /// The runner on this gate is ending its workers after a failure: the
    /// hand-overs under way end as a timed-out one does, and none starts
    /// until the workers have ended.
    pub(crate) fn begin_ending(&self) -> BoxFuture2<'_, ()> {
        self.ending.send_replace(true);
        Box::pin(self.quiet())
    }

    /// The workers have ended: the next run may hand over again.
    pub(crate) fn end_ending(&self) {
        self.ending.send_replace(false);
    }

    /// Resolves once close cancels what is still running.
    pub(crate) fn cancelled_boxed(&self) -> BoxFuture2<'_, ()> {
        Box::pin(self.cancelled())
    }

    /// The runner on this gate stops (close began).
    pub(crate) fn stopping(&self) -> watch::Receiver<bool> {
        self.stop.subscribe()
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
    /// A hand-over looked at them, so each wakes that one now when it stops:
    /// [`Handlers::idle`] looks again, to be woken itself.
    looked_at: Notify,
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
            looked_at: Notify::new(),
        })
    }

    /// The adapter's name.
    #[must_use]
    pub fn name(&self) -> &str {
        self.adapter.name()
    }

    /// Its adapter's [`Adapter::withdraw`].
    ///
    /// # Errors
    ///
    /// The adapter's [`WithdrawRefused`].
    pub fn withdraw(
        &self,
        group: &str,
        identity: &str,
        instances: Option<&BTreeSet<String>>,
    ) -> Result<Withdrawal, WithdrawRefused> {
        self.adapter.withdraw(group, identity, instances)
    }

    /// Its adapter's [`Adapter::try_card`].
    pub fn try_card(&self, now: bool) -> Option<BoxFuture<()>> {
        self.adapter.try_card(now)
    }

    /// Its adapter's [`Adapter::close`].
    pub fn close(&self) -> Option<Handover> {
        self.adapter.close()
    }

    /// Its adapter's [`Adapter::withdraw_in`], in the step's `tx`.
    ///
    /// # Errors
    ///
    /// The adapter's [`WithdrawRefused`].
    pub fn withdraw_in(
        &self,
        tx: &mut dyn crate::platform::Tx,
        group: &str,
        identity: &str,
        instances: Option<&BTreeSet<String>>,
    ) -> Result<Withdrawal, WithdrawRefused> {
        self.adapter.withdraw_in(tx, group, identity, instances)
    }

    /// Hand `delivery` of `group` over: [`Handed::Ack`] or
    /// [`Handed::Retry`] as the handler reported; a retry too when it timed
    /// out or the runner ended its workers (both cancel the handler, give
    /// it the cancel grace, and keep or report one that ignores it), when
    /// close or the runner's ending began before it started, and when
    /// close cancelled it.
    pub async fn hand_over(&self, group: &str, view: &Json, delivery: &Json) -> Handed {
        let timed = !self.adapter.times_deliveries();
        self.handled(group, timed, || self.adapter.deliver(view, delivery))
            .await
    }

    /// Hand `event` of `group` (none: an event of no group) over, by
    /// [`Handlers::hand_over`]'s rules: whether the adapter accepted it.
    pub async fn hand_over_event(
        &self,
        group: Option<&str>,
        view: Option<&View>,
        event: &Event,
    ) -> bool {
        // An event of no group keeps its handlers left running under a key
        // no group has.
        let key = group.unwrap_or("");
        self.handled(key, true, || self.adapter.on_event(view, event))
            .await
            == Handed::Ack
    }

    /// One handler for `group`, which `handover` starts: the timeout, the
    /// cancellation and the handlers left running, for a delivery and an
    /// event alike. Not `timed`, the adapter answers in its own time.
    async fn handled(
        &self,
        group: &str,
        timed: bool,
        handover: impl FnOnce() -> Handover,
    ) -> Handed {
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
        } = handover();
        let outcome = tokio::select! {
            outcome = &mut handler => Some(outcome),
            () = gate.timer.sleep_until(deadline), if timed => None,
            // The runner's workers end: as a timeout, so a handler that
            // ignores it is kept and reported, never left untracked.
            () = gate.ending() => None,
            () = gate.cancelled() => {
                // Close cancels it: kept until it stops, for close to wait.
                drop(handler);
                self.keep(group, stopped);
                return Handed::Retry;
            }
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
            () = gate.cancelled() => {
                self.keep(group, stopped);
                return Handed::Retry;
            }
        };
        if !stopped_in_time {
            let keep = if others == 0 {
                true
            } else {
                // One left running already: wait for this one, unless the
                // runner ends its workers meanwhile; then it is kept too.
                let (tag, adapter) = (crate::log::hid_str(Some(group)), self.adapter.name());
                tracing::warn!(group = %tag, adapter, "handler_ignores_cancel");
                tokio::select! {
                    () = &mut stopped => false,
                    () = gate.ending() => true,
                    () = gate.cancelled() => {
                        // Close: kept until it stops, for close to wait.
                        self.keep(group, stopped);
                        return Handed::Retry;
                    }
                }
            };
            if keep {
                let (tag, adapter) = (crate::log::hid_str(Some(group)), self.adapter.name());
                tracing::warn!(group = %tag, adapter, "handler_ignored_cancel");
                self.adapter.ignored_cancel(group);
                self.keep(group, stopped);
            }
        }
        Handed::Retry
    }

    /// Keep a handler left running until it stops.
    fn keep(&self, group: &str, stopped: BoxFuture<()>) {
        lock(&self.abandoned)
            .entry(group.to_owned())
            .or_default()
            .push(stopped);
    }

    /// Resolves once no handler this boundary started is left running: the
    /// gate is quiet, and every handler kept has stopped. It counts only
    /// this boundary's handlers, so an adapter shared by the deliveries and
    /// the events is waited for by each gate apart.
    pub async fn idle(&self) {
        self.gate.quiet().await;
        loop {
            let looked_at = self.looked_at.notified();
            let stopped = std::future::poll_fn(|cx| {
                let mut abandoned = lock(&self.abandoned);
                abandoned.retain(|_, held| {
                    held.retain_mut(|h| h.as_mut().poll(cx).is_pending());
                    !held.is_empty()
                });
                if abandoned.is_empty() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            });
            tokio::select! {
                biased;
                () = stopped => return,
                () = looked_at => {}
            }
        }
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
            self.looked_at.notify_waiters();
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
            self.looked_at.notify_waiters();
            if held.len() < before {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

/// The delivery work: a worker per (group, adapter) with rows its adapter
/// can take ([`deliver`]).
struct DeliverJobs<H, C, T> {
    host: Arc<H>,
    gate: Arc<Gate<C, T>>,
}

impl<H, C, T> Workers for Table<DeliverJobs<H, C, T>>
where
    H: Host + Send + Sync + 'static,
    C: Clock + Send + Sync + 'static,
    T: Timer + 'static,
{
    fn running(&self, group: &str, adapter: &str) -> bool {
        Table::running(self, &(group.to_owned(), adapter.to_owned()))
    }

    fn start(&mut self, group: &str, adapter: &str) {
        Table::start(self, (group.to_owned(), adapter.to_owned()));
    }
}

impl<H, C, T> Jobs for DeliverJobs<H, C, T>
where
    H: Host + Send + Sync + 'static,
    C: Clock + Send + Sync + 'static,
    T: Timer + 'static,
{
    const NAME: &'static str = "delivery";

    type Key = (String, String);
    type Settled = Settled;

    fn start<'a>(
        &'a self,
        settled: &'a mut Self::Settled,
        table: &'a mut Table<Self>,
    ) -> BoxFuture2<'a, Result<(), Failure>> {
        Box::pin(deliver::start(&*self.host, settled, table))
    }

    fn work(
        self: Arc<Self>,
        key: Self::Key,
        mut backoff: Backoff,
    ) -> BoxFuture2<'static, Result<(), Failure>> {
        Box::pin(
            async move { deliver::deliver_group(&*self.host, &key.0, &key.1, &mut backoff).await },
        )
    }

    fn backoff(&self, rng: Rng) -> Backoff {
        self.gate
            .settings
            .backoff(rng)
            .expect("checked by Gate::new")
    }

    fn sleep(&self, delay: Duration) -> BoxFuture2<'_, ()> {
        self.host.sleep(delay)
    }

    fn cancelled(&self) -> BoxFuture2<'_, ()> {
        self.gate.cancelled_boxed()
    }

    fn ending(&self) -> BoxFuture2<'_, ()> {
        self.gate.begin_ending()
    }

    fn ended(&self) {
        self.gate.end_ending();
    }
}

/// The delivery workers of one runtime over `host`, and their supervisor.
pub struct Deliveries<H, C, T> {
    jobs: Arc<DeliverJobs<H, C, T>>,
    handlers: Vec<Arc<Handlers<C, T>>>,
    /// Something new to deliver (`_delivery_wake`): a stored permit, so a
    /// wake while the runner reads still wakes it.
    wake: Arc<Notify>,
    /// Seeds each worker's and the supervisor's backoff jitter.
    rng: Arc<Rng>,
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
    /// The workers over `host`, behind `gate`; close waits for the
    /// handlers `handlers` (the adapters' boundaries on this gate) started.
    /// Their backoff jitter is seeded from `rng`.
    #[must_use]
    pub fn new(
        host: Arc<H>,
        gate: Arc<Gate<C, T>>,
        handlers: Vec<Arc<Handlers<C, T>>>,
        rng: Rng,
    ) -> Self {
        Self {
            jobs: Arc::new(DeliverJobs { host, gate }),
            handlers,
            wake: Arc::new(Notify::new()),
            rng: Arc::new(rng),
        }
    }

    /// Start the supervisor on `spawn`; the workers it starts run there
    /// too.
    pub fn start(&self, spawn: Arc<dyn Spawn>) {
        let spawner = spawn.clone();
        let task = runner::supervise(
            self.jobs.clone(),
            spawn,
            self.wake.clone(),
            self.jobs.gate.stopping(),
            self.rng.clone(),
        );
        spawner.spawn(Box::pin(task));
    }

    /// Something new waits: wake the runner.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// Stop handing deliveries over and give the handlers still running
    /// `grace` (by the timer) to finish; cancel those that haven't, and
    /// wait up to [`Settings::cancel_grace`] for them to stop: spike A's
    /// condition 4. Returns whether every handler stopped; `false` leaves
    /// one running that ignored its cancellation. Every worker ends
    /// ([`Gate::close`]).
    pub async fn close(&self, grace: Duration) -> bool {
        self.jobs.gate.close(grace, &self.handlers).await
    }
}

#[cfg(test)]
mod tests;
