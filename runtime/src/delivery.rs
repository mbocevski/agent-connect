//! Handing deliveries to adapters (ADR-005, ADR-011 §3): one worker per
//! (group, adapter), each in the group's order, with a handler timeout,
//! retries with backoff, and a close that waits for the handlers it
//! cancelled.
//!
//! This is the host-agnostic half of the boundary spike A tested. An
//! [`Adapter`] is whatever runs the agent's handler: in the Python hosts a
//! Python object reached through core-py's batching dispatcher (spike A,
//! rules 1 and 3), in tests a Rust fake. The [`Inbox`] is where the
//! deliveries wait, the durable inbox once receive (phase 2a) is ported.
//!
//! What the workers keep, as the Python runtime does:
//!
//! - **Order per group.** A group's deliveries reach each adapter in the
//!   inbox's order, one at a time: the next waits until the adapter acked
//!   or dropped the one before.
//! - **Groups apart.** A group whose handler is stuck (retrying, or slow)
//!   holds up only that group.
//! - **Timeouts.** A handler that hasn't reported within the timeout is
//!   cancelled (its future dropped) and the delivery is retried.
//! - **Close waits.** [`Deliveries::close`] stops handing deliveries over,
//!   gives the handlers still running the grace to finish, cancels those
//!   that haven't, and returns only once [`Adapter::idle`] says they have
//!   stopped (spike A, condition 4). A handler that closes the runtime and
//!   then returns is never cancelled for it.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use agentconnect_core::clock::Clock;
use agentconnect_core::rng::Rng;
use tokio::sync::{Notify, watch};

use crate::backoff::{Backoff, BackoffError};
use crate::platform::{Spawn, Timer};

/// A future the adapter boundary hands back.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// One delivery waiting in the inbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// Its place in the inbox: deliveries of a group go out in this order.
    pub seq: u64,
    /// The group it is in.
    pub group: String,
    /// The sending identity.
    pub sender: String,
    /// Its message id.
    pub msg_id: String,
    /// The payload the adapter gets (the webhook payload's shape).
    pub payload: String,
}

/// What an adapter's handler made of a delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Handled: it won't be handed to this adapter again.
    Ack,
    /// Not now: hand it over again after a backoff.
    Retry,
    /// Refused for good by the adapter: not handed over again.
    Dropped,
}

/// What runs the agent's handler for a delivery.
pub trait Adapter: Send + Sync + 'static {
    /// Its name, as the group's adapter list names it.
    fn name(&self) -> &str;

    /// Hand `delivery` over; resolves with the handler's outcome. Dropping
    /// the future cancels the handler: the adapter stops it, and
    /// [`Adapter::idle`] resolves only once it has.
    fn deliver(&self, delivery: Delivery) -> BoxFuture<Outcome>;

    /// Resolves when no handler of this adapter is running (one cancelled
    /// included, until it has stopped).
    fn idle(&self) -> BoxFuture<()>;
}

/// Where deliveries wait, and what is recorded as they are handled.
pub trait Inbox: Send + Sync + 'static {
    /// The first delivery of `group` after `seq` that `adapter` hasn't
    /// handled, if any.
    fn next(&self, group: &str, adapter: &str, after: u64) -> Option<Delivery>;

    /// `adapter` handled `seq` (acked or dropped it for good).
    fn handled(&self, seq: u64, adapter: &str, outcome: Outcome);
}

/// How the workers retry and time out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// How long a handler may take before it is cancelled and retried.
    pub timeout: Duration,
    /// The first backoff after a retry; it doubles, jittered, up to
    /// `retry_cap` ([`Backoff`]).
    pub retry_base: Duration,
    /// The longest backoff.
    pub retry_cap: Duration,
}

impl Default for Settings {
    /// The Python runtime's defaults: `daemon.handler_timeout_secs` (120)
    /// and the callback adapter's backoff, 1 s up to 300 s
    /// (`agentconnect.callback`).
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(120),
            retry_base: Duration::from_secs(1),
            retry_cap: Duration::from_secs(300),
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

struct Shared<I, C, T> {
    inbox: I,
    adapters: Vec<Arc<dyn Adapter>>,
    clock: C,
    timer: T,
    settings: Settings,
    /// Seeds each worker's own backoff jitter.
    rng: Rng,
    /// No new hand-over: workers finish what they have, then stop.
    stop: watch::Sender<bool>,
    /// Drop the hand-overs still running: their handlers are cancelled.
    cancel: watch::Sender<bool>,
    /// One wake per (group, adapter index): a new delivery for it.
    wakes: Mutex<HashMap<(String, usize), Arc<Notify>>>,
}

impl<I, C, T> Shared<I, C, T> {
    fn wake(&self, group: &str, adapter: usize) -> Arc<Notify> {
        lock(&self.wakes)
            .entry((group.to_owned(), adapter))
            .or_insert_with(|| Arc::new(Notify::new()))
            .clone()
    }
}

/// The delivery workers of one runtime.
pub struct Deliveries<I, C, T> {
    shared: Arc<Shared<I, C, T>>,
}

impl<I, C, T> std::fmt::Debug for Deliveries<I, C, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Deliveries")
    }
}

impl<I: Inbox, C: Clock + Send + Sync + 'static, T: Timer + 'static> Deliveries<I, C, T> {
    /// Workers over `inbox` for `adapters`, waiting on `timer` by `clock`;
    /// each worker's backoff jitter is seeded from `rng`.
    ///
    /// # Errors
    ///
    /// [`BackoffError`] for settings [`Backoff`] refuses (a zero base, or
    /// a cap below it).
    pub fn new(
        inbox: I,
        adapters: Vec<Arc<dyn Adapter>>,
        clock: C,
        timer: T,
        settings: Settings,
        rng: Rng,
    ) -> Result<Self, BackoffError> {
        settings.backoff(Rng::seeded([0; 32]))?;
        Ok(Self {
            shared: Arc::new(Shared {
                inbox,
                adapters,
                clock,
                timer,
                settings,
                rng,
                stop: watch::Sender::new(false),
                cancel: watch::Sender::new(false),
                wakes: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// Start a worker for each adapter of `group`, on `spawn`.
    ///
    /// # Errors
    ///
    /// [`agentconnect_core::Error`] if the platform's random source fails.
    ///
    /// # Panics
    ///
    /// Never: [`Deliveries::new`] refused settings [`Backoff`] wouldn't take.
    pub fn start_group(&self, spawn: &dyn Spawn, group: &str) -> agentconnect_core::Result<()> {
        for adapter in 0..self.shared.adapters.len() {
            let mut seed = [0_u8; 32];
            self.shared.rng.fill(&mut seed)?;
            let backoff = self
                .shared
                .settings
                .backoff(Rng::seeded(seed))
                .expect("checked by new()");
            let shared = self.shared.clone();
            let group = group.to_owned();
            spawn.spawn(Box::pin(worker(shared, group, adapter, backoff)));
        }
        Ok(())
    }

    /// Something new waits for `group`: wake its workers.
    pub fn wake(&self, group: &str) {
        for adapter in 0..self.shared.adapters.len() {
            self.shared.wake(group, adapter).notify_one();
        }
    }

    /// Stop handing deliveries over and give the handlers still running
    /// `grace` (by the timer) to finish; cancel those that haven't, and
    /// wait until they have stopped: spike A's condition 4, so nothing of a
    /// handler outlives the runtime.
    pub async fn close(&self, grace: Duration) {
        let shared = &self.shared;
        shared.stop.send_replace(true);
        let deadline = shared.clock.now() + grace;
        tokio::select! {
            () = self.idle() => return,
            () = shared.timer.sleep_until(deadline) => {}
        }
        shared.cancel.send_replace(true);
        self.idle().await;
    }

    async fn idle(&self) {
        for adapter in &self.shared.adapters {
            adapter.idle().await;
        }
    }
}

/// One (group, adapter): hand each delivery over in order until closed.
async fn worker<I: Inbox, C: Clock, T: Timer>(
    shared: Arc<Shared<I, C, T>>,
    group: String,
    adapter: usize,
    mut backoff: Backoff,
) {
    let wake = shared.wake(&group, adapter);
    let name = shared.adapters[adapter].name().to_owned();
    let (mut stop, mut cancel) = (shared.stop.subscribe(), shared.cancel.subscribe());
    let mut after = 0_u64;
    while !*stop.borrow() {
        let notified = wake.notified();
        let Some(delivery) = shared.inbox.next(&group, &name, after) else {
            tokio::select! {
                () = notified => {}
                _ = stop.wait_for(|s| *s) => return,
            }
            continue;
        };
        let seq = delivery.seq;
        let deadline = shared.clock.now() + shared.settings.timeout;
        let outcome = tokio::select! {
            outcome = shared.adapters[adapter].deliver(delivery) => Some(outcome),
            () = shared.timer.sleep_until(deadline) => None, // the handler is dropped: cancelled
            _ = cancel.wait_for(|c| *c) => return,
        };
        match outcome {
            Some(outcome @ (Outcome::Ack | Outcome::Dropped)) => {
                shared.inbox.handled(seq, &name, outcome);
                after = seq;
                backoff.reset();
            }
            Some(Outcome::Retry) | None => {
                let until = shared.clock.now() + backoff.next_duration();
                tokio::select! {
                    () = shared.timer.sleep_until(until) => {}
                    _ = stop.wait_for(|s| *s) => return,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
