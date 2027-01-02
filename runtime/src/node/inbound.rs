//! The node's inbound plumbing: the frames the relay link
//! delivers, the handlings each message has had, failing a frame's message
//! alone, the processing journal's last resorts, and settling what was
//! recorded, over the typed store and the core's journal.
//!
//! Paths not ported yet fail closed. Their frames fail as
//! [`Kind::NotServed`] (`not_ported`): tried once, never counted, given up
//! unacked at once, so the relay redelivers them on a later connection, the
//! frames behind them go on, and none is lost or recorded before its port
//! lands. Each such method names the issue that fills it.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use agentconnect_core::journal::JournalEntry;
use serde_json::{Value, json};
use tokio::sync::Notify;

use super::Node;
use crate::envelope;
use crate::inbound::{Attempts, BoxFuture, Cause, Failure, FrameFailing, Frames, Kind};
use crate::journal::{self, Bare, Write};
use crate::limits::DrainBudget;
use crate::platform::{Storage, Timer, Transport};
use crate::pyjson::Json;
use crate::receive::{self, Dispatching, Lookups, text};
use crate::relay::DRAIN_KEY;
use crate::settle::{self, Settle};
use crate::store::{attempts, groups, inbox};

/// What the inbound worker keeps between frames.
#[derive(Default)]
pub(super) struct InboundState {
    /// Frames a handling queued to follow (`_followups`).
    followups: Mutex<VecDeque<Value>>,
    /// Frames held for groups a Welcome may be about to join (`_parked`).
    parked: Mutex<crate::welcome::Parked>,
    /// Frames held for groups on record that a pending join rejoins. Apart
    /// from `parked`: only the human names such a group, and anybody's
    /// messages for unknown ones mustn't take its places.
    rejoining: Mutex<crate::welcome::Parked>,
    /// The notices of lost messages held for either.
    notices: Mutex<crate::welcome::Notices>,
    /// The journal entry the last replay stopped at.
    pub(super) stopped: Mutex<Option<JournalEntry>>,
    /// What the frame being handled has counted: the worker's counter and
    /// the journal replay's share it ([`crate::inbound::Counter::sharing`]).
    pub(super) counted: crate::inbound::Counted,
    /// The connection whose reconnect drain finished with nothing given up.
    caught_up: AtomicU64,
    /// Whether the frame being handled came in the reconnect drain
    /// (`_drain_frame`), as the link marked it.
    drain_frame: AtomicBool,
    /// What the reconnect drain may still pass the rates with (`_drain`).
    drain: Arc<Mutex<Drain>>,
    /// The connection the last frame given up came on.
    gave_up: AtomicU64,
    /// The last connection whose reconnect drain finished (`CAUGHT_UP`),
    /// whatever individual groups' states were.
    drained: AtomicU64,
    /// The connection on which a frame of unknown group was given up, or `0`.
    gave_up_any: AtomicU64,
    /// Per group: the connection on which one of its frames was given up.
    gave_up_groups: Mutex<HashMap<String, u64>>,
    /// Wakes the delivery workers.
    delivery_wake: Notify,
    /// The delivery workers' wake-ups, for the node's own checks.
    delivery_wakes: AtomicU64,
    /// The acks sent to the relay, for the node's own checks.
    acks: AtomicU64,
    /// The frames given up, for the node's own checks.
    given_up: AtomicU64,
    /// A reconnect asked for after a frame was given up, and when the next
    /// may be made ([`Node::reconnects`]).
    pub(super) reconnect: Mutex<Reconnect>,
    /// Wakes the reconnect worker: one was asked for.
    reconnect_wake: Notify,
    /// The reconnects made, for the node's own checks.
    reconnects: AtomicU64,
    /// The frames the link has queued (`_frames_in`).
    frames_in: crate::relay::FramesIn,
    /// For tests of what a seam does: every delivery decision waits at a
    /// seam no port ever closes (`tests`), as one whose port hasn't landed.
    #[cfg(any(test, feature = "testing"))]
    pub(super) decisions_wait: std::sync::atomic::AtomicBool,
    /// The frames handled, however their handling ended (`_frames_done`).
    frames_done: AtomicU64,
    /// Wakes whoever waits on a frame handled (`_pulse`): an own commit's
    /// wait for earlier frames, or for the commit that won its epoch.
    pulse: Notify,
}

impl InboundState {
    /// The state of an inbound worker whose link counts its frames in
    /// `frames_in`.
    pub(super) fn new(frames_in: crate::relay::FramesIn) -> Self {
        Self {
            frames_in,
            ..Self::default()
        }
    }
}

/// The reconnect drain's exemption from the per-minute rates (SPEC §10.2),
/// and the relay connection its total is of.
#[derive(Default)]
struct Drain {
    connection: u64,
    budget: DrainBudget,
}

impl Drain {
    /// Count one exempt message of `sender` on `connection`, with `cap` of
    /// them in any [`crate::limits::DRAIN_WINDOW_SECS`]; `false` past the
    /// sender's or the connection's. A new connection has a new total, and
    /// each sender's window carries on.
    fn take(&mut self, connection: u64, sender: &str, cap: usize, now: i64) -> bool {
        if self.connection != connection {
            self.connection = connection;
            self.budget.reset(Some(now));
        }
        self.budget.take(sender, cap, now)
    }
}

/// The pacing of the reconnects the node asks the link for after a frame is
/// given up: a frame that keeps failing the same way is redelivered at most
/// once per backoff, never in a loop.
#[derive(Default)]
pub(super) struct Reconnect {
    pub(super) asked: bool,
    pub(super) backoff: Option<crate::backoff::Backoff>,
}

fn lock<V>(m: &Mutex<V>) -> std::sync::MutexGuard<'_, V> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The group whose messages alone `frame` belongs to, if known for sure:
/// never a `welcome_wrapped` or `join_request` (whose group is found from its
/// invite or Welcome), so a failure on one of those marks all groups.
fn frame_group(frame: &Value) -> Option<String> {
    let env = frame
        .get("env")
        .filter(|_| frame.get("t").and_then(Value::as_str) == Some("deliver"))?;
    matches!(
        env.get("kind").and_then(Value::as_str),
        Some("application" | "commit" | "proposal")
    )
    .then(|| env.get("group_id").and_then(Value::as_str))
    .flatten()
    .filter(|g| !g.is_empty())
    .map(str::to_owned)
}

/// A path the node doesn't run yet: the frame waits, unacked, for the port
/// named by `owner` (the issue that fills it), given up at once.
pub(super) fn not_ported(owner: &str) -> Failure {
    Failure::not_ported(owner)
}

/// A service of the node's that didn't start (its state couldn't be read):
/// the frame waits unacked and is never counted, so it isn't failed alone
/// once the handlings run out, and the relay delivers it again.
pub(super) fn unstarted(port: &str) -> Failure {
    tracing::warn!(port, "service_unstarted");
    Failure {
        kind: Kind::NotServed,
        group_id: None,
        reason: format!("unstarted:{port}"),
    }
}

pub(super) fn stopped() -> Failure {
    Failure {
        kind: Kind::Transient,
        group_id: None,
        reason: "stopped".into(),
    }
}

/// A step's failure through the store, by its type only: `Failure.reason`
/// is a code, never an error's text (it reaches the logs and
/// `processing_failed`). A row the store can't read fails the message
/// alone ([`Failure::of_storage`]); the rest is retried.
pub(super) fn storage(e: impl Stored) -> Failure {
    e.failure()
}

/// What a step that went through the store can fail with: the store's own
/// error, the core's store's, or a reason of the node's (the databases
/// gone, a row missing), which may pass once tried again.
pub(super) trait Stored {
    fn failure(self) -> Failure;
}

impl Stored for crate::platform::StorageError {
    fn failure(self) -> Failure {
        Failure::of_storage(&self)
    }
}

impl Stored for &str {
    fn failure(self) -> Failure {
        Failure::of_storage(&crate::platform::StorageError::Backend(self.into()))
    }
}

/// The core's own store (the MLS database, its journal): retried.
impl Stored for agentconnect_core::Error {
    fn failure(self) -> Failure {
        Failure::of_storage(&crate::platform::StorageError::Backend(String::new()))
    }
}

impl Stored for String {
    fn failure(self) -> Failure {
        self.as_str().failure()
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// The node's time, in whole seconds since the Unix epoch.
    #[must_use]
    pub fn now_secs(&self) -> i64 {
        i64::try_from(self.clock.unix_millis() / 1000).unwrap_or(i64::MAX)
    }

    /// Run `f` in one transaction of the runtime database.
    pub(super) fn tx<R>(
        &self,
        f: impl FnOnce(&mut dyn crate::platform::Tx) -> Result<R, crate::platform::StorageError>,
    ) -> Result<R, Failure> {
        let databases = self.databases().ok_or_else(stopped)?;
        databases.store().transaction(f).map_err(storage)
    }

    /// The core's pending journal entries.
    pub(super) fn journal_pending(&self) -> Result<Vec<JournalEntry>, String> {
        let databases = self.databases().ok_or("stopped")?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        client.journal_pending().map_err(|e| e.to_string())
    }

    /// The connection whose reconnect drain finished with nothing given up
    /// (0: none yet, or a frame was given up since).
    #[must_use]
    pub fn drained(&self) -> u64 {
        self.inbound.caught_up.load(Ordering::SeqCst)
    }

    /// Connected, with the reconnect's drain handled (`Engine.drained`):
    /// what arrives now arrives when the relay sends it.
    pub(super) fn link_drained(&self) -> bool {
        self.link.connected() && self.drained() == self.link.connections()
    }

    /// A frame was handled: counted, and its waiters woken.
    pub(super) fn frame_done(&self) {
        self.inbound.frames_done.fetch_add(1, Ordering::SeqCst);
        self.inbound.pulse.notify_waiters();
    }

    /// [`Node::frame_done`] once what this answers is dropped, also by a
    /// panic in the frame's handling. The panic leaves the frame unhandled:
    /// first, the node isn't caught up, as for a frame given up for now. And
    /// it asks for a reconnect if the frame's deliveries end
    /// ([`crate::inbound::attempts_left`]): one that is never counted, or
    /// whose count can't be stored, would panic and reconnect for ever.
    ///
    /// Without a reconnect the node stays not caught up until the link next
    /// drops, which can take long. What waits for a drain waits as long, the
    /// leave timeouts and the fork watch too, as after a frame the node
    /// doesn't serve.
    pub(super) fn counted_when_done(&self, frame: &Value) -> impl Drop + '_ {
        self.done_with(true, frame_group(frame))
    }

    /// [`Node::counted_when_done`] for a frame kept for a later try: the link
    /// queued it once, and it was counted then, so its waiters are only woken.
    pub(super) fn waking_when_done(&self) -> impl Drop + '_ {
        self.done_with(false, None)
    }

    fn done_with(&self, counted: bool, group: Option<String>) -> impl Drop + '_ {
        struct Counted<'a, T: Transport + 'static, M: Timer + 'static>(
            &'a Node<T, M>,
            bool,
            Option<String>,
        );
        impl<T: Transport + 'static, M: Timer + 'static> Drop for Counted<'_, T, M> {
            fn drop(&mut self) {
                // Nothing here may panic, or reach the store: a second panic
                // while the first unwinds ends the process.
                if std::thread::panicking() {
                    self.0.unsettled_for(self.2.as_deref());
                    self.0.outage_panicked();
                    if crate::inbound::attempts_left(&self.0.inbound.counted) {
                        self.0.ask_reconnect();
                    }
                }
                if self.1 {
                    self.0.frame_done();
                } else {
                    self.0.inbound.pulse.notify_waiters();
                }
            }
        }
        // The frame before this one counts no more, should this one panic
        // before anything is counted for it.
        lock(&self.inbound.counted).clear();
        Counted(self, counted, group)
    }

    /// A frame is left unhandled for now (`_unsettled`): the node isn't
    /// caught up until a later drain completes.
    #[cfg(test)]
    pub(super) fn unsettled(&self) {
        self.unsettled_for(None);
    }

    /// [`Node::unsettled`] for `group`, or for any group when `None`.
    pub(super) fn unsettled_for(&self, group: Option<&str>) {
        let conn = self.link.connections();
        self.inbound.caught_up.store(0, Ordering::SeqCst);
        self.inbound.gave_up.store(conn, Ordering::SeqCst);
        let mark_conn = conn.max(1);
        match group {
            Some(g) => {
                let mut groups = lock(&self.inbound.gave_up_groups);
                if groups.len() < 1024 || groups.contains_key(g) {
                    groups.insert(g.to_owned(), mark_conn);
                } else {
                    self.inbound.gave_up_any.store(mark_conn, Ordering::SeqCst);
                }
            }
            None => {
                self.inbound.gave_up_any.store(mark_conn, Ordering::SeqCst);
            }
        }
    }

    /// The last connection whose `CAUGHT_UP` frame was handled in this run.
    pub(super) fn inbound_drained(&self) -> u64 {
        self.inbound.drained.load(Ordering::SeqCst)
    }

    /// Clear `inbound_drained` across a simulated or real restart recovery.
    pub(super) fn reset_inbound_drained(&self) {
        self.inbound.drained.store(0, Ordering::SeqCst);
    }

    /// Whether a frame that may belong to `group_id` failed and no later
    /// reconnect drain has finished since, or waits in `outage`.
    pub(super) fn group_unsettled(&self, group_id: &str) -> bool {
        self.group_waits(group_id)
            || self.inbound.gave_up_any.load(Ordering::SeqCst) > 0
            || lock(&self.inbound.gave_up_groups).contains_key(group_id)
    }

    /// Not caught up, for a frame that waits here for a database: nothing was
    /// given up on this connection.
    pub(super) fn not_caught_up(&self) {
        self.inbound.caught_up.store(0, Ordering::SeqCst);
    }

    /// The connection the last frame given up came on.
    pub(super) fn gave_up_on(&self) -> u64 {
        self.inbound.gave_up.load(Ordering::SeqCst)
    }

    /// Ask for a reconnect, paced ([`Node::reconnects`]), so the relay
    /// delivers again what wasn't acked.
    pub(super) fn ask_reconnect(&self) {
        lock(&self.inbound.reconnect).asked = true;
        self.inbound.reconnect_wake.notify_one();
    }

    /// A frame is given up for now: logged, and the human hears of it.
    pub(super) fn tell_give_up(&self, failure: &Failure) {
        self.tell_given_up(failure, None);
    }

    /// The same, told once for each `cause`; whether nothing is left to tell.
    pub(super) fn tell_given_up(&self, failure: &Failure, cause: Option<&str>) -> bool {
        let reason = failure.reason.as_str();
        let group = crate::log::hid_str(failure.group_id.as_deref());
        tracing::warn!(group = %group, reason, "processing_failed");
        self.inbound.given_up.fetch_add(1, Ordering::SeqCst);
        // The human hears of each give-up, which a backoff paced. Not of
        // what nothing serves: it is given up at its first try, so whoever
        // can reach the mailbox could fill the events with it.
        if failure.not_served() || !self.tells_give_up(failure) {
            return true;
        }
        let mut data = vec![(
            "reason".to_owned(),
            Json::String(crate::inbound::reported(reason).into()),
        )];
        // Not to the agent of a restricted group, which sees this event: a call
        // of its that fails doesn't say so either. The human has
        // `database_unusable`.
        let restricted = failure.group_id.as_deref().is_some_and(|g| {
            crate::emit::Recording::visible_to_restricted(self, g).unwrap_or(true)
        });
        if failure.store_fails() && !restricted {
            data.extend(self.blamed());
        }
        let data = Json::Object(data);
        let (group, mut events) = (failure.group_id.as_deref(), Vec::new());
        let told = self.emit_batched(self, group, "processing_failed", cause, &data, &mut events);
        // Told once it is on record, even if the database fails right after.
        let queued = told.and_then(|()| {
            self.told_give_up(failure);
            let mut events = events.iter();
            events.try_for_each(|event| crate::emit::queue(self, event))
        });
        if let Err(e) = &queued {
            tracing::warn!(reason = %e.reason, "processing_failed_unrecorded");
        }
        queued.is_ok()
    }

    /// How many frames the link had queued, and how many were handled.
    pub(super) fn frames_counted(&self) -> (u64, u64) {
        (
            self.inbound.frames_in.get(),
            self.inbound.frames_done.load(Ordering::SeqCst),
        )
    }

    /// Resolves at the next frame handled; enable it before reading what
    /// it waits for, so a frame handled in between isn't missed.
    pub(super) fn pulsed(&self) -> tokio::sync::futures::Notified<'_> {
        self.inbound.pulse.notified()
    }

    /// How many frames the node has given up for now.
    #[must_use]
    pub fn given_up(&self) -> u64 {
        self.inbound.given_up.load(Ordering::SeqCst)
    }

    /// How many times the delivery workers were woken.
    #[must_use]
    pub fn delivery_wakes(&self) -> u64 {
        self.inbound.delivery_wakes.load(Ordering::SeqCst)
    }

    /// Wait for something new to deliver: what wakes the delivery workers
    /// (`_delivery_wake`).
    pub(super) async fn delivery_woken(&self) {
        self.inbound.delivery_wake.notified().await;
    }

    /// How many reconnects the node has asked the link for.
    #[must_use]
    pub fn reconnects(&self) -> u64 {
        self.inbound.reconnects.load(Ordering::SeqCst)
    }

    /// The reconnect worker: once a reconnect was asked for (a frame given
    /// up), it waits out the backoff, then asks the link to reconnect, so
    /// the relay redelivers what wasn't acked. A frame handled resets the
    /// backoff.
    pub(super) async fn reconnect_worker(&self) {
        loop {
            self.inbound.reconnect_wake.notified().await;
            let delay = {
                let mut reconnect = lock(&self.inbound.reconnect);
                if !std::mem::take(&mut reconnect.asked) {
                    continue;
                }
                let backoff = reconnect.backoff.get_or_insert_with(|| {
                    crate::backoff::Backoff::new(
                        crate::backoff::Backoff::DEFAULT_BASE,
                        crate::backoff::Backoff::DEFAULT_CAP,
                        crate::backoff::Backoff::DEFAULT_FACTOR,
                        super::child(&self.backoff_rng),
                    )
                    .expect("constant settings")
                });
                backoff.next_duration()
            };
            let until = self.clock.now() + delay;
            self.timer.sleep_until(until).await;
            self.inbound.reconnects.fetch_add(1, Ordering::SeqCst);
            self.link.kick();
        }
    }

    /// Whether the frame being handled came in the reconnect drain.
    pub(super) fn drain_frame(&self) -> bool {
        self.inbound.drain_frame.load(Ordering::SeqCst)
    }

    /// Whether one more message of the reconnect drain from `identity` in
    /// `group_id` is exempt from the per-minute rates (`_drain_exempt`):
    /// [`crate::limits::MAX_DRAIN_EXEMPT`] are for each connection, and
    /// `cap` for each identity in a group in any hour, however many times
    /// the relay reconnects. The relay decides when a drain starts and ends,
    /// so this is what holds it: a relay that never ends one, or starts them
    /// over and over, gets a sender no more. One counted in a transaction
    /// that rolls back is given back: the message comes again.
    pub(super) fn drain_exempt(&self, group_id: &str, identity: &str, cap: usize) -> bool {
        let sender = format!("{group_id}/{identity}");
        let taken =
            lock(&self.inbound.drain).take(self.link.connections(), &sender, cap, self.now_secs());
        if taken {
            let drain = Arc::clone(&self.inbound.drain);
            crate::after_commit::on_rollback(Box::new(move || {
                lock(&drain).budget.give_back(&sender);
            }));
        }
        taken
    }

    /// How many acks the node has sent to the relay.
    #[must_use]
    pub fn acks_sent(&self) -> u64 {
        self.inbound.acks.load(Ordering::SeqCst)
    }

    /// Send the relay an ack for `msg_id` (`_ack`), without waiting for it
    /// to be written ([`crate::relay::RelayLink::post`]): inbound handling
    /// never waits on the link, so a link whose queue to the node is full
    /// can't hold an ack up. A link that is down drops it, and the relay
    /// redelivers.
    /// Hold `env` for `group_id`, a group a Welcome may be about to join
    /// (`_park`): unacked, so the relay keeps it; past the parking's bounds
    /// it isn't kept, and the relay delivers it again.
    pub(super) fn park(&self, group_id: &str, env: &Value) {
        self.hold_in(&self.inbound.parked, group_id, env);
    }

    /// Whether the message `frame` of `group_id` is held for a join.
    pub(super) fn is_held(&self, group_id: &str, frame: &Value) -> bool {
        let places = [&self.inbound.parked, &self.inbound.rejoining];
        let held = |env| places.iter().any(|p| lock(p).holds(group_id, env));
        frame.get("env").is_some_and(held)
    }

    /// The first application message sent to `group_id` since the epoch `since`
    /// that is held for a join, or was until others needed its room: its id
    /// and epoch.
    pub(super) fn first_held(&self, group_id: &str, since: u64) -> Option<(String, u64)> {
        let places = [&self.inbound.parked, &self.inbound.rejoining];
        let first = places
            .iter()
            .filter_map(|place| lock(place).first_since(group_id, since));
        first.min_by_key(|(_, epoch)| *epoch)
    }

    /// Whether no join can lose the message `frame`: it is recorded, or
    /// journalled, so that the replay records it.
    pub(super) fn is_safe(&self, frame: &Value) -> bool {
        self.safety(frame) == Some(true)
    }

    /// The same; `None` if a database that fails keeps it from being known.
    pub(super) fn safety(&self, frame: &Value) -> Option<bool> {
        let Some(env) = frame.get("env") else {
            return Some(false);
        };
        let (sender, msg_id) = (envelope::inbox_sender(env), envelope::msg_id(env));
        let recorded = self.tx(|tx| crate::store::inbox::state(tx, &sender, &msg_id));
        if matches!(recorded, Ok(Some(_))) {
            return Some(true);
        }
        match (recorded, self.journal_entry(env)) {
            (_, Ok(Some(_))) => Some(true),
            (Ok(_), Ok(None)) => Some(false),
            _ => None,
        }
    }

    /// Hold `env` in `place`. Past a bound it isn't kept, and neither is
    /// what the group sends after it on the same connection: that would
    /// overtake it after the join.
    fn hold_in(&self, place: &Mutex<crate::welcome::Parked>, group_id: &str, env: &Value) {
        if self.holds_no_more(group_id) {
            return;
        }
        let mut place = lock(place);
        if !place.park(group_id, env) && !place.holds(group_id, env) {
            drop(place);
            self.not_held(group_id);
            tracing::debug!("parked_full");
        }
    }

    /// Hold `env` for `group_id`, a group on record that this node is about
    /// to rejoin; with `make_room`, ack the oldest of the group that go for it.
    pub(super) fn hold(&self, group_id: &str, env: &Value, make_room: bool) {
        if !make_room {
            self.hold_in(&self.inbound.rejoining, group_id, env);
            return;
        }
        let pushed_out = lock(&self.inbound.rejoining).hold(group_id, env);
        if !pushed_out.is_empty() {
            let group = crate::log::hid_str(Some(group_id));
            tracing::warn!(group = %group, "rejoin_held_full");
        }
        for old in &pushed_out {
            self.send_ack(&crate::envelope::msg_id(old));
        }
    }

    /// Whether any frame is parked.
    pub(super) fn any_parked(&self) -> bool {
        !lock(&self.inbound.parked).is_empty() || !lock(&self.inbound.rejoining).is_empty()
    }

    /// The groups that frames are held for until this node is back in them.
    #[cfg(test)]
    pub(super) fn held_groups(&self) -> Vec<String> {
        let kept = lock(&self.inbound.rejoining).kept();
        kept.into_iter().map(|(group, _)| group).collect()
    }

    /// Drop every parked frame (`_parked.clear()`): no join can come. What a
    /// group sent stays while it can still answer a request to come back.
    pub(super) fn clear_parked(&self) {
        lock(&self.inbound.parked).clear();
        // If the store can't say, they stay until the next look.
        if let Ok(awaited) = self.rejoined_groups() {
            lock(&self.inbound.rejoining).keep_only(&awaited);
        }
    }

    /// The frames parked for `group_id`, joined now, queued to follow the
    /// frame being handled. One from an epoch before the Welcome's belongs to
    /// a membership that is over: acked, and nothing is made of it.
    ///
    /// Before them comes what the group sent since the Welcome's epoch and the
    /// parking had no room for, told as what a relay's full queue dropped is
    /// ([`receive::dispatch_frame`]), and the relay's own notices of that.
    pub(super) fn release_parked(&self, group_id: &str) {
        let joined = self.group_epoch(group_id).unwrap_or(0);
        let mut released = lock(&self.inbound.parked).release(group_id);
        let missed = {
            let mut held = lock(&self.inbound.rejoining);
            released.extend(held.release(group_id));
            held.missed(group_id, joined)
        };
        let (old, new): (Vec<_>, Vec<_>) = released.into_iter().partition(|env| {
            let epoch = env.get("epoch").and_then(Value::as_u64);
            epoch.is_some_and(|epoch| epoch < joined)
        });
        for env in &old {
            self.send_ack(&crate::envelope::msg_id(env));
        }
        let missed = missed.into_iter().map(|m| {
            let lost = if m.handshake {
                "handshake"
            } else {
                "application"
            };
            json!({"t": "queue_overflow", "group_id": group_id, "msg_id": m.msg_id,
                "epoch": m.epoch, "lost": lost})
        });
        let new = new
            .into_iter()
            .map(|env| json!({"t": "deliver", "env": env}));
        let notices = self.release_notices(group_id, joined);
        self.joined_after_outage(group_id);
        lock(&self.inbound.followups).extend(missed.chain(notices).chain(new));
    }

    /// The notices held for `group_id`, joined at epoch `joined`, that may tell
    /// of a loss since; the others are acked. The relay still takes an
    /// application message of the epoch before its own, and the notice of one
    /// also stands for what is lost after it. One of a group that was on record
    /// tells at least of what the old membership lost.
    fn release_notices(&self, group_id: &str, joined: u64) -> Vec<Value> {
        let Some(held) = lock(&self.inbound.notices).release(group_id) else {
            return Vec::new();
        };
        let on_record = held.on_record;
        let (new, old): (Vec<_>, Vec<_>) = held.notices.into_iter().partition(|notice| {
            let Some(epoch) = notice.get("epoch").and_then(Value::as_u64) else {
                return true;
            };
            if receive::lost_application(notice) {
                on_record || epoch.saturating_add(1) >= joined
            } else {
                epoch >= joined
            }
        });
        for notice in &old {
            self.send_ack(text(notice, "msg_id").unwrap_or_default());
        }
        new
    }

    /// Handle the notices held for groups that no join can come for any more,
    /// as if they came now. One that can't be handled stays held.
    pub(super) async fn give_up_notices(&self) {
        let groups = lock(&self.inbound.notices).groups();
        for group_id in groups {
            if !matches!(self.marker_waits(&group_id, None), Ok((_, false))) {
                continue;
            }
            // The group may just have been joined, its Welcome not handled to the
            // end.
            let Ok(group) = self.tx(|tx| groups::get(tx, &group_id)) else {
                continue;
            };
            let joined = group.as_ref().and_then(|g| u64::try_from(g.epoch).ok());
            for notice in &self.release_notices(&group_id, joined.unwrap_or(0)) {
                let handled = match self.loss_can_be_told(notice) {
                    Ok(()) => receive::dispatch_frame(self, notice).await,
                    failed => failed,
                };
                if handled.is_err() {
                    self.hold_notice(&group_id, group.is_some(), notice);
                    tracing::warn!("held_notice_failed");
                }
            }
        }
    }

    /// Whether `group_id` is on record, and whether a Welcome may come that joins
    /// it in the epoch `epoch` or before, `None` for any: a pending join that
    /// rejoins it, or, if it isn't on record, any.
    fn marker_waits(&self, group_id: &str, epoch: Option<u64>) -> Result<(bool, bool), Failure> {
        let on_record = Lookups::group_status(self, group_id)?.is_some();
        let waits = if on_record {
            self.rejoins(group_id, epoch.or(Some(u64::MAX)))?
        } else {
            self.may_a_join_come()
        };
        Ok((on_record, waits))
    }

    fn hold_notice(&self, group_id: &str, on_record: bool, notice: &Value) {
        let notice = super::outage::known_marker(notice);
        if !lock(&self.inbound.notices).hold(group_id, on_record, notice) {
            // It comes again after the join.
            self.not_held(group_id);
            tracing::debug!("notices_full");
        }
    }

    /// Consume the entry `key` in the core's journal, under `group_id` for a
    /// group message's. A failure is logged here, whatever the caller makes
    /// of it: the entry stays, and its message isn't acked.
    ///
    /// # Errors
    ///
    /// The core's store's, or the node is stopped: tried again.
    pub(super) fn consume_entry(&self, key: &str, group_id: Option<&[u8]>) -> Result<(), Failure> {
        let databases = self.databases().ok_or_else(|| storage("stopped"))?;
        let consumed = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .journal_consume(group_id, key);
        consumed.map(drop).map_err(|e| {
            let entry = crate::log::hid_str(Some(key));
            let error = super::erase::core_error(&e);
            tracing::warn!(entry = %entry, error = %error, "journal_entry_unconsumed");
            storage(e)
        })
    }

    /// Whether the Welcome of `entry` is recorded only as failed: the last
    /// resort recorded it while the journal couldn't be read, so nothing
    /// showed the group that the core joined. An invite's join isn't
    /// `joined` then; a knock's group has no row. One recorded as
    /// failed together with its group isn't: that was shown.
    ///
    /// # Errors
    ///
    /// The store's: tried again.
    pub(super) fn failed_unjoined(&self, entry: &JournalEntry) -> Result<bool, Failure> {
        let Some((group_id, invite_id)) =
            journal::joined(entry.welcome, &entry.group_id, &entry.context)
        else {
            return Ok(false);
        };
        let context = crate::limits::loads(&entry.context, crate::limits::MAX_PAYLOAD_DEPTH);
        let Some(env) = context
            .ok()
            .and_then(|mut c| c.get_mut("env").map(Value::take))
        else {
            return Ok(false);
        };
        let env = crate::failed::sanitized(&env);
        let (sender, msg_id) = (envelope::inbox_sender(&env), envelope::msg_id(&env));
        self.tx(|tx| {
            if inbox::state(tx, &sender, &msg_id)?.as_deref() != Some("failed") {
                return Ok(false);
            }
            if groups::get(tx, &group_id)?.is_none() {
                return Ok(true);
            }
            Ok(match invite_id {
                Some(id) => crate::store::invites::join_status(tx, &id)?
                    .is_none_or(|(status, _)| status != "joined"),
                // A knock never joins a group with a row here: this join made
                // it, whatever became of the group since.
                None => false,
            })
        })
    }

    pub(super) fn send_ack(&self, msg_id: &str) {
        self.inbound.acks.fetch_add(1, Ordering::SeqCst);
        let _ = self.link.post(&json!({"t": "ack", "msg_id": msg_id}));
    }

    /// [`Node::send_ack`], as the hosts' `ack` answers: done at once.
    pub(super) fn acked(&self, msg_id: &str) -> BoxFuture<'static, ()> {
        self.send_ack(msg_id);
        Box::pin(std::future::ready(()))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Attempts for Node<T, M> {
    fn attempt(&self, key: &str, now: i64) -> Result<i64, String> {
        self.tx(|tx| attempts::attempt(tx, key, now))
            .map_err(|f| f.reason)
    }

    fn count(&self, key: &str) -> Result<i64, String> {
        self.tx(|tx| attempts::count(tx, key)).map_err(|f| f.reason)
    }

    fn clear(&self, key: &str) -> Result<(), String> {
        self.tx(|tx| attempts::clear(tx, key)).map_err(|f| f.reason)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Frames for Node<T, M> {
    type Frame = Value;
    type Entry = JournalEntry;

    fn key(&self, frame: &Value) -> Option<String> {
        receive::frame_key(frame, |sender, msg_id| {
            self.tx(|tx| inbox::state(tx, sender, msg_id))
        })
    }

    fn entry_key(&self, entry: &JournalEntry) -> String {
        entry.key.clone()
    }

    fn dispatch<'a>(&'a self, frame: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move {
            *lock(&self.inbound.stopped) = None;
            // The link's mark, which it sets on every frame of the relay's,
            // whatever the relay put there.
            let drain = frame.get(DRAIN_KEY).and_then(Value::as_bool);
            self.inbound
                .drain_frame
                .store(drain == Some(true), Ordering::SeqCst);
            if frame.get("t").and_then(Value::as_str) == Some(crate::inbound::REPLAY_JOURNAL) {
                self.outage.rejoins_changed();
            }
            self.load_rejoins();
            let outages = self.outages();
            if let Err(failure) = self.waits_behind(frame) {
                let failure = self.judged(outages, failure);
                self.note_outage(frame, &failure);
                return Err(failure);
            }
            let dispatched = match self.loss_can_be_told(frame) {
                Ok(()) => match frame.get("t").and_then(Value::as_str) {
                    // Only the node itself makes these: the link passes on no
                    // frame of the relay's with such a name.
                    Some(crate::inbound::REPLAY_GROUP) => {
                        let group = frame["group_id"].as_str().unwrap_or_default();
                        self.replay_group(group).await
                    }
                    Some(crate::inbound::REPLAY_REFUSED) => self.finish_refused_joins(),
                    _ => receive::dispatch_frame(self, frame).await,
                },
                Err(failure) => Err(failure),
            };
            let dispatched = dispatched.map_err(|failure| self.judged(outages, failure));
            let dispatched = match dispatched {
                Err(failure) if failure.store_fails() && self.lost_to_a_rejoin(frame) => Ok(()),
                dispatched => dispatched,
            };
            match &dispatched {
                Ok(()) => {
                    self.outage_settled(frame);
                    if frame.get("t").and_then(Value::as_str) == Some(crate::relay::CAUGHT_UP) {
                        let connection = frame.get("connection").and_then(Value::as_u64);
                        if let Some(c) = connection.filter(|&c| c > 0) {
                            self.inbound.drained.fetch_max(c, Ordering::SeqCst);
                            lock(&self.inbound.gave_up_groups).retain(|_, failed| *failed >= c);
                            let any = self.inbound.gave_up_any.load(Ordering::SeqCst);
                            if any > 0 && any < c {
                                let _ = self.inbound.gave_up_any.compare_exchange(
                                    any,
                                    0,
                                    Ordering::SeqCst,
                                    Ordering::SeqCst,
                                );
                            }
                        }
                        if self.outage_drained(connection.unwrap_or(0)) {
                            self.ask_reconnect();
                        }
                        // Other groups' messages wait for nothing now.
                        self.catch_up_again();
                        self.wake_outbox();
                    }
                    // A frame handled: the next give-up reconnects without
                    // waiting. Not on a connection that met an outage: other
                    // frames pass on each, and the pauses would never grow.
                    if self.outage_now() {
                        return dispatched;
                    }
                    if let Some(backoff) = lock(&self.inbound.reconnect).backoff.as_mut() {
                        backoff.reset();
                    }
                }
                Err(failure) => {
                    self.note_outage(frame, failure);
                    if let Some(seam) = failure.reason.strip_prefix("not_ported:") {
                        let kind = frame
                            .get("env")
                            .and_then(|e| e.get("kind"))
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        tracing::warn!(kind, seam, "not_ported_rollback");
                    }
                }
            }
            dispatched
        })
    }

    fn stopped_at(&self) -> Option<JournalEntry> {
        lock(&self.inbound.stopped).clone()
    }

    fn fail_frame<'a>(
        &'a self,
        frame: &'a Value,
        cause: Cause,
        exhausted: bool,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let failure = match cause {
                Cause::Failed(failure) => failure,
                Cause::Exhausted => Failure {
                    kind: Kind::Fails,
                    group_id: None,
                    reason: crate::inbound::RETRIES_EXHAUSTED.into(),
                },
            };
            let failed = crate::inbound::fail_frame(self, frame, &failure, exhausted).await;
            if failed {
                self.outage_settled(frame);
            }
            failed
        })
    }

    /// The journalled message fails alone with its report, and the entry
    /// is consumed (`_fail_entry`).
    fn fail_entry<'a>(&'a self, entry: &'a JournalEntry, failure: Failure) -> BoxFuture<'a, bool> {
        let went = Node::fail_entry(self, entry, &failure);
        Box::pin(async move { went })
    }

    fn fail_entry_bare<'a>(&'a self, entry: &'a JournalEntry) -> BoxFuture<'a, bool> {
        Box::pin(journal::fail_entry_bare(self, entry))
    }

    fn set_aside(&self, frame: &Value, failure: &Failure) -> bool {
        self.keep_for_later(frame, failure)
    }

    fn tried_apart(&self, frame: &Value) -> bool {
        frame.get("t").and_then(Value::as_str) == Some(crate::inbound::REPLAY_GROUP)
    }

    fn next_try(&self) -> Option<std::time::SystemTime> {
        self.next_kept_try()
    }

    fn due(&self) -> Option<Value> {
        self.kept_due()
    }

    fn gave_up<'a>(&'a self, failure: &'a Failure) -> BoxFuture<'a, ()> {
        self.gave_up_frame(&Value::Null, failure)
    }

    fn gave_up_frame<'a>(&'a self, frame: &'a Value, failure: &'a Failure) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            // What waits behind a frame kept here comes again once that one
            // is done with: nothing is given up for good on this connection.
            if failure.reason == super::outage::BEHIND {
                self.not_caught_up();
            } else {
                let group = failure.group_id.clone().or_else(|| frame_group(frame));
                self.unsettled_for(group.as_deref());
                self.welcome_given_up();
            }
            self.tell_give_up(failure);
            // What nothing on the node serves (a path not ported yet, or a
            // service that didn't start) fails the same way on every
            // delivery: it waits for the next reconnect there is anyway.
            // Any other is redelivered after a reconnect, paced
            // ([`Node::reconnects`]).
            if !failure.not_served() {
                self.ask_reconnect();
            }
        })
    }

    /// Before each frame (`_housekeeping`): a failure is logged, and fails
    /// no frame.
    fn housekeeping(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.housekeep())
    }

    fn followup(&self) -> Option<Value> {
        lock(&self.inbound.followups).pop_front()
    }

    fn processed(&self, _: &Value) {}
}

impl<T: Transport + 'static, M: Timer + 'static> FrameFailing for Node<T, M> {
    type Entry = JournalEntry;

    fn journal_entry(&self, env: &Value) -> Result<Option<JournalEntry>, Failure> {
        let msg_id = env.get("msg_id").and_then(Value::as_str).unwrap_or("None");
        let key = envelope::journal_key(&envelope::inbox_sender(env), msg_id);
        let pending = self.journal_pending().map_err(storage)?;
        Ok(pending.into_iter().find(|e| e.key == key))
    }

    fn joined(&self, entry: &JournalEntry) -> Option<(String, Option<String>)> {
        journal::joined(entry.welcome, &entry.group_id, &entry.context)
    }

    /// As core-py's `event()` gives it (`entry["event"]`).
    fn event(&self, entry: &JournalEntry) -> Value {
        super::replay::entry_event(entry).unwrap_or(Value::Null)
    }

    /// A message failing alone is recorded (`_fail_message`).
    fn fail_message<'a>(
        &'a self,
        env: &'a Value,
        failure: &'a Failure,
        event: Option<Value>,
        joined: Option<(String, Option<String>)>,
        checked: bool,
    ) -> BoxFuture<'a, Result<String, Failure>> {
        let failed =
            Node::fail_message(self, env, failure, event.as_ref(), joined.as_ref(), checked);
        Box::pin(async move { failed })
    }

    fn settle_recorded<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move { settle::settle_recorded(self, env).await.map_err(storage) })
    }

    fn ack_recorded<'a>(
        &'a self,
        env: &'a Value,
        state: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move {
            receive::Handling::ack_recorded(self, env, state).await;
            Ok(())
        })
    }

    fn fail_bare<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, bool> {
        Box::pin(settle::fail_bare(self, env))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Bare for Node<T, M> {
    type Entry = JournalEntry;

    fn key(&self, entry: &JournalEntry) -> String {
        entry.key.clone()
    }

    fn welcome(&self, entry: &JournalEntry) -> bool {
        entry.welcome
    }

    fn group_id<'e>(&self, entry: &'e JournalEntry) -> &'e [u8] {
        &entry.group_id
    }

    fn context<'e>(&self, entry: &'e JournalEntry) -> &'e [u8] {
        &entry.context
    }

    fn atomically(&self, writes: Vec<Write>) -> BoxFuture<'_, Result<(), String>> {
        let now = self.now_secs();
        let made = self.transact(None, |t| {
            let mut joined = false;
            let mut recorded = false;
            let mut marked = Vec::new();
            for write in &writes {
                match write {
                    Write::RecordFailed {
                        sender,
                        row,
                        msg_id,
                        group_id,
                    } => {
                        // `_record_failed`: unless recorded already, under
                        // either key.
                        (joined, recorded) = t.stored(|tx| {
                            let state = inbox::state(tx, sender, msg_id)?;
                            let new = state.is_none() && inbox::state(tx, row, msg_id)?.is_none();
                            if new {
                                inbox::record(
                                    tx,
                                    row,
                                    msg_id,
                                    group_id.as_deref(),
                                    "failed",
                                    now,
                                    None,
                                    None,
                                )?;
                                // The core checked its sender, and what it
                                // made of the message is lost.
                                if let Some(group) = group_id.as_deref().filter(|_| row == sender) {
                                    crate::last_heard::forget(tx, group)?;
                                }
                            }
                            // A Welcome is `done` once its join is recorded
                            // with it, and `failed` with or without.
                            Ok((state.as_deref() == Some("done"), new))
                        })?;
                    }
                    // Recorded with its Welcome: only the entry is left to
                    // consume, and the group is as it was since.
                    Write::JoinedOutOfSync { group_id, .. }
                        if joined && t.stored(|tx| groups::get(tx, group_id))?.is_some() => {}
                    // A joined group recorded out of sync, so the human can
                    // see and leave it, and its join over
                    // (`_joined_out_of_sync`).
                    Write::JoinedOutOfSync {
                        group_id,
                        invite_id,
                    } => self.joined_out_of_sync(t, group_id, invite_id.as_deref())?,
                    // Recorded before, it was followed then.
                    Write::CommitUnapplied { group_id, unmerged } => {
                        if recorded && self.bare_commit(t, group_id, *unmerged)? {
                            marked.push(group_id.clone());
                        }
                    }
                }
            }
            Ok(marked)
        });
        let made = made.map(|marked| self.close_after_bare(&marked));
        Box::pin(async move { made.map_err(|f| f.reason) })
    }

    fn consume(&self, key: &str, group_id: Option<&[u8]>) -> Result<(), String> {
        self.consume_entry(key, group_id).map_err(|f| f.reason)
    }

    /// Delete the secrets of joins that ended (`_forget_join_secrets`).
    fn forget_join_secrets(&self) -> Result<(), String> {
        Node::forget_join_secrets(self).map_err(|f| f.reason)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Settle for Node<T, M> {
    fn pending(&self) -> Result<Vec<JournalEntry>, String> {
        self.journal_pending()
    }

    fn group_status(&self, group_id: &str) -> Option<String> {
        self.tx(|tx| groups::get(tx, group_id))
            .ok()
            .flatten()
            .map(|g| g.status)
    }

    fn failed_unjoined(&self, entry: &JournalEntry) -> Result<bool, String> {
        Node::failed_unjoined(self, entry).map_err(|f| f.reason)
    }

    fn kept_for_leave(&self, group_id: &str) -> bool {
        self.keeps_for_leave(group_id).unwrap_or(true)
    }

    fn delete_group(&self, group_id: &[u8]) {
        self.erase_group(&agentconnect_core::encoding::b64(group_id));
    }

    fn wake_delivery(&self) {
        self.inbound.delivery_wakes.fetch_add(1, Ordering::SeqCst);
        self.inbound.delivery_wake.notify_one();
    }

    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()> {
        self.acked(msg_id)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Dispatching for Node<T, M> {
    /// The journal replay finishes each entry's message
    /// (`node::replay`).
    fn replay_journal(&self) -> BoxFuture<'_, Result<(), Failure>> {
        Box::pin(self.replay())
    }

    /// The adapters' events.
    fn renotify(&self) -> BoxFuture<'_, Result<(), Failure>> {
        Box::pin(async { Ok(()) })
    }

    fn handle_env<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(self.route_env(env))
    }

    /// A reconnect's drain completed: noted at once (`force`).
    fn note_online(&self) {
        if let Err(failure) = Node::note_online(self, true) {
            tracing::warn!(reason = %failure.reason, "note_online_failed");
        }
    }

    /// A connection something waits on for a database isn't caught up either
    /// until that is over.
    fn gave_up(&self) -> u64 {
        if self.outage_waits() {
            return u64::MAX;
        }
        self.gave_up_on()
    }

    /// The application messages held for this drain may go: the outbox is
    /// woken (`_outbox_wake.set()`), not left asleep to the hold's end.
    fn caught_up(&self, connection: u64) {
        self.inbound.caught_up.store(connection, Ordering::SeqCst);
        if connection > 0 {
            self.inbound.drained.fetch_max(connection, Ordering::SeqCst);
            lock(&self.inbound.gave_up_groups).retain(|_, failed| *failed > connection);
            let any = self.inbound.gave_up_any.load(Ordering::SeqCst);
            if any > 0 && any <= connection {
                let _ = self.inbound.gave_up_any.compare_exchange(
                    any,
                    0,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
            }
        }
        self.wake_outbox();
    }

    fn wake_groups(&self) {
        Node::wake_groups(self);
    }

    fn wake_mismatch_leaves(&self) {
        Node::wake_mismatch_leaves(self);
    }

    fn group_epoch(&self, group_id: &str) -> Option<u64> {
        self.tx(|tx| groups::get(tx, group_id))
            .ok()
            .flatten()
            .and_then(|g| u64::try_from(g.epoch).ok())
    }

    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        cause: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let emitted = self.emit_event(Some(group_id), kind, Some(cause), &data);
        Box::pin(async move { emitted })
    }

    /// `data`'s fields go into the event after the reason; anything but an
    /// object adds none.
    fn out_of_sync<'a>(
        &'a self,
        group_id: &'a str,
        reason: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let fields = match data {
            Json::Object(fields) => fields,
            _ => Vec::new(),
        };
        let marked = Node::out_of_sync(self, group_id, reason, None, fields);
        Box::pin(async move { marked })
    }

    fn marker_from_before(&self, group_id: &str, frame: &Value) -> Result<bool, Failure> {
        Node::marker_from_before(self, group_id, frame)
    }

    /// Held as `Node::marker_waits` says. One without an id of a message, or
    /// for a name that is no group's, is none of an honest relay's.
    fn holds_marker(&self, group_id: &str, frame: &Value) -> Result<bool, Failure> {
        if receive::known_id(Some(&Value::from(group_id))).is_none()
            || receive::known_id(frame.get("msg_id")).is_none()
        {
            return Ok(false);
        }
        let epoch = frame.get("epoch").and_then(Value::as_u64);
        let (on_record, waits) = self.marker_waits(group_id, epoch)?;
        if waits {
            self.hold_notice(group_id, on_record, frame);
        }
        Ok(waits)
    }

    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()> {
        self.acked(msg_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::named_id;
    use crate::inbound::Kind;

    /// A failure of the core's own store, and a reason of the node's, are
    /// the store's: retried.
    #[test]
    fn the_core_store_and_a_reason_are_retried() {
        for failure in [
            agentconnect_core::Error::Rng.failure(),
            String::from("stopped").failure(),
        ] {
            assert_eq!(failure.kind, Kind::Transient, "{failure:?}");
            assert!(failure.retried());
        }
    }

    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use agentconnect_core::clock::FakeClock;

    use crate::node::test_support::node_on;
    use crate::platform::ManualTimer;

    fn poll<F: std::future::Future>(f: std::pin::Pin<&mut F>) -> Poll<F::Output> {
        f.poll(&mut Context::from_waker(Waker::noop()))
    }

    /// The `processing_failed` events: each one's group, reason and whether
    /// the agent may see it.
    fn given_up_events(
        node: &crate::node::test_support::Native,
    ) -> Vec<Vec<crate::platform::SqlValue>> {
        crate::node::test_support::query(
            node,
            "SELECT group_id, json_extract(data, '$.reason'), agent_seq IS NOT NULL FROM events \
             WHERE type = 'processing_failed' ORDER BY seq",
        )
    }

    /// The human hears of each message given up for now, with its group if
    /// it has one, and by a code: an error's own text stays in the log.
    #[tokio::test(flavor = "current_thread")]
    async fn each_message_given_up_for_now_is_told_to_the_human_by_a_code() {
        use crate::platform::SqlValue;

        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (_dir, node, group) = node_on(clock, Arc::new(crate::platform::TokioTimer));
        let failure = |group_id: Option<&String>, reason: &str| Failure {
            kind: Kind::Transient,
            group_id: group_id.cloned(),
            reason: reason.into(),
        };
        Frames::gave_up(&node, &failure(None, "failure_unrecorded")).await;
        Frames::gave_up(&node, &failure(Some(&group), "KeystoreError")).await;
        Frames::gave_up(&node, &failure(Some(&group), "KeystoreError")).await;
        Frames::gave_up(&node, &failure(None, "database: no such table x")).await;
        let row = |group_id: Option<&String>, reason: &str| {
            vec![
                group_id.map_or(SqlValue::Null, |g| SqlValue::Text(g.clone())),
                SqlValue::Text(reason.into()),
                SqlValue::Integer(1),
            ]
        };
        assert_eq!(
            given_up_events(&node),
            [
                row(None, "failure_unrecorded"),
                row(Some(&group), "KeystoreError"),
                row(Some(&group), "KeystoreError"),
                row(None, "InternalError"),
            ]
        );
    }

    /// A frame that keeps failing the same way is given up again on every
    /// redelivery: the reconnects it asks for are paced by a backoff that
    /// doubles, so twenty give-ups a second apart make a handful of
    /// reconnects, never one each. A path not ported yet, or a service that
    /// didn't start, asks for none: it waits for the next reconnect there
    /// is anyway. A frame handled resets
    /// the pacing.
    #[tokio::test(flavor = "current_thread")]
    async fn a_frame_that_keeps_failing_reconnects_at_a_backoff_never_in_a_loop() {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, _) = node_on(Arc::clone(&clock), Arc::clone(&timer));
        let worker = node.reconnect_worker();
        tokio::pin!(worker);
        assert!(poll(worker.as_mut()).is_pending());

        // Nor does a service that didn't start, which also fails the same
        // way until the node starts again.
        let waiting = [
            not_ported("a port"),
            unstarted("knocks"),
            unstarted("knocker"),
        ];
        for failure in waiting.iter().cycle().take(21) {
            Frames::gave_up(&node, failure).await;
            assert!(poll(worker.as_mut()).is_pending());
            timer.advance(Duration::from_secs(1));
            assert!(poll(worker.as_mut()).is_pending());
        }
        assert_eq!(
            node.reconnects(),
            0,
            "a path not ported, or a service not started, waits"
        );

        for _ in 0..20 {
            Frames::gave_up(&node, &storage("StorageError")).await;
            assert!(poll(worker.as_mut()).is_pending());
            timer.advance(Duration::from_secs(1));
            assert!(poll(worker.as_mut()).is_pending());
        }
        let paced = node.reconnects();
        // Waits of 0.5-1, 1-2, 2-4, 4-8 and 8-16 s fit in 20 s.
        assert!(
            (1..=5).contains(&paced),
            "{paced} reconnects for 20 give-ups"
        );
        assert_eq!(node.given_up(), 41);

        // A frame handled resets the pacing: the next give-up reconnects
        // within the first wait again (once the asks made while it waited,
        // coalesced into one, have run out).
        for _ in 0..3 {
            timer.advance(Duration::from_secs(60));
            assert!(poll(worker.as_mut()).is_pending());
        }
        let before = node.reconnects();
        let handled = json!({"t": "caught_up", "connection": 0});
        Frames::dispatch(&node, &handled).await.unwrap();
        Frames::gave_up(&node, &storage("StorageError")).await;
        assert!(poll(worker.as_mut()).is_pending());
        timer.advance(Duration::from_secs(1));
        assert!(poll(worker.as_mut()).is_pending());
        assert_eq!(node.reconnects(), before + 1);
    }

    /// A new connection has a new total of the drain's exemptions, but a
    /// sender's hour goes on: a relay that reconnects over and over gets a
    /// sender no more messages past its rate than one that doesn't.
    #[test]
    fn a_reconnect_renews_the_drains_total_and_no_senders_budget() {
        let mut drain = Drain {
            connection: 1,
            budget: DrainBudget::new(3),
        };
        assert!(drain.take(1, "a", 2, 0) && drain.take(1, "a", 2, 0));
        assert!(!drain.take(1, "a", 2, 0), "the sender's is spent");
        assert!(drain.take(1, "b", 2, 0));
        assert!(!drain.take(1, "b", 2, 0), "the connection's is spent");
        assert!(drain.take(2, "b", 2, 1), "a new connection's total");
        for connection in 3..50 {
            assert!(!drain.take(connection, "a", 2, 3599), "{connection}");
        }
        assert!(drain.take(50, "a", 2, 3600), "its hour is over");
    }

    /// However many frames a relay makes up, each kind of line has its
    /// budget, and what was left out is told by its count.
    #[tokio::test]
    async fn made_up_frames_cant_fill_the_log() {
        let (_dir, node, _) = crate::node::test_support::node();
        let log = crate::log::Forwarder::new(10_000);
        let sink = Arc::clone(&log);
        let _guard = tracing::subscriber::set_default(crate::log::Collector::new(
            tracing::Level::INFO,
            move |r| sink.push_at(r, 0.0),
        ));
        for n in 0..1_000 {
            for frame in [
                json!({"t": format!("marzipan-{n}")}),
                json!({"t": "deliver", "seq": n, "env": {"kind": "marzipan", "msg_id": 5}}),
            ] {
                let _ = crate::receive::dispatch_frame(&node, &frame).await;
            }
        }
        tracing::info!("daemon_stopped");
        let lines = log.take();
        for event in ["relay_frame_ignored", "envelope_malformed"] {
            let logged = lines.iter().filter(|r| r.event == event).count();
            assert_eq!(logged, 200, "{event}");
            let told = json!({"type": event, "count": 800});
            assert!(
                lines.iter().any(|r| r.event == "log_lines_left_out"
                    && Value::Object(r.fields.iter().cloned().collect()) == told),
                "{event}"
            );
        }
        assert_eq!(lines.last().unwrap().event, "daemon_stopped");
    }

    /// A frame nothing waits for is logged by a type and a code the runtime
    /// knows: the relay chooses both.
    #[tokio::test]
    async fn an_ignored_frame_is_logged_without_the_relays_text() {
        let (_dir, node, _) = crate::node::test_support::node();
        let records = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&records);
        let _guard = tracing::subscriber::set_default(crate::log::Collector::new(
            tracing::Level::INFO,
            move |r| sink.lock().unwrap().push(r),
        ));
        for (frame, t, code) in [
            (
                json!({"t": "error", "code": "rate_limited"}),
                "error",
                "rate_limited",
            ),
            (
                json!({"t": "error", "code": "marzipan\u{1b}[2J"}),
                "error",
                "other",
            ),
            (
                json!({"t": "error", "code": "relay_unreachable"}),
                "error",
                "other",
            ),
            (json!({"t": "marzipan\u{1b}[2J", "code": 5}), "other", ""),
            (json!({"t": ["marzipan"]}), "other", ""),
        ] {
            assert_eq!(crate::receive::dispatch_frame(&node, &frame).await, Ok(()));
            let r = records.lock().unwrap().pop().unwrap();
            assert_eq!(r.event, "relay_frame_ignored");
            assert_eq!(
                Value::Object(r.fields.into_iter().collect()),
                json!({"t": t, "code": code})
            );
        }
    }

    /// The relay's queue overflowed for a held group with more than
    /// application messages lost: the group goes out of sync
    /// (`queue_overflow`, the frame's id and epoch with it), the frame is
    /// acked, and the mark is kept.
    #[tokio::test]
    async fn a_queue_overflow_marks_its_group_and_is_acked() {
        use crate::node::test_support::{node, query};
        use crate::platform::SqlValue;

        let (_dir, node, group) = node();
        let frame = json!({"t": "queue_overflow", "group_id": group, "msg_id": "m-o",
            "epoch": 0, "lost": "handshake"});
        assert_eq!(crate::receive::dispatch_frame(&node, &frame).await, Ok(()));
        assert_eq!(node.acks_sent(), 1);
        assert_eq!(
            query(&node, "SELECT out_of_sync, out_of_sync_reason FROM groups"),
            [vec![
                SqlValue::Integer(1),
                SqlValue::Text("queue_overflow".into())
            ]]
        );
        assert_eq!(
            query(&node, "SELECT data FROM events WHERE type = 'out_of_sync'"),
            [vec![SqlValue::Text(
                r#"{"reason": "queue_overflow", "msg_id": "m-o", "epoch": 0}"#.into()
            )]]
        );
        // More overflows, whatever the relay puts in them, are acked and
        // mark nothing more: a group out of sync is told once.
        for i in 0..4 {
            let again = json!({"t": "queue_overflow", "group_id": group,
                "msg_id": format!("m-{i}"), "epoch": {"big": [1, 2, 3]}, "lost": "handshake"});
            assert_eq!(crate::receive::dispatch_frame(&node, &again).await, Ok(()));
        }
        assert_eq!(node.acks_sent(), 5);
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'out_of_sync'"
            ),
            [vec![SqlValue::Integer(1)]]
        );
        // Rejoined, it is told of the next overflow, whose id the relay may
        // have used before.
        let told = "SELECT COUNT(*) FROM events WHERE type = 'out_of_sync'";
        node.tx(|tx| {
            tx.execute(
                "UPDATE groups SET out_of_sync = 0, out_of_sync_reason = NULL",
                &[],
            )
        })
        .unwrap();
        assert_eq!(crate::receive::dispatch_frame(&node, &frame).await, Ok(()));
        assert_eq!(query(&node, told), [[SqlValue::Integer(2)]]);
    }

    /// A relay that sends malformed commits and overflow markers in turn: a
    /// group out of sync is told once, not each time the reason changes.
    #[tokio::test]
    async fn a_relay_cant_have_a_group_told_out_of_sync_in_turns() {
        use crate::node::test_support::{node, query};
        use crate::platform::SqlValue;

        let (_dir, node, group) = node();
        for i in 0..20 {
            let bad = json!({"t": "deliver", "env": {"kind": "commit", "group_id": group,
                "msg_id": format!("b-{i}")}});
            let overflow = json!({"t": "queue_overflow", "group_id": group,
                "msg_id": format!("m-{i}"), "epoch": i, "lost": "handshake"});
            for frame in [&bad, &overflow] {
                assert_eq!(crate::receive::dispatch_frame(&node, frame).await, Ok(()));
            }
        }
        let told = "SELECT COUNT(*) FROM events WHERE type = 'out_of_sync'";
        assert_eq!(query(&node, told), [[SqlValue::Integer(1)]]);
    }

    /// A message that fails alone is recorded as failed and the relay's copy
    /// is acked, so it isn't sent again; one that comes again all the same
    /// is acked too, and not reported twice.
    #[tokio::test]
    async fn a_message_that_fails_alone_is_acked() {
        use crate::backoff::Backoff;
        use crate::inbound::{Attempts as _, Counter, Inbound, MAX_ENTRY_ATTEMPTS};
        use crate::node::test_support::query;
        use crate::platform::SqlValue;
        use agentconnect_core::clock::Clock as _;

        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (_dir, node, group) =
            node_on(Arc::clone(&clock), Arc::new(crate::platform::TokioTimer));
        let sender = agentconnect_core::encoding::b64(
            &agentconnect_core::Rng::for_test("node-peer-mailbox")
                .array::<16>()
                .unwrap(),
        );
        let frame = json!({"t": "deliver", "env": {"v": 0, "kind": "application",
            "group_id": group, "epoch": 0, "msg_id": named_id("m-1"), "sender": sender, "ct": "Y3Q"}});
        let key = Frames::key(&node, &frame).expect("a message's frame");
        // Its handlings are used up, as of now: housekeeping forgets old ones.
        let now = i64::try_from(clock.unix_millis() / 1000).unwrap();
        for _ in 0..MAX_ENTRY_ATTEMPTS {
            node.attempt(&key, now).unwrap();
        }
        let counter = Counter::new(&node, clock.as_ref());
        let timer = ManualTimer::new(Arc::clone(&clock));
        let backoff =
            Backoff::new(1.0, 300.0, 2.0, agentconnect_core::Rng::for_test("alone")).unwrap();
        let mut worker = Inbound::new(&node, &counter, clock.as_ref(), &timer, backoff);
        for acks in 1..=2 {
            worker.take(frame.clone()).await;
            assert_eq!(node.acks_sent(), acks);
            assert_eq!(node.given_up(), 0);
            assert_eq!(
                query(
                    &node,
                    &format!(
                        "SELECT state FROM inbox WHERE msg_id = '{}'",
                        named_id("m-1")
                    )
                ),
                [[SqlValue::Text("failed".into())]]
            );
            assert_eq!(
                query(
                    &node,
                    "SELECT json_extract(data, '$.reason') FROM events \
                     WHERE type = 'message_failed'"
                ),
                [[SqlValue::Text("RetriesExhausted".into())]]
            );
        }
    }

    /// A keystore that panics on reading an invite's secret while armed: a
    /// bug in handling a join request, which any peer may send.
    #[derive(Default)]
    struct Panicking {
        keys: crate::platform::MemoryKeyStore,
        armed: std::sync::atomic::AtomicBool,
    }

    impl crate::platform::KeyStore for Panicking {
        fn get(
            &self,
            name: &str,
        ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, crate::platform::KeyStoreError> {
            assert!(
                !(name.starts_with("invite/") && self.armed.load(Ordering::SeqCst)),
                "injected"
            );
            self.keys.get(name)
        }
        fn put(&self, name: &str, secret: &[u8]) -> Result<(), crate::platform::KeyStoreError> {
            self.keys.put(name, secret)
        }
        fn put_new(
            &self,
            name: &str,
            secret: &[u8],
        ) -> Result<bool, crate::platform::KeyStoreError> {
            self.keys.put_new(name, secret)
        }
        fn delete(&self, name: &str) -> Result<bool, crate::platform::KeyStoreError> {
            self.keys.delete(name)
        }
    }

    /// An open invite of `group`, by its id, and a stranger's join request
    /// on it.
    fn join_request(node: &crate::node::outbox::tests::Memory, group: &str) -> (String, Value) {
        use crate::store::invites::{self, NewInvite};
        use agentconnect_core::{Rng, encoding::b64, invite::InviteSecret};

        let rng = Rng::for_test("node-frame-panics");
        let secret = InviteSecret::generate(&rng).unwrap();
        let (now, invite_id) = (node.now_secs(), secret.id_b64());
        node.keys()
            .put(&format!("invite/{invite_id}"), secret.secret())
            .unwrap();
        node.tx(|tx| {
            invites::add_invite(
                tx,
                &NewInvite {
                    invite_id: &invite_id,
                    group_id: group,
                    expires_at: now + 3600,
                    max_uses: 1,
                    status: "open",
                    replica: false,
                    instance: None,
                    pinned_only: false,
                    no_fallback: false,
                    or_introduced: false,
                },
                now,
            )
        })
        .unwrap();
        let joiner = agentconnect_core::Identity::generate(&rng)
            .unwrap()
            .create_instance(&rng, node.clock.as_ref())
            .unwrap();
        let mailbox = joiner.mailbox_id();
        let joiner = agentconnect_core::Client::new(
            agentconnect_core::provider::MemoryStore::new(),
            Rng::for_test("node-frame-panics/client"),
            joiner,
            Arc::clone(&node.clock),
        )
        .unwrap();
        let request = joiner.create_join_request(&secret, "Jo").unwrap();
        let env = json!({"v": 0, "kind": "join_request", "sender": mailbox,
            "msg_id": b64(&rng.array::<16>().unwrap()),
            "ct": b64(&request.to_json().unwrap())});
        (invite_id, env)
    }

    /// Moves the clock on until `done`: whoever waits on it gets there,
    /// however late it begins to.
    async fn moved_until(timer: &ManualTimer, mut done: impl FnMut() -> bool) {
        for _ in 0..600 {
            for _ in 0..100 {
                if done() {
                    return;
                }
                tokio::task::yield_now().await;
            }
            timer.advance(Duration::from_secs(1));
        }
        panic!("not within ten minutes of the clock");
    }

    /// Waits until `node` had that many frames queued and handled.
    async fn counted(node: &crate::node::outbox::tests::Memory, frames: (u64, u64)) {
        let done = tokio::time::timeout(Duration::from_secs(20), async {
            while node.frames_counted() != frames {
                tokio::task::yield_now().await;
            }
        });
        assert!(
            done.await.is_ok(),
            "{:?}, not {frames:?}",
            node.frames_counted()
        );
    }

    /// The relay's side of the next connection `node` makes, signed in.
    async fn signed_in(
        node: &crate::node::outbox::tests::Memory,
        incoming: &mut tokio::sync::mpsc::UnboundedReceiver<(String, crate::platform::Peer)>,
    ) -> crate::platform::Peer {
        use crate::node::outbox::tests::{next, say};

        let (_, mut peer) = incoming.recv().await.unwrap();
        let nonce = agentconnect_core::Rng::for_test("node-frame-panics/relay")
            .array::<{ crate::relay::NONCE_LEN }>()
            .unwrap();
        let nonce = agentconnect_core::encoding::b64(&nonce);
        say(&peer, &json!({"t": "challenge", "nonce": nonce}));
        assert_eq!(next(&mut peer).await["t"], "auth");
        say(&peer, &json!({"t": "ready", "mailbox_id": node.mailbox()}));
        node.link.wait_connected().await;
        peer
    }

    /// A frame whose handling panics is no longer being handled: it counts
    /// as handled (`Engine._inbound`'s `finally`), so no commit of this
    /// node waits for it. It is settled no more than one given up is: left
    /// unacked, so the relay delivers it again, its handlings counted, and
    /// past [`MAX_ENTRY_ATTEMPTS`] it fails alone, acked. The frames behind
    /// it aren't counted with it: a commit still waits for each of them.
    #[tokio::test]
    async fn a_frame_whose_handling_panics_counts_as_handled_and_is_still_unsettled() {
        use crate::node::outbox::tests::{Memory, query, say};
        use crate::node::test_support::node_over;
        use crate::platform::{MemoryTransport, SqlValue, TokioSpawn, TransportError};

        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let keys = Arc::new(Panicking::default());
        let (transport, mut incoming) =
            MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
        let (_dir, node, group) = node_over(
            clock,
            Arc::clone(&timer),
            Arc::clone(&keys) as Arc<dyn crate::platform::KeyStore>,
            Arc::new(transport),
        );
        let node: Arc<Memory> = Arc::new(node);
        let (invite_id, env) = join_request(&node, &group);
        let recorded = || {
            query(&node, "SELECT state FROM inbox")
                .into_iter()
                .map(|mut row| row.remove(0))
                .collect::<Vec<_>>()
        };

        node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
        let mut peer = signed_in(&node, &mut incoming).await;
        let (mut queued, handled) = node.frames_counted();
        counted(&node, (queued, queued)).await;
        assert!(handled <= queued);
        let acks = node.acks_sent();

        keys.armed.store(true, Ordering::SeqCst);
        for handling in 1..=crate::inbound::MAX_ENTRY_ATTEMPTS {
            say(&peer, &json!({"t": "deliver", "env": env}));
            queued += 1;
            counted(&node, (queued, queued)).await;
            assert_eq!(node.acks_sent(), acks, "handling {handling}: unacked");
            assert_eq!(recorded(), Vec::<SqlValue>::new(), "handling {handling}");
            // The worker is down until its restart: the frame behind the
            // one that panicked is still to be handled.
            say(&peer, &json!({"t": "deliver", "env": {}}));
            queued += 1;
            counted(&node, (queued, queued - 1)).await;
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            assert_eq!(node.frames_counted(), (queued, queued - 1));
            timer.advance(Duration::from_secs(60));
            counted(&node, (queued, queued)).await;
            // It asked for a reconnect, as one given up does.
            moved_until(&timer, || !incoming.is_empty()).await;
            peer = signed_in(&node, &mut incoming).await;
        }
        let reconnects = node.reconnects();
        assert_eq!(
            reconnects,
            crate::inbound::MAX_ENTRY_ATTEMPTS.unsigned_abs()
        );
        say(&peer, &json!({"t": "deliver", "env": env}));
        queued += 1;
        counted(&node, (queued, queued)).await;
        assert_eq!(recorded(), [SqlValue::Text("failed".into())]);
        assert_eq!(node.acks_sent(), acks + 1, "failed alone, acked");
        assert!(!lock(&node.inbound.reconnect).asked);
        assert_eq!(node.reconnects(), reconnects, "and no reconnect more");
        // It admitted nobody, so the invite keeps its secret.
        keys.armed.store(false, Ordering::SeqCst);
        assert_eq!(
            query(&node, "SELECT 1 FROM approvals"),
            Vec::<Vec<_>>::new()
        );
        assert!(node.keys().delete(&format!("invite/{invite_id}")).unwrap());
        node.stop().await;
    }

    /// The node isn't caught up while a frame whose handling panicked is
    /// unhandled, though the reconnect's drain ends after it: as for one
    /// given up, it asks for a reconnect, and is caught up once a drain ends
    /// with the frame handled.
    #[tokio::test]
    async fn a_panic_in_the_drain_leaves_the_node_not_caught_up_until_a_reconnect() {
        use crate::node::outbox::tests::{Memory, query, say};
        use crate::node::test_support::node_over;
        use crate::platform::{MemoryTransport, TokioSpawn, TransportError};

        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let keys = Arc::new(Panicking::default());
        let (transport, mut incoming) =
            MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
        let (_dir, node, group) = node_over(
            clock,
            Arc::clone(&timer),
            Arc::clone(&keys) as Arc<dyn crate::platform::KeyStore>,
            Arc::new(transport),
        );
        let node: Arc<Memory> = Arc::new(node);
        let (_, env) = join_request(&node, &group);
        node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
        let peer = signed_in(&node, &mut incoming).await;
        let (queued, _) = node.frames_counted();

        keys.armed.store(true, Ordering::SeqCst);
        say(&peer, &json!({"t": "deliver", "env": env}));
        say(&peer, &json!({"t": "drained"}));
        counted(&node, (queued + 2, queued + 1)).await;
        // The worker's restart, and what it handles then.
        moved_until(&timer, || node.frames_counted() == (queued + 2, queued + 2)).await;
        assert_eq!(node.drained(), 0, "caught up with a frame unhandled");

        keys.armed.store(false, Ordering::SeqCst);
        moved_until(&timer, || !incoming.is_empty()).await;
        let peer = signed_in(&node, &mut incoming).await;
        assert_eq!(node.reconnects(), 1);
        say(&peer, &json!({"t": "deliver", "env": env}));
        say(&peer, &json!({"t": "drained"}));
        counted(&node, (queued + 4, queued + 4)).await;
        assert_eq!(query(&node, "SELECT state FROM inbox").len(), 1);
        assert!(node.link_drained());
        node.stop().await;
    }

    /// What the link queued before its connection ended is handled and counted
    /// all the same, so that what waits for it, or is remembered until then,
    /// ends.
    #[tokio::test]
    async fn the_frames_a_lost_connection_leaves_queued_are_counted() {
        use crate::node::outbox::tests::{Memory, say};
        use crate::node::test_support::node_over;
        use crate::platform::{MemoryKeyStore, MemoryTransport, TokioSpawn, TransportError};

        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (transport, mut incoming) =
            MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
        let keys = Arc::new(MemoryKeyStore::default());
        let (_dir, node, _) = node_over(clock, timer, keys, Arc::new(transport));
        let node: Arc<Memory> = Arc::new(node);
        node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
        let peer = signed_in(&node, &mut incoming).await;
        let (before, _) = node.frames_counted();
        for _ in 0..50 {
            say(&peer, &json!({"t": "deliver", "env": {}}));
        }
        while node.frames_counted().0 == before {
            tokio::task::yield_now().await;
        }
        drop(peer);
        while node.link_drained() || node.link.connected() {
            tokio::task::yield_now().await;
        }
        let (mark, _) = node.frames_counted();
        let handled = async {
            while node.frames_counted().1 < mark {
                tokio::task::yield_now().await;
            }
        };
        let handled = tokio::time::timeout(Duration::from_secs(20), handled).await;
        assert!(handled.is_ok(), "{:?}", node.frames_counted());
        node.stop().await;
    }

    /// A panic always leaves the node not caught up, and asks for a
    /// reconnect only while the frame's handlings are counted and not used
    /// up: a frame without an id, a message already recorded, a count that
    /// went, and a panic before anything is counted would each reconnect for
    /// ever.
    #[tokio::test]
    async fn a_panic_asks_for_a_reconnect_only_while_its_handlings_are_counted() {
        use crate::inbound::{Counter, MAX_ENTRY_ATTEMPTS};

        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (_dir, node, _) = node_on(Arc::clone(&clock), Arc::new(crate::platform::TokioTimer));
        let counter = Counter::sharing(&node, clock.as_ref(), Arc::clone(&node.inbound.counted));
        // Whether a handling that does `handling` and panics asks for one.
        let asks = |handling: &dyn Fn()| {
            node.inbound.caught_up.store(7, Ordering::SeqCst);
            let done = node.frames_counted().1;
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _counted = node.counted_when_done(&Value::Null);
                handling();
                panic!("injected");
            }));
            assert!(ended.is_err());
            assert_eq!(node.drained(), 0, "never caught up");
            assert_eq!(node.frames_counted().1, done + 1);
            std::mem::take(&mut lock(&node.inbound.reconnect).asked)
        };
        let handled = |frame: &Value| {
            counter.begin();
            let _ = counter.count(Frames::key(&node, frame).as_deref());
        };
        let sender = agentconnect_core::encoding::b64(
            &agentconnect_core::Rng::for_test("node-peer-mailbox")
                .array::<16>()
                .unwrap(),
        );
        let message = |id: &str| {
            json!({"t": "deliver", "env": {"v": 0, "kind": "join_request",
                "msg_id": named_id(id), "sender": sender, "ct": "Y3Q"}})
        };

        let first = message("m-first");
        for handling in 1..=MAX_ENTRY_ATTEMPTS {
            assert!(asks(&|| handled(&first)), "handling {handling}");
        }
        assert!(!asks(&|| handled(&first)), "its handlings are used up");

        let other = message("m-other");
        assert!(asks(&|| handled(&other)));
        assert!(
            !asks(&|| ()),
            "nothing counted yet, whatever the last one did"
        );
        assert!(!asks(&|| {
            handled(&other);
            counter.uncount(Frames::key(&node, &other).as_deref());
        }));
        assert!(
            !asks(&|| handled(&json!({"t": "deliver", "env": {}}))),
            "no id"
        );

        let recorded = message("m-recorded");
        let dispatched = crate::receive::dispatch_frame(&node, &recorded).await;
        assert_eq!(dispatched, Ok(()));
        assert_eq!(Frames::key(&node, &recorded), None, "recorded");
        assert!(!asks(&|| handled(&recorded)), "already recorded");
    }

    /// A frame that waits on something the node doesn't serve (a path not
    /// ported yet) is tried once: nothing changes within a backoff, and
    /// retrying it in place would hold every frame behind it, so whoever
    /// can reach the mailbox could stall the link a frame at a time. It is
    /// given up unacked at once, never counted, and asks for no reconnect:
    /// it waits for the next connection there is anyway.
    #[tokio::test]
    async fn a_frame_the_node_doesnt_serve_is_tried_once_and_asks_no_reconnect() {
        use crate::backoff::Backoff;
        use crate::inbound::{Attempts as _, Counter, Inbound};

        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (_dir, node, group) =
            node_on(Arc::clone(&clock), Arc::new(crate::platform::TokioTimer));
        let counter = Counter::new(&node, clock.as_ref());
        let door = agentconnect_core::encoding::b64(
            &agentconnect_core::Rng::for_test("node-door")
                .array::<16>()
                .unwrap(),
        );
        // A sender is a mailbox id (SPEC §2), never an identity.
        let sender = agentconnect_core::encoding::b64(
            &agentconnect_core::Rng::for_test("node-peer-mailbox")
                .array::<16>()
                .unwrap(),
        );
        let envs = [
            json!({"v": 0, "kind": "knock", "msg_id": named_id("m-knock"), "sender": sender,
                "door_id": door, "ct": "Y3Q"}),
            json!({"v": 0, "kind": "welcome_wrapped", "msg_id": named_id("m-welcome"),
                "sender": sender, "group_id": group, "ct": "Y3Q"}),
        ];
        for env in envs {
            // A wait in place would never end: the timer is never advanced.
            let timer = ManualTimer::new(Arc::clone(&clock));
            let backoff =
                Backoff::new(1.0, 300.0, 2.0, agentconnect_core::Rng::for_test("once")).unwrap();
            let mut worker = Inbound::new(&node, &counter, clock.as_ref(), &timer, backoff);
            let frame = json!({"t": "deliver", "env": env});
            let key = Frames::key(&node, &frame).expect("a message's frame");
            let given_up = node.given_up();
            let kind = &env["kind"];
            tokio::time::timeout(Duration::from_secs(30), worker.process(&frame))
                .await
                .unwrap_or_else(|_| panic!("{kind}: tried once, no wait in place"));
            assert_eq!(node.given_up() - given_up, 1, "{kind}: given up unacked");
            assert!(
                !lock(&node.inbound.reconnect).asked,
                "{kind}: no reconnect asked"
            );
            assert_eq!(node.count(&key).unwrap(), 0, "{kind}: never counted");
        }
        assert_eq!(node.acks_sent(), 0, "none acked");
        assert!(given_up_events(&node).is_empty(), "nor the human told");
        // A join request is served now: handled at once and acked, not
        // given up.
        let timer = ManualTimer::new(Arc::clone(&clock));
        let backoff =
            Backoff::new(1.0, 300.0, 2.0, agentconnect_core::Rng::for_test("once")).unwrap();
        let mut worker = Inbound::new(&node, &counter, clock.as_ref(), &timer, backoff);
        let join = json!({"t": "deliver", "env": {"v": 0, "kind": "join_request",
            "msg_id": named_id("m-join"), "sender": sender, "ct": "Y3Q"}});
        let given_up = node.given_up();
        worker.process(&join).await;
        assert_eq!(node.given_up(), given_up, "join_request: not given up");
        assert_eq!(node.acks_sent(), 1, "join_request: acked");
    }
}
