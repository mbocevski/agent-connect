//! The inbound worker (ADR-004, SPEC §7.2): the frames the relay delivered,
//! handled one at a time in arrival order, with the Python runtime's rules
//! for failures (`Engine._inbound`, `Engine._process_frame`).
//!
//! - **Counted before it starts.** Each handling of a message is counted in
//!   a write of its own ([`Attempts`]), so one that crashes the process is
//!   counted too; past [`MAX_ENTRY_ATTEMPTS`] handlings, across restarts,
//!   the message fails alone without another. The count goes once it is
//!   handled or failed.
//! - **A failure that would repeat fails the message alone**, and the
//!   frames after it go on. One that may pass ([`Kind::Transient`]) is
//!   retried in place, in order, after a backoff, up to
//!   [`MAX_TRANSIENT_RETRIES`] tries; then it is given up for now (the relay
//!   redelivers it after a reconnect the engine asks for, and a journal
//!   entry is replayed). A locked keystore, or a database that can't work
//!   ([`Kind::WaitsUnbounded`]), is
//!   never counted: it says nothing about the message. For the database the
//!   frame is set aside after one try ([`Frames::set_aside`]), and tried
//!   again when it is due, before the next frame. One nothing on the
//!   node serves now ([`Kind::NotServed`]) is tried once, never counted,
//!   and given up at once, so it holds up no frame behind it.
//! - **A failure that can't be recorded** (its report raises) leaves the
//!   handling counted, and the frame is given up for now
//!   (`failure_unrecorded`). Once the handlings run out, the message is
//!   recorded failed without its report, so no input keeps a frame from
//!   settling.
//! - **A replay that stops** at a journal entry ([`Frames::stopped_at`])
//!   has its give-ups counted against that entry; one given up
//!   [`MAX_ENTRY_ATTEMPTS`] times fails alone, or, if even that can't be
//!   recorded, is settled bare ([`Frames::fail_entry_bare`]), and the
//!   replay goes on.
//!
//! The engine's side of it (what a frame is, how it is dispatched, how a
//! message or entry fails) is the [`Frames`] trait, so the worker is the
//! same for every host and is tested with fakes.
//!
//! **Seam:** [`Frames::processed`] is called once a frame and its followups
//! are done. The per-connection watermark that confirms an own commit only
//! after every frame delivered before the relay accepted it (its
//! ordering rule) is recorded there, ported from the Python runtime's once
//! that lands, so both runtimes keep the same rule.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use agentconnect_core::clock::Clock;
use serde_json::Value;

use crate::backoff::Backoff;
use crate::platform::{Storage, Timer};
use crate::store::{Store, attempts};

/// A future the engine's side hands back, borrowing what it was given.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Handlings of one message before it fails alone
/// (`agentconnect.runtime.engine.MAX_ENTRY_ATTEMPTS`).
pub const MAX_ENTRY_ATTEMPTS: i64 = 8;

/// Tries of a frame in place before it is given up for now
/// (`MAX_TRANSIENT_RETRIES`).
pub const MAX_TRANSIENT_RETRIES: u32 = 8;

/// What kind of failure a handling met.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// It would fail the same way every time: the message fails alone.
    Fails,
    /// It may pass if tried again (local state, a connection): retried.
    Transient,
    /// The local secret store is locked or unavailable, or a database of the
    /// node's can't work ([`STORE_FAILS`]): retried for as long as it takes,
    /// never counted.
    WaitsUnbounded,
    /// Not transient, but kept for another try: the bookkeeping of a
    /// Welcome the core has joined, whose journal entry stays.
    Kept,
    /// Nothing on the node serves it now (a path not ported yet): it would
    /// wait the same on every try, so it is tried once, never counted, and
    /// given up at once for a later connection; the frames after it go on.
    /// Retrying it in place would hold every frame behind it, and anyone
    /// who can reach the mailbox could send such frames.
    NotServed,
}

/// A failed handling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// What kind.
    pub kind: Kind,
    /// The group it is reported against, if any.
    pub group_id: Option<String>,
    /// Why, as reported (`processing_failed`): a code, such as an error's
    /// type name or a refusal's code, never an error's text or anything a
    /// peer sent. It reaches the human's `processing_failed` event and the
    /// logs (`inbound_transient`).
    pub reason: String,
}

/// The reason of a failure that came from a row the store can't read
/// ([`Failure::of_storage`]).
pub const CORRUPT_ROW: &str = "CorruptRow";

/// The reason of a message whose handlings never finished
/// ([`Cause::Exhausted`]), as the human reads it (`RetriesExhausted`).
pub const RETRIES_EXHAUSTED: &str = "RetriesExhausted";

/// The reason of what waits for a locked keystore, as the human reads it.
pub const KEYSTORE_LOCKED: &str = "KeystoreError";

/// The reason of what waits for a database that can't work, as the human
/// reads it.
pub const STORE_FAILS: &str = "StorageError";

/// The longest reason an event carries.
const MAX_REASON: usize = 64;

/// `reason` as an event may carry it: a code as it is, and for anything
/// else, such as an error's own text, only what failed. An event is kept,
/// and the agent may read it.
#[must_use]
pub fn reported(reason: &str) -> &str {
    let code = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.');
    if !reason.is_empty() && reason.len() <= MAX_REASON && reason.chars().all(code) {
        reason
    } else if reason.starts_with("core") {
        "CoreError"
    } else {
        "InternalError"
    }
}

impl Failure {
    /// Whether it came from a row the store can't read
    /// ([`crate::platform::StorageError::Corrupt`]), and from nothing else:
    /// a lock-order bug or another failure that fails alone is not one.
    #[must_use]
    pub fn is_corrupt_row(&self) -> bool {
        self.kind == Kind::Fails && self.reason == CORRUPT_ROW
    }

    /// A path the runtime doesn't run yet: nothing serves it
    /// ([`Kind::NotServed`]), so the frame is tried once and waits, unacked,
    /// for the port named by `owner`.
    #[must_use]
    pub fn not_ported(owner: &str) -> Self {
        tracing::warn!(owner, "not_ported");
        Self {
            kind: Kind::NotServed,
            group_id: None,
            reason: format!("not_ported:{owner}"),
        }
    }

    /// A step that went through the store and failed there, by its type
    /// only: a row the store can't read fails the message alone (reading
    /// it again finds the same; logged by its table and column, never its
    /// value), and so does a store transaction asked for under the core's
    /// client lock (a lock-order bug, logged as an error); a step another
    /// port owns waits for it ([`Self::not_ported`]); any other failure of
    /// the store's is retried.
    #[must_use]
    pub fn of_storage(e: &crate::platform::StorageError) -> Self {
        if let crate::platform::StorageError::NotPorted(port) = e {
            return Self::not_ported(port);
        }
        if let crate::platform::StorageError::Corrupt(what) = e {
            tracing::warn!(what = %what, "store_row_unreadable");
            return Self {
                kind: Kind::Fails,
                group_id: None,
                reason: CORRUPT_ROW.into(),
            };
        }
        if let crate::platform::StorageError::LockOrder(what) = e {
            // A bug, never the peer's: said loudly, and not retried.
            tracing::error!(what = %what, "store_lock_order_broken");
            return Self {
                kind: Kind::Fails,
                group_id: None,
                reason: "LockOrder".into(),
            };
        }
        Self {
            kind: Kind::Transient,
            group_id: None,
            reason: "StorageError".into(),
        }
    }

    /// Whether it is retried rather than failed alone (`_retried`).
    #[must_use]
    pub fn retried(&self) -> bool {
        self.kind != Kind::Fails
    }

    fn transient(&self) -> bool {
        matches!(self.kind, Kind::Transient | Kind::WaitsUnbounded)
    }

    fn waits_unbounded(&self) -> bool {
        self.kind == Kind::WaitsUnbounded
    }

    /// Whether it waits for a database that can't work.
    #[must_use]
    pub fn store_fails(&self) -> bool {
        self.waits_unbounded() && self.reason == STORE_FAILS
    }

    /// Whether nothing on the node serves it now ([`Kind::NotServed`]).
    #[must_use]
    pub fn not_served(&self) -> bool {
        self.kind == Kind::NotServed
    }
}

/// Why a message or an entry fails alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cause {
    /// Its handlings never finished in [`MAX_ENTRY_ATTEMPTS`] tries.
    Exhausted,
    /// This failure.
    Failed(Failure),
}

/// The engine's side of the inbound worker.
pub trait Frames {
    /// A frame the relay delivered.
    type Frame;
    /// A journal entry a replay stopped at.
    type Entry;

    /// The message a frame carries, to count its handlings by; `None` for
    /// any other frame and for one recorded already (`_frame_key`).
    fn key(&self, frame: &Self::Frame) -> Option<String>;

    /// The journal entry's key (`entry["key"]`).
    fn entry_key(&self, entry: &Self::Entry) -> String;

    /// Handle the frame once. It forgets where a previous replay stopped
    /// first, so [`Frames::stopped_at`] tells only of this handling.
    fn dispatch<'a>(&'a self, frame: &'a Self::Frame) -> BoxFuture<'a, Result<(), Failure>>;

    /// The journal entry this handling's replay stopped at, if it did.
    fn stopped_at(&self) -> Option<Self::Entry>;

    /// The frame's message fails alone (`_fail_frame`); whether it was
    /// settled. Recording its failure can itself fail: then it isn't, and
    /// the handling stays counted. Once the handlings are `exhausted`, the
    /// message is recorded failed without the rest of its report
    /// (`_fail_bare`), so no input keeps a frame from settling.
    fn fail_frame<'a>(
        &'a self,
        frame: &'a Self::Frame,
        cause: Cause,
        exhausted: bool,
    ) -> BoxFuture<'a, bool>;

    /// The entry's message fails alone and the entry is consumed; whether
    /// it went (`_fail_entry`).
    fn fail_entry<'a>(&'a self, entry: &'a Self::Entry, failure: Failure) -> BoxFuture<'a, bool>;

    /// The last resort for an entry whose failure couldn't be recorded:
    /// its message, if it names one, is marked failed and the entry is
    /// consumed, with no report; a Welcome the core joined keeps its group
    /// visible, out of sync (`_fail_entry_bare`). Whether it went.
    fn fail_entry_bare<'a>(&'a self, entry: &'a Self::Entry) -> BoxFuture<'a, bool>;

    /// The frame is given up for now with `failure`: not caught up,
    /// `processing_failed` (its group and reason), and a reconnect asked
    /// for so the relay redelivers it, unless nothing on the node serves it
    /// ([`Kind::NotServed`]), which waits for a later connection.
    fn gave_up<'a>(&'a self, failure: &'a Failure) -> BoxFuture<'a, ()>;

    /// [`Frames::gave_up`] naming the `frame` that was given up.
    fn gave_up_frame<'a>(
        &'a self,
        _frame: &'a Self::Frame,
        failure: &'a Failure,
    ) -> BoxFuture<'a, ()> {
        self.gave_up(failure)
    }

    /// The frame waits for a database that can't work, or is
    /// [tried apart](Self::tried_apart), and is seen to for now: kept for a later try, or left for the relay to deliver again, so
    /// that the frames after it go on. `false`: it is tried again in place.
    fn set_aside(&self, frame: &Self::Frame, failure: &Failure) -> bool;

    /// Whether `frame` is set aside whatever it fails with: a step of the
    /// node's own, which holds up its group alone.
    fn tried_apart(&self, _frame: &Self::Frame) -> bool {
        false
    }

    /// When the next frame set aside is to be tried, if one is kept.
    fn next_try(&self) -> Option<SystemTime>;

    /// The frame set aside whose try is due now, if one is.
    fn due(&self) -> Option<Self::Frame>;

    /// Before each frame (`_housekeeping`); it fails no frame.
    fn housekeeping(&self) -> BoxFuture<'_, ()>;

    /// A frame the handling queued to follow (`_followups`), if any.
    fn followup(&self) -> Option<Self::Frame>;

    /// The frame and its followups are done (the seam above).
    fn processed(&self, frame: &Self::Frame);
}

/// Where handlings are counted.
pub trait Attempts {
    /// Count one more handling of `key`; the count.
    ///
    /// # Errors
    ///
    /// Any: the handling isn't counted, and is tried again.
    fn attempt(&self, key: &str, now: i64) -> Result<i64, String>;

    /// The handlings counted for `key`.
    ///
    /// # Errors
    ///
    /// As [`Attempts::attempt`].
    fn count(&self, key: &str) -> Result<i64, String>;

    /// `key` is handled or failed: its count goes.
    ///
    /// # Errors
    ///
    /// As [`Attempts::attempt`].
    fn clear(&self, key: &str) -> Result<(), String>;
}

impl<S: Storage> Attempts for Store<S> {
    fn attempt(&self, key: &str, now: i64) -> Result<i64, String> {
        self.transaction(|tx| attempts::attempt(tx, key, now))
            .map_err(|e| e.to_string())
    }

    fn count(&self, key: &str) -> Result<i64, String> {
        self.transaction(|tx| attempts::count(tx, key))
            .map_err(|e| e.to_string())
    }

    fn clear(&self, key: &str) -> Result<(), String> {
        self.transaction(|tx| attempts::clear(tx, key))
            .map_err(|e| e.to_string())
    }
}

/// The frame the inbound worker takes first after each start: finish what
/// the processing journal holds (`REPLAY_JOURNAL`).
pub const REPLAY_JOURNAL: &str = "_replay_journal";

/// A frame of the node's own: finish what the journal holds of one group, whose
/// entries were set aside for a database that failed.
pub(crate) const REPLAY_GROUP: &str = "_replay_group";

/// The same for the joins the core refused.
pub(crate) const REPLAY_REFUSED: &str = "_replay_refused";

/// What failing a frame's message alone needs from the runtime: the calls
/// `Engine._fail_frame` makes.
pub trait FrameFailing: Sync {
    /// A pending journal entry.
    type Entry: Send + Sync;

    /// The core's pending journal entry for the message `env` carries
    /// (`_journal_entry`).
    ///
    /// # Errors
    ///
    /// The core's failure.
    fn journal_entry(&self, env: &Value) -> Result<Option<Self::Entry>, Failure>;

    /// For a Welcome's entry (the core joined): the group and its invite
    /// (`_joined`).
    fn joined(&self, entry: &Self::Entry) -> Option<(String, Option<String>)>;

    /// The event the core recorded in the entry.
    fn event(&self, entry: &Self::Entry) -> Value;

    /// The message fails alone (`_fail_message`); the state recorded.
    /// `checked`: the core checked its sender (it journalled the message).
    fn fail_message<'a>(
        &'a self,
        env: &'a Value,
        failure: &'a Failure,
        event: Option<Value>,
        joined: Option<(String, Option<String>)>,
        checked: bool,
    ) -> BoxFuture<'a, Result<String, Failure>>;

    /// Finish what follows the recorded failure (`_settle_recorded`).
    fn settle_recorded<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, Result<(), Failure>>;

    /// Ack the message recorded in `state` (`_ack_recorded`).
    fn ack_recorded<'a>(
        &'a self,
        env: &'a Value,
        state: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// The last resort ([`crate::settle::fail_bare`], `_fail_bare`):
    /// whether it settled.
    fn fail_bare<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, bool>;
}

/// The frame types the engine handles. Anything else is logged as
/// [`UNKNOWN_FRAME`]: a frame's `t` is the peer's text, and a log line takes
/// only what the runtime itself names.
const KNOWN_FRAMES: [&str; 4] = [
    "deliver",
    "queue_overflow",
    crate::relay::CAUGHT_UP,
    REPLAY_JOURNAL,
];

/// What a frame of a type the engine doesn't handle is logged as.
const UNKNOWN_FRAME: &str = "unknown";

/// A frame's type as it may be logged.
fn logged_type(t: &str) -> &'static str {
    KNOWN_FRAMES
        .iter()
        .find(|known| **known == t)
        .copied()
        .unwrap_or(UNKNOWN_FRAME)
}

/// Log a frame that failed (`inbound_failed`): its type, if it is a known
/// one, and the failure's reason.
fn log_failed(t: &str, reason: &str) {
    tracing::error!(t = logged_type(t), error = %reason, "inbound_failed");
}

/// Fail a frame's message alone, as `Engine._fail_frame` does: a frame of
/// no message (not a delivery, or its sender or `msg_id` not text) has
/// nothing to record and counts as settled; otherwise the message fails
/// alone (with the core's event unless it is a joined Welcome's, and as
/// unchecked when the core never journalled it), what follows is settled
/// and the relay acked. If any of that fails the frame isn't settled,
/// unless the handlings are `exhausted`: then it is settled bare.
/// Whether it was settled.
pub async fn fail_frame<F: FrameFailing + ?Sized>(
    f: &F,
    frame: &Value,
    failure: &Failure,
    exhausted: bool,
) -> bool {
    let t = frame.get("t").and_then(Value::as_str).unwrap_or_default();
    let env = frame.get("env").filter(|e| t == "deliver" && e.is_object());
    let Some(env) = env.filter(|e| {
        e.get("sender").is_some_and(Value::is_string)
            && e.get("msg_id").is_some_and(Value::is_string)
    }) else {
        log_failed(t, &failure.reason);
        return true;
    };
    let failed = async {
        let entry = f.journal_entry(env)?;
        let joined = entry.as_ref().and_then(|e| f.joined(e));
        let event = entry
            .as_ref()
            .filter(|_| joined.is_none())
            .map(|e| f.event(e));
        let checked = entry.is_some();
        let state = f.fail_message(env, failure, event, joined, checked).await?;
        f.settle_recorded(env).await?;
        f.ack_recorded(env, &state).await
    };
    if let Err(e) = failed.await {
        log_failed(t, &e.reason);
        return exhausted && f.fail_bare(env).await;
    }
    true
}

/// Counts each message's handlings for the current frame: the first ask
/// during a frame counts it, in a write of its own, and later ones read the
/// count (`Engine._count`). Shared by the worker and the journal replay, so
/// an entry the replay counted isn't counted again when the worker asks.
pub struct Counter<'a, A, C> {
    attempts: &'a A,
    clock: &'a C,
    counted: Counted,
}

/// What a frame has counted so far ([`Counter`]), for counters that share
/// it: each message's stored count, 0 for one whose count couldn't be stored
/// or went since.
pub type Counted = Arc<Mutex<HashMap<String, i64>>>;

/// Whether delivering again what a frame counted in `counted` ends: one of
/// its counts is stored, this handling in it, and has not passed
/// [`MAX_ENTRY_ATTEMPTS`]. Each delivery raises such a count, so each message
/// has at most that many. With none, nothing would ever end them.
#[must_use]
pub fn attempts_left(counted: &Counted) -> bool {
    counted
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .values()
        .any(|n| (1..=MAX_ENTRY_ATTEMPTS).contains(n))
}

impl<A, C> std::fmt::Debug for Counter<'_, A, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Counter")
    }
}

impl<'a, A: Attempts, C: Clock> Counter<'a, A, C> {
    /// Counting in `attempts`, stamped by `clock`.
    pub fn new(attempts: &'a A, clock: &'a C) -> Self {
        Self::sharing(attempts, clock, Counted::default())
    }

    /// Counting in `attempts`, stamped by `clock`, with what the frame has
    /// counted in `counted`: a counter made apart from the worker's (the
    /// journal replay's, which the worker's frames reach only through the
    /// runtime) counts a handling once with it.
    pub fn sharing(attempts: &'a A, clock: &'a C, counted: Counted) -> Self {
        Self {
            attempts,
            clock,
            counted,
        }
    }

    /// A new frame: nothing is counted for it yet.
    pub fn begin(&self) {
        self.noted().clear();
    }

    fn noted(&self) -> MutexGuard<'_, HashMap<String, i64>> {
        self.counted.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The handlings of `key` so far, this one included. A count that
    /// can't be stored is 0: tried again.
    #[must_use]
    pub fn count(&self, key: Option<&str>) -> i64 {
        let Some(key) = key else {
            return 0;
        };
        // 0 until the count is stored, should storing it panic.
        let noted = self.noted().insert(key.to_owned(), 0);
        let counted = if noted.is_none() {
            let now = self.clock.unix_millis() / 1000;
            self.attempts
                .attempt(key, i64::try_from(now).unwrap_or(i64::MAX))
        } else {
            self.attempts.count(key)
        };
        let counted = counted.unwrap_or_else(|_| {
            // The type only: the error's text may quote what it handled.
            tracing::warn!(error = "StorageError", "attempt_not_counted");
            0
        });
        // One this handling couldn't store stays 0: a later ask reads what
        // earlier handlings left.
        if noted != Some(0) {
            self.noted().insert(key.to_owned(), counted);
        }
        counted
    }

    /// `key` is handled or failed alone: its count goes.
    pub fn uncount(&self, key: Option<&str>) {
        if let Some(key) = key {
            if let Some(counted) = self.noted().get_mut(key) {
                *counted = 0;
            }
            // One that can't be cleared is counted again, and still fails
            // alone only past the limit.
            if self.attempts.clear(key).is_err() {
                tracing::warn!(error = "StorageError", "attempt_not_cleared");
            }
        }
    }
}

/// The worker's state across frames.
pub struct Inbound<'a, F, A, C, T> {
    frames: &'a F,
    counter: &'a Counter<'a, A, C>,
    clock: &'a C,
    timer: &'a T,
    backoff: Backoff,
}

impl<F, A, C, T> std::fmt::Debug for Inbound<'_, F, A, C, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Inbound")
    }
}

impl<'a, F: Frames, A: Attempts, C: Clock, T: Timer> Inbound<'a, F, A, C, T> {
    /// A worker over `frames`, counting with `counter`, waiting on `timer`
    /// by `clock`, backing off by `backoff` (the Python's: 1 s up to 300 s).
    pub fn new(
        frames: &'a F,
        counter: &'a Counter<'a, A, C>,
        clock: &'a C,
        timer: &'a T,
        backoff: Backoff,
    ) -> Self {
        Self {
            frames,
            counter,
            clock,
            timer,
            backoff,
        }
    }

    /// One frame as `_inbound` takes it: housekeeping, the frame, its
    /// followups, then [`Frames::processed`].
    pub async fn take(&mut self, frame: F::Frame) {
        self.frames.housekeeping().await;
        self.process(&frame).await;
        while let Some(next) = self.frames.followup() {
            self.process(&next).await;
        }
        self.frames.processed(&frame);
    }

    /// One frame set aside is tried again, if one is due.
    pub async fn take_due(&mut self) {
        if let Some(frame) = self.frames.due() {
            self.take(frame).await;
        }
    }

    /// Until a frame set aside is due; for ever if none is kept.
    pub async fn until_due(&self) {
        match self.frames.next_try() {
            Some(at) => self.timer.sleep_until(at).await,
            None => std::future::pending().await,
        }
    }

    fn count(&self, key: Option<&str>) -> i64 {
        self.counter.count(key)
    }

    fn uncount(&self, key: Option<&str>) {
        self.counter.uncount(key);
    }

    /// The frame's message fails alone and its count goes; if that
    /// couldn't be recorded, the handling stays counted and the frame is
    /// given up for now (`_fail_alone`).
    async fn fail_alone(
        &mut self,
        frame: &F::Frame,
        cause: Cause,
        key: Option<&str>,
        exhausted: bool,
    ) {
        if self.frames.fail_frame(frame, cause, exhausted).await {
            self.uncount(key);
        } else {
            self.frames
                .gave_up_frame(
                    frame,
                    &Failure {
                        kind: Kind::Transient,
                        group_id: None,
                        reason: "failure_unrecorded".into(),
                    },
                )
                .await;
        }
    }

    /// Handle one frame (`_process_frame`).
    pub async fn process(&mut self, frame: &F::Frame) {
        self.counter.begin();
        let key = self.frames.key(frame);
        if key.is_some() && self.count(key.as_deref()) > MAX_ENTRY_ATTEMPTS {
            self.fail_alone(frame, Cause::Exhausted, key.as_deref(), true)
                .await;
            self.backoff.reset();
            return;
        }
        let mut attempt = 0;
        loop {
            attempt += 1;
            let failure = match self.frames.dispatch(frame).await {
                Ok(()) => {
                    self.uncount(key.as_deref());
                    break;
                }
                Err(failure) => failure,
            };
            if !failure.retried() {
                // It would fail the same way every time: it fails alone,
                // and the frames after it go on. If even that can't be
                // recorded, the handling stays counted, so the attempts run
                // out and a bare record settles it.
                self.fail_alone(frame, Cause::Failed(failure), key.as_deref(), false)
                    .await;
                break;
            }
            tracing::warn!(reason = %failure.reason, attempt, "inbound_transient");
            let stopped = self.frames.stopped_at();
            let failing = stopped
                .as_ref()
                .map(|e| self.frames.entry_key(e))
                .or_else(|| key.clone());
            let apart = self.frames.tried_apart(frame);
            if failure.not_served() && !apart {
                // Nothing on the node serves it now: tried once, never
                // counted, given up for a later connection, and the frames
                // after it go on.
                self.uncount(failing.as_deref());
                self.frames.gave_up_frame(frame, &failure).await;
                break;
            }
            let uncounted = failure.waits_unbounded() || failure.not_served();
            if uncounted {
                // Never counted: it says nothing about the message.
                self.uncount(failing.as_deref());
            }
            let spent = || !uncounted && self.count(failing.as_deref()) >= MAX_ENTRY_ATTEMPTS;
            if (failure.store_fails() || apart && !spent())
                && self.frames.set_aside(frame, &failure)
            {
                break;
            }
            if attempt < MAX_TRANSIENT_RETRIES && failure.transient() && !apart {
                let until = self.clock.now() + self.backoff.next_duration();
                self.timer.sleep_until(until).await;
                continue;
            }
            if spent() {
                // Tried on every reconnect and restart, and it never
                // passed: it fails alone now.
                match stopped {
                    None => {
                        self.fail_alone(frame, Cause::Failed(failure), key.as_deref(), true)
                            .await;
                        break;
                    }
                    Some(entry) => {
                        if self.frames.fail_entry(&entry, failure.clone()).await
                            || self.frames.fail_entry_bare(&entry).await
                        {
                            self.uncount(failing.as_deref());
                            attempt = 0;
                            continue; // the rest of the replay goes on
                        }
                    }
                }
            }
            // Not even its failure could be recorded.
            if apart && self.frames.set_aside(frame, &failure) {
                break;
            }
            // Given up for now: unacked, the relay redelivers it after the
            // reconnect this asks for.
            self.frames.gave_up_frame(frame, &failure).await;
            break;
        }
        self.backoff.reset();
    }
}

#[cfg(test)]
mod tests;
