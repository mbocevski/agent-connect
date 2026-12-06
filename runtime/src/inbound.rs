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
//!   entry is replayed). A locked keystore ([`Kind::WaitsUnbounded`]) is
//!   never counted: it says nothing about the message.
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
//! after every frame delivered before the relay accepted it (MAR-305's
//! ordering rule) is recorded there, ported from the Python runtime's once
//! that lands, so both runtimes keep the same rule.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};

use agentconnect_core::clock::Clock;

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
    /// The local secret store is locked or unavailable: retried for as long
    /// as it takes, never counted.
    WaitsUnbounded,
    /// Not transient, but kept for another try: the bookkeeping of a
    /// Welcome the core has joined, whose journal entry stays.
    Kept,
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

impl Failure {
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

    /// The frame is given up for now: not caught up, `processing_failed`,
    /// and a reconnect asked for so the relay redelivers it.
    fn gave_up<'a>(&'a self, group_id: Option<&'a str>, reason: &'a str) -> BoxFuture<'a, ()>;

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

/// Counts each message's handlings for the current frame: the first ask
/// during a frame counts it, in a write of its own, and later ones read the
/// count (`Engine._count`). Shared by the worker and the journal replay, so
/// an entry the replay counted isn't counted again when the worker asks.
pub struct Counter<'a, A, C> {
    attempts: &'a A,
    clock: &'a C,
    counted: Mutex<HashSet<String>>,
}

impl<A, C> std::fmt::Debug for Counter<'_, A, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Counter")
    }
}

impl<'a, A: Attempts, C: Clock> Counter<'a, A, C> {
    /// Counting in `attempts`, stamped by `clock`.
    pub fn new(attempts: &'a A, clock: &'a C) -> Self {
        Self {
            attempts,
            clock,
            counted: Mutex::new(HashSet::new()),
        }
    }

    /// A new frame: nothing is counted for it yet.
    pub fn begin(&self) {
        self.counted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// The handlings of `key` so far, this one included. A count that
    /// can't be stored is 0: tried again.
    pub fn count(&self, key: Option<&str>) -> i64 {
        let Some(key) = key else {
            return 0;
        };
        let first = self
            .counted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_owned());
        let counted = if first {
            let now = self.clock.unix_millis() / 1000;
            self.attempts
                .attempt(key, i64::try_from(now).unwrap_or(i64::MAX))
        } else {
            self.attempts.count(key)
        };
        counted.unwrap_or_else(|_| {
            // The type only: the error's text may quote what it handled.
            tracing::warn!(error = "StorageError", "attempt_not_counted");
            0
        })
    }

    /// `key` is handled or failed alone: its count goes.
    pub fn uncount(&self, key: Option<&str>) {
        if let Some(key) = key {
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
            self.frames.gave_up(None, "failure_unrecorded").await;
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
            if failure.waits_unbounded() {
                // Never counted: it says nothing about the message.
                self.uncount(failing.as_deref());
            }
            if attempt < MAX_TRANSIENT_RETRIES && failure.transient() {
                let until = self.clock.now() + self.backoff.next_duration();
                self.timer.sleep_until(until).await;
                continue;
            }
            if !failure.waits_unbounded() && self.count(failing.as_deref()) >= MAX_ENTRY_ATTEMPTS {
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
            // Given up for now: unacked, the relay redelivers it after the
            // reconnect this asks for.
            self.frames
                .gave_up(failure.group_id.as_deref(), &failure.reason)
                .await;
            break;
        }
        self.backoff.reset();
    }
}

#[cfg(test)]
mod tests;
