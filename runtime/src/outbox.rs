//! Which outbox row goes next, and when (`Engine._next_row` and the state
//! around it in `agentconnect.runtime.engine`).
//!
//! The outbox ([`crate::store::outbox`]) sends each group's rows, its lane,
//! in the order they were queued. [`Scheduler`] picks the next row that may
//! run now:
//!
//! - **Lanes.** A row that waits out its own backoff ([`Scheduler::postpone`])
//!   holds up the rest of its lane, and every other lane goes on. A lane's
//!   first row is the only one of it that is considered, so a lane's rows,
//!   its commits among them, never go out of order. A commit whose build
//!   waits on a locked keystore, for as long as that takes, moves to the
//!   end of the queue instead ([`Scheduler::requeued`]), so the rows
//!   queued behind it go on.
//! - **The relay's send budget.** While it is used up
//!   ([`Scheduler::pause`]), nothing runs; then the oldest row goes first.
//! - **Stale groups** (SPEC §9.5). A stale group's content waits, in order,
//!   and its beacons, commits and the human's controls go past it: a held
//!   row is skipped without closing its lane.
//! - **After a (re)connect.** Application messages wait until the inbound
//!   worker has handled the relay's drain, at most [`APP_HOLD_SECS`]: one
//!   sealed before that is sealed in an epoch the group may have left
//!   (SPEC §8.3). The application message closes its lane, so the rows
//!   behind it wait too; commits and everything else in other lanes go on.
//!
//! What the scheduler asks of the store and the safety rules goes through
//! [`Queue`]. Times are unix seconds as the Python runtime has them: the
//! clock's milliseconds over 1000.

use std::collections::{BTreeMap, BTreeSet};

use crate::platform::StorageError;
use crate::store::outbox::OutboxRow;

/// How long application messages wait for the reconnect drain at most.
pub const APP_HOLD_SECS: f64 = 60.0;
/// The relay's rate window: a pause is never shorter.
pub const RATE_WINDOW_SECS: f64 = 1.0;
/// How many "not now" answers a row's own sends get before it fails.
pub const MAX_COMMIT_ATTEMPTS: u32 = 8;
/// Relay answers that pause the whole outbox: the mailbox's send rate, or
/// the relay's storage.
pub const PAUSE_RELAY_ERRORS: [&str; 2] = ["rate_limited", "storage_full"];
/// Relay answers that hold up only the row's own lane, uncounted: the
/// sender's budget of undelivered messages (SPEC §8.3, "Limits").
pub const WAIT_RELAY_ERRORS: [&str; 1] = ["over_budget"];

/// Whether `code` says "not now" rather than "no" (SPEC §8.4,
/// `RETRYABLE_RELAY_ERRORS`).
#[must_use]
pub fn retryable(code: &str) -> bool {
    PAUSE_RELAY_ERRORS.contains(&code) || WAIT_RELAY_ERRORS.contains(&code) || code == "internal"
}

/// What [`Scheduler`] asks of the store and the safety rules.
pub trait Queue {
    /// The first queued row (`Store.next_outbox`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn next(&self) -> Result<Option<OutboxRow>, StorageError>;

    /// Every queued row's seq with its lane (`Store.outbox_lanes`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn lanes(&self) -> Result<Vec<(i64, Option<String>)>, StorageError>;

    /// The row `seq` (`Store.outbox_row`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn row(&self, seq: i64) -> Result<Option<OutboxRow>, StorageError>;

    /// The groups that are stale now (SPEC §9.5).
    ///
    /// # Errors
    ///
    /// The store's.
    fn stale(&self) -> Result<BTreeSet<String>, StorageError>;

    /// Whether the outbox holds `row` while its group `group_id` is stale
    /// (`Freshness.holds`). An implementation maps an `Err` from
    /// `freshness::holds` (a store failure, a corrupt policy) to `true`,
    /// never `false`: a row whose group's freshness can't be read is held.
    fn holds(&self, row: &OutboxRow, group_id: &str) -> bool;
}

/// Delays `1 s * 2^n` up to 60 s with equal jitter, as
/// `Backoff(base=1.0, cap=60.0)` gives them.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct Delays {
    attempts: u32,
}

impl Delays {
    fn next(&mut self, unit: f64) -> f64 {
        let d = 60f64.min(2f64.powf(f64::from(self.attempts.min(64))));
        self.attempts = self.attempts.saturating_add(1);
        d / 2.0 + unit * (d / 2.0)
    }
}

/// A row that runs again after its own backoff (`Postponed`).
#[derive(Debug, Clone, Copy, PartialEq)]
struct Postponed {
    at: f64,
    delays: Delays,
}

/// How [`Scheduler::refused`] takes a relay's "not now" answer to a row's
/// own send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The send budget is used up: pause the whole outbox, uncounted
    /// (`RateLimitedError`).
    Pause,
    /// Postpone the row (`TransientError`).
    Postpone,
    /// That answer used up the row's last try: the caller fails the row.
    Fail,
}

/// The outbox's scheduling state (`Engine._postponed`, `_refusals`,
/// `_throttled_until`, `_throttle`, `_app_gate` and `_app_gate_ends`).
/// Nothing of it is kept across a restart, as in the Python runtime.
pub struct Scheduler {
    postponed: BTreeMap<i64, Postponed>,
    refusals: BTreeMap<i64, u32>,
    throttled_until: f64,
    throttle: Delays,
    app_gate: (u64, f64),
    app_gate_ends: f64,
    /// Uniform draws in `[0, 1)` for the jitter, shared by every delay as
    /// the Python runtime shares its `backoff_rng`.
    unit: Box<dyn FnMut() -> f64 + Send>,
}

impl std::fmt::Debug for Scheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scheduler")
            .field("postponed", &self.postponed)
            .field("refusals", &self.refusals)
            .field("throttled_until", &self.throttled_until)
            .field("app_gate", &self.app_gate)
            .field("app_gate_ends", &self.app_gate_ends)
            .finish_non_exhaustive()
    }
}

/// What [`Scheduler`] holds, for checks against the Python runtime's.
#[derive(Debug, Clone, PartialEq)]
pub struct State {
    /// Each postponed row's seq and when it may run again.
    pub postponed: Vec<(i64, f64)>,
    /// Each row's "not now" answers so far.
    pub refusals: Vec<(i64, u32)>,
    /// Until when the whole outbox waits.
    pub throttled_until: f64,
    /// The connection whose drain application messages wait for, and since
    /// when.
    pub app_gate: (u64, f64),
    /// When the wait for the drain ends, while an application message waits.
    pub app_gate_ends: f64,
}

impl Scheduler {
    /// A scheduler drawing its jitter from `unit`, uniform in `[0, 1)`.
    #[must_use]
    pub fn new(unit: Box<dyn FnMut() -> f64 + Send>) -> Self {
        Self {
            postponed: BTreeMap::new(),
            refusals: BTreeMap::new(),
            throttled_until: 0.0,
            throttle: Delays::default(),
            app_gate: (0, 0.0),
            app_gate_ends: 0.0,
            unit,
        }
    }

    /// What it holds now.
    #[must_use]
    pub fn state(&self) -> State {
        State {
            postponed: self.postponed.iter().map(|(s, p)| (*s, p.at)).collect(),
            refusals: self.refusals.iter().map(|(s, n)| (*s, *n)).collect(),
            throttled_until: self.throttled_until,
            app_gate: self.app_gate,
            app_gate_ends: self.app_gate_ends,
        }
    }

    /// Whether queued application messages wait now: after a (re)connect,
    /// until the drain of `connections` is handled (`caught_up` is the
    /// connection whose drain was), at most [`APP_HOLD_SECS`]
    /// (`_app_messages_held`).
    pub fn app_messages_held(&mut self, now: f64, connections: u64, caught_up: u64) -> bool {
        if caught_up == connections {
            self.app_gate_ends = 0.0;
            return false;
        }
        if self.app_gate.0 != connections {
            self.app_gate = (connections, now);
        }
        now - self.app_gate.1 < APP_HOLD_SECS
    }

    /// The first queued row that may run now (`_next_row`), or `None`.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn next_row(
        &mut self,
        queue: &dyn Queue,
        now: f64,
        connections: u64,
        caught_up: u64,
    ) -> Result<Option<OutboxRow>, StorageError> {
        if now < self.throttled_until {
            return Ok(None);
        }
        let held = self.app_messages_held(now, connections, caught_up);
        let stale = queue.stale()?;
        if self.postponed.is_empty() && !held && stale.is_empty() {
            return queue.next();
        }
        let lanes = queue.lanes()?;
        let queued: BTreeSet<i64> = lanes.iter().map(|(seq, _)| *seq).collect();
        // Rows finished some other way.
        self.postponed.retain(|seq, _| queued.contains(seq));
        let mut seen: BTreeSet<Option<&str>> = BTreeSet::new();
        for (seq, lane) in &lanes {
            let lane = lane.as_deref();
            if seen.contains(&lane) {
                continue;
            }
            let mut row = None;
            if let Some(group_id) = lane.filter(|g| stale.contains(*g)) {
                // SPEC 9.5: a stale group's content waits, in order; its
                // beacons, commits and the human's controls go past it.
                row = queue.row(*seq)?;
                if row.as_ref().is_some_and(|r| queue.holds(r, group_id)) {
                    continue;
                }
            }
            seen.insert(lane);
            if self.postponed.get(seq).is_some_and(|w| w.at > now) {
                continue;
            }
            let row = match row {
                Some(row) => Some(row),
                None => queue.row(*seq)?,
            };
            if held && row.as_ref().is_some_and(|r| r.kind == "app") {
                // Its lane waits behind it until the drain is handled.
                self.app_gate_ends = self.app_gate.1 + APP_HOLD_SECS;
                continue;
            }
            return Ok(row);
        }
        Ok(None)
    }

    /// Row `from` was moved to the end of the queue as `to`
    /// ([`crate::store::outbox::requeue`]): `to` runs after the backoff
    /// `from` had, one step longer, so the move is no faster than a wait in
    /// place.
    pub fn requeued(&mut self, from: i64, to: i64, now: f64) {
        if let Some(wait) = self.postponed.remove(&from) {
            self.postponed.insert(to, wait);
        }
        self.postpone(to, now);
    }

    /// Run row `seq` again after its own backoff; it stays queued
    /// (`_postpone`).
    pub fn postpone(&mut self, seq: i64, now: f64) {
        let unit = (self.unit)();
        let wait = self.postponed.entry(seq).or_insert(Postponed {
            at: 0.0,
            delays: Delays::default(),
        });
        wait.at = now + wait.delays.next(unit);
    }

    /// The relay answered row `seq`'s own send with `code`, which says
    /// "not now" (`_refused_for_now`). A paused budget isn't counted; the
    /// sender's undelivered budget isn't either. Any other such answer
    /// counts toward the row's [`MAX_COMMIT_ATTEMPTS`] tries, and the one
    /// that uses up the last try fails the row. The counts start again with
    /// the runtime.
    pub fn refused(&mut self, seq: i64, code: &str) -> Refused {
        if PAUSE_RELAY_ERRORS.contains(&code) {
            return Refused::Pause;
        }
        if WAIT_RELAY_ERRORS.contains(&code) {
            return Refused::Postpone;
        }
        let tries = self.refusals.get(&seq).copied().unwrap_or(0) + 1;
        if tries >= MAX_COMMIT_ATTEMPTS {
            self.refusals.remove(&seq);
            return Refused::Fail;
        }
        self.refusals.insert(seq, tries);
        Refused::Postpone
    }

    /// Pause the whole outbox: the next try waits out the shared backoff,
    /// which a send that goes through resets, and never less than the
    /// relay's rate window, so the first try after a pause finds room
    /// (`_pause_outbox`).
    pub fn pause(&mut self, now: f64) {
        let unit = (self.unit)();
        let pause = RATE_WINDOW_SECS.max(self.throttle.next(unit));
        self.throttled_until = now + pause;
    }

    /// Forget row `seq`'s "not now" answers: the cadence Update's own row,
    /// once it ran (`_refusals.pop`).
    pub fn forget(&mut self, seq: i64) {
        self.refusals.remove(&seq);
    }

    /// Row `seq` ran to an end: `done` if it went through, which resets the
    /// shared backoff.
    pub fn finished(&mut self, seq: i64, done: bool) {
        self.postponed.remove(&seq);
        self.refusals.remove(&seq);
        if done {
            self.throttle = Delays::default();
        }
    }

    /// When the outbox looks again with nothing new queued: the end of a
    /// pause, else the first postponed row's time or the end of the wait
    /// for the drain; `None` waits for a new row (`_outbox_idle`).
    #[must_use]
    pub fn due(&self, now: f64) -> Option<f64> {
        if now < self.throttled_until {
            return Some(self.throttled_until);
        }
        if self.postponed.is_empty() && self.app_gate_ends == 0.0 {
            return None;
        }
        let gate = (self.app_gate_ends != 0.0).then_some(self.app_gate_ends);
        self.postponed
            .values()
            .map(|w| w.at)
            .chain(gate)
            .reduce(f64::min)
    }
}
