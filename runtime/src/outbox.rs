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
//! - **A leave waiting for its commit** (SPEC §9.2). MLS seals nothing in
//!   the group until a commit takes the leave in, so messages not sealed yet
//!   wait, in order ([`Scheduler::await_commit`]), and that commit, queued
//!   behind them, goes past.
//! - **A message behind the group** (SPEC §8.3). One the relay refused
//!   because its sender misses commits waits for the next of them
//!   ([`Scheduler::conflicted`]), and holds up its own lane only.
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

use crate::commit::REBUILD_WAIT_SECS;
use crate::platform::StorageError;
use crate::pyjson::Json;
use crate::store::outbox::OutboxRow;

/// How long application messages wait for the reconnect drain at most.
pub const APP_HOLD_SECS: f64 = 60.0;
/// The least of that wait, however many connections in a row ended before
/// their drain was handled: a drain that works is still read first.
pub const APP_HOLD_MIN_SECS: f64 = 1.0;
/// How often the outbox asks again whether a group still waits for the
/// commit that takes in a leave, should nothing have woken it.
pub const COMMIT_RECHECK_SECS: f64 = 60.0;
/// The relay's rate window: a pause is never shorter.
pub const RATE_WINDOW_SECS: f64 = 1.0;
/// How many "not now" answers a row's own sends get before it fails.
pub const MAX_COMMIT_ATTEMPTS: u32 = 8;
/// How long after a message's first epoch conflict a new epoch starts the count
/// of its [`MAX_COMMIT_ATTEMPTS`] tries again: commits that
/// never stop can't hold its lane for good.
pub const BEHIND_SECS: f64 = 600.0;
/// How long the relay answers a commit with `internal`, at least, before the
/// commit is given up on. More than the ten minutes after which the human
/// hears that a change waits.
pub const NEVER_ANSWERED_SECS: f64 = 900.0;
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

    /// Whether `group_id`'s application messages go out although the node isn't
    /// caught up: the drain was handled to its end, and what still waits is
    /// other groups'.
    fn goes_on(&self, _group_id: &str) -> bool {
        false
    }

    /// Each group with a queued commit that is built and not confirmed yet,
    /// and that row's seq: MLS seals and proposes nothing while it is pending.
    ///
    /// # Errors
    ///
    /// The store's.
    fn unconfirmed_commits(&self) -> Result<BTreeMap<String, i64>, StorageError>;

    /// Whether `group_id` still waits for the commit that takes in a leave.
    /// An implementation answers `false` when it can't tell, and for a group
    /// that is out of sync or gone: its rows then run, and each ends as such
    /// a row does.
    fn awaits_commit(&self, group_id: &str) -> bool;

    /// Whether a message sealed in `epoch` of `group_id`, which the relay
    /// refused as too old, still waits for the group's next epoch. An
    /// implementation answers `false` when it can't tell, for a group that is
    /// out of sync or gone, and while a leave waits for its commit: the row
    /// then runs, and ends or waits as such a row does.
    fn awaits_epoch(&self, group_id: &str, epoch: u64) -> bool;
}

/// Whether `row` can't go while a leave waits for its commit: an application
/// message not sealed yet. A ceremony message isn't held, it has its own rule
/// (SPEC §11.3).
fn unsealed(row: &OutboxRow) -> bool {
    let absent = |key| row.payload.get(key).is_none_or(|v| *v == Json::Null);
    row.kind == "app" && row.payload.get("env").is_none() && absent("sas")
}

/// Whether `row` needs the group's MLS state to be built: nothing of it was
/// sealed, proposed or committed yet.
fn unbuilt(row: &OutboxRow) -> bool {
    matches!(row.kind.as_str(), "app" | "proposal" | "commit")
        && matches!(row.payload.get("env"), None | Some(Json::Null))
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

/// How [`Scheduler::conflicted`] takes an epoch conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conflict {
    /// Seal the message again now.
    Again,
    /// The message waits for its group's next epoch.
    Wait,
    /// That answer used up the message's last try: the caller fails the row.
    Fail,
}

/// A message's epoch conflicts so far.
#[derive(Debug, Clone, PartialEq)]
struct Behind {
    /// When the first came.
    since: f64,
    /// How many counted.
    tries: u32,
    /// How many came since the last new epoch.
    without_epoch: u32,
    /// The group whose next epoch the message waits for, the epoch it was
    /// sealed in, and until when it waits.
    waits: Option<(String, u64, f64)>,
}

/// A group in which a message waited for a commit until its last try failed.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Spent {
    /// The epoch the message was sealed in.
    epoch: u64,
    /// The last row queued behind it, once [`Scheduler::next_row`] has looked.
    through: Option<i64>,
}

/// The outbox's scheduling state (`Engine._postponed`, `_refusals`,
/// `_throttled_until`, `_throttle`, `_app_gate` and `_app_gate_ends`).
/// Nothing of it is kept across a restart, as in the Python runtime.
pub struct Scheduler {
    postponed: BTreeMap<i64, Postponed>,
    refusals: BTreeMap<i64, u32>,
    /// A row's commit by its `msg_id`, when its first `internal` came, and
    /// how many did.
    unanswered: BTreeMap<i64, (String, f64, u32)>,
    behind: BTreeMap<i64, Behind>,
    spent: BTreeMap<String, Spent>,
    throttled_until: f64,
    throttle: Delays,
    app_gate: (u64, f64),
    app_gate_ends: f64,
    /// The last connection whose drain was handled.
    drained: u64,
    /// The groups whose messages wait for the commit that takes in a leave,
    /// and when each is asked about again.
    awaiting: BTreeMap<String, f64>,
    /// The latest time it was told, on its own count ([`Scheduler::own`]).
    last: f64,
    /// How far its count is ahead of the clock: what that was put back by.
    ahead: f64,
    /// Uniform draws in `[0, 1)` for the jitter, shared by every delay as
    /// the Python runtime shares its `backoff_rng`.
    unit: Box<dyn FnMut() -> f64 + Send>,
}

impl std::fmt::Debug for Scheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scheduler")
            .field("postponed", &self.postponed)
            .field("refusals", &self.refusals)
            .field("unanswered", &self.unanswered)
            .field("behind", &self.behind)
            .field("spent", &self.spent)
            .field("throttled_until", &self.throttled_until)
            .field("app_gate", &self.app_gate)
            .field("app_gate_ends", &self.app_gate_ends)
            .field("drained", &self.drained)
            .field("awaiting", &self.awaiting)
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
    /// Each group whose messages wait for the commit that takes in a leave,
    /// and when it is asked about again.
    pub awaiting: Vec<(String, f64)>,
}

impl Scheduler {
    /// A scheduler drawing its jitter from `unit`, uniform in `[0, 1)`.
    #[must_use]
    pub fn new(unit: Box<dyn FnMut() -> f64 + Send>) -> Self {
        Self {
            postponed: BTreeMap::new(),
            refusals: BTreeMap::new(),
            unanswered: BTreeMap::new(),
            behind: BTreeMap::new(),
            spent: BTreeMap::new(),
            throttled_until: 0.0,
            throttle: Delays::default(),
            app_gate: (0, 0.0),
            app_gate_ends: 0.0,
            drained: 0,
            awaiting: BTreeMap::new(),
            last: 0.0,
            ahead: 0.0,
            unit,
        }
    }

    /// `now` on its own count, which never runs back: after the clock was put
    /// back it goes on from the latest time, so a wait that began while the
    /// clock was ahead lasts no longer than its whole length from then on.
    fn own(&mut self, now: f64) -> f64 {
        self.ahead = self.ahead_at(now);
        self.last = now + self.ahead;
        self.last
    }

    fn ahead_at(&self, now: f64) -> f64 {
        self.ahead.max(self.last - now)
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
            awaiting: self.awaiting.iter().map(|(g, t)| (g.clone(), *t)).collect(),
        }
    }

    /// Whether queued application messages wait now: after a (re)connect,
    /// until the drain of `connections` is handled (`caught_up` is the
    /// connection whose drain was), at most [`APP_HOLD_SECS`]
    /// (`_app_messages_held`). Each further connection in a row without a
    /// handled drain gives half the wait of the one before, down to
    /// [`APP_HOLD_MIN_SECS`], so a line that keeps dropping doesn't hold them
    /// for ever. Only a handled drain gives the whole wait again.
    pub fn app_messages_held(&mut self, now: f64, connections: u64, caught_up: u64) -> bool {
        let now = self.own(now);
        self.held(now, connections, caught_up)
    }

    fn held(&mut self, now: f64, connections: u64, caught_up: u64) -> bool {
        self.drained = self.drained.max(caught_up);
        if caught_up == connections {
            self.app_gate_ends = 0.0;
            return false;
        }
        if self.app_gate.0 != connections {
            self.app_gate = (connections, now);
        }
        now < self.app_hold_ends()
    }

    /// When the wait for the drain of the gate's connection ends.
    fn app_hold_ends(&self) -> f64 {
        let undrained = self.app_gate.0.saturating_sub(self.drained);
        let halvings = i32::try_from(undrained.saturating_sub(1)).unwrap_or(i32::MAX);
        self.app_gate.1 + (APP_HOLD_SECS * 0.5f64.powi(halvings)).max(APP_HOLD_MIN_SECS)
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
        let now = self.own(now);
        if now < self.throttled_until {
            return Ok(None);
        }
        let held = self.held(now, connections, caught_up);
        self.awaiting
            .retain(|group_id, _| queue.awaits_commit(group_id));
        for again in self.awaiting.values_mut().filter(|t| **t <= now) {
            *again = now + COMMIT_RECHECK_SECS;
        }
        self.end_epoch_waits(queue, now);
        let waiting = self.behind.values().any(|b| b.waits.is_some());
        let stale = queue.stale()?;
        let unconfirmed = queue.unconfirmed_commits()?;
        if self.postponed.is_empty()
            && !waiting
            && self.spent.is_empty()
            && !held
            && stale.is_empty()
            && unconfirmed.is_empty()
            && self.awaiting.is_empty()
        {
            return queue.next();
        }
        let lanes = queue.lanes()?;
        let queued: BTreeSet<i64> = lanes.iter().map(|(seq, _)| *seq).collect();
        // Rows finished some other way.
        self.postponed.retain(|seq, _| queued.contains(seq));
        self.behind.retain(|seq, _| queued.contains(seq));
        self.spent.retain(|group_id, spent| {
            let mut rows = lanes
                .iter()
                .filter(|(_, lane)| lane.as_ref() == Some(group_id))
                .map(|(seq, _)| *seq);
            if spent.through.is_none() {
                spent.through = rows.clone().max();
            }
            queue.awaits_epoch(group_id, spent.epoch) && rows.any(|seq| Some(seq) <= spent.through)
        });
        let mut seen: BTreeSet<Option<&str>> = BTreeSet::new();
        for (seq, lane) in &lanes {
            let lane = lane.as_deref();
            if seen.contains(&lane) {
                continue;
            }
            let mut row = None;
            if let Some(group_id) = lane {
                let (stale, awaiting) = (
                    stale.contains(group_id),
                    self.awaiting.contains_key(group_id),
                );
                // A commit that went past other rows, while a leave waited
                // for its commit, is still pending: they can't be built
                // before it is confirmed, so it goes past them again.
                let pending = unconfirmed.get(group_id).is_some_and(|c| c > seq);
                if stale || awaiting || pending {
                    // SPEC 9.5: a stale group's content waits, in order; its
                    // beacons, commits and the human's controls go past it.
                    // While a leave waits for its commit, that commit goes
                    // past the messages not sealed yet.
                    row = queue.row(*seq)?;
                    if row.as_ref().is_some_and(|r| {
                        (pending && unbuilt(r))
                            || (awaiting && unsealed(r))
                            || (stale && queue.holds(r, group_id))
                    }) {
                        continue;
                    }
                }
            }
            seen.insert(lane);
            if self.postponed.get(seq).is_some_and(|w| w.at > now)
                || self.behind.get(seq).is_some_and(|b| b.waits.is_some())
            {
                continue;
            }
            let row = match row {
                Some(row) => Some(row),
                None => queue.row(*seq)?,
            };
            if held
                && row.as_ref().is_some_and(|r| r.kind == "app")
                && !lane.is_some_and(|group_id| queue.goes_on(group_id))
            {
                // Its lane waits behind it until the drain is handled.
                self.app_gate_ends = self.app_hold_ends();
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
        let now = self.own(now);
        let unit = (self.unit)();
        let wait = self.postponed.entry(seq).or_insert(Postponed {
            at: 0.0,
            delays: Delays::default(),
        });
        wait.at = now + wait.delays.next(unit);
    }

    /// A leave in `group_id` waits for its commit (`_await_commit`): its
    /// messages not sealed yet stay queued, in order and uncounted, until a
    /// commit, this instance's or another member's, takes the leave in.
    /// Everything else of the group goes past them.
    pub fn await_commit(&mut self, group_id: &str, now: f64) {
        let now = self.own(now);
        self.awaiting
            .insert(group_id.to_owned(), now + COMMIT_RECHECK_SECS);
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

    /// The relay answered `commit`, the `msg_id` of row `seq`'s commit, with
    /// `internal`. Whether that is the [`MAX_COMMIT_ATTEMPTS`]th time or
    /// later, and [`NEVER_ANSWERED_SECS`] after the first. The count starts
    /// again with another commit, and with the runtime.
    pub fn never_answered(&mut self, seq: i64, commit: &str, now: f64) -> bool {
        let now = self.own(now);
        let first = || (commit.to_owned(), now, 0);
        let counted = self.unanswered.entry(seq).or_insert_with(first);
        if counted.0 != commit {
            *counted = first();
        }
        let (_, since, tries) = counted;
        *tries += 1;
        *tries >= MAX_COMMIT_ATTEMPTS && now - *since >= NEVER_ANSWERED_SECS
    }

    /// The relay refused message `seq`, sealed in epoch `sealed` of
    /// `group_id`, as of an epoch it no longer takes. `at` is the group's
    /// epoch here now; `late`: commits the relay took haven't come yet, so
    /// the message waits for the next, at most [`REBUILD_WAIT_SECS`]. Each
    /// such answer counts toward the message's [`MAX_COMMIT_ATTEMPTS`]
    /// tries, but in the first [`BEHIND_SECS`] a new epoch starts the count
    /// again. The messages queued behind one that used up all its tries with
    /// no new epoch don't wait either, until one comes: the group has one
    /// limit, not one for each. The counts start again with the runtime.
    pub fn conflicted(
        &mut self,
        seq: i64,
        group_id: &str,
        sealed: u64,
        at: u64,
        late: bool,
        now: f64,
    ) -> Conflict {
        let now = self.own(now);
        let behind = self.behind.entry(seq).or_insert_with(|| Behind {
            since: now,
            tries: 0,
            without_epoch: 0,
            waits: None,
        });
        behind.without_epoch = if at > sealed {
            0
        } else {
            behind.without_epoch + 1
        };
        if at > sealed && now - behind.since < BEHIND_SECS {
            behind.tries = 0;
            return Conflict::Again;
        }
        behind.tries += 1;
        let waits = at <= sealed && late;
        let spent = waits
            && self
                .spent
                .get(group_id)
                .is_some_and(|s| at <= s.epoch && s.through.is_none_or(|last| seq <= last));
        if spent || behind.tries >= MAX_COMMIT_ATTEMPTS {
            if waits && !spent && behind.without_epoch >= MAX_COMMIT_ATTEMPTS {
                let new = Spent {
                    epoch: sealed,
                    through: None,
                };
                self.spent.insert(group_id.to_owned(), new);
            }
            self.behind.remove(&seq);
            return Conflict::Fail;
        }
        if !waits {
            return Conflict::Again;
        }
        behind.waits = Some((group_id.to_owned(), sealed, now + REBUILD_WAIT_SECS));
        Conflict::Wait
    }

    /// End the waits for an epoch that came, which starts the message's count
    /// again, or that lasted long enough.
    fn end_epoch_waits(&mut self, queue: &dyn Queue, now: f64) {
        for behind in self.behind.values_mut() {
            let Some((group_id, sealed, until)) = &behind.waits else {
                continue;
            };
            if !queue.awaits_epoch(group_id, *sealed) {
                if now - behind.since < BEHIND_SECS {
                    behind.tries = 0;
                }
                behind.without_epoch = 0;
                behind.waits = None;
            } else if *until <= now {
                behind.waits = None;
            }
        }
    }

    /// Pause the whole outbox: the next try waits out the shared backoff,
    /// which a send that goes through resets, and never less than the
    /// relay's rate window, so the first try after a pause finds room
    /// (`_pause_outbox`).
    pub fn pause(&mut self, now: f64) {
        let now = self.own(now);
        let unit = (self.unit)();
        let pause = RATE_WINDOW_SECS.max(self.throttle.next(unit));
        self.throttled_until = now + pause;
    }

    /// Forget row `seq`'s "not now" answers: the cadence Update's own row,
    /// once it ran (`_refusals.pop`).
    pub fn forget(&mut self, seq: i64) {
        self.refusals.remove(&seq);
        self.unanswered.remove(&seq);
    }

    /// Row `seq` ran to an end: `done` if it went through, which resets the
    /// shared backoff.
    pub fn finished(&mut self, seq: i64, done: bool) {
        self.postponed.remove(&seq);
        self.refusals.remove(&seq);
        self.unanswered.remove(&seq);
        self.behind.remove(&seq);
        if done {
            self.throttle = Delays::default();
        }
    }

    /// When the outbox looks again with nothing new queued: the end of a
    /// pause, else the first of a postponed row's time, the end of a wait for
    /// an epoch, the end of the wait for the drain and the next look at a group that waits for a commit;
    /// `None` waits for a new row (`_outbox_idle`).
    #[must_use]
    pub fn due(&self, now: f64) -> Option<f64> {
        let ahead = self.ahead_at(now);
        self.own_due(now + ahead).map(|at| at - ahead)
    }

    /// [`Scheduler::due`] on its own count.
    fn own_due(&self, now: f64) -> Option<f64> {
        if now < self.throttled_until {
            return Some(self.throttled_until);
        }
        let gate = (self.app_gate_ends != 0.0).then_some(self.app_gate_ends);
        self.postponed
            .values()
            .map(|w| w.at)
            .chain(
                self.behind
                    .values()
                    .filter_map(|b| Some(b.waits.as_ref()?.2)),
            )
            .chain(gate)
            .chain(self.awaiting.values().copied())
            .reduce(f64::min)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Message rows, each in its lane, and the epoch every group is in.
    struct Lanes {
        rows: Vec<(i64, &'static str)>,
        epoch: u64,
    }

    impl Queue for Lanes {
        fn next(&self) -> Result<Option<OutboxRow>, StorageError> {
            self.row(self.rows[0].0)
        }

        fn lanes(&self) -> Result<Vec<(i64, Option<String>)>, StorageError> {
            let lane = |(seq, group): &(i64, &str)| (*seq, Some((*group).to_owned()));
            Ok(self.rows.iter().map(lane).collect())
        }

        fn row(&self, seq: i64) -> Result<Option<OutboxRow>, StorageError> {
            let row = self.rows.iter().find(|r| r.0 == seq);
            Ok(row.map(|(seq, group)| OutboxRow {
                seq: *seq,
                kind: "app".into(),
                group_id: Some((*group).into()),
                payload: Json::Object(Vec::new()),
                state: "queued".into(),
            }))
        }

        fn stale(&self) -> Result<BTreeSet<String>, StorageError> {
            Ok(BTreeSet::new())
        }

        fn holds(&self, _: &OutboxRow, _: &str) -> bool {
            false
        }

        fn unconfirmed_commits(&self) -> Result<BTreeMap<String, i64>, StorageError> {
            Ok(BTreeMap::new())
        }

        fn awaits_commit(&self, _: &str) -> bool {
            false
        }

        fn awaits_epoch(&self, _: &str, epoch: u64) -> bool {
            self.epoch <= epoch
        }
    }

    fn scheduler() -> Scheduler {
        Scheduler::new(Box::new(|| 0.5))
    }

    fn next(sched: &mut Scheduler, queue: &Lanes, now: f64) -> Option<i64> {
        sched.next_row(queue, now, 1, 1).unwrap().map(|r| r.seq)
    }

    /// The clock was an hour ahead when a wait began and is put right: the
    /// wait lasts its length from then on, not an hour more.
    #[test]
    fn a_clock_put_back_makes_no_wait_longer() {
        type Begin = fn(&mut Scheduler, f64);
        const AHEAD: f64 = 3600.0;
        let queue = Lanes {
            rows: vec![(1, "g")],
            epoch: 1,
        };
        let waits: [(Begin, f64); 3] = [
            (|s, now| s.postpone(1, now), 0.75),
            (|s, now| s.pause(now), RATE_WINDOW_SECS),
            (
                |s, now| assert_eq!(s.conflicted(1, "g", 1, 1, true, now), Conflict::Wait),
                REBUILD_WAIT_SECS,
            ),
        ];
        for (begin, length) in waits {
            let mut sched = scheduler();
            begin(&mut sched, 10_000.0 + AHEAD);
            assert_eq!(sched.due(10_000.0), Some(10_000.0 + length));
            assert_eq!(next(&mut sched, &queue, 10_000.0), None);
            let ends = 10_000.0 + length;
            assert_eq!(sched.due(10_000.0), Some(ends));
            assert_eq!(next(&mut sched, &queue, ends - 0.25), None);
            assert_eq!(next(&mut sched, &queue, ends), Some(1));
        }
        // Another connection's drain, too.
        let mut sched = scheduler();
        assert!(sched.app_messages_held(10_000.0 + AHEAD, 1, 0));
        assert!(sched.app_messages_held(10_000.0, 1, 0));
        assert!(!sched.app_messages_held(10_000.0 + APP_HOLD_SECS, 1, 0));
    }

    /// Nor does the clock put back give up a commit without an answer any later
    /// or sooner than 15 minutes from then.
    #[test]
    fn a_clock_put_back_gives_a_commit_its_15_minutes() {
        let mut sched = scheduler();
        for _ in 0..MAX_COMMIT_ATTEMPTS {
            assert!(!sched.never_answered(1, "m", 13_600.0));
        }
        assert!(!sched.never_answered(1, "m", 10_000.0));
        assert!(!sched.never_answered(1, "m", 10_000.0 + NEVER_ANSWERED_SECS - 1.0));
        assert!(sched.never_answered(1, "m", 10_000.0 + NEVER_ANSWERED_SECS));
    }

    /// A message behind its group holds up the ones after it, in order, and
    /// no other group's; it goes again once the next epoch comes.
    #[test]
    fn a_message_behind_its_group_holds_up_its_own_lane_until_the_next_epoch() {
        let mut sched = scheduler();
        let mut queue = Lanes {
            rows: vec![(1, "g"), (2, "g"), (3, "other")],
            epoch: 5,
        };
        assert_eq!(next(&mut sched, &queue, 0.0), Some(1));
        assert_eq!(sched.conflicted(1, "g", 5, 5, true, 0.0), Conflict::Wait);
        assert_eq!(next(&mut sched, &queue, 0.0), Some(3));
        queue.rows.pop();
        assert_eq!(next(&mut sched, &queue, 0.0), None);
        assert_eq!(sched.due(0.0), Some(REBUILD_WAIT_SECS));
        queue.epoch = 6;
        assert_eq!(next(&mut sched, &queue, 1.0), Some(1));
        assert_eq!(sched.due(1.0), None);
        // In a later epoch already: nothing to wait for.
        assert_eq!(sched.conflicted(1, "g", 5, 6, true, 1.0), Conflict::Again);
    }

    /// Each connection in a row whose drain isn't handled gives half the wait
    /// of the one before, never less than [`APP_HOLD_MIN_SECS`]; only a
    /// handled drain gives the whole wait again, not a message that went.
    #[test]
    fn the_wait_for_the_drain_halves_until_one_is_handled() {
        let mut sched = scheduler();
        let mut now = 0.0;
        let mut waits = |sched: &mut Scheduler, connection: u64, caught_up: u64| {
            now += 1000.0;
            assert!(sched.app_messages_held(now, connection, caught_up));
            let wait = sched.app_hold_ends() - now;
            assert!(sched.app_messages_held(now + wait - 0.01, connection, caught_up));
            assert!(!sched.app_messages_held(now + wait, connection, caught_up));
            sched.finished(1, true);
            wait
        };
        let halved = [60.0, 30.0, 15.0, 7.5, 3.75, 1.875, 1.0, 1.0];
        for (connection, want) in (1..).zip(halved) {
            assert!((waits(&mut sched, connection, 0) - want).abs() < 1e-6);
        }
        // Connection 9's drain is handled, and 10 breaks before its own.
        assert!(!sched.app_messages_held(9000.0, 9, 9));
        for (connection, want) in (10..).zip([60.0, 30.0]) {
            assert!((waits(&mut sched, connection, 9) - want).abs() < 1e-6);
        }
        assert!((waits(&mut sched, u64::MAX, 9) - APP_HOLD_MIN_SECS).abs() < 1e-6);
    }

    /// No commit comes: each wait ends after a while and counts, and so does
    /// a conflict with none on its way. The last try fails the message.
    #[test]
    fn a_conflict_no_new_epoch_follows_counts_toward_the_tries() {
        let queue = Lanes {
            rows: vec![(1, "g")],
            epoch: 5,
        };
        let mut sched = scheduler();
        let mut now = 0.0;
        for _ in 1..MAX_COMMIT_ATTEMPTS {
            assert_eq!(sched.conflicted(1, "g", 5, 5, true, now), Conflict::Wait);
            now += REBUILD_WAIT_SECS;
            assert_eq!(next(&mut sched, &queue, now - 1.0), None);
            assert_eq!(next(&mut sched, &queue, now), Some(1));
        }
        assert_eq!(sched.conflicted(1, "g", 5, 5, true, now), Conflict::Fail);
        for _ in 1..MAX_COMMIT_ATTEMPTS {
            assert_eq!(sched.conflicted(1, "g", 5, 5, false, now), Conflict::Again);
        }
        assert_eq!(sched.conflicted(1, "g", 5, 5, false, now), Conflict::Fail);
    }

    /// Has `seq` use up its tries from `now` on, a minute's wait each, and gives
    /// the time after them.
    fn used_up(sched: &mut Scheduler, queue: &Lanes, seq: i64, mut now: f64) -> f64 {
        for _ in 1..MAX_COMMIT_ATTEMPTS {
            assert_eq!(next(sched, queue, now), Some(seq));
            let taken = sched.conflicted(seq, "g", queue.epoch, queue.epoch, true, now);
            assert_eq!(taken, Conflict::Wait);
            now += REBUILD_WAIT_SECS;
        }
        assert_eq!(next(sched, queue, now), Some(seq));
        let taken = sched.conflicted(seq, "g", queue.epoch, queue.epoch, true, now);
        assert_eq!(taken, Conflict::Fail);
        now
    }

    /// The messages queued behind one that used up its tries have used them up
    /// too: each is tried once more and doesn't wait. One queued later has
    /// tries of its own, and so have the messages of other groups.
    #[test]
    fn the_messages_queued_behind_one_that_failed_dont_wait_again() {
        let mut sched = scheduler();
        let mut queue = Lanes {
            rows: vec![(1, "g"), (2, "g"), (3, "g")],
            epoch: 5,
        };
        let now = used_up(&mut sched, &queue, 1, 0.0);
        assert!((now - 420.0).abs() < 1e-6, "{now}");
        for seq in [2, 3] {
            sched.finished(seq - 1, false);
            queue.rows.remove(0);
            assert_eq!(next(&mut sched, &queue, now), Some(seq));
            queue.rows.push((seq + 2, "g"));
            queue.rows.push((seq + 4, "other"));
            let taken = sched.conflicted(seq, "g", 5, 5, true, now);
            assert_eq!(taken, Conflict::Fail, "{seq}");
        }
        sched.finished(3, false);
        queue.rows = vec![(4, "g"), (6, "other")];
        assert_eq!(next(&mut sched, &queue, now), Some(4));
        assert_eq!(sched.conflicted(4, "g", 5, 5, true, now), Conflict::Wait);
        assert_eq!(next(&mut sched, &queue, now), Some(6));
        let taken = sched.conflicted(6, "other", 5, 5, true, now);
        assert_eq!(taken, Conflict::Wait);
    }

    /// Once a commit comes, the messages behind one that failed have all
    /// their tries again.
    #[test]
    fn a_commit_gives_the_messages_behind_a_failed_one_their_tries_again() {
        let mut sched = scheduler();
        let mut queue = Lanes {
            rows: vec![(1, "g"), (2, "g")],
            epoch: 5,
        };
        let now = used_up(&mut sched, &queue, 1, 0.0);
        sched.finished(1, false);
        queue.rows.remove(0);
        assert_eq!(next(&mut sched, &queue, now), Some(2));
        queue.epoch = 6;
        used_up(&mut sched, &queue, 2, now);
    }

    /// Nor does one that failed although commits kept coming: the next may let
    /// the others go.
    #[test]
    fn a_failure_while_commits_come_takes_no_tries_from_the_others() {
        let mut sched = scheduler();
        let mut queue = Lanes {
            rows: vec![(1, "g"), (2, "g")],
            epoch: 5,
        };
        let mut now = 0.0;
        while sched.conflicted(1, "g", queue.epoch, queue.epoch, true, now) == Conflict::Wait {
            queue.epoch += 1;
            now += 5.0;
            assert_eq!(next(&mut sched, &queue, now), Some(1));
        }
        assert!(now > BEHIND_SECS, "{now}");
        sched.finished(1, false);
        queue.rows.remove(0);
        used_up(&mut sched, &queue, 2, now);
    }

    /// A message that failed without a commit on its way to wait for, as a
    /// short code's does, leaves the others all their tries.
    #[test]
    fn a_failure_without_a_wait_takes_no_tries_from_the_others() {
        let mut sched = scheduler();
        let mut queue = Lanes {
            rows: vec![(1, "g"), (2, "g")],
            epoch: 5,
        };
        for _ in 1..MAX_COMMIT_ATTEMPTS {
            assert_eq!(sched.conflicted(1, "g", 5, 5, false, 0.0), Conflict::Again);
        }
        assert_eq!(sched.conflicted(1, "g", 5, 5, false, 0.0), Conflict::Fail);
        sched.finished(1, false);
        queue.rows.remove(0);
        used_up(&mut sched, &queue, 2, 0.0);
    }

    /// A commit that comes gives a message all its tries again, whether it
    /// came after the relay's answer or before it.
    #[test]
    fn a_commit_starts_a_messages_tries_again() {
        for waits in [true, false] {
            let mut sched = scheduler();
            let mut queue = Lanes {
                rows: vec![(1, "g")],
                epoch: 5,
            };
            for minute in 1..MAX_COMMIT_ATTEMPTS {
                let now = f64::from(minute - 1) * REBUILD_WAIT_SECS;
                assert_eq!(sched.conflicted(1, "g", 5, 5, true, now), Conflict::Wait);
                if waits && minute == MAX_COMMIT_ATTEMPTS - 1 {
                    queue.epoch = 6;
                }
                let now = now + REBUILD_WAIT_SECS;
                assert_eq!(next(&mut sched, &queue, now), Some(1));
            }
            if !waits {
                queue.epoch = 6;
                assert_eq!(sched.conflicted(1, "g", 5, 6, true, 420.0), Conflict::Again);
            }
            used_up(&mut sched, &queue, 1, 420.0);
        }
    }

    /// Conflicts that a new epoch follows don't count, however many, until
    /// [`BEHIND_SECS`] after the first: from then on every one does. The
    /// epoch comes after the relay's answer (`waits`) or before it.
    #[test]
    fn commits_that_never_stop_dont_hold_a_message_for_good() {
        for waits in [true, false] {
            let mut sched = scheduler();
            let mut queue = Lanes {
                rows: vec![(1, "g")],
                epoch: 5,
            };
            let mut conflict = |now: f64| {
                let sealed = queue.epoch;
                let at = if waits { sealed } else { sealed + 1 };
                let taken = sched.conflicted(1, "g", sealed, at, true, now);
                queue.epoch += 1;
                assert_eq!(next(&mut sched, &queue, now), Some(1));
                taken
            };
            let want = if waits {
                Conflict::Wait
            } else {
                Conflict::Again
            };
            for second in 0..100 {
                assert_eq!(conflict(f64::from(second)), want);
            }
            for _ in 1..MAX_COMMIT_ATTEMPTS {
                assert_eq!(conflict(BEHIND_SECS), want);
            }
            assert_eq!(conflict(BEHIND_SECS), Conflict::Fail);
        }
    }
}
