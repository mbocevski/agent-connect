//! The safety policy's violation counters, as the Python runtime keeps
//! them (`SafetyPolicy.violation`, `.violations`, `.forget_group` and the
//! pruning in `.purge`; SPEC §10.2): what counts against a sender, when the
//! human is alerted, and when a sender's count is forgotten.
//!
//! - **Counted.** A drop for one of [`VIOLATIONS`] counts against its
//!   (group, sender), in a window of the group's `violation_window_secs`.
//! - **Alerted** (`repeated_violations`) when the count in the window
//!   reaches the group's `violation_threshold`, at most once per window and
//!   sender.
//! - **Bounded.** At most [`MAX_TRACKED`] (group, sender) counters are
//!   kept; the least recently counted go first.
//! - **Forgotten only when the window says so.** Pruning (at most every
//!   [`PURGE_EVERY_SECS`]) drops the times past each group's window, and a
//!   counter only once it has none left and its last alert is a window old.
//!   A counter forgotten early would let a sender start a fresh window: a
//!   bypass of the threshold, so this is the Python's rule exactly, checked
//!   by `testdata/runtime-violations.json`.
//!
//! [`purge`] is the policy's whole retention step (`SafetyPolicy.purge`):
//! the pruning, then decided tasks a week untouched, the audit log past
//! `audit_retention_days` (and beyond the newest [`MAX_AUDIT_ROWS`] of
//! each class but `security`), and each group's transcript past its own
//! `transcript_retention_days`.

use std::collections::{BTreeMap, HashMap, VecDeque};

use crate::inbound::Failure;
use crate::retention::DAY_SECS;

/// The drop reasons that count against a sender (`VIOLATIONS`). An unknown
/// kind doesn't: SPEC §7.2 makes ignoring it the forward-compatible
/// behaviour.
pub const VIOLATIONS: [&str; 10] = [
    "bad_signature",
    "file_too_large",
    "hold_overflow",
    "malformed",
    "not_human",
    "not_owner",
    "part_kind",
    "processing_failed",
    "rate_limited",
    "too_large",
];

/// (group, sender) counters kept at most (`MAX_TRACKED`).
pub const MAX_TRACKED: usize = 10_000;

/// How often the policy's retention runs, in seconds (`PURGE_EVERY_SECS`).
pub const PURGE_EVERY_SECS: i64 = 60;

/// Audit rows kept at most per class, the newest (`MAX_AUDIT_ROWS`).
pub const MAX_AUDIT_ROWS: i64 = 100_000;

/// Days a decided task is kept untouched (`TASK_DECISION_DAYS`).
pub const TASK_DECISION_DAYS: i64 = 7;

/// What the policy's retention step needs from the runtime.
pub trait Purging {
    /// The group's `violation_window_secs`.
    fn window(&self, group_id: &str) -> i64;

    /// The group's `transcript_retention_days`.
    fn transcript_retention_days(&self, group_id: &str) -> i64;

    /// Forget the decided tasks not touched since `before`
    /// ([`crate::store::policy::task_states_purge`]).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn task_states_purge(&self, before: i64) -> Result<(), Failure>;

    /// Purge the audit log ([`crate::store::policy::audit_purge`]).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn audit_purge(&self, before: i64, keep: i64) -> Result<(), Failure>;

    /// The groups with transcript entries.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn transcript_groups(&self) -> Result<Vec<String>, Failure>;

    /// Purge a group's transcript
    /// ([`crate::store::policy::transcript_purge`]).
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn transcript_purge(&self, group_id: &str, before: i64) -> Result<(), Failure>;
}

/// The policy's retention step (`SafetyPolicy.purge`), at most every
/// [`PURGE_EVERY_SECS`]: whether it ran. The time is marked first, so a
/// failing store is tried again only at the next interval.
///
/// # Errors
///
/// The store's failure; what came before it stays done.
pub fn purge(
    violations: &mut Violations,
    now: i64,
    audit_retention_days: i64,
    host: &dyn Purging,
) -> Result<bool, Failure> {
    if !violations.purge_due(now) {
        return Ok(false);
    }
    violations.prune(now, &|group| host.window(group));
    purge_stored(now, audit_retention_days, host)?;
    Ok(true)
}

/// The store's half of [`purge`], once [`Violations::purge_due`] said it
/// is due and the counters were pruned: a caller that holds the counters'
/// lock lets it go first, so the lock is never held across the store's
/// transactions.
///
/// # Errors
///
/// The store's failure; what came before it stays done.
pub fn purge_stored(
    now: i64,
    audit_retention_days: i64,
    host: &dyn Purging,
) -> Result<(), Failure> {
    host.task_states_purge(now - TASK_DECISION_DAYS * DAY_SECS)?;
    host.audit_purge(now - audit_retention_days * DAY_SECS, MAX_AUDIT_ROWS)?;
    for group in host.transcript_groups()? {
        let days = host.transcript_retention_days(&group);
        host.transcript_purge(&group, now - days * DAY_SECS)?;
    }
    Ok(())
}

/// What a `repeated_violations` event says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alert {
    /// The sender.
    pub sender: String,
    /// Its violations in the window.
    pub count: usize,
    /// The group's threshold.
    pub threshold: i64,
    /// The group's window, in seconds.
    pub window_secs: i64,
    /// The reason of the violation that reached the threshold.
    pub last_reason: String,
}

type Key = (String, String);

/// One violation [`Violations::counted`] counted, to give back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counted {
    key: Key,
    at: i64,
    /// The alert mark it set, and the one it replaced.
    alerted: Alerted,
}

/// What a count did to its (group, sender)'s alert mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alerted {
    /// It set none.
    Untouched,
    /// It set one where there was none.
    Set,
    /// It replaced this one.
    Replaced(i64),
}

/// One (group, sender)'s counter.
#[derive(Debug)]
struct Counter {
    times: VecDeque<i64>,
    /// Its place in the order counters were last counted in.
    stamp: u64,
}

/// The violation counters of one runtime.
#[derive(Debug)]
pub struct Violations {
    counters: HashMap<Key, Counter>,
    /// Counters by when they were last counted, oldest first
    /// (`_violations`' order).
    order: BTreeMap<u64, Key>,
    next_stamp: u64,
    /// When each (group, sender) was last alerted (`_alerted`).
    alerted: HashMap<Key, i64>,
    max_tracked: usize,
    /// When the policy's retention last ran (`_purged_at`).
    purged_at: Option<i64>,
}

impl Default for Violations {
    fn default() -> Self {
        Self::new(MAX_TRACKED)
    }
}

impl Violations {
    /// Counters for at most `max_tracked` (group, sender) pairs.
    #[must_use]
    pub fn new(max_tracked: usize) -> Self {
        Self {
            counters: HashMap::new(),
            order: BTreeMap::new(),
            next_stamp: 0,
            alerted: HashMap::new(),
            max_tracked,
            purged_at: None,
        }
    }

    fn stamp(&mut self) -> u64 {
        self.next_stamp += 1;
        self.next_stamp
    }

    /// Count a drop for `reason` against `sender` in `group_id`, whose
    /// threshold and window are given; the alert, when the count reaches the
    /// threshold and the sender wasn't alerted within the window
    /// (`violation`).
    pub fn violation(
        &mut self,
        group_id: &str,
        sender: &str,
        reason: &str,
        now: i64,
        threshold: i64,
        window: i64,
    ) -> Option<Alert> {
        self.counted(group_id, sender, reason, now, threshold, window)
            .0
    }

    /// [`Violations::violation`], and what it counted, to give back
    /// ([`Violations::give_back`]) if the transaction it was counted in
    /// rolls back; `None` when it counted nothing.
    pub fn counted(
        &mut self,
        group_id: &str,
        sender: &str,
        reason: &str,
        now: i64,
        threshold: i64,
        window: i64,
    ) -> (Option<Alert>, Option<Counted>) {
        if !VIOLATIONS.contains(&reason) {
            return (None, None);
        }
        let key = (group_id.to_owned(), sender.to_owned());
        // Counted now: last in the order (`setdefault`, `move_to_end`).
        let stamp = self.stamp();
        match self.counters.get_mut(&key) {
            Some(counter) => {
                self.order.remove(&counter.stamp);
                counter.stamp = stamp;
            }
            None => {
                self.counters.insert(
                    key.clone(),
                    Counter {
                        times: VecDeque::new(),
                        stamp,
                    },
                );
            }
        }
        self.order.insert(stamp, key.clone());
        while self.counters.len() > self.max_tracked
            && let Some((_, old)) = self.order.pop_first()
        {
            self.counters.remove(&old);
            self.alerted.remove(&old);
        }
        let Some(counter) = self.counters.get_mut(&key) else {
            return (None, None);
        };
        crate::limits::none_later(&mut counter.times, now);
        while counter.times.front().is_some_and(|&t| t <= now - window) {
            counter.times.pop_front();
        }
        counter.times.push_back(now);
        let count = counter.times.len();
        let mut taken = Counted {
            key: key.clone(),
            at: now,
            alerted: Alerted::Untouched,
        };
        if i64::try_from(count).unwrap_or(i64::MAX) < threshold {
            return (None, Some(taken));
        }
        if self.alerted.get_mut(&key).is_some_and(|at| {
            *at = now.min(*at);
            now - *at < window
        }) {
            return (None, Some(taken));
        }
        taken.alerted = match self.alerted.insert(key, now) {
            None => Alerted::Set,
            Some(before) => Alerted::Replaced(before),
        };
        let alert = Alert {
            sender: sender.to_owned(),
            count,
            threshold,
            window_secs: window,
            last_reason: reason.to_owned(),
        };
        (Some(alert), Some(taken))
    }

    /// Give back what [`Violations::counted`] counted: its time comes out
    /// of its counter, and an alert mark it set goes back to what it was,
    /// so the next crossing alerts as if it hadn't been counted. A counter
    /// evicted meanwhile, or a time already pruned, gives back nothing.
    pub fn give_back(&mut self, taken: &Counted) {
        if let Some(counter) = self.counters.get_mut(&taken.key)
            && let Some(i) = counter.times.iter().rposition(|&t| t == taken.at)
        {
            counter.times.remove(i);
        }
        match taken.alerted {
            Alerted::Untouched => {}
            Alerted::Replaced(before) => {
                self.alerted.insert(taken.key.clone(), before);
            }
            Alerted::Set => {
                self.alerted.remove(&taken.key);
            }
        }
    }

    /// `sender`'s violations in `group_id` within the window (`violations`).
    #[must_use]
    pub fn violations(&self, group_id: &str, sender: &str, now: i64, window: i64) -> usize {
        let key = (group_id.to_owned(), sender.to_owned());
        self.counters
            .get(&key)
            .map_or(0, |c| c.times.iter().filter(|&&t| t > now - window).count())
    }

    /// Forget a group's counters: it ended (`forget_group`).
    pub fn forget_group(&mut self, group_id: &str) {
        let (order, alerted) = (&mut self.order, &mut self.alerted);
        self.counters.retain(|key, counter| {
            if key.0 != group_id {
                return true;
            }
            order.remove(&counter.stamp);
            alerted.remove(key);
            false
        });
    }

    /// Whether the policy's retention is due, and if so, mark it run: at
    /// most every [`PURGE_EVERY_SECS`], the first time at once
    /// (`purge`'s gate).
    pub fn purge_due(&mut self, now: i64) -> bool {
        self.purged_at = self.purged_at.map(|at| at.min(now));
        if self.purged_at.is_some_and(|at| now - at < PURGE_EVERY_SECS) {
            return false;
        }
        self.purged_at = Some(now);
        true
    }

    /// The groups that have counters, to read their windows before
    /// [`Violations::prune`].
    #[must_use]
    pub fn groups(&self) -> std::collections::BTreeSet<String> {
        self.counters.keys().map(|key| key.0.clone()).collect()
    }

    /// Drop the times past each group's window (`window_of`), and a
    /// counter once it has none and its last alert is a window old
    /// (`_prune_violations`).
    pub fn prune(&mut self, now: i64, window_of: &dyn Fn(&str) -> i64) {
        let mut windows: HashMap<String, i64> = HashMap::new();
        let (order, alerted) = (&mut self.order, &mut self.alerted);
        self.counters.retain(|key, counter| {
            let window = *windows
                .entry(key.0.clone())
                .or_insert_with(|| window_of(&key.0));
            crate::limits::none_later(&mut counter.times, now);
            while counter.times.front().is_some_and(|&t| t <= now - window) {
                counter.times.pop_front();
            }
            let alerted_within = alerted.get_mut(key).is_some_and(|at| {
                *at = now.min(*at);
                now - *at < window
            });
            if !counter.times.is_empty() || alerted_within {
                return true;
            }
            order.remove(&counter.stamp);
            alerted.remove(key);
            false
        });
    }

    /// Every counter, oldest counted first: its (group, sender), times and
    /// last alert, as the Python's `_violations` and `_alerted` hold them.
    #[must_use]
    pub fn snapshot(&self) -> Vec<(String, String, Vec<i64>, Option<i64>)> {
        self.order
            .values()
            .map(|key| {
                let counter = &self.counters[key];
                (
                    key.0.clone(),
                    key.1.clone(),
                    counter.times.iter().copied().collect(),
                    self.alerted.get(key).copied(),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A runtime's counters keep the Python's `MAX_TRACKED`: the newest
    /// that many, the least recently counted evicted.
    #[test]
    fn the_default_keeps_max_tracked_counters() {
        let mut counters = Violations::default();
        for n in 0..=MAX_TRACKED {
            counters.violation("g", &format!("s{n}"), "malformed", 0, 100, 60);
        }
        let kept = counters.snapshot();
        assert_eq!(kept.len(), MAX_TRACKED);
        assert_eq!(kept[0].1, "s1", "s0, the least recently counted, went");
    }

    /// Counters for no pair at all count nothing: the counter made for a
    /// violation is evicted at once, so it never alerts.
    #[test]
    fn counters_for_no_pair_count_nothing() {
        let mut none = Violations::new(0);
        assert_eq!(none.counted("g", "s", "malformed", 10, 1, 60), (None, None));
        assert_eq!(none.violations("g", "s", 10, 60), 0);
        assert_eq!(none.snapshot(), Vec::new());
    }

    #[test]
    fn a_clock_put_back_keeps_no_purge_waiting() {
        let mut v = Violations::default();
        assert!(v.purge_due(3_700));
        assert!(!v.purge_due(100));
        assert!(!v.purge_due(99 + PURGE_EVERY_SECS));
        assert!(v.purge_due(100 + PURGE_EVERY_SECS));
    }

    /// Counted and alerted while the clock was an hour ahead: both last a
    /// window from when it was put right.
    #[test]
    fn a_clock_put_back_keeps_counts_and_alerts_for_a_window() {
        let mut v = Violations::default();
        let mut alert = |now| v.violation("g", "s", "malformed", now, 1, 60).is_some();
        assert!(alert(3_700));
        assert!(!alert(100));
        assert!(!alert(159));
        assert!(alert(160));
        v.prune(100, &|_| 60);
        assert_eq!(v.snapshot().len(), 1);
        v.prune(160, &|_| 60);
        assert_eq!(v.snapshot().len(), 0);
    }

    /// A count given back leaves its counter, and the alert mark it set or
    /// replaced goes back to what it was; a reason that isn't a violation
    /// counts nothing; a counter gone meanwhile gives back nothing.
    #[test]
    fn a_count_given_back_restores_the_counter_and_its_alert_mark() {
        let mut v = Violations::default();
        assert_eq!(
            v.counted("g", "s", "card_unchecked", 0, 1, 60),
            (None, None)
        );
        let (alert, first) = v.counted("g", "s", "malformed", 10, 1, 60);
        assert!(alert.is_some(), "the threshold is one");
        v.give_back(&first.unwrap());
        assert_eq!(v.violations("g", "s", 10, 60), 0);
        assert_eq!(v.snapshot()[0].3, None, "the mark it set is gone");
        // Alerted at 10, then a window later again at 80: giving that back
        // restores the mark of 10.
        let (_, kept) = v.counted("g", "s", "malformed", 10, 1, 60);
        assert!(kept.is_some());
        let (alert, again) = v.counted("g", "s", "malformed", 80, 1, 60);
        assert!(alert.is_some());
        v.give_back(&again.unwrap());
        assert_eq!(v.snapshot()[0].3, Some(10));
        let (alert, quiet) = v.counted("g", "s", "malformed", 20, 1, 60);
        assert!(alert.is_none(), "alerted within the window");
        v.forget_group("g");
        v.give_back(&quiet.unwrap());
        assert_eq!(v.snapshot(), Vec::new());
    }
}
