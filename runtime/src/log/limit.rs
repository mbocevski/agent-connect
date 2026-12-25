//! How many lines of a kind are logged (`agentconnect.log_limit`).
//!
//! What a relay sends decides how often some lines are logged, so without a
//! limit a hostile one fills the log, and the disk behind it. Every line has
//! one, whatever logged it: a line added later has it too. A reconnect gives
//! nothing back, as the limit knows no connections.
//!
//! A line's kind is its event name, and for an `event` line its type too
//! ([`kind_of`]), so a flood of one type leaves the others theirs. Each kind
//! has a budget, and within it each group a smaller one: a flood about one
//! group is stopped by the group's, and leaves the kind's to the other groups.
//! A relay that makes up groups reaches the kind's budget, and no further. It
//! can't make up kinds: names and types are the runtime's own.

use std::borrow::Cow;
use std::collections::HashMap;

/// The lines of one kind that may come at once.
pub const KIND_BURST: f64 = 200.0;
/// The lines of one kind about one group that may come at once.
pub const GROUP_BURST: f64 = 40.0;
/// The seconds after which a spent line is given back.
pub const REFILL_SECS: f64 = 5.0;
/// The groups a kind has a budget for at a time. A group beyond them has
/// the kind's only.
pub const MAX_GROUPS: usize = 256;
/// The seconds between two reports of how many lines of a kind were left out.
pub const REPORT_SECS: f64 = 60.0;

/// The kinds without a limit: lines that nothing a relay or a peer sends can
/// bring about. The runtime's start and stop and what they set up, what the
/// human or the agent asked for, and the log's own reports. A line is added
/// here only if that holds at every place that logs it. A store that fails is
/// not here: many of its lines come once per frame. The same list as
/// `log_limit.UNLIMITED`.
pub const UNLIMITED: [&str; 19] = [
    "a2a_facade_started",
    "adapter_close_failed",
    "agent_dir_published",
    "api_listening",
    "api_tls_certificate",
    "api_tls_renewal_failed",
    "config_warning",
    "daemon_started",
    "daemon_stopped",
    "group_adapters_set",
    "group_created",
    "knock_queued",
    "log_lines_left_out",
    "mcp_session",
    "node_log_dropped",
    "restricted_dir_published",
    "stop_flush_store_failed",
    "stop_overdue",
    "stop_waiting",
];

/// The line a runtime's stop ends with: what was left out is reported
/// before it, due or not.
pub const LAST_LINE: &str = "daemon_stopped";

/// The kind of a line named `event` with the field `type`, if any
/// (`log_limit.kind_of`).
#[must_use]
pub fn kind_of<'a>(event: &'a str, type_: Option<&str>) -> Cow<'a, str> {
    match type_ {
        Some(type_) if event == "event" => format!("event/{type_}").into(),
        _ => event.into(),
    }
}

struct Bucket {
    left: f64,
    at: f64,
}

impl Bucket {
    fn full(burst: f64, now: f64) -> Self {
        Self {
            left: burst,
            at: now,
        }
    }

    /// The lines left at `now`, what was given back since included.
    fn left(&mut self, burst: f64, now: f64) -> f64 {
        let since = (now - self.at).max(0.0);
        self.left = burst.min(self.left + since / REFILL_SECS);
        self.at = now;
        self.left
    }
}

struct Kind {
    all: Bucket,
    groups: HashMap<String, Bucket>,
    left_out: u64,
    /// When the lines left out are reported, once there are any.
    report_at: f64,
}

impl Kind {
    fn new(now: f64) -> Self {
        Self {
            all: Bucket::full(KIND_BURST, now),
            groups: HashMap::new(),
            left_out: 0,
            report_at: 0.0,
        }
    }

    fn admits(&mut self, group: Option<&str>, now: f64) -> bool {
        if self.all.left(KIND_BURST, now) < 1.0 {
            return false;
        }
        if let Some(group) = group {
            if !self.groups.contains_key(group) && self.groups.len() >= MAX_GROUPS {
                // One whose budget is full again needs no entry.
                self.groups
                    .retain(|_, b| b.left(GROUP_BURST, now) < GROUP_BURST);
            }
            if self.groups.contains_key(group) || self.groups.len() < MAX_GROUPS {
                let own = self
                    .groups
                    .entry(group.to_owned())
                    .or_insert_with(|| Bucket::full(GROUP_BURST, now));
                if own.left(GROUP_BURST, now) < 1.0 {
                    return false;
                }
                own.left -= 1.0;
            }
        }
        self.all.left -= 1.0;
        true
    }
}

/// The budgets of every kind of line. `now` is in seconds, from any start.
#[derive(Default)]
pub struct Limit {
    kinds: HashMap<String, Kind>,
}

impl Limit {
    /// Whether a line of the kind `event`, about `group` if it has one, is
    /// logged. One that isn't is counted.
    pub fn admits(&mut self, event: &str, group: Option<&str>, now: f64) -> bool {
        if UNLIMITED.contains(&event) {
            return true;
        }
        if !self.kinds.contains_key(event) {
            self.kinds.insert(event.to_owned(), Kind::new(now));
        }
        let Some(kind) = self.kinds.get_mut(event) else {
            return true;
        };
        if kind.admits(group, now) {
            return true;
        }
        if kind.left_out == 0 {
            kind.report_at = now + REPORT_SECS;
        }
        kind.left_out += 1;
        false
    }

    /// The kinds whose lines left out are to be reported before a line named
    /// `before` at `now`, each with their count, by name. The counts start
    /// again.
    pub fn due(&mut self, before: &str, now: f64) -> Vec<(String, u64)> {
        let all = before == LAST_LINE;
        let mut due: Vec<(String, u64)> = self
            .kinds
            .iter_mut()
            .filter(|(_, k)| k.left_out > 0 && (all || now >= k.report_at))
            .map(|(name, k)| (name.clone(), std::mem::take(&mut k.left_out)))
            .collect();
        due.sort();
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passed(limit: &mut Limit, event: &str, group: Option<&str>, n: usize, now: f64) -> usize {
        (0..n).filter(|_| limit.admits(event, group, now)).count()
    }

    #[test]
    fn a_kind_is_logged_up_to_its_budget_and_then_as_it_comes_back() {
        let mut limit = Limit::default();
        assert!(limit.admits("relay_frame_ignored", None, 0.0));
        assert_eq!(
            passed(&mut limit, "relay_frame_ignored", None, 10_000, 0.0),
            199
        );
        // Another kind has its own.
        assert!(limit.admits("envelope_malformed", None, 0.0));
        assert_eq!(
            passed(&mut limit, "relay_frame_ignored", None, 10_000, 50.0),
            10
        );
        // Never more than a full budget, however long it was quiet.
        assert_eq!(
            passed(&mut limit, "relay_frame_ignored", None, 10_000, 1e9),
            200
        );
    }

    #[test]
    fn only_an_events_type_is_part_of_its_kind() {
        assert_eq!(
            kind_of("event", Some("member_removed")),
            "event/member_removed"
        );
        assert_eq!(kind_of("event", None), "event");
        assert_eq!(
            kind_of("relay_frame_ignored", Some("made-up")),
            "relay_frame_ignored"
        );
    }

    #[test]
    fn a_flood_about_one_group_leaves_the_others_theirs() {
        let mut limit = Limit::default();
        assert_eq!(passed(&mut limit, "event", Some("a"), 10_000, 0.0), 40);
        assert_eq!(passed(&mut limit, "event", Some("b"), 10, 0.0), 10);
        assert_eq!(passed(&mut limit, "event", None, 10, 0.0), 10);
    }

    #[test]
    fn made_up_groups_get_no_more_than_the_kinds_budget() {
        let mut limit = Limit::default();
        let n = (0..10_000)
            .filter(|i| limit.admits("event", Some(&format!("g{i}")), 0.0))
            .count();
        assert_eq!(n, 200);
        // Nor do they pile up: each second brings new ones, for hours.
        for i in 0..20_000u32 {
            limit.admits("event", Some(&format!("h{i}")), f64::from(i));
        }
        assert!(limit.kinds["event"].groups.len() <= MAX_GROUPS);
    }

    #[test]
    fn a_spent_group_isnt_forgotten_when_others_crowd_it_out() {
        let mut limit = Limit::default();
        assert_eq!(passed(&mut limit, "event", Some("a"), 100, 0.0), 40);
        for i in 0..3 * MAX_GROUPS {
            limit.kinds.get_mut("event").unwrap().all.left = KIND_BURST;
            assert!(limit.admits("event", Some(&format!("g{i}")), 0.0));
        }
        limit.kinds.get_mut("event").unwrap().all.left = KIND_BURST;
        assert!(!limit.admits("event", Some("a"), 0.0));
    }

    #[test]
    fn a_group_beyond_those_counted_has_the_kinds_budget() {
        let mut limit = Limit::default();
        let kind = limit
            .kinds
            .entry("event".into())
            .or_insert_with(|| Kind::new(0.0));
        for i in 0..MAX_GROUPS {
            let mut spent = Bucket::full(GROUP_BURST, 0.0);
            spent.left = 0.0;
            kind.groups.insert(format!("g{i}"), spent);
        }
        assert_eq!(passed(&mut limit, "event", Some("new"), 10_000, 0.0), 200);
        assert_eq!(limit.kinds["event"].groups.len(), MAX_GROUPS);
    }

    #[test]
    fn what_was_left_out_is_reported_once_a_minute() {
        let mut limit = Limit::default();
        assert_eq!(passed(&mut limit, "b", None, 205, 0.0), 200);
        assert_eq!(passed(&mut limit, "a", None, 201, 0.0), 200);
        assert_eq!(limit.due("x", 59.0), []);
        assert_eq!(limit.due("x", 60.0), [("a".into(), 1), ("b".into(), 5)]);
        assert_eq!(limit.due("x", 1000.0), []);
    }

    #[test]
    fn a_stop_reports_it_at_once() {
        let mut limit = Limit::default();
        assert_eq!(passed(&mut limit, "a", None, 201, 0.0), 200);
        assert_eq!(limit.due(LAST_LINE, 0.0), [("a".into(), 1)]);
    }

    #[test]
    fn a_line_no_peer_can_bring_about_has_no_limit() {
        let mut limit = Limit::default();
        for event in UNLIMITED {
            assert_eq!(passed(&mut limit, event, None, 1_000, 0.0), 1_000);
        }
        assert!(limit.kinds.is_empty());
    }

    #[test]
    fn a_clock_that_goes_back_gives_nothing() {
        let mut limit = Limit::default();
        assert_eq!(passed(&mut limit, "a", None, 300, 100.0), 200);
        assert!(!limit.admits("a", None, 0.0));
    }
}
