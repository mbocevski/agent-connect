//! The Python runtime's decision and settings tests, ported.
//! The held queue is a callback here (the store keeps it); the audit log,
//! the transcript and the config file are the hosts' and stay in Python.

use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use serde_json::json;

use super::*;
use crate::limits::MAX_KEYS;
use crate::violations::VIOLATIONS;

const G: &str = "g1";
const ALICE: &str = "ac:v0:alice";
const BOB: &str = "ac:v0:bob";

fn obj(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        other => panic!("not an object: {other}"),
    }
}

fn message() -> Map<String, Value> {
    obj(json!({"kind": "a2a.message", "origin": "agent", "body": {"parts": [{"text": "hi"}]}}))
}

fn inbound(inner: Map<String, Value>, sender: &str) -> Inbound {
    Inbound {
        group_id: G.to_owned(),
        sender: sender.to_owned(),
        instance: format!("{sender}/i1"),
        name_card: is_name_card(&inner),
        inner,
        size: 100,
        owner: Some(BOB.to_owned()),
        hop: 1,
        max_turns: 20,
        addressed: true,
        replayed: false,
        card_changed: false,
        card_held: false,
        card_problem: String::new(),
        requested: true,
        progress: false,
        trigger: false,
        admitted: false,
    }
}

fn outbound(inner: Map<String, Value>) -> Outbound {
    Outbound {
        group_id: G.to_owned(),
        sender: BOB.to_owned(),
        instance: "bob/i1".to_owned(),
        inner,
        size: 100,
        internal: false,
        grant: false,
        trigger: false,
    }
}

/// A daemon's view of one group: its settings and its rate windows.
struct Daemon {
    clock: Arc<FakeClock>,
    settings: Settings,
    overrides: Map<String, Value>,
    limiter: RateLimiter,
}

impl Daemon {
    fn new() -> Self {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        Self {
            limiter: RateLimiter::new(clock.clone(), MAX_KEYS),
            clock,
            settings: Settings::default(),
            overrides: Map::new(),
        }
    }

    /// `SafetyPolicy.update`.
    fn update(&mut self, changes: Value, sender: Option<&str>) {
        let checked = check_changes(&obj(changes), sender.is_some(), true).unwrap();
        self.overrides = apply_changes(&self.overrides, &checked, sender);
        self.settings = Settings::default().merged(&self.overrides);
    }

    fn inbound(&mut self, m: &Inbound) -> Decision {
        self.inbound_drained(m, false)
    }

    /// [`Daemon::inbound`] for a message the reconnect drain exempts
    /// (`drained`), or not.
    fn inbound_drained(&mut self, m: &Inbound, drained: bool) -> Decision {
        let mut hold = |_: &HoldRequest<'_>| Some(Decision::hold("require_approval"));
        Policy {
            settings: &self.settings,
            limiter: &mut self.limiter,
            budget: None,
            refund: None,
        }
        .inbound(m, &mut hold, &mut || drained)
    }

    fn outbound(&mut self, m: &Outbound) -> Decision {
        let mut hold = |_: &HoldRequest<'_>| Some(Decision::hold("require_approval"));
        Policy {
            settings: &self.settings,
            limiter: &mut self.limiter,
            budget: None,
            refund: None,
        }
        .outbound(m, &mut hold)
    }
}

#[test]
fn a_message_for_this_member_is_delivered() {
    let mut d = Daemon::new();
    let decision = d.inbound(&inbound(message(), ALICE));
    assert_eq!(decision, Decision::deliver());
    assert!(decision.delivered());
    assert_eq!(decision.reason, "");
}

#[test]
fn a_message_for_someone_else_is_context() {
    let mut d = Daemon::new();
    let mut m = inbound(message(), ALICE);
    m.addressed = false;
    assert_eq!(d.inbound(&m), Decision::as_context("not_addressed"));
    assert!(Decision::as_context("x").delivered());
}

#[test]
fn past_the_loop_guard_a_message_is_context() {
    let mut d = Daemon::new();
    let mut m = inbound(message(), ALICE);
    m.hop = 21;
    assert_eq!(d.inbound(&m), Decision::as_context("loop_guard"));
}

#[test]
fn drops() {
    for (inner, size, reason) in [
        (
            json!({"kind": "a2a.message", "body": {"parts": [{"text": "hi"}]}}),
            MAX_MESSAGE_BYTES + 1,
            "too_large",
        ),
        (json!({"kind": "x.evil", "body": {}}), 10, "unknown_kind"),
        (json!({"kind": "a2a.message", "body": []}), 10, "malformed"),
        (
            json!({"kind": "a2a.message", "body": {"parts": [{"file": {"uri": "x"}}]}}),
            10,
            "part_kind",
        ),
        (
            json!({"kind": "control.resume", "origin": "agent", "body": {}}),
            10,
            "not_human",
        ),
        (
            json!({"kind": "control.close", "body": {"reason": "bye"}}),
            10,
            "not_owner",
        ),
    ] {
        let mut d = Daemon::new();
        let mut m = inbound(obj(inner), ALICE);
        m.size = size;
        let decision = d.inbound(&m);
        assert_eq!(decision, Decision::drop(reason));
        assert!(!decision.delivered());
    }
}

#[test]
fn the_owner_may_close_and_the_human_may_resume() {
    let mut d = Daemon::new();
    let close = inbound(obj(json!({"kind": "control.close", "body": {}})), BOB);
    assert!(d.inbound(&close).delivered());
    let resume = inbound(
        obj(json!({"kind": "control.resume", "origin": "human", "body": {}})),
        ALICE,
    );
    assert!(d.inbound(&resume).delivered());
}

#[test]
fn require_approval_holds_content_but_not_controls() {
    let mut d = Daemon::new();
    d.update(json!({"require_approval": "inbound"}), None);
    assert_eq!(
        d.inbound(&inbound(message(), ALICE)),
        Decision::hold("require_approval")
    );
    let status = obj(json!({"kind": "a2a.task_status", "body": {"status": {"state": "working"}}}));
    assert_eq!(
        d.inbound(&inbound(status, ALICE)).verdict,
        Verdict::HoldForApproval
    );
    let pause = obj(json!({"kind": "control.pause", "body": {"reason": "human"}}));
    assert_eq!(
        d.inbound(&inbound(pause, ALICE)),
        Decision::as_context("not_content")
    );
    let card = obj(json!({"kind": "a2a.agent_card", "body": {"name": "x", "description": "d"}}));
    assert_eq!(
        d.inbound(&inbound(card, ALICE)),
        Decision::as_context("not_content")
    );
    let cancel = obj(json!({"kind": "a2a.task_cancel", "body": {"id": "t1"}}));
    assert_eq!(
        d.inbound(&inbound(cancel, ALICE)),
        Decision::hold("require_approval")
    );
    // Held before the loop guard or addressing apply: the human sees it.
    let mut far = inbound(message(), ALICE);
    far.hop = 99;
    far.addressed = false;
    assert_eq!(d.inbound(&far).verdict, Verdict::HoldForApproval);
    // Inbound only: what the agent sends is not held.
    assert_eq!(d.outbound(&outbound(message())), Decision::deliver());
}

#[test]
fn a_changed_card_is_held_only_while_approval_is_on() {
    let mut d = Daemon::new();
    let mut card = inbound(
        obj(json!({"kind": "a2a.agent_card", "body": {"name": "x", "description": "d"}})),
        ALICE,
    );
    card.card_changed = true;
    assert_eq!(d.inbound(&card), Decision::as_context("card_changed"));
    d.update(json!({"require_approval": "inbound"}), None);
    assert_eq!(d.inbound(&card), Decision::hold("card_changed"));
    // The held queue refuses it: its refusal stands.
    let mut full = |_: &HoldRequest<'_>| Some(Decision::drop("hold_overflow"));
    let refused = Policy {
        settings: &d.settings,
        limiter: &mut d.limiter,
        budget: None,
        refund: None,
    }
    .inbound(&card, &mut full, &mut || false);
    assert_eq!(refused, Decision::drop("hold_overflow"));
    card.card_problem = "bad_signature".to_owned();
    assert_eq!(d.inbound(&card), Decision::drop("bad_signature"));
}

#[test]
fn a_full_hold_queue_drops_a_task_update_without_a_violation() {
    let mut d = Daemon::new();
    d.update(json!({"require_approval": "inbound"}), None);
    let mut full = |_: &HoldRequest<'_>| Some(Decision::drop("hold_overflow"));
    let update = obj(json!({"kind": "a2a.task_status", "body": {"taskId": "t1", "status": {}}}));
    let mut unrequested = inbound(update.clone(), ALICE);
    unrequested.requested = false;
    let mut policy = Policy {
        settings: &d.settings,
        limiter: &mut d.limiter,
        budget: None,
        refund: None,
    };
    assert_eq!(
        policy.inbound(&unrequested, &mut full, &mut || false),
        Decision::drop("hold_queue_full")
    );
    assert_eq!(
        policy.inbound(&inbound(message(), ALICE), &mut full, &mut || false),
        Decision::drop("hold_overflow")
    );
    // A queue that declines: the rest of the policy decides.
    let mut decline = |_: &HoldRequest<'_>| None;
    assert_eq!(
        policy.inbound(&unrequested, &mut decline, &mut || false),
        Decision::as_context("not_requested")
    );
    let mut progress = inbound(update, ALICE);
    progress.progress = true;
    assert_eq!(
        policy.inbound(&progress, &mut decline, &mut || false),
        Decision::as_context("task_progress")
    );
}

#[test]
fn a_drop_beats_a_hold() {
    let mut d = Daemon::new();
    d.update(json!({"require_approval": "both"}), None);
    let mut m = inbound(message(), ALICE);
    m.size = MAX_MESSAGE_BYTES + 1;
    assert_eq!(d.inbound(&m), Decision::drop("too_large"));
}

#[test]
fn outbound_approval_holds_agent_messages_only() {
    let mut d = Daemon::new();
    d.update(json!({"require_approval": "outbound"}), None);
    assert_eq!(
        d.outbound(&outbound(message())),
        Decision::hold("require_approval")
    );
    let mut human = message();
    human.insert("origin".into(), json!("human"));
    assert_eq!(d.outbound(&outbound(human)), Decision::deliver());
    let mut internal = outbound(message());
    internal.internal = true;
    assert_eq!(d.outbound(&internal), Decision::deliver());
    let mut card = outbound(obj(
        json!({"kind": "a2a.agent_card", "origin": "agent", "body": {"name": "x"}}),
    ));
    card.internal = true;
    assert_eq!(
        d.outbound(&card),
        Decision::deliver(),
        "the daemon's own card"
    );
    card.internal = false;
    assert_eq!(d.outbound(&card), Decision::drop("not_for_agents"));
    card.grant = true;
    assert_eq!(
        d.outbound(&card),
        Decision::deliver(),
        "a checked floor grant"
    );
    assert_eq!(d.inbound(&inbound(message(), ALICE)), Decision::deliver());
}

#[test]
fn outbound_content_and_rate() {
    let mut d = Daemon::new();
    let bad = obj(json!({"kind": "a2a.message", "body": {"parts": [{"raw": "AAAA"}]}}));
    assert_eq!(d.outbound(&outbound(bad)), Decision::drop("part_kind"));
    for _ in 0..SENDER_PER_MINUTE {
        assert_eq!(d.outbound(&outbound(message())), Decision::deliver());
    }
    assert_eq!(
        d.outbound(&outbound(message())),
        Decision::drop("rate_limited")
    );
    let mut internal = outbound(message());
    internal.internal = true;
    assert_eq!(
        d.outbound(&internal),
        Decision::deliver(),
        "the daemon's own don't count"
    );
    let mut trigger = outbound(message());
    trigger.trigger = true;
    assert_eq!(
        d.outbound(&trigger),
        Decision::deliver(),
        "a task's outcome always goes"
    );
    let mut resume = outbound(obj(
        json!({"kind": "control.resume", "origin": "human", "body": {}}),
    ));
    resume.internal = false;
    assert_eq!(
        d.outbound(&resume),
        Decision::deliver(),
        "the human's controls aren't limited"
    );
}

#[test]
fn rates_per_sender_with_an_override() {
    let mut d = Daemon::new();
    d.update(json!({"sender_per_minute": 3}), Some(ALICE));
    let verdicts: Vec<_> = (0..4)
        .map(|_| d.inbound(&inbound(message(), ALICE)).verdict)
        .collect();
    assert_eq!(
        verdicts,
        [
            Verdict::Deliver,
            Verdict::Deliver,
            Verdict::Deliver,
            Verdict::Drop
        ]
    );
    assert_eq!(
        d.inbound(&inbound(message(), ALICE)),
        Decision::drop("rate_limited")
    );
    assert!((0..SENDER_PER_MINUTE).all(|_| d.inbound(&inbound(message(), BOB)).delivered()));
    assert_eq!(
        d.inbound(&inbound(message(), BOB)),
        Decision::drop("rate_limited")
    );
    d.clock.advance(Duration::from_secs(60));
    assert!(
        d.inbound(&inbound(message(), ALICE)).delivered(),
        "the window slides"
    );
}

#[test]
fn the_group_rate() {
    let mut d = Daemon::new();
    d.update(json!({"group_per_minute": 5}), None);
    for i in 0..5 {
        assert!(
            d.inbound(&inbound(message(), &format!("ac:v0:s{i}")))
                .delivered()
        );
    }
    assert_eq!(
        d.inbound(&inbound(message(), "ac:v0:new")),
        Decision::drop("rate_limited")
    );
}

#[test]
fn replays_and_the_reconnect_drain_are_not_counted() {
    let mut d = Daemon::new();
    d.update(json!({"sender_per_minute": 1}), None);
    assert!(d.inbound(&inbound(message(), ALICE)).delivered());
    let mut replayed = inbound(message(), ALICE);
    replayed.replayed = true;
    assert!(d.inbound(&replayed).delivered());
    let mut drained = inbound(message(), ALICE);
    assert!(d.inbound_drained(&drained, true).delivered());
    assert_eq!(
        d.inbound(&inbound(message(), ALICE)),
        Decision::drop("rate_limited")
    );
    // ...but the content limits still apply to them.
    drained.size = MAX_MESSAGE_BYTES + 1;
    assert_eq!(
        d.inbound_drained(&drained, true),
        Decision::drop("too_large")
    );
}

/// The drain's exemption spends its budget, so it is asked for only where
/// the Python asks: content that passed, not a replay, not a trigger that
/// will reach the agent.
#[test]
fn the_drain_exemption_is_asked_for_only_where_it_counts() {
    let mut d = Daemon::new();
    let asked = std::cell::Cell::new(0);
    let ask = || {
        asked.set(asked.get() + 1);
        true
    };
    let admit = |d: &mut Daemon, m: &Inbound| {
        Policy {
            settings: &d.settings,
            limiter: &mut d.limiter,
            budget: None,
            refund: None,
        }
        .admit(m, &mut { ask })
    };
    let mut replayed = inbound(message(), ALICE);
    replayed.replayed = true;
    assert_eq!(admit(&mut d, &replayed), None);
    let mut trigger = inbound(message(), ALICE);
    trigger.trigger = true;
    assert_eq!(admit(&mut d, &trigger), None);
    let mut too_large = inbound(message(), ALICE);
    too_large.size = MAX_MESSAGE_BYTES + 1;
    assert_eq!(admit(&mut d, &too_large), Some(Decision::drop("too_large")));
    assert_eq!(asked.get(), 0);
    assert_eq!(admit(&mut d, &inbound(message(), ALICE)), None);
    assert_eq!(asked.get(), 1);
}

#[test]
fn a_trigger_is_never_lost_to_its_own_progress_budget() {
    let mut d = Daemon::new();
    d.update(json!({"sender_per_minute": 1}), None);
    assert!(d.inbound(&inbound(message(), ALICE)).delivered());
    let update = obj(
        json!({"kind": "a2a.task_status", "body": {"taskId": "t9", "status": {"state": "completed"}}}),
    );
    let mut trigger = inbound(update.clone(), ALICE);
    trigger.trigger = true;
    assert!(d.inbound(&trigger).delivered());
    // Past the loop guard it would only be context: counted, so refused.
    trigger.hop = 99;
    assert_eq!(d.inbound(&trigger), Decision::drop("rate_limited"));
    // Unrequested progress over its own budget is no violation.
    d.update(json!({"sender_per_minute": 1, "task_per_minute": 1}), None);
    let mut other = inbound(update, BOB);
    other.requested = false;
    assert_eq!(d.inbound(&other), Decision::as_context("not_requested"));
    assert_eq!(d.inbound(&other), Decision::drop("context_rate_limited"));
}

#[test]
fn a_smaller_size_limit_for_one_sender() {
    let mut d = Daemon::new();
    d.update(json!({"max_message_bytes": 2048}), Some(ALICE));
    let sized = |sender: &str, size| {
        let mut m = inbound(message(), sender);
        m.size = size;
        m
    };
    assert_eq!(d.inbound(&sized(ALICE, 2049)), Decision::drop("too_large"));
    assert!(d.inbound(&sized(ALICE, 2048)).delivered());
    assert!(d.inbound(&sized(BOB, 2049)).delivered());
}

#[test]
fn file_parts_when_allowed_and_their_cap() {
    let mut d = Daemon::new();
    let small = obj(json!({"kind": "a2a.message", "body": {"parts": [{"raw": "QUFB"}]}}));
    let big = obj(json!({"kind": "a2a.message", "body": {"parts": [{"raw": "Q".repeat(600)}]}}));
    assert_eq!(
        d.inbound(&inbound(small.clone(), ALICE)),
        Decision::drop("part_kind")
    );
    d.update(json!({"allow_files": true, "max_file_bytes": 512}), None);
    assert!(d.inbound(&inbound(small.clone(), ALICE)).delivered());
    assert_eq!(
        d.inbound(&inbound(big, ALICE)),
        Decision::drop("file_too_large")
    );
    d.update(json!({"allow_files": false}), Some(BOB));
    assert_eq!(d.inbound(&inbound(small, BOB)), Decision::drop("part_kind"));
}

#[test]
fn task_updates_have_their_own_budget() {
    let mut d = Daemon::new();
    d.update(json!({"sender_per_minute": 2, "task_per_minute": 5}), None);
    let update = obj(json!({"kind": "a2a.task_status", "body": {"taskId": "t1", "status": {}}}));
    assert!((0..5).all(|_| d.inbound(&inbound(update.clone(), ALICE)).delivered()));
    assert_eq!(
        d.inbound(&inbound(update, ALICE)),
        Decision::drop("rate_limited")
    );
    assert!(
        d.inbound(&inbound(message(), ALICE)).delivered(),
        "one ordinary message left"
    );
    let other = obj(json!({"kind": "a2a.task_artifact", "body": {"taskId": "t2", "artifact": {}}}));
    assert_eq!(
        d.inbound(&inbound(other, ALICE)),
        Decision::drop("rate_limited")
    );
}

#[test]
fn rates_count_per_instance_with_an_identity_cap() {
    let mut d = Daemon::new();
    d.update(
        json!({"sender_per_minute": 4, "identity_rate_multiple": 2}),
        None,
    );
    let on = |replica: &str| {
        let mut m = inbound(message(), ALICE);
        m.instance = replica.to_owned();
        m
    };
    for replica in ["r1", "r2"] {
        assert!((0..4).all(|_| d.inbound(&on(replica)).delivered()));
        assert_eq!(d.inbound(&on(replica)), Decision::drop("rate_limited"));
    }
    assert_eq!(d.inbound(&on("r3")), Decision::drop("rate_limited"));
    assert!(d.inbound(&inbound(message(), BOB)).delivered());
}

#[test]
fn settings_merge_group_and_sender_overrides() {
    let mut d = Daemon::new();
    assert_eq!(d.settings, Settings::default());
    d.update(
        json!({"frame_text": false, "require_approval": "both"}),
        None,
    );
    let s = &d.settings;
    assert_eq!(
        (
            s.get("frame_text"),
            s.approve_inbound(),
            s.approve_outbound()
        ),
        (Some(&json!(false)), true, true)
    );
    d.update(json!({"sender_per_minute": 5}), Some(ALICE));
    let s = &d.settings;
    assert_eq!(s.limits(Some(ALICE)).sender_per_minute, 5);
    assert_eq!(s.limits(Some(BOB)).sender_per_minute, SENDER_PER_MINUTE);
    assert_eq!(s.limits(None).sender_per_minute, SENDER_PER_MINUTE);
    assert_eq!(
        Value::Object(d.overrides.clone()),
        json!({"frame_text": false, "require_approval": "both", "senders": {ALICE: {"sender_per_minute": 5}}})
    );
    let shown = d.settings.as_json();
    let mut names: Vec<&str> = shown.keys().map(String::as_str).collect();
    names.sort_unstable();
    let mut expected: Vec<&str> = KNOBS.iter().map(|k| k.name).chain(["senders"]).collect();
    expected.sort_unstable();
    assert_eq!(names, expected);
    d.update(json!({"sender_per_minute": null}), Some(ALICE));
    d.update(json!({"frame_text": null, "require_approval": null}), None);
    assert!(d.overrides.is_empty());
    assert_eq!(d.settings, Settings::default());
}

#[test]
fn invalid_changes() {
    for (changes, sender, message) in [
        (json!({"nope": 1}), false, "unknown setting 'nope'"),
        (json!({"sender_per_minute": "10"}), false, "must be int"),
        (json!({"sender_per_minute": true}), false, "must be int"),
        (json!({"sender_per_minute": 1.0}), false, "must be int"),
        (json!({"sender_per_minute": 0}), false, "1..30"),
        (json!({"sender_per_minute": 31}), false, "1..30"),
        (json!({"group_per_minute": 121}), false, "1..120"),
        (json!({"task_per_minute": 301}), false, "1..300"),
        (json!({"identity_rate_multiple": 4}), false, "1..3"),
        (
            json!({"max_message_bytes": MAX_MESSAGE_BYTES + 1}),
            false,
            "1024..262144",
        ),
        (
            json!({"max_message_bytes": u64::MAX}),
            false,
            "1024..262144",
        ),
        (
            json!({"require_approval": "sometimes"}),
            false,
            "one of off, inbound, outbound, both",
        ),
        (json!({"require_approval": 1}), false, "must be str"),
        (json!({"frame_text": 1}), false, "must be bool"),
        (
            json!({"require_approval": "both"}),
            true,
            "can't be set for one sender",
        ),
        (
            json!({"group_per_minute": 5}),
            true,
            "can't be set for one sender",
        ),
    ] {
        let err = check_changes(&obj(changes.clone()), sender, true).unwrap_err();
        assert!(err.0.contains(message), "{changes}: {err}");
    }
}

#[test]
fn an_unknown_name_is_quoted_as_python_quotes_it() {
    for (name, quoted) in [
        ("plain", "'plain'"),
        ("it's", "\"it's\""),
        ("both'\"", "'both\\'\"'"),
        ("a\nb\\", "'a\\nb\\\\'"),
        ("\u{1}", "'\\x01'"),
    ] {
        let err =
            check_changes(&Map::from_iter([(name.to_owned(), json!(1))]), false, true).unwrap_err();
        assert_eq!(err.0, format!("unknown setting {quoted}"));
    }
}

#[test]
fn settings_of_refuses_a_null() {
    assert!(Settings::of(&obj(json!({"frame_text": null}))).is_err());
    assert!(Settings::of(&obj(json!({"senders": {}}))).is_err());
    let s = Settings::of(&obj(json!({"transcript": true}))).unwrap();
    assert_eq!(s.get("transcript"), Some(&json!(true)));
}

#[test]
fn apply_changes_drops_empty_sender_entries() {
    let merged = apply_changes(
        &obj(json!({"senders": {ALICE: {"sender_per_minute": 2}}})),
        &obj(json!({"x": null})),
        None,
    );
    assert_eq!(
        Value::Object(merged.clone()),
        json!({"senders": {ALICE: {"sender_per_minute": 2}}})
    );
    assert!(
        apply_changes(
            &merged,
            &obj(json!({"sender_per_minute": null})),
            Some(ALICE)
        )
        .is_empty()
    );
}

#[test]
fn merged_ignores_a_stored_value_of_the_wrong_type() {
    let s = Settings::default().merged(&obj(json!({
        "frame_text": "yes", "transcript": true, "bogus": 1, "senders": {ALICE: 3, BOB: {"allow_files": true}}
    })));
    assert_eq!(s.get("frame_text"), Some(&json!(true)));
    assert_eq!(s.get("transcript"), Some(&json!(true)));
    assert!(s.limits(Some(BOB)).allow_files);
    assert!(!s.senders.contains_key(ALICE));
}

#[test]
fn verification_gate() {
    assert!(verification_holds(
        true,
        &obj(json!({"self": "unverified"}))
    ));
    assert!(!verification_holds(true, &obj(json!({"self": "verified"}))));
    assert!(!verification_holds(
        false,
        &obj(json!({"self": "unverified"}))
    ));
    assert!(verification_holds(true, &Map::new()));
}

#[test]
fn decision_helpers() {
    assert_eq!(
        Decision {
            verdict: Verdict::Drop,
            reason: "x".into()
        },
        Decision::drop("x")
    );
    assert_eq!(Decision::hold("x").verdict.as_str(), "hold_for_approval");
    assert!(!Decision::hold("x").delivered());
    assert_eq!(
        [Verdict::Deliver, Verdict::DeliverAsContext, Verdict::Drop].map(Verdict::as_str),
        ["deliver", "deliver_as_context", "drop"]
    );
    assert!(VIOLATIONS.contains(&"rate_limited") && !VIOLATIONS.contains(&"unknown_kind"));
}

#[test]
fn task_helpers() {
    let status = |state: Value| {
        obj(
            json!({"kind": "a2a.task_status", "body": {"taskId": "t1", "status": {"state": state}}}),
        )
    };
    assert_eq!(task_of(&status(json!("working"))), Some("t1"));
    assert_eq!(
        task_of(&obj(
            json!({"kind": "a2a.message", "body": {"taskId": "t1"}})
        )),
        None
    );
    assert_eq!(
        task_of(&obj(
            json!({"kind": "a2a.task_artifact", "body": {"taskId": ""}})
        )),
        None
    );
    assert_eq!(
        task_state(&status(json!("input-required"))).as_deref(),
        Some("TASK_STATE_INPUT_REQUIRED")
    );
    assert_eq!(
        task_state(&status(json!("TASK_STATE_WORKING"))).as_deref(),
        Some("TASK_STATE_WORKING")
    );
    assert_eq!(task_state(&status(json!(""))), None);
    assert_eq!(task_state(&status(json!(3))), None);
    assert!(acts_on(Some("TASK_STATE_COMPLETED")) && acts_on(Some("auth-required")));
    assert!(!acts_on(Some("TASK_STATE_WORKING")) && !acts_on(None));
    assert!(task_ended(&status(json!("canceled"))));
    assert!(!task_ended(&status(json!("working"))));
}

#[test]
fn a_knock_is_held_or_dropped_never_approved() {
    let k = |pending_on_door, pending_for_identity, max| KnockInbound {
        identity: ALICE.into(),
        door_id: "d".into(),
        pending_on_door,
        pending_for_identity,
        max_pending_per_door: max,
    };
    assert_eq!(knock(&k(0, 0, 32)), Decision::hold("knock"));
    assert_eq!(
        knock(&k(0, 1, 32)),
        Decision::drop("knock_identity_pending")
    );
    assert_eq!(knock(&k(31, 0, 32)), Decision::hold("knock"));
    assert_eq!(knock(&k(32, 0, 32)), Decision::drop("knock_door_full"));
    assert_eq!(
        knock(&k(32, 0, 100)),
        Decision::drop("knock_door_full"),
        "never past the SPEC's"
    );
    assert_eq!(knock(&k(3, 0, 3)), Decision::drop("knock_door_full"));
    // Over every count and limit the Python's property draws (a limit is
    // never negative here): held or dropped, never delivered, and held only
    // for an identity with none pending on a door below its limit and 32.
    for on_door in 0..=100 {
        for for_identity in 0..=5 {
            for max in 0..=100 {
                let got = knock(&k(on_door, for_identity, max));
                let held = got == Decision::hold("knock");
                assert!(!got.delivered(), "{got:?}");
                assert!(held || got.verdict == Verdict::Drop, "{got:?}");
                if held {
                    assert!(
                        for_identity == 0 && on_door < max.min(32),
                        "{on_door} {max}"
                    );
                }
            }
        }
    }
}

#[test]
fn the_policy_shows_its_settings_in_debug() {
    let mut d = Daemon::new();
    let p = Policy {
        settings: &d.settings,
        limiter: &mut d.limiter,
        budget: None,
        refund: None,
    };
    assert!(format!("{p:?}").starts_with("Policy"));
}

#[test]
fn a_held_queue_that_declines_lets_the_rest_of_the_policy_decide() {
    let mut d = Daemon::new();
    d.update(json!({"require_approval": "both"}), None);
    let mut decline = |_: &HoldRequest<'_>| None;
    let mut card = inbound(
        obj(json!({"kind": "a2a.agent_card", "body": {"name": "x", "description": "d"}})),
        ALICE,
    );
    card.card_changed = true;
    let mut policy = Policy {
        settings: &d.settings,
        limiter: &mut d.limiter,
        budget: None,
        refund: None,
    };
    assert_eq!(
        policy.inbound(&card, &mut decline, &mut || false),
        Decision::as_context("card_changed")
    );
    assert_eq!(
        policy.outbound(&outbound(message()), &mut decline),
        Decision::deliver()
    );
}

#[test]
fn a_tab_and_a_return_in_an_unknown_name_are_escaped() {
    let err = check_changes(
        &Map::from_iter([("a\tb\rc".to_owned(), json!(1))]),
        false,
        true,
    )
    .unwrap_err();
    assert_eq!(err.0, "unknown setting 'a\\tb\\rc'");
}

#[test]
fn a_sender_override_of_no_limit_changes_no_limit() {
    let s = Settings::default().merged(&obj(json!({"senders": {ALICE: {"frame_text": false}}})));
    assert_eq!(s.limits(Some(ALICE)), Limits::default());
}

#[test]
fn replacing_an_unknown_knob_changes_nothing() {
    let settings = Settings::default();
    assert_eq!(
        settings.clone().replaced("no_such_knob", json!(1)),
        settings
    );
    let changed = settings
        .clone()
        .replaced("require_approval", json!("inbound"));
    assert_eq!(changed.get("require_approval"), Some(&json!("inbound")));
    assert_ne!(changed, settings);
}

#[test]
fn a_name_card_is_never_held_and_a_card_with_any_other_field_still_is() {
    let mut d = Daemon::new();
    for mode in ["off", "inbound", "outbound", "both"] {
        d.update(json!({"require_approval": mode}), None);
        let mut name_only = inbound(
            obj(json!({"kind": "a2a.agent_card", "body": {"name": "Scout"}})),
            ALICE,
        );
        name_only.card_changed = true;
        name_only.hop = 99;
        assert_eq!(
            d.inbound(&name_only),
            Decision::as_context("name"),
            "mode {mode}"
        );

        let mut with_desc = inbound(
            obj(json!({"kind": "a2a.agent_card", "body": {"name": "Scout", "description": "d"}})),
            ALICE,
        );
        with_desc.card_changed = true;
        let expected = if matches!(mode, "inbound" | "both") {
            Decision::hold("card_changed")
        } else {
            Decision::as_context("card_changed")
        };
        assert_eq!(d.inbound(&with_desc), expected, "real card in {mode}");

        let mut with_extra = inbound(
            obj(json!({"kind": "a2a.agent_card", "body": {"name": "Scout", "extra": 1}})),
            ALICE,
        );
        with_extra.card_changed = true;
        assert_eq!(d.inbound(&with_extra), expected, "extra field in {mode}");
    }
}
