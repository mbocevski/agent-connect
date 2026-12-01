//! Contract vector `testdata/runtime-policy.json`: the Rust safety policy
//! answers what the Python one does (`agentconnect.policy`, ADR-011; the
//! Python side is `daemon/tests/test_runtime_vectors.py`). The held queue is
//! left out: the cases run with approval off.

use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_runtime::limits::{MAX_KEYS, RateLimiter};
use agentconnect_runtime::policy::{
    Decision, HoldRequest, Inbound, KnockInbound, Outbound, Policy, Settings, acts_on,
    apply_changes, check_changes, knock, task_ended, task_of, task_state,
};
use serde_json::{Map, Value, json};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-policy.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn obj(v: &Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap_or_default()
}

fn flag(v: &Value, key: &str) -> bool {
    v[key].as_bool().unwrap()
}

fn num(v: &Value, key: &str) -> u64 {
    v[key].as_u64().unwrap()
}

#[test]
fn check_changes_answers_as_the_python() {
    for case in vectors()["check_changes"].as_array().unwrap() {
        let got = check_changes(
            &obj(&case["changes"]),
            flag(case, "sender"),
            flag(case, "clear"),
        );
        match (got, case.get("ok"), case.get("error")) {
            (Ok(out), Some(ok), None) => assert_eq!(Value::Object(out), *ok, "{case}"),
            (Err(e), None, Some(error)) => assert_eq!(e.0, error.as_str().unwrap(), "{case}"),
            (got, ..) => panic!("{case}: {got:?}"),
        }
    }
}

fn limits_json(settings: &Settings, sender: Option<&str>) -> Value {
    let l = settings.limits(sender);
    json!({
        "max_message_bytes": l.max_message_bytes,
        "sender_per_minute": l.sender_per_minute,
        "group_per_minute": l.group_per_minute,
        "identity_rate_multiple": l.identity_rate_multiple,
        "task_per_minute": l.task_per_minute,
        "group_task_per_minute": l.group_task_per_minute,
        "allow_files": l.allow_files,
        "max_file_bytes": l.max_file_bytes,
    })
}

#[test]
fn settings_and_overrides_answer_as_the_python() {
    for sequence in vectors()["settings"].as_array().unwrap() {
        let mut overrides = Map::new();
        for step in sequence["steps"].as_array().unwrap() {
            let sender = step["sender"].as_str();
            let checked = check_changes(&obj(&step["change"]), sender.is_some(), true).unwrap();
            overrides = apply_changes(&overrides, &checked, sender);
            assert_eq!(
                Value::Object(overrides.clone()),
                step["overrides"],
                "{step}"
            );
            let settings = Settings::default().merged(&overrides);
            assert_eq!(
                Value::Object(settings.as_json()),
                step["settings"],
                "{step}"
            );
            for (who, limits) in step["limits"].as_object().unwrap() {
                let who = (!who.is_empty()).then_some(who.as_str());
                assert_eq!(limits_json(&settings, who), *limits, "{step} {who:?}");
            }
            assert_eq!(settings.approve_inbound(), flag(step, "approve_inbound"));
            assert_eq!(settings.approve_outbound(), flag(step, "approve_outbound"));
        }
    }
}

#[test]
fn task_helpers_and_knocks_answer_as_the_python() {
    let v = vectors();
    for case in v["tasks"].as_array().unwrap() {
        let inner = obj(&case["inner"]);
        assert_eq!(task_of(&inner), case["task_of"].as_str(), "{case}");
        let state = task_state(&inner);
        assert_eq!(state.as_deref(), case["task_state"].as_str(), "{case}");
        assert_eq!(acts_on(state.as_deref()), flag(case, "acts_on"), "{case}");
        assert_eq!(task_ended(&inner), flag(case, "task_ended"), "{case}");
    }
    for case in v["knock"].as_array().unwrap() {
        let d = knock(&KnockInbound {
            identity: "ac:v0:k".into(),
            door_id: "d".into(),
            pending_on_door: num(case, "pending_on_door"),
            pending_for_identity: num(case, "pending_for_identity"),
            max_pending_per_door: num(case, "max_pending_per_door"),
        });
        assert_eq!(
            (d.verdict.as_str(), d.reason.as_str()),
            (
                case["verdict"].as_str().unwrap(),
                case["reason"].as_str().unwrap()
            ),
            "{case}"
        );
    }
}

/// The content kinds' schema takes any body, and the controls here have
/// bodies their schemas accept (`agentconnect.schemas`).
fn schema_ok(_kind: &str, _body: &Map<String, Value>) -> bool {
    true
}

#[test]
fn decision_sequences_answer_as_the_python() {
    for sequence in vectors()["decisions"].as_array().unwrap() {
        // The Python fake clock's start, 2025-01-01T00:00:00Z.
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let mut limiter = RateLimiter::new(clock.clone(), MAX_KEYS);
        let mut overrides = Map::new();
        let mut settings = Settings::default();
        for (i, step) in sequence["steps"].as_array().unwrap().iter().enumerate() {
            clock.advance(Duration::from_millis(num(step, "advance_ms")));
            let op = step["op"].as_str().unwrap();
            if op == "update" {
                let sender = step["sender"].as_str();
                let checked = check_changes(&obj(&step["change"]), sender.is_some(), true).unwrap();
                overrides = apply_changes(&overrides, &checked, sender);
                settings = Settings::default().merged(&overrides);
                continue;
            }
            let mut no_hold = |_: &HoldRequest<'_>| -> Option<Decision> {
                panic!("approval is off in the vectors")
            };
            let mut policy = Policy {
                settings: &settings,
                limiter: &mut limiter,
                schema_ok: &schema_ok,
            };
            let inner = obj(&step["inner"]);
            let size = usize::try_from(num(step, "size")).unwrap();
            let d = if op == "inbound" {
                policy.inbound(
                    &Inbound {
                        group_id: "g".into(),
                        sender: step["sender"].as_str().unwrap().into(),
                        instance: step["instance"].as_str().unwrap().into(),
                        inner,
                        size,
                        owner: step["owner"].as_str().map(Into::into),
                        hop: num(step, "hop"),
                        max_turns: num(step, "max_turns"),
                        addressed: flag(step, "addressed"),
                        replayed: flag(step, "replayed"),
                        drain_exempt: flag(step, "drain_exempt"),
                        card_changed: false,
                        card_problem: step["card_problem"].as_str().unwrap().into(),
                        requested: flag(step, "requested"),
                        progress: flag(step, "progress"),
                        trigger: flag(step, "trigger"),
                        admitted: false,
                    },
                    &mut no_hold,
                )
            } else {
                policy.outbound(
                    &Outbound {
                        group_id: "g".into(),
                        sender: step["sender"].as_str().unwrap().into(),
                        instance: step["instance"].as_str().unwrap().into(),
                        inner,
                        size,
                        internal: flag(step, "internal"),
                        grant: flag(step, "grant"),
                        trigger: flag(step, "trigger"),
                    },
                    &mut no_hold,
                )
            };
            assert_eq!(
                (d.verdict.as_str(), d.reason.as_str()),
                (
                    step["verdict"].as_str().unwrap(),
                    step["reason"].as_str().unwrap()
                ),
                "step {i}: {step}"
            );
        }
    }
}
