//! Contract vector `testdata/runtime-leaves.json`: the Rust runtime's leaf
//! modules answer what the Python runtime's answer for the same inputs
//! (ADR-011; the Python side is `daemon/tests/test_runtime_vectors.py`).

use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::backoff::Backoff;
use agentconnect_runtime::limits::{
    DrainBudget, Limits, RateLimiter, content_problem, inner_problem, json_too_deep, part_kind,
    part_size, valid_hop,
};
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-leaves.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn f64_of(v: &Value) -> f64 {
    v.as_f64().unwrap()
}

#[test]
fn backoff_ceilings_and_refusals() {
    let v = vectors();
    for case in v["backoff"]["ceilings"].as_array().unwrap() {
        let b = Backoff::new(
            f64_of(&case["base"]),
            f64_of(&case["cap"]),
            f64_of(&case["factor"]),
            Rng::for_test("leaf-vectors"),
        )
        .unwrap();
        for (attempt, ceiling) in case["attempts"]
            .as_array()
            .unwrap()
            .iter()
            .zip(case["ceiling"].as_array().unwrap())
        {
            let attempt = u32::try_from(attempt.as_u64().unwrap()).unwrap();
            assert_eq!(
                b.ceiling(attempt).to_bits(),
                f64_of(ceiling).to_bits(),
                "{case} attempt {attempt}"
            );
        }
    }
    for case in v["backoff"]["invalid"].as_array().unwrap() {
        let made = Backoff::new(
            f64_of(&case["base"]),
            f64_of(&case["cap"]),
            f64_of(&case["factor"]),
            Rng::for_test("leaf-vectors"),
        );
        assert!(made.is_err(), "{case}");
    }
}

#[test]
fn json_depth_part_kinds_sizes_and_hops() {
    let v = vectors();
    for case in v["json_too_deep"].as_array().unwrap() {
        let limit = usize::try_from(case["limit"].as_u64().unwrap()).unwrap();
        let text = case["text"].as_str().unwrap();
        assert_eq!(
            json_too_deep(text.as_bytes(), limit),
            case["deep"],
            "{case}"
        );
    }
    for case in v["part_kind"].as_array().unwrap() {
        assert_eq!(part_kind(&case["part"]).as_str(), case["kind"], "{case}");
    }
    for case in v["part_size"].as_array().unwrap() {
        assert_eq!(
            u64::try_from(part_size(&case["value"])).unwrap(),
            case["size"].as_u64().unwrap(),
            "{case}"
        );
    }
    for case in v["valid_hop"].as_array().unwrap() {
        assert_eq!(valid_hop(&case["value"]), case["valid"], "{case}");
    }
}

fn limits_of(overrides: &Value) -> Limits {
    let mut limits = Limits::default();
    for (key, value) in overrides.as_object().unwrap() {
        let n = || usize::try_from(value.as_u64().unwrap()).unwrap();
        match key.as_str() {
            "max_message_bytes" => limits.max_message_bytes = n(),
            "sender_per_minute" => limits.sender_per_minute = n(),
            "group_per_minute" => limits.group_per_minute = n(),
            "identity_rate_multiple" => limits.identity_rate_multiple = n(),
            "task_per_minute" => limits.task_per_minute = n(),
            "group_task_per_minute" => limits.group_task_per_minute = n(),
            "max_file_bytes" => limits.max_file_bytes = n(),
            "allow_files" => limits.allow_files = value.as_bool().unwrap(),
            other => panic!("unknown limit {other}"),
        }
    }
    limits
}

/// The limits a message is held to when nothing overrides them are the
/// Python's, field for field: none missing, none added, none drifted.
#[test]
fn the_default_limits_are_the_pythons() {
    // Every field by name, no `..`: a field added on this side doesn't
    // compile until it is compared too.
    let Limits {
        max_message_bytes,
        sender_per_minute,
        group_per_minute,
        identity_rate_multiple,
        task_per_minute,
        group_task_per_minute,
        allow_files,
        max_file_bytes,
    } = Limits::default();
    let ours = serde_json::json!({
        "max_message_bytes": max_message_bytes,
        "sender_per_minute": sender_per_minute,
        "group_per_minute": group_per_minute,
        "identity_rate_multiple": identity_rate_multiple,
        "task_per_minute": task_per_minute,
        "group_task_per_minute": group_task_per_minute,
        "allow_files": allow_files,
        "max_file_bytes": max_file_bytes,
    });
    assert_eq!(ours, vectors()["default_limits"]);
}

#[test]
fn inner_and_content_problems() {
    let v = vectors();
    for case in v["messages"].as_array().unwrap() {
        let inner = case["inner"].as_object().unwrap();
        let size = usize::try_from(case["size"].as_u64().unwrap()).unwrap();
        let limits = limits_of(&case["limits"]);
        assert_eq!(
            inner_problem(inner).map(Value::from),
            case["inner_problem"].as_str().map(Value::from),
            "{case}"
        );
        assert_eq!(
            content_problem(inner, size, &limits),
            case["content_problem"].as_str(),
            "{case}"
        );
    }
}

#[test]
fn rate_window_sequences() {
    let v = vectors();
    for sequence in v["rates"].as_array().unwrap() {
        let limits = limits_of(&sequence["limits"]);
        // The Python fake clock's start, 2025-01-01T00:00:00Z.
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let mut limiter = RateLimiter::new(clock.clone(), agentconnect_runtime::limits::MAX_KEYS);
        for (i, step) in sequence["steps"].as_array().unwrap().iter().enumerate() {
            clock.advance(Duration::from_millis(step["advance_ms"].as_u64().unwrap()));
            let group = step["group"].as_str().unwrap();
            let sender = step["sender"].as_str().unwrap();
            let identity = step["identity"].as_str();
            let direction = step["direction"].as_str().unwrap();
            let allowed = if step["op"] == "allow" {
                limiter.allow(group, sender, &limits, identity, direction)
            } else {
                limiter.allow_inner(
                    group,
                    sender,
                    step["kind"].as_str(),
                    &step["body"],
                    &limits,
                    identity,
                    direction,
                    step["requested"].as_bool().unwrap(),
                )
            };
            assert_eq!(allowed, step["allowed"], "step {i}: {step}");
        }
    }
}

#[test]
fn drain_budget_sequences() {
    let v = vectors();
    for sequence in v["drains"].as_array().unwrap() {
        let total = usize::try_from(sequence["total"].as_u64().unwrap()).unwrap();
        let mut budget = DrainBudget::new(total);
        for (i, step) in sequence["steps"].as_array().unwrap().iter().enumerate() {
            if step["op"] == "reset" {
                budget.reset(step["now"].as_i64());
            } else {
                let cap = usize::try_from(step["cap"].as_u64().unwrap()).unwrap();
                let taken = budget.take(
                    step["sender"].as_str().unwrap(),
                    cap,
                    step["now"].as_i64().unwrap(),
                );
                assert_eq!(taken, step["taken"], "step {i}: {step}");
            }
        }
    }
}

#[test]
fn identities_are_made_from_a_seed_as_the_python_runtime_makes_them() {
    use agentconnect_runtime::identity::{Seeded, load_identity, load_instance};
    use agentconnect_runtime::platform::MemoryKeyStore;

    let v = vectors();
    let clock = FakeClock::new(Duration::from_hours(482_136));
    let cases = v["identities"].as_array().unwrap();
    assert!(cases.len() >= 3);
    for case in cases {
        let seeded = Seeded::new(case["seed"].as_u64().unwrap());
        for (label, value) in case["derive"].as_object().unwrap() {
            assert_eq!(Some(seeded.derive(label)), value.as_u64(), "{label}");
        }
        let keys = MemoryKeyStore::new();
        let identity = load_identity(&keys, Some(seeded)).unwrap();
        assert_eq!(identity.id(), case["identity"].as_str().unwrap());
        let instance = load_instance(&keys, &identity, Some(seeded), &clock).unwrap();
        assert_eq!(
            instance.cert().instance_id_hex(),
            case["instance_id"].as_str().unwrap()
        );
    }
}
