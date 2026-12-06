//! Contract vector `testdata/runtime-group-events.json`: the events of a
//! merged commit (who joined, left or was removed, the policy it set and
//! whose roles it changed) are the Python runtime's
//! `membership_events` and `policy_events`, in the same order and with the
//! same data, keys in order. The Python side is
//! `daemon/tests/test_group_vectors.py`.

use std::path::Path;

use agentconnect_runtime::groups::{GroupEvent, membership_events, policy_events};
use agentconnect_runtime::pyjson::{self, Json};
use serde_json::Value;

fn load(v: &Value) -> Json {
    pyjson::loads(v.as_str().unwrap().as_bytes(), 64).unwrap()
}

/// `json.dumps` of a list of `(kind, data)` tuples, as Python writes it.
fn dumps(events: &[GroupEvent]) -> String {
    let list = Json::Array(
        events
            .iter()
            .map(|(kind, data)| Json::Array(vec![Json::String((*kind).into()), data.clone()]))
            .collect(),
    );
    pyjson::dumps(&list)
}

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-events.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn a_commits_membership_events_are_the_pythons() {
    let v = vectors();
    let cases = v["membership"].as_array().unwrap();
    assert!(cases.len() >= 200);
    for (i, c) in cases.iter().enumerate() {
        let Json::Array(current) = load(&c["current"]) else {
            panic!("case {i}")
        };
        let events = membership_events(&load(&c["summary"]), &current);
        assert_eq!(
            dumps(&events),
            c["events"].as_str().unwrap(),
            "case {i}: {c}"
        );
    }
}

#[test]
fn a_commits_policy_events_are_the_pythons() {
    let v = vectors();
    let cases = v["policy"].as_array().unwrap();
    assert!(cases.len() >= 150);
    for (i, c) in cases.iter().enumerate() {
        let events = policy_events(&load(&c["summary"]), &load(&c["current"])).unwrap();
        assert_eq!(
            dumps(&events),
            c["events"].as_str().unwrap(),
            "case {i}: {c}"
        );
    }
}
