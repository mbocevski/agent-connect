//! Contract vector `testdata/runtime-envelopes.json`: the Rust runtime finds
//! a delivered envelope malformed (SPEC §7.1) exactly where the Python
//! runtime does, and for the same reason (`Engine._envelope_problem`). The
//! Python side is `daemon/tests/test_runtime_vectors.py`.

use agentconnect_runtime::envelope;
use serde_json::Value;

#[test]
fn envelopes_are_judged_as_the_python_judges_them() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-envelopes.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["envelopes"].as_array().unwrap();
    assert!(cases.len() > 500);
    let mut problems = std::collections::BTreeSet::new();
    for case in cases {
        let want = case["problem"].as_str();
        assert_eq!(envelope::problem(&case["env"]), want, "{}", case["env"]);
        problems.insert(want);
    }
    // Every reason, and a well-formed envelope, is among the cases.
    assert_eq!(problems.len(), 11, "{problems:?}");
}

#[test]
fn key_spaces_are_the_pythons() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-envelopes.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["senders"].as_array().unwrap();
    assert!(cases.len() >= 8);
    for case in cases {
        let env = &case["env"];
        let sender = envelope::inbox_sender(env);
        assert_eq!(sender, case["inbox_sender"], "{env}");
        assert_eq!(
            envelope::unchecked_sender(env),
            case["unchecked_sender"],
            "{env}"
        );
        assert_eq!(
            envelope::journal_key(&sender, &envelope::msg_id(env)),
            case["journal_key"],
            "{env}"
        );
    }
}

/// A frame's envelope that isn't a JSON object at all is refused at the
/// first check, as one without a version. This answer is the Rust
/// runtime's own: the Python never asks `_envelope_problem` about a
/// non-object, because its frame dispatch checks for a dict first and logs
/// `relay_frame_ignored`. The outcome is the same (nothing handled), and
/// the frame dispatch's port keeps that dict check first.
#[test]
fn an_envelope_that_isnt_an_object_is_refused_as_without_a_version() {
    for env in [
        serde_json::json!([]),
        serde_json::json!("x"),
        serde_json::Value::Null,
    ] {
        assert_eq!(
            agentconnect_runtime::envelope::problem(&env),
            Some("version"),
            "{env}"
        );
    }
}
