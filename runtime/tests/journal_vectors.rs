//! Contract vector `testdata/runtime-journal.json`: the Rust runtime reads
//! a journal entry's context into the same step as the Python runtime
//! (`Engine._replay_entry`): dropped, a knock's Welcome, an invite's
//! Welcome or a message, with the same arguments. The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use agentconnect_runtime::journal::{Step, step};
use serde_json::{Value, json};

fn as_json(step: Step) -> Value {
    match step {
        Step::Drop => json!({"drop": true}),
        Step::KnockWelcome {
            env,
            knock_id,
            sender,
        } => json!({"knock_welcome": {"env": env, "knock_id": knock_id, "sender": sender}}),
        Step::Welcome {
            env,
            invite_id,
            sender,
        } => json!({"welcome": {"env": env, "invite_id": invite_id, "sender": sender}}),
        Step::Message {
            env,
            from_relay,
            path,
        } => json!({"message": {"env": env, "from_relay": from_relay, "path": path}}),
    }
}

#[test]
fn contexts_are_read_as_the_python_reads_them() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-journal.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["contexts"].as_array().unwrap();
    assert!(cases.len() > 100);
    for case in cases {
        let context = case["context"].as_str().unwrap();
        let welcome = case["welcome"].as_bool().unwrap();
        let key = case["key"].as_str().unwrap();
        assert_eq!(
            as_json(step(key, context.as_bytes(), welcome)),
            case["step"],
            "{context} (welcome: {welcome})"
        );
    }
}
