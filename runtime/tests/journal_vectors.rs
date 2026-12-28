//! Contract vector `testdata/runtime-journal.json`: the Rust runtime reads a
//! journal entry's context into the same step as the Python runtime
//! (`Engine._replay_entry`): dropped, a knock's Welcome, an invite's Welcome
//! or a message, with the same arguments.

use agentconnect_runtime::journal::{SUMMARY_REPORTS_LEAVES, Step, context, step};
use agentconnect_runtime::{pyjson, send};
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
        Step::Return { .. } => unreachable!("the Python wrote none"),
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

/// The contexts the Python wrote (`engine.journal_context`, the canonical
/// texts in the vector file) are the ones the Rust writes for the same
/// envelope, origin and join.
#[test]
fn contexts_are_written_as_the_python_writes_them() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-journal.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut written = 0;
    for case in v["contexts"].as_array().unwrap() {
        let text = case["context"].as_str().unwrap();
        let Ok(parsed) = pyjson::loads(text.as_bytes(), 64) else {
            continue;
        };
        if send::canonical(&parsed) != text.as_bytes() {
            continue;
        }
        let ctx: Value = serde_json::from_str(text).unwrap();
        // Only a well-formed context is one the runtime could have written.
        let (Some(map), Some(from_relay)) = (ctx.as_object(), ctx["from_relay"].as_bool()) else {
            continue;
        };
        let join = |name: &str| map.get(name).map(Value::as_str);
        let (Some(invite_id), Some(knock_id)) = (
            join("invite_id").map_or(Some(None), |v| v.map(Some)),
            join("knock_id").map_or(Some(None), |v| v.map(Some)),
        ) else {
            continue;
        };
        let known = [
            "env",
            "from_relay",
            SUMMARY_REPORTS_LEAVES,
            "invite_id",
            "knock_id",
        ];
        if !ctx["env"].is_object()
            || ctx[SUMMARY_REPORTS_LEAVES] != json!(true)
            || map.keys().any(|k| !known.contains(&k.as_str()))
        {
            continue;
        }
        let rebuilt = context(&ctx["env"], from_relay, invite_id, knock_id);
        assert_eq!(String::from_utf8(rebuilt).unwrap(), text);
        written += 1;
    }
    // At least the generated ones: five kinds of envelope, from the relay or
    // not, with no join, an invite or a knock.
    assert!(written >= 30, "{written}");
}

/// The ciphertext is never kept in a context.
#[test]
fn a_context_leaves_the_ciphertext_out() {
    let env = json!({"v": 0, "type": "application", "ct": "Y2lwaGVy"});
    let ctx: Value = serde_json::from_slice(&context(&env, true, None, None)).unwrap();
    assert_eq!(
        ctx,
        json!({"env": {"v": 0, "type": "application"}, "from_relay": true, SUMMARY_REPORTS_LEAVES: true})
    );
}

/// Whatever the envelope holds is kept as it is, nested values included;
/// one that isn't an object (a frame the relay garbled) is kept whole.
#[test]
fn a_context_keeps_the_envelopes_values_as_they_are() {
    let env = json!({"v": 0, "ok": true, "none": null, "nested": {"list": [1, "x"]}, "ct": "Y3Q"});
    let ctx: Value = serde_json::from_slice(&context(&env, false, None, Some("kn"))).unwrap();
    assert_eq!(
        ctx["env"],
        json!({"v": 0, "ok": true, "none": null, "nested": {"list": [1, "x"]}})
    );
    assert_eq!(ctx["knock_id"], "kn");
    let ctx: Value =
        serde_json::from_slice(&context(&json!([1]), true, Some("inv"), None)).unwrap();
    assert_eq!(ctx["env"], json!([1]));
    assert_eq!(ctx["invite_id"], "inv");
}
