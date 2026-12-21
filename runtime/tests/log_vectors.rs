//! Contract vector `testdata/runtime-log.json`: the log seam tags
//! identifiers and renders a logged event's line as the Python runtime's
//! `agentconnect.log` does, content fields redacted (ADR-011). The Python
//! side is `daemon/tests/test_runtime_vectors.py`.

use std::path::Path;

use agentconnect_runtime::log::{self, Record};
use serde_json::Value;
use tracing::Level;

#[path = "common/log_hygiene.rs"]
#[allow(dead_code)] // the checker alone: this suite logs nothing
mod log_hygiene;

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-log.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn unb64(text: &str) -> Vec<u8> {
    agentconnect_core::encoding::b64_decode(text, "bytes").unwrap()
}

#[test]
fn the_redacted_fields_are_the_python_ones() {
    let v = vectors();
    let names: Vec<&str> = v["redacted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_str().unwrap())
        .collect();
    let mut ours = log::REDACTED_FIELDS.to_vec();
    ours.sort_unstable();
    assert_eq!(ours, names);
}

#[test]
fn identifiers_are_tagged_as_the_python_tags_them() {
    let v = vectors();
    let hids = v["hids"].as_array().unwrap();
    assert!(hids.len() > 40);
    for case in hids {
        let got = match (&case["value"], case["bytes"].as_str()) {
            (_, Some(b)) => log::hid(Some(&unb64(b))),
            (Value::String(s), None) => log::hid_str(Some(s)),
            (Value::Null, None) => log::hid(None),
            other => panic!("{other:?}"),
        };
        assert_eq!(got, case["hid"].as_str().unwrap(), "{case}");
    }
}

#[test]
fn lines_are_rendered_as_the_python_renders_them() {
    let v = vectors();
    let lines = v["lines"].as_array().unwrap();
    assert!(lines.len() >= 60);
    let mut redactions = 0;
    for case in lines {
        let fields = case["fields"].as_object().unwrap();
        let level = match fields["level"].as_str().unwrap() {
            "debug" => Level::DEBUG,
            "info" => Level::INFO,
            "warning" => Level::WARN,
            "error" => Level::ERROR,
            other => panic!("{other}"),
        };
        let rest = fields
            .iter()
            .filter(|(k, _)| !["event", "level", "logger", "timestamp"].contains(&k.as_str()))
            .map(|(k, v)| {
                let value = if log::redacted(k) {
                    redactions += 1;
                    Value::String(log::REDACTED.into())
                } else {
                    v.clone()
                };
                (k.clone(), value)
            })
            .collect();
        let record = Record {
            level,
            logger: fields["logger"].as_str().unwrap().into(),
            event: fields["event"].as_str().unwrap().into(),
            fields: rest,
        };
        let line = record.line(fields["timestamp"].as_str().unwrap());
        assert_eq!(line, case["line"].as_str().unwrap(), "{case}");
    }
    assert!(redactions > 20, "{redactions}");
}

/// The security check finds each kind of leak: the suites that rely on it
/// could otherwise pass on a check that finds nothing.
#[test]
fn the_log_check_finds_each_kind_of_leak() {
    // Made up here, not literal: what a case's ciphertext, secret and group
    // id would be.
    let made = |what: &str| {
        let tag = |n: u8| log::hid_str(Some(&format!("{what}{n}")));
        format!("{}{}", tag(1), tag(2))
    };
    let (ct, secret, group) = (made("ct"), made("secret"), made("group"));
    let cases = serde_json::json!([{
        "env": {"ct": ct, "msg_id": "m-1", "group_id": group},
        "plaintext": {"body": {"text": "a secret plan for tuesday"}},
        "invite_secret": secret,
    }]);
    let record = |name: &str, value: &str| Record {
        level: Level::INFO,
        logger: "t".into(),
        event: "e".into(),
        fields: vec![(name.into(), Value::String(value.into()))],
    };
    let leaks = [
        record("reason", &ct),
        record("problem", "was: a secret plan for tuesday!"),
        record("reason", &format!("was {secret}")),
        record("t", &group),
        record("group", &group),
        record("msg", "m-1"),
        record("body", "anything"),
        record("reason", r#"{"v":0,"kind":"commit"}"#),
        record("reason", "[1, 2]"),
    ];
    for leak in &leaks {
        assert!(
            !log_hygiene::problems(std::slice::from_ref(leak), &cases).is_empty(),
            "{leak:?}"
        );
    }
    let clean = [
        record("group", &log::hid_str(Some(&group))),
        record("msg", "-"),
        record("reason", "rate_limited"),
        record("body", log::REDACTED),
    ];
    assert_eq!(log_hygiene::problems(&clean, &cases), Vec::<String>::new());
    // A panic record carries where it happened, never what it said.
    let panic = |fields: &[(&str, Value)]| Record {
        level: Level::ERROR,
        logger: "t".into(),
        event: "panic".into(),
        fields: fields
            .iter()
            .map(|(n, v)| ((*n).to_owned(), v.clone()))
            .collect(),
    };
    let located = [
        ("thread", Value::String("node-worker".into())),
        ("file", Value::String("runtime/src/node.rs".into())),
        ("line", Value::from(7)),
    ];
    assert_eq!(
        log_hygiene::problems(&[panic(&located)], &cases),
        Vec::<String>::new()
    );
    let said = [
        ("thread", Value::String("node-worker".into())),
        ("message", Value::String("called unwrap on an Err".into())),
    ];
    assert!(!log_hygiene::problems(&[panic(&said)], &cases).is_empty());
}
