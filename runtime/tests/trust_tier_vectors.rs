//! Contract vector `testdata/runtime-trust-tier.json`: the Rust restricted
//! profile answers as the Python one does (`agentconnect.runtime.tier`,
//! ADR-007 Decision 6): its limits table, `restricted_limits` over changes in
//! and out of range (each refusal's message byte for byte), and
//! `clamp_settings` over groups' settings and their senders' overrides. The
//! Python side is `daemon/tests/test_trust_vectors.py` (ADR-011).

use agentconnect_runtime::policy::Settings;
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::tier::{LIMITS, clamp_settings, restricted_limits};
use serde_json::{Map, Value, json};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-trust-tier.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The changes as the caps hold them: read from their text, in order.
fn raw(case: &Value) -> Option<Json> {
    let text = case["raw_text"].as_str()?;
    Some(pyjson::loads(text.as_bytes(), text.len()).unwrap())
}

fn limits_json(limits: &std::collections::BTreeMap<&'static str, i64>) -> Value {
    Value::Object(
        limits
            .iter()
            .map(|(k, v)| ((*k).to_owned(), json!(v)))
            .collect(),
    )
}

#[test]
fn the_limits_table_is_the_pythons() {
    let table: Vec<Value> = LIMITS
        .iter()
        .map(|l| json!([l.name, l.default, l.ceiling]))
        .collect();
    assert_eq!(Value::from(table), vectors()["limits_table"]);
}

#[test]
fn restricted_limits_are_the_pythons() {
    let v = vectors();
    let cases = v["restricted_limits"].as_array().unwrap();
    assert!(cases.iter().any(|c| c.get("error").is_some()));
    for case in cases {
        match restricted_limits(raw(case).as_ref()) {
            Ok(limits) => assert_eq!(limits_json(&limits), case["limits"], "{case}"),
            Err(message) => assert_eq!(json!(message), case["error"], "{case}"),
        }
    }
}

#[test]
fn a_tier_groups_settings_are_clamped_as_the_python_clamps_them() {
    let v = vectors();
    let cases = v["clamp_settings"].as_array().unwrap();
    assert!(cases.len() > 100);
    for case in cases {
        let overrides: Map<String, Value> = case["settings"].as_object().unwrap().clone();
        let settings = Settings::default().merged(&overrides);
        let limits = restricted_limits(raw(case).as_ref()).unwrap();
        let clamped = clamp_settings(&settings, &limits);
        assert_eq!(Value::Object(clamped.as_json()), case["clamped"], "{case}");
    }
}
