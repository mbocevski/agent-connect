//! Contract vector `testdata/runtime-json.json`: the Rust runtime's `loads`
//! refuses and keeps exactly what the Python runtime's does at JSON's edges
//! (NaN and the infinities, floats that overflow, integers past 64 bits,
//! `-0`, lone surrogates; SPEC §7.2, ADR-011). The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use agentconnect_runtime::limits::{MAX_DEPTH, loads, parse_inner};
use agentconnect_runtime::pyjson;
use serde_json::Value;

#[test]
fn loads_answers_as_the_python() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/runtime-json.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["loads"].as_array().unwrap();
    assert!(cases.len() > 300);
    for case in cases {
        let text = case["text"].as_str().unwrap();
        let got = loads(text.as_bytes(), MAX_DEPTH);
        match case.get("value") {
            Some(want) => assert_eq!(got.as_ref().ok(), Some(want), "{text}"),
            None => assert!(got.is_err(), "{text}: {got:?}"),
        }
        if let Some(dumped) = case.get("dumped").and_then(Value::as_str) {
            // The store keeps JSON as the Python's json.dumps writes it, in
            // the order the text gave the keys.
            let json = pyjson::loads(text.as_bytes(), MAX_DEPTH).unwrap();
            assert_eq!(pyjson::dumps(&json), dumped, "{text}");
            let sorted = case["dumped_sorted"].as_str().unwrap();
            assert_eq!(pyjson::dumps_sorted(&json), sorted, "{text}");
            assert_eq!(Some(&Value::from(&json)), got.as_ref().ok(), "{text}");
        }
        if let Some(inner) = case.get("inner").and_then(Value::as_bool) {
            assert_eq!(parse_inner(text.as_bytes()).is_some(), inner, "{text}");
        }
    }
}
