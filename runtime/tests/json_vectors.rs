//! Contract vector `testdata/runtime-json.json`: the Rust runtime's `loads`
//! refuses and keeps exactly what the Python runtime's does at JSON's edges
//! (NaN and the infinities, floats that overflow, integers past 64 bits,
//! `-0`, lone surrogates; SPEC §7.2, ADR-011). The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use agentconnect_runtime::limits::{LoadError, MAX_DEPTH, loads, parse_inner};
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
    let cases = v["bytes"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let hex = case["hex"].as_str().unwrap();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let got = loads(&bytes, MAX_DEPTH);
        assert_eq!(got.ok().as_ref(), case.get("value"), "{hex}");
    }
    let cases = v["nested"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let levels = usize::try_from(case["levels"].as_u64().unwrap()).unwrap();
        let limit = usize::try_from(case["limit"].as_u64().unwrap()).unwrap();
        let text = case["open"].as_str().unwrap().repeat(levels)
            + "1"
            + &case["close"].as_str().unwrap().repeat(levels);
        let refused = match loads(text.as_bytes(), limit) {
            Ok(_) => false,
            Err(LoadError::TooDeep) => true,
            Err(e) => panic!("{case}: {e}"),
        };
        assert_eq!(refused, case["refused"], "{case}");
    }
}
