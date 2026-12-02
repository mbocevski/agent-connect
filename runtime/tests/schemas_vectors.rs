//! Contract vector `testdata/runtime-schemas.json`: the Rust schemas make
//! of every body what the Python ones do (`agentconnect.schemas`,
//! ADR-011; the Python side is `daemon/tests/test_runtime_vectors.py`).

use agentconnect_runtime::limits::{Limits, content_problem};
use agentconnect_runtime::schemas::{normalize, schema_ok};
use serde_json::{Map, Value, json};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-schemas.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn normalize_answers_as_the_python() {
    let v = vectors();
    let edges = v["edges"].as_array().unwrap();
    let random = v["normalize"].as_array().unwrap();
    assert!(edges.len() > 250 && random.len() > 200);
    for case in edges.iter().chain(random) {
        let kind = case["kind"].as_str().unwrap();
        let body = case["body"].as_object().unwrap();
        let got = normalize(kind, body).map(Value::Object);
        assert_eq!(
            got.as_ref(),
            case["normalized"].as_object().map(|_| &case["normalized"]),
            "{case}"
        );
        assert_eq!(schema_ok(kind, body), !case["normalized"].is_null());
        // And content_problem calls them: a refused body is malformed.
        let inner = Map::from_iter([
            ("kind".to_owned(), json!(kind)),
            ("body".to_owned(), Value::Object(body.clone())),
        ]);
        let limits = Limits {
            max_message_bytes: 1 << 31,
            ..Limits::default()
        };
        assert_eq!(
            content_problem(&inner, 0, &limits),
            case["content_problem"].as_str(),
            "{case}"
        );
    }
}
