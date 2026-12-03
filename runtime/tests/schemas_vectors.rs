//! Contract vector `testdata/runtime-schemas.json`: the Rust schemas make
//! of every body what the Python ones do (`agentconnect.schemas`,
//! ADR-011; the Python side is `daemon/tests/test_runtime_vectors.py`).

use agentconnect_runtime::limits::{Limits, content_problem};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::schemas::{normalize, normalize_ordered, schema_ok};
use serde_json::{Map, Value, json};

fn text() -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-schemas.json"
    );
    std::fs::read_to_string(path).unwrap()
}

fn vectors() -> Value {
    serde_json::from_str(&text()).unwrap()
}

/// The cases with each body's keys in the order the vectors hold them.
fn ordered_cases() -> Vec<Json> {
    let all: Json = serde_json::from_str(&text()).unwrap();
    ["edges", "normalize"]
        .iter()
        .flat_map(|list| match all.get(list) {
            Some(Json::Array(cases)) => cases.clone(),
            _ => panic!("no {list}"),
        })
        .collect()
}

/// `value` with its objects' keys sorted, as `serde_json` holds them.
fn sorted(value: &Value) -> Json {
    match value {
        Value::Null => Json::Null,
        Value::Bool(b) => Json::Bool(*b),
        Value::Number(n) => Json::Number(n.clone()),
        Value::String(s) => Json::String(s.clone()),
        Value::Array(items) => Json::Array(items.iter().map(sorted).collect()),
        Value::Object(map) => {
            Json::Object(map.iter().map(|(k, v)| (k.clone(), sorted(v))).collect())
        }
    }
}

#[test]
fn the_normal_form_is_the_pythons_text_byte_for_byte() {
    let cases = ordered_cases();
    assert!(cases.len() > 450);
    let mut reordered = 0;
    for case in &cases {
        let Some(Json::String(kind)) = case.get("kind") else {
            panic!("no kind: {case:?}")
        };
        let body = case.get("body").unwrap();
        let got = normalize_ordered(kind, body).map(|n| pyjson::dumps(&n));
        let want = match case.get("normalized_text") {
            Some(Json::String(text)) => Some(text.clone()),
            _ => None,
        };
        assert_eq!(got, want, "{kind}: {}", pyjson::dumps(body));
        // The order is the point: a sorted map would differ for these.
        if let Some(text) = &want {
            let as_sorted = pyjson::dumps(&sorted(&serde_json::from_str(text).unwrap()));
            reordered += usize::from(&as_sorted != text);
        }
    }
    assert!(
        reordered > 50,
        "only {reordered} cases whose order isn't sorted"
    );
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
