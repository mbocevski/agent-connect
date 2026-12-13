//! Contract vector `testdata/runtime-agent-card.json`: a received Agent
//! Card's form is read as the Python runtime reads it
//! (`agent_card::parse_card`): whether its body parses, the canonical text
//! its signatures cover, and the signatures' parts. The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::agent_card::parse_card;
use agentconnect_runtime::pyjson::Json;
use serde::Deserialize;
use serde_json::Value;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

/// The body as received: its keys in their order, a key given twice
/// keeping its first place and its last value, nested past serde's limit.
fn body(text: &str) -> Json {
    let mut de = serde_json::Deserializer::from_str(text);
    de.disable_recursion_limit();
    Json::deserialize(&mut de).unwrap()
}

#[test]
fn a_card_is_read_and_canonicalized_as_the_python_does() {
    let file: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-agent-card.json")).unwrap(),
    )
    .unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() > 500, "the generated cases are there");
    for (i, case) in cases.iter().enumerate() {
        let text = case["body"].as_str().unwrap();
        let card = parse_card(&body(text));
        assert_eq!(
            card.is_some(),
            case["parsed"].as_bool().unwrap(),
            "case {i}: {text}"
        );
        let Some(card) = card else { continue };
        assert_eq!(
            card.canonical().as_deref(),
            case["canonical"].as_str(),
            "case {i}: {text}"
        );
        let signatures: Vec<(String, String)> = case["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| (s[0].as_str().unwrap().into(), s[1].as_str().unwrap().into()))
            .collect();
        assert_eq!(card.signatures(), signatures, "case {i}: {text}");
    }
}

/// A body that isn't an object is no card.
#[test]
fn a_body_that_isnt_an_object_is_no_card() {
    for text in ["null", "[]", "\"card\"", "1", "true"] {
        assert!(parse_card(&body(text)).is_none(), "{text}");
    }
}
