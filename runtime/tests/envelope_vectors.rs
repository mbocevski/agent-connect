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
