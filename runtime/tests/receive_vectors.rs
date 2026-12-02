//! Contract vector `testdata/runtime-receive.json`: the Rust runtime routes
//! a delivered envelope where the Python runtime does
//! (`Engine._handle_env_inner`), and the engine calls that route makes, in
//! order, are the ones the Python made. The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use agentconnect_runtime::receive::{Lookups, Route, route};
use serde_json::Value;

struct Answers<'a>(&'a Value);

impl Lookups for Answers<'_> {
    fn inbox_state(&self, _: &str, _: &str) -> Option<String> {
        self.0["inbox_state"].as_str().map(str::to_owned)
    }

    fn group_status(&self, _: &str) -> Option<String> {
        self.0["group_status"].as_str().map(str::to_owned)
    }

    fn may_join(&self) -> bool {
        self.0["may_join"].as_bool().unwrap()
    }
}

/// The engine calls a route makes, as the Python's stand-in recorded them.
fn calls(route: Route) -> Vec<String> {
    match route {
        Route::Malformed(problem) => vec![format!("malformed:{problem}")],
        Route::Recorded(state) => vec!["settle".into(), format!("ack_recorded:{state}")],
        Route::Knock => vec!["knock".into()],
        Route::JoinRequest => vec!["join_request".into(), "ack".into()],
        Route::Welcome => vec!["welcome".into()],
        Route::Park(group) => vec![format!("park:{group}")],
        Route::Group(group) => vec![format!("group:{group}")],
        Route::Dropped => vec!["record_inbox:dropped".into(), "ack".into()],
    }
}

#[test]
fn envelopes_are_routed_as_the_python_routes_them() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-receive.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 200);
    for case in cases {
        let want: Vec<String> = case["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(calls(route(&case["env"], &Answers(case))), want, "{case}");
    }
}
