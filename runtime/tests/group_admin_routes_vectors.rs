//! The local API's policy, role and owner routes ask the group service for
//! what the Python handlers ask, or refuse as they do
//! (`runtime-group-admin-routes.json`).

use std::path::Path;

use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::group_routes::{PolicyCall, owner_request, policy_request, role_request};
use agentconnect_runtime::pyjson::Json;
use serde_json::{Value, json};

fn refused(e: &ApiError) -> Value {
    json!({"refused": {"status": e.status, "code": e.code, "message": e.message}})
}

#[test]
fn the_routes_ask_what_the_pythons_ask() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-admin-routes.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for (n, case) in vectors["cases"].as_array().unwrap().iter().enumerate() {
        let body = Json::from(&case["body"]);
        let human = case["scope"] == "human";
        let got = match case["route"].as_str().unwrap() {
            "policy" => match policy_request(human, &body) {
                Ok(PolicyCall::Human(fields)) => json!({"call": {
                    "call": "change_policy", "group_id": "g-1", "fields": Value::from(&fields)}}),
                Ok(PolicyCall::RequireVerified) => json!({"call": {
                    "call": "agent_set_policy", "group_id": "g-1",
                    "changes": {"require_verified": true}}}),
                Err(e) => refused(&e),
            },
            "role" => match role_request(&body) {
                Ok(role) => json!({"call": {"call": "set_role", "group_id": "g-1",
                    "identity": "ac:v0:member", "role": role}}),
                Err(e) => refused(&e),
            },
            "owner" => match owner_request(&body) {
                Ok((identity, keep)) => json!({"call": {"call": "transfer_ownership",
                    "group_id": "g-1", "identity": identity, "keep_admin": keep}}),
                Err(e) => refused(&e),
            },
            other => panic!("a route the vectors don't have: {other}"),
        };
        let want = json!({
            "call": case.get("call"),
            "refused": case.get("refused"),
        });
        let got = json!({
            "call": got.get("call"),
            "refused": got.get("refused"),
        });
        assert_eq!(got, want, "case {n}: {case}");
        seen.insert(format!(
            "{} {} {}",
            case["route"],
            case["scope"],
            case.get("call").is_some()
        ));
    }
    assert!(seen.len() >= 6, "every route answers and refuses: {seen:?}");
}
