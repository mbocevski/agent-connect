//! Contract vector `testdata/runtime-group-policy.json`: the policy's
//! arithmetic answers as the Python runtime's `agentconnect.runtime.groups`
//! does: the changes a request asks for, the policy an intent makes of the
//! one in force, and who may invite, remove or holds a role. Values travel
//! as JSON text, so their keys' order is pinned. The Python side is
//! `daemon/tests/test_group_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::groups::{
    may_invite, may_remove, planned_policy, policy_changes, role_holders, role_of,
};
use agentconnect_runtime::pyjson::{self, Json};
use serde_json::{Value, json};

fn vectors() -> Value {
    let path: PathBuf =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-policy.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn load(text: &Value) -> Json {
    pyjson::loads(text.as_str().unwrap().as_bytes(), 64).unwrap()
}

fn answer(out: Result<Json, ApiError>) -> Value {
    match out {
        Ok(v) => json!({"ok": pyjson::dumps(&v)}),
        Err(e) => json!({"error": e.code, "message": e.message}),
    }
}

fn expected(case: &Value) -> Value {
    match case.get("ok") {
        Some(ok) => json!({"ok": ok}),
        None => json!({"error": case["error"], "message": case["message"]}),
    }
}

#[test]
fn a_request_changes_the_policy_as_the_python_says() {
    let cases = vectors()["policy_changes"].as_array().unwrap().clone();
    assert!(cases.len() >= 100);
    for (i, case) in cases.iter().enumerate() {
        let out = policy_changes(&load(&case["fields"]));
        assert_eq!(answer(out), expected(case), "case {i}");
    }
}

#[test]
fn an_intent_plans_the_policy_as_the_python_does() {
    let cases = vectors()["planned_policy"].as_array().unwrap().clone();
    assert!(cases.len() >= 400);
    for (i, case) in cases.iter().enumerate() {
        let present: Vec<String> = case["present"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_owned())
            .collect();
        let out = planned_policy(&load(&case["current"]), &load(&case["intent"]), &present);
        assert_eq!(answer(out), expected(case), "case {i}: {case}");
    }
}

#[test]
fn roles_read_as_the_python_reads_them() {
    let cases = vectors()["roles"].as_array().unwrap().clone();
    for (i, case) in cases.iter().enumerate() {
        let policy = load(&case["policy"]);
        let who = case["identity"].as_str().unwrap();
        let got = json!({
            "may_invite": may_invite(&policy, who),
            "may_remove": may_remove(&policy, who),
            "role": role_of(&policy, who),
            "holders": role_holders(&policy),
        });
        let want = json!({
            "may_invite": case["may_invite"],
            "may_remove": case["may_remove"],
            "role": case["role"],
            "holders": case["holders"],
        });
        assert_eq!(got, want, "case {i}: {case}");
    }
}

#[test]
fn the_vectors_reach_every_branch() {
    let v = vectors();
    let planned = v["planned_policy"].as_array().unwrap();
    for code in ["bad_intent", "not_permitted", "bad_request"] {
        assert!(planned.iter().any(|c| c["error"] == code), "{code}");
    }
    for kind in ["policy", "owner", "role", "drop_roles"] {
        assert!(
            planned.iter().any(|c| c.get("ok").is_some()
                && c["intent"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("\"{kind}\""))),
            "{kind}"
        );
    }
}
