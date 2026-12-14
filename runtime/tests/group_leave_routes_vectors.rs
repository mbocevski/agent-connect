//! The local API's leave route decides as the Python runtime's
//! (`runtime-group-leave-routes.json`): the caller's view of the group, the
//! owner's close waiting for the human, the group active, this instance its
//! sole member, the owner bound to hand ownership over, a leave under way.

use std::path::Path;

use agentconnect_runtime::group_routes::{LeavePlan, leave_plan};
use agentconnect_runtime::groups::GroupError;
use serde_json::{Value, json};

#[test]
fn a_leave_decides_as_the_pythons() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-leave-routes.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for (n, case) in vectors["cases"].as_array().unwrap().iter().enumerate() {
        let fact = |k: &str| case[k].as_bool().unwrap();
        let got = leave_plan(
            case["scope"] == "human",
            || Ok(fact("shown")),
            || Ok(fact("close_pending")),
            || Ok(fact("active")),
            || Ok(fact("sole")),
            || Ok(fact("must_transfer")),
            || Ok(fact("leaving")),
        );
        let did: Vec<&str> = case["did"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d.as_str().unwrap())
            .collect();
        let want = match case.get("refused") {
            Some(r) => json!({"refused": r}),
            None if did.iter().any(|d| d.starts_with("gone:left")) => json!("gone"),
            None if did.iter().any(|d| d.starts_with("send:control.leave")) => json!("start"),
            None => json!("already_leaving"),
        };
        let got = match got {
            Ok(LeavePlan::Gone) => json!("gone"),
            Ok(LeavePlan::Start) => json!("start"),
            Ok(LeavePlan::AlreadyLeaving) => json!("already_leaving"),
            Err(GroupError::Refused(e)) => {
                json!({"refused": {"status": e.status, "code": e.code, "message": e.message}})
            }
            Err(other) => panic!("case {n}: {other:?}"),
        };
        assert_eq!(got, want, "case {n}: {case}");
        seen.insert(got.to_string());
    }
    assert!(seen.len() >= 6, "every plan and refusal: {seen:?}");
}
