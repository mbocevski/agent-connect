//! Contract vector `testdata/runtime-update-due.json`: this instance renews
//! its leaf before its next send (SPEC 3.1) when the Python runtime would:
//! the same drawn message threshold for every group, epoch and instance
//! (`update_threshold`), and the same answer from a group's last own commit
//! and its messages since (`GroupService.update_due`). The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::path::Path;

use agentconnect_runtime::groups::{update_due, update_threshold};
use agentconnect_runtime::store::GroupRow;
use serde_json::Value;

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-update-due.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn text(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap().to_owned()
}

#[test]
fn the_update_threshold_is_the_pythons() {
    let v = vectors();
    let cases = v["thresholds"].as_array().unwrap();
    assert!(cases.len() >= 30);
    for c in cases {
        assert_eq!(
            update_threshold(
                &text(c, "group_id"),
                c["epoch"].as_i64().unwrap(),
                &text(c, "instance_id")
            ),
            c["threshold"].as_i64().unwrap(),
            "{c}"
        );
    }
}

#[test]
fn an_update_is_due_when_the_pythons_is() {
    let v = vectors();
    let cases = v["due"].as_array().unwrap();
    let due = cases.iter().filter(|c| c["due"] == true).count();
    assert!(due > 0 && due < cases.len(), "both answers are covered");
    for c in cases {
        let group = GroupRow {
            group_id: text(c, "group_id"),
            name: String::new(),
            purpose: String::new(),
            policy: Value::Null,
            adapter: String::new(),
            status: "active".into(),
            out_of_sync: false,
            out_of_sync_reason: None,
            epoch: c["epoch"].as_i64().unwrap(),
            created_at: 0,
            last_own_commit_at: c["last_own_commit_at"].as_i64().unwrap(),
            msgs_since_commit: c["msgs_since_commit"].as_i64().unwrap(),
            hidden: false,
            origin: None,
            adapters: None,
            tier: false,
        };
        assert_eq!(
            update_due(&group, &text(c, "instance_id"), c["now"].as_i64().unwrap()),
            c["due"].as_bool().unwrap(),
            "{c}"
        );
    }
}
