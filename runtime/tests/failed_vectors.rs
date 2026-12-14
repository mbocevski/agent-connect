//! Contract vector `testdata/runtime-failed.json`: a message that fails
//! alone is reported as the Python runtime reports it (`_failure_labels`,
//! `_failure_sender`, `Engine._failed_report`, `Engine._failed_counted`):
//! the identity, kind, size and inner message of envelopes and events of
//! every shape; who a failure is reported against; and when a
//! `message_failed` event is raised, with the pairs tracked after each
//! failure. The Python side is `daemon/tests/test_runtime_vectors.py`.

use std::path::Path;

use agentconnect_runtime::failed::{self, MAX_FAILED_TRACKED, Reports};
use serde_json::{Value, json};

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-failed.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn a_failure_is_labelled_as_the_python_labels_it() {
    let v = vectors();
    for case in v["labels"].as_array().unwrap() {
        let event = case.get("event").filter(|e| !e.is_null());
        let got = failed::labels(&case["env"], event);
        assert_eq!(
            json!({
                "identity": got.identity,
                "kind": got.kind,
                "size": got.size,
                "inner": got.inner.map_or(Value::Null, Value::Object),
            }),
            json!({
                "identity": case["identity"],
                "kind": case["kind"],
                "size": case["size"],
                "inner": case["inner"],
            }),
            "{case}"
        );
    }
}

#[test]
fn a_failure_is_reported_against_whom_the_python_names() {
    let v = vectors();
    for case in v["senders"].as_array().unwrap() {
        let got = failed::sender(
            case["identity"].as_str().unwrap(),
            case["checked"].as_bool().unwrap(),
        );
        let claimed = got
            .claimed
            .map_or_else(|| json!({}), |c| json!({"claimed_sender": c}));
        assert_eq!(
            json!([got.identity, got.audited, claimed]),
            json!([case["reported"], case["audited"], case["claimed"]]),
            "{case}"
        );
    }
}

#[test]
fn a_failure_is_reported_when_the_python_reports_it() {
    let v = vectors();
    assert_eq!(v["max_failed_tracked"], json!(MAX_FAILED_TRACKED));
    for run in v["reports"].as_array().unwrap() {
        let cap = usize::try_from(run["cap"].as_u64().unwrap()).unwrap();
        let mut reports = Reports::with_cap(cap);
        for step in run["steps"].as_array().unwrap() {
            let (group, identity) = (
                step["group"].as_str().unwrap(),
                step["identity"].as_str().unwrap(),
            );
            let now = step["now"].as_i64().unwrap();
            let count = reports.report(group, identity, now, step["window"].as_i64().unwrap());
            reports.counted(group, identity, now, count.is_some());
            let tracked: Vec<Value> = reports
                .tracked()
                .into_iter()
                .map(|(g, i, last, since)| json!([g, i, last, since]))
                .collect();
            assert_eq!(
                json!({"count": count, "tracked": tracked}),
                json!({"count": step["count"], "tracked": step["tracked"]}),
                "cap {cap}, {step}"
            );
        }
    }
}
