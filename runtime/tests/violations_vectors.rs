//! Contract vector `testdata/runtime-violations.json`: the safety policy's
//! violation counters count, alert, evict and forget as the Python's
//! (`SafetyPolicy.violation`, `.violations`, `.forget_group`, `.purge`). A
//! counter forgotten early would let a sender start a fresh window, so
//! every step's whole state is compared. The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::collections::HashMap;

use agentconnect_runtime::violations::{
    Alert, MAX_TRACKED, PURGE_EVERY_SECS, VIOLATIONS, Violations,
};
use serde_json::Value;

fn alert_of(v: &Value) -> Option<Alert> {
    (!v.is_null()).then(|| Alert {
        sender: v["sender"].as_str().unwrap().into(),
        count: usize::try_from(v["count"].as_u64().unwrap()).unwrap(),
        threshold: v["threshold"].as_i64().unwrap(),
        window_secs: v["window_secs"].as_i64().unwrap(),
        last_reason: v["last_reason"].as_str().unwrap().into(),
    })
}

fn state_of(v: &Value) -> Vec<(String, String, Vec<i64>, Option<i64>)> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c[0].as_str().unwrap().into(),
                c[1].as_str().unwrap().into(),
                c[2].as_array()
                    .unwrap()
                    .iter()
                    .map(|t| t.as_i64().unwrap())
                    .collect(),
                c[3].as_i64(),
            )
        })
        .collect()
}

#[test]
fn violations_are_counted_alerted_and_forgotten_as_the_python_does() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-violations.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let reasons: Vec<&str> = v["violations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    assert_eq!(reasons, VIOLATIONS);
    assert_eq!(v["max_tracked"].as_u64(), Some(MAX_TRACKED as u64));
    assert_eq!(v["purge_every_secs"].as_i64(), Some(PURGE_EVERY_SECS));
    let (mut alerts, mut purges, mut evicting) = (0, 0, 0);
    for seq in v["sequences"].as_array().unwrap() {
        let max_tracked = usize::try_from(seq["max_tracked"].as_u64().unwrap()).unwrap();
        evicting += usize::from(max_tracked < MAX_TRACKED);
        let mut counters = Violations::new(max_tracked);
        let mut now = seq["start"].as_i64().unwrap();
        // Each group's (threshold, window).
        let mut settings: HashMap<String, (i64, i64)> = HashMap::new();
        for step in seq["steps"].as_array().unwrap() {
            now += step["advance"].as_i64().unwrap();
            let group = step["group"].as_str().unwrap();
            if step["op"] == "update" {
                let change = &step["change"];
                settings.insert(
                    group.into(),
                    (
                        change["violation_threshold"].as_i64().unwrap(),
                        change["violation_window_secs"].as_i64().unwrap(),
                    ),
                );
                continue;
            }
            let sender = step["sender"].as_str().unwrap();
            let (threshold, window) = settings[group];
            match step["op"].as_str().unwrap() {
                "violation" => {
                    let reason = step["reason"].as_str().unwrap();
                    let got = counters.violation(group, sender, reason, now, threshold, window);
                    alerts += usize::from(got.is_some());
                    assert_eq!(got, alert_of(&step["alert"]), "{step}");
                }
                "violations" => {
                    let got = counters.violations(group, sender, now, window);
                    assert_eq!(got as u64, step["count"].as_u64().unwrap(), "{step}");
                }
                "forget_group" => counters.forget_group(group),
                _ => {
                    let ran = counters.purge_due(now);
                    if ran {
                        counters.prune(now, &|g: &str| settings[g].1);
                    }
                    purges += usize::from(ran);
                    assert_eq!(ran, step["ran"].as_bool().unwrap(), "{step}");
                }
            }
            assert_eq!(counters.snapshot(), state_of(&step["state"]), "{step}");
        }
    }
    assert!(
        alerts > 100 && purges > 100 && evicting > 10,
        "{alerts} {purges} {evicting}"
    );
}
