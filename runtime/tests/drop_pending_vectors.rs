//! The end of a sender's connection drops the pending deliveries the Python
//! engine drops, with the same audit fields (`runtime-drop-pending.json`);
//! and, where the Python raises on a stored delivery it can't read, drops
//! that row too (deliberate).

use std::collections::BTreeSet;
use std::path::Path;

use agentconnect_runtime::deliver::{Row, sent_by};
use agentconnect_runtime::pyjson::Json;
use serde_json::{Value, json};

#[test]
fn the_drops_are_the_pythons() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-drop-pending.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (mut dropping, mut raising) = (0, 0);
    for (n, case) in vectors["cases"].as_array().unwrap().iter().enumerate() {
        let rows: Vec<Row> = case["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| Row {
                seq: r["seq"].as_i64().unwrap(),
                sender: String::new(),
                msg_id: r["msg_id"].as_str().unwrap().to_owned(),
                group_id: r["group_id"].as_str().map(str::to_owned),
                delivery: (!r["delivery"].is_null()).then(|| Json::from(&r["delivery"])),
            })
            .collect();
        let instances: Option<BTreeSet<String>> = case["instances"]
            .as_array()
            .map(|a| a.iter().map(|i| i.as_str().unwrap().to_owned()).collect());
        let identity = case["identity"].as_str().unwrap();
        let sent = sent_by(&rows, identity, instances.as_ref());
        let unreadable: Vec<i64> = sent.unreadable.iter().map(|u| u.seq).collect();
        let want: Vec<i64> = case["unreadable"]
            .as_array()
            .map(|a| a.iter().map(|s| s.as_i64().unwrap()).collect())
            .unwrap_or_default();
        assert_eq!(unreadable, want, "case {n}: the unreadable rows");
        if !unreadable.is_empty() {
            // Deliberate: the Python raises, and its step keeps nothing.
            raising += 1;
            assert_eq!(case["raises"], true, "case {n}: the Python read it");
        }
        if !sent.dropped.is_empty() {
            dropping += 1;
        }
        let got: Vec<Value> = sent
            .dropped
            .iter()
            .map(|d| {
                json!({
                    "seq": d.seq, "msg_id": d.msg_id, "kind": d.kind, "size": d.size,
                    "sender": identity, "reason": "connection_ending",
                })
            })
            .collect();
        assert_eq!(Value::from(got), case["dropped"], "case {n}: {case}");
    }
    assert!(
        dropping > 0 && raising > 0,
        "{dropping} dropping, {raising} raising"
    );
}
