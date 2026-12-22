//! Contract vector `testdata/runtime-a2a-context.json`: the node's store
//! keeps and withdraws the A2A adapter's context as the Python adapter's
//! `_remember` and `withdraw` do (`runtime/src/store/a2a_context.rs`): each
//! step's entries in order, the cap, and what a withdrawal answers.

use std::collections::BTreeSet;
use std::path::Path;

use agentconnect_runtime::platform::{MemoryStorage, Storage};
use agentconnect_runtime::store::a2a_context::{self, Withdrawn};
use agentconnect_runtime::store::schema;
use serde_json::Value;

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-a2a-context.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

/// The adapter that keeps it.
const ADAPTER: &str = "a2a";

/// The groups that have a row, and each group's entries.
fn groups(db: &MemoryStorage) -> BTreeSet<String> {
    db.transaction(|tx| tx.query("SELECT DISTINCT group_id FROM a2a_context", &[]))
        .unwrap()
        .into_iter()
        .map(|row| match &row[0] {
            agentconnect_runtime::platform::SqlValue::Text(t) => t.clone(),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn the_node_keeps_and_withdraws_the_context_as_the_python_adapter_does() {
    let file = vectors();
    for (name, case) in file["cases"].as_object().unwrap() {
        let db = MemoryStorage::new();
        schema::prepare(&db).unwrap();
        let cap = usize::try_from(case["cap"].as_u64().unwrap()).unwrap();
        for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let label = format!("{name} step {i}");
            if s(&step["op"]) == "remember" {
                let d = &step["delivery"];
                db.transaction(|tx| {
                    a2a_context::keep(
                        tx,
                        ADAPTER,
                        s(&d["group"]),
                        s(&d["sender"]),
                        s(&d["instance"]),
                        s(&d["msg_id"]),
                        s(&step["entry"]),
                        cap,
                    )
                })
                .unwrap();
            } else {
                let instances: Option<BTreeSet<String>> = step["instances"]
                    .as_array()
                    .map(|a| a.iter().map(|i| s(i).to_owned()).collect());
                let gone = db
                    .transaction(|tx| {
                        a2a_context::withdraw(
                            tx,
                            s(&step["group"]),
                            s(&step["identity"]),
                            instances.as_ref(),
                        )
                    })
                    .unwrap();
                let want: Vec<Withdrawn> = step["withdrawn"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|w| Withdrawn {
                        msg_id: s(&w["msg_id"]).to_owned(),
                        kind: "a2a.message",
                        size: w["size"].as_i64().unwrap(),
                    })
                    .collect();
                assert_eq!(gone, want, "{label}");
                for w in step["withdrawn"].as_array().unwrap() {
                    assert_eq!(s(&w["kind"]), "a2a.message", "{label}");
                }
            }
            let after = step["after"].as_object().unwrap();
            for (group, entries) in after {
                let want: Vec<String> = entries
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| s(e).to_owned())
                    .collect();
                let got = db
                    .transaction(|tx| a2a_context::entries(tx, ADAPTER, group))
                    .unwrap();
                assert_eq!(got, want, "{label}: {group}");
            }
            let listed: BTreeSet<String> = after.keys().cloned().collect();
            assert!(groups(&db).is_subset(&listed), "{label}: no other group");
        }
    }
}

/// Clearing forgets every group's context, as a restart forgets the
/// Python adapter's.
#[test]
fn clearing_forgets_every_groups_context() {
    let db = MemoryStorage::new();
    schema::prepare(&db).unwrap();
    db.transaction(|tx| {
        a2a_context::keep(tx, ADAPTER, "g1", "ac:v0:a", "i", "m1", "{}", 5)?;
        a2a_context::keep(tx, ADAPTER, "g2", "ac:v0:a", "i", "m2", "{}", 5)?;
        a2a_context::clear(tx)
    })
    .unwrap();
    assert_eq!(groups(&db), BTreeSet::new());
}
