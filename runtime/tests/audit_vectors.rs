//! Contract vector `testdata/runtime-audit.json`: the audit log's rows are
//! written and trimmed as the Python store does it (`Store.audit_add`,
//! `audit_class`, `_water_level`): each row's class, the per-group trim's cut
//! per sender, and seeded runs on a copy of the data-directory fixture whose
//! `audit` and `audit_suppressed` match the Python's after every call.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlValue, Storage as _, Tx};
use agentconnect_runtime::store::policy::{self, AuditKeep, AuditRow};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 2] = [
    (
        "audit",
        "SELECT seq, group_id, at, direction, sender, msg_id, kind, size, decision, \
         reason, class FROM audit ORDER BY seq",
    ),
    (
        "audit_suppressed",
        "SELECT * FROM audit_suppressed ORDER BY group_id, sender, decision",
    ),
];

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn vectors() -> Value {
    serde_json::from_str(&std::fs::read_to_string(testdata("runtime-audit.json")).unwrap()).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        other => panic!("a column these tables don't hold: {other:?}"),
    }
}

fn tables(tx: &dyn Tx) -> Value {
    let mut out = serde_json::Map::new();
    for (table, query) in TABLES {
        let rows = tx.query(query, &[]).unwrap();
        out.insert(
            table.into(),
            Value::Array(
                rows.iter()
                    .map(|r| Value::Array(r.iter().map(cell).collect()))
                    .collect(),
            ),
        );
    }
    Value::Object(out)
}

/// The tables' SHA-256 as the Python takes it: over their compact JSON,
/// keys sorted (the rows are arrays, so only the table names are keys).
fn digest(tables: &Value) -> String {
    let mut names: Vec<&String> = tables.as_object().unwrap().keys().collect();
    names.sort();
    let body: Vec<String> = names
        .iter()
        .map(|n| format!("{}:{}", json!(n), tables[n.as_str()]))
        .collect();
    hex(&Sha256::digest(
        format!("{{{}}}", body.join(",")).as_bytes(),
    ))
}

#[test]
fn each_row_takes_the_class_the_python_gives_it() {
    let cases = vectors()["classes"].as_array().unwrap().clone();
    assert!(cases.len() > 500);
    for c in &cases {
        let got = policy::audit_class(
            c["group_id"].as_str().unwrap(),
            c["decision"].as_str().unwrap(),
            c["kind"].as_str().unwrap(),
            c["reason"].as_str().unwrap(),
        );
        assert_eq!(got, c["class"].as_str().unwrap(), "{c}");
    }
}

#[test]
fn the_per_group_trim_cuts_each_sender_as_the_python_does() {
    for c in vectors()["water_level"].as_array().unwrap() {
        let counts: Vec<i64> = c["counts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_i64().unwrap())
            .collect();
        let cut = policy::water_level(&counts, c["target"].as_i64().unwrap());
        assert_eq!(json!(cut), c["cut"], "{c}");
    }
}

#[test]
fn the_audit_log_is_the_pythons_after_every_row() {
    let runs = vectors()["runs"].as_array().unwrap().clone();
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let mut suppressed = 0;
    for run in &runs {
        let dir = tempfile::tempdir().unwrap();
        for name in ["mls.sqlite3", "daemon.sqlite3"] {
            std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
        }
        let store = DataDir::open(dir.path(), &keys).unwrap().daemon;
        let limit = |k: &str| run["limits"][k].as_i64();
        let keep = AuditKeep {
            total: limit("keep"),
            group: limit("keep_group"),
            sender: limit("keep_sender"),
        };
        for (i, step) in run["steps"].as_array().unwrap().iter().enumerate() {
            let c = &step["call"];
            let s = |k: &str| c[k].as_str().unwrap();
            let row = AuditRow {
                group_id: s("group_id"),
                at: c["at"].as_i64().unwrap(),
                direction: s("direction"),
                sender: s("sender"),
                msg_id: s("msg_id"),
                kind: s("kind"),
                size: c["size"].as_i64().unwrap(),
                decision: s("decision"),
                reason: s("reason"),
                names: None,
            };
            let got = store
                .transaction(|tx| {
                    policy::audit_add(tx, &row, keep)?;
                    Ok(tables(tx))
                })
                .unwrap();
            assert_eq!(
                digest(&got),
                step["digest"].as_str().unwrap(),
                "step {i}: {c}"
            );
        }
        let end = store.transaction(|tx| Ok(tables(&*tx))).unwrap();
        assert_eq!(end, run["tables"]);
        suppressed += end["audit_suppressed"].as_array().unwrap().len();
    }
    assert!(suppressed > 0, "a flood is suppressed in some run");
}
