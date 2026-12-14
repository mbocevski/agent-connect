//! The human's reads of the audit log and a group's transcript on the Rust
//! runtime answer what the Python's routes do (`runtime-journal-read.json`),
//! on seeded copies of the data-directory fixture: each read's answer, or
//! the refusal of a transcript of a group that isn't active.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::node::api::journal;
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlValue, Storage as _};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a parameter the seed doesn't use: {other}"),
    }
}

#[test]
fn the_journal_reads_are_the_pythons() {
    let vectors: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-journal-read.json")).unwrap(),
    )
    .unwrap();
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let mut reads = 0;
    for (c, case) in vectors["cases"].as_array().unwrap().iter().enumerate() {
        let dir = tempfile::tempdir().unwrap();
        for f in ["mls.sqlite3", "daemon.sqlite3"] {
            std::fs::copy(testdata("data-dir").join(f), dir.path().join(f)).unwrap();
        }
        let store = DataDir::open(dir.path(), &keys).unwrap().daemon;
        store
            .transaction(|tx| {
                for s in case["seed_sql"].as_array().unwrap() {
                    let params: Vec<SqlValue> =
                        s[1].as_array().unwrap().iter().map(sql_value).collect();
                    tx.execute(s[0].as_str().unwrap(), &params)?;
                }
                Ok(())
            })
            .unwrap();
        for read in case["reads"].as_array().unwrap() {
            let group = read["group_id"].as_str();
            let after = read["after"].as_i64().unwrap();
            let got = store
                .transaction(|tx| match read["route"].as_str().unwrap() {
                    "audit" => {
                        journal::audit(tx, group, after).map(|j| json!({"ok": Value::from(&j)}))
                    }
                    _ => journal::transcript(tx, group.unwrap(), after).map(|j| match j {
                        Some(j) => json!({"ok": Value::from(&j)}),
                        None => json!({"error": "not_found", "message": "no such active group"}),
                    }),
                })
                .unwrap();
            assert_eq!(got, read["answer"], "case {c}, {read}");
            reads += 1;
        }
    }
    assert!(reads > 100, "the generator's reads");
}
