//! Contract vector `testdata/runtime-sas-store.json`: the typed store's SAS
//! functions answer and store exactly what the Python store's do
//! (`agentconnect.store`), call by call, on the same copy of the
//! data-directory fixture: the rows of `sas_answered`, `sas_sent` and
//! `sas_warnings` as stored, the committers' JSON text included (ADR-011:
//! one database for both runtimes). The Python side is
//! `daemon/tests/test_sas_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::sas::{self, Sent};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 3] = [
    ("sas_answered", "group_id, epoch, commitment"),
    ("sas_sent", "group_id, commitment"),
    ("sas_warnings", "group_id, peer"),
];

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn open() -> (tempfile::TempDir, Store<SqlCipherStorage>) {
    let dir = tempfile::tempdir().unwrap();
    for name in ["mls.sqlite3", "daemon.sqlite3"] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let data = DataDir::open(dir.path(), &keys).unwrap();
    (dir, Store::new(data.daemon))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        SqlValue::Blob(b) => json!({ "hex": hex(b) }),
        other => panic!("a column the SAS tables don't hold: {other:?}"),
    }
}

fn tables(tx: &dyn Tx) -> Value {
    let mut out = serde_json::Map::new();
    for (table, order) in TABLES {
        let rows = tx
            .query(&format!("SELECT * FROM {table} ORDER BY {order}"), &[])
            .unwrap();
        let rows: Vec<Value> = rows
            .iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect();
        out.insert(table.into(), Value::Array(rows));
    }
    Value::Object(out)
}

fn step(tx: &mut dyn Tx, op: &str, args: &Value) -> Result<Value, StorageError> {
    let s = |name: &str| args[name].as_str().unwrap().to_owned();
    let u = |name: &str| args[name].as_u64().unwrap();
    let c = || unhex(args["commitment"].as_str().unwrap());
    Ok(match op {
        "answered" => sas::answered(tx, &s("group_id"), u("epoch"), &c())?.into(),
        "add_answered" => {
            sas::add_answered(tx, &s("group_id"), u("epoch"), &c())?;
            Value::Null
        }
        "forget_answered" => {
            sas::forget_answered(tx, &s("group_id"), u("epoch"))?;
            Value::Null
        }
        "add_sent" => {
            let sent = Sent {
                group_id: s("group_id"),
                epoch: u("epoch"),
                peer: s("peer"),
                commitment: c(),
                at: args["at"].as_i64().unwrap(),
            };
            sas::add_sent(tx, &sent)?;
            Value::Null
        }
        "forget_sent" => {
            sas::forget_sent(tx, &s("group_id"), &c())?;
            Value::Null
        }
        "forget_sent_before" => {
            sas::forget_sent_before(tx, &s("group_id"), u("epoch"))?;
            Value::Null
        }
        "forget_all_sent" => {
            sas::forget_all_sent(tx)?;
            Value::Null
        }
        "sent" => {
            let mut rows = sas::sent(tx)?;
            rows.sort_by(|a, b| (&a.group_id, &a.commitment).cmp(&(&b.group_id, &b.commitment)));
            Value::Array(
                rows.iter()
                    .map(|r| {
                        json!({
                            "group_id": r.group_id,
                            "epoch": r.epoch,
                            "peer": r.peer,
                            "commitment": hex(&r.commitment),
                            "at": r.at,
                        })
                    })
                    .collect(),
            )
        }
        "warnings" => {
            let (count, committers) = sas::warnings(tx, &s("group_id"), &s("peer"))?;
            json!([count, committers])
        }
        "set_warnings" => {
            let committers: Vec<String> =
                serde_json::from_value(args["committers"].clone()).unwrap();
            sas::set_warnings(
                tx,
                &s("group_id"),
                &s("peer"),
                args["count"].as_i64().unwrap(),
                &committers,
            )?;
            Value::Null
        }
        "end" => Value::Null,
        other => panic!("unknown op {other}"),
    })
}

#[test]
fn the_sas_tables_are_the_pythons_call_by_call() {
    let v: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("runtime-sas-store.json")).unwrap())
            .unwrap();
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() > 100);
    let (_dir, store) = open();
    for (i, s) in steps.iter().enumerate() {
        let (got, rows) = store
            .transaction(|tx| {
                let got = step(tx, s["op"].as_str().unwrap(), &s["args"])?;
                Ok((got, tables(tx)))
            })
            .unwrap();
        assert_eq!(got, s["result"], "step {i}: {s}");
        if let Some(expected) = s.get("tables") {
            assert_eq!(&rows, expected, "step {i}: tables");
        }
    }
}

#[test]
fn a_row_the_python_store_wouldnt_write_is_refused() {
    let (_dir, store) = open();
    let g = "gSASAAAAAAAAAAAAAAAAAA";
    store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO sas_warnings (group_id, peer, count, committers) VALUES (?, 'p', 1, '[1]')",
                &[SqlValue::Text(g.into())],
            )?;
            assert!(sas::warnings(tx, g, "p").is_err(), "a committer that isn't text");
            tx.execute(
                "UPDATE sas_warnings SET committers = 'x' WHERE group_id = ?",
                &[SqlValue::Text(g.into())],
            )?;
            assert!(sas::warnings(tx, g, "p").is_err(), "committers that aren't JSON");
            tx.execute(
                "INSERT INTO sas_sent (group_id, epoch, peer, commitment, at) VALUES (?, -1, 'p', x'00', 0)",
                &[SqlValue::Text(g.into())],
            )?;
            assert!(sas::sent(tx).is_err(), "a negative epoch");
            tx.execute(
                "UPDATE sas_sent SET epoch = 1, commitment = 'text' WHERE group_id = ?",
                &[SqlValue::Text(g.into())],
            )?;
            assert!(sas::sent(tx).is_err(), "a commitment that isn't a blob");
            assert!(sas::answered(tx, g, u64::MAX, &[0]).is_err());
            assert!(sas::add_answered(tx, g, u64::MAX, &[0]).is_err());
            assert!(sas::forget_answered(tx, g, u64::MAX).is_err());
            assert!(sas::forget_sent_before(tx, g, u64::MAX).is_err());
            let past = Sent {
                group_id: g.into(),
                epoch: u64::MAX,
                peer: "p".into(),
                commitment: vec![0],
                at: 0,
            };
            assert!(sas::add_sent(tx, &past).is_err());
            Ok(())
        })
        .unwrap();
}
