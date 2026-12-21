//! Contract vector `testdata/runtime-a2a-store.json`: the A2A adapter's task
//! map and seen set (`store::a2a`) answer and write as the Python store
//! does: seeded runs on a copy of the data-directory fixture, each call's
//! answer and the two tables after it. The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlValue, Storage as _, Tx};
use agentconnect_runtime::store::a2a;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 2] = [
    (
        "a2a_agent_tasks",
        "SELECT * FROM a2a_agent_tasks ORDER BY task_id",
    ),
    ("a2a_seen", "SELECT * FROM a2a_seen ORDER BY h"),
];

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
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

fn run(tx: &mut dyn Tx, op: &str, a: &Value) -> Value {
    let s = |k: &str| a[k].as_str().unwrap();
    let n = |k: &str| a[k].as_i64().unwrap();
    match op {
        "a2a_task_put" => {
            a2a::task_put(
                tx,
                s("task_id"),
                s("group_id"),
                s("requester"),
                s("instance"),
                s("msg_id"),
                n("now"),
                n("keep"),
            )
            .unwrap();
            Value::Null
        }
        "a2a_task" => match a2a::task(&*tx, s("task_id")).unwrap() {
            Some((g, r, i, m)) => json!([g, r, i, m]),
            None => Value::Null,
        },
        "a2a_seen_has" => json!(a2a::seen_has(&*tx, s("h")).unwrap()),
        "a2a_seen_last" => json!(a2a::seen_last(&*tx).unwrap()),
        "a2a_seen_add" => {
            a2a::seen_add(tx, s("h"), n("n")).unwrap();
            Value::Null
        }
        "a2a_seen_prune" => {
            a2a::seen_prune(tx, n("upto")).unwrap();
            Value::Null
        }
        other => panic!("a call: {other}"),
    }
}

#[test]
fn the_a2a_task_map_and_seen_set_are_the_pythons_after_every_call() {
    let v: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("runtime-a2a-store.json")).unwrap())
            .unwrap();
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    for story in v["runs"].as_array().unwrap() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["mls.sqlite3", "daemon.sqlite3"] {
            std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
        }
        let store = DataDir::open(dir.path(), &keys).unwrap().daemon;
        for (i, step) in story["steps"].as_array().unwrap().iter().enumerate() {
            let op = step["op"].as_str().unwrap();
            let (got, now) = store
                .transaction(|tx| {
                    let got = run(tx, op, &step["args"]);
                    Ok((got, tables(&*tx)))
                })
                .unwrap();
            assert_eq!(got, step["result"], "step {i}: {op} {}", step["args"]);
            assert_eq!(
                digest(&now),
                step["digest"].as_str().unwrap(),
                "step {i}: {op} {}",
                step["args"]
            );
        }
        let end = store.transaction(|tx| Ok(tables(&*tx))).unwrap();
        assert_eq!(end, story["tables"]);
    }
}
