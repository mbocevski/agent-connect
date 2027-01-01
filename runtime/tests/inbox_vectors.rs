//! Contract vector `testdata/runtime-inbox.json`: the typed store's inbox
//! functions answer and store exactly what the Python store's do
//! (`agentconnect.store`), call by call, on the same copy of the
//! data-directory fixture: the rows of `inbox`, `inbox_acks`,
//! `inbox_pending_bytes` and `hops` as stored, byte counts included (ADR-011:
//! one database for both runtimes).

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::limits::MAX_DEPTH;
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson;
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::inbox::{self, InboxRow};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 4] = [
    ("inbox", "seq"),
    ("inbox_acks", "inbox_seq, adapter"),
    ("inbox_pending_bytes", "group_id"),
    ("hops", "group_id, msg_id"),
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

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        other => panic!("a column the inbox tables don't hold: {other:?}"),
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

fn row(r: Option<InboxRow>) -> Value {
    r.map_or(Value::Null, |r| {
        json!({
            "seq": r.seq,
            "sender": r.sender,
            "msg_id": r.msg_id,
            "group_id": r.group_id,
            "delivery": r.delivery.as_ref().map(Value::from),
            "state": r.state,
        })
    })
}

fn s<'a>(args: &'a Value, key: &str) -> &'a str {
    args[key].as_str().unwrap()
}

fn opt<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args[key].as_str()
}

fn n(args: &Value, key: &str) -> i64 {
    args[key].as_i64().unwrap()
}

fn strs(args: &Value, key: &str) -> Vec<String> {
    args[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}

/// One step, run as the Python store ran it: its answer, as JSON.
fn run(tx: &mut dyn Tx, op: &str, a: &Value) -> Result<Value, StorageError> {
    Ok(match op {
        "record" => {
            let delivery =
                opt(a, "delivery").map(|d| pyjson::loads(d.as_bytes(), MAX_DEPTH).unwrap());
            inbox::record(
                tx,
                s(a, "sender"),
                s(a, "msg_id"),
                opt(a, "group_id"),
                s(a, "state"),
                n(a, "now"),
                delivery.as_ref(),
                a["hop"].as_i64(),
            )?;
            Value::Null
        }
        "seq" => json!(inbox::seq(tx, s(a, "sender"), s(a, "msg_id"))?),
        "get" => row(inbox::get(tx, n(a, "seq"))?),
        "state" => json!(inbox::state(tx, s(a, "sender"), s(a, "msg_id"))?),
        "row_state" => json!(inbox::row_state(tx, n(a, "seq"))?),
        "pending_load" => {
            let (bytes, oldest) = inbox::pending_load(tx, s(a, "group_id"))?;
            json!([bytes, oldest])
        }
        "mark_unacked" => {
            inbox::mark_unacked(tx, s(a, "sender"), s(a, "msg_id"))?;
            Value::Null
        }
        "take_unacked" => json!(inbox::take_unacked(
            tx,
            s(a, "group_id"),
            a["pending_too"].as_bool().unwrap()
        )?),
        "delivery_pending" => json!(inbox::delivery_pending(
            tx,
            s(a, "group_id"),
            s(a, "identity"),
            s(a, "msg_id")
        )?),
        "pending" => {
            let limit = Some(n(a, "limit")).filter(|l| *l >= 0);
            let rows = inbox::pending(
                tx,
                opt(a, "group_id"),
                limit,
                opt(a, "adapter"),
                n(a, "after"),
            )?;
            Value::Array(rows.into_iter().map(|r| row(Some(r))).collect())
        }
        "pending_groups" => json!(inbox::pending_groups(tx)?),
        "mark_delivered" => {
            let targets = strs(a, "targets");
            let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
            json!(inbox::mark_delivered(
                tx,
                n(a, "seq"),
                s(a, "adapter"),
                &targets
            )?)
        }
        "delivered_to" => json!(inbox::delivered_to(tx, n(a, "seq"), s(a, "adapter"))?),
        "settle" => {
            let targets = strs(a, "targets");
            let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
            json!(inbox::settle(tx, s(a, "group_id"), &targets)?)
        }
        "set_state" => {
            inbox::set_state(tx, n(a, "seq"), s(a, "state"))?;
            Value::Null
        }
        "record_hop" => {
            inbox::record_hop(
                tx,
                s(a, "group_id"),
                s(a, "msg_id"),
                n(a, "hop"),
                n(a, "now"),
            )?;
            Value::Null
        }
        "hops" => {
            let ids = strs(a, "msg_ids");
            let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
            json!(inbox::hops(tx, s(a, "group_id"), &ids)?)
        }
        "end" => Value::Null,
        other => panic!("an unknown step: {other}"),
    })
}

/// An id that is known already keeps its first hop, unless a resume marked it
/// as from before: then it takes the new message's hop, and keeps that.
#[test]
fn an_id_known_already_keeps_its_first_hop_unless_from_before() {
    let (_dir, store) = open();
    let hop = |hop: i64| {
        store
            .transaction(|tx| {
                inbox::record_hop(tx, "g", "m", hop, 0)?;
                inbox::hops(tx, "g", &["m"])
            })
            .unwrap()
    };
    assert_eq!([3, 1, 5].map(hop), [vec![3], vec![3], vec![3]]);
    store
        .transaction(|tx| inbox::mark_from_before(tx, "g", &[]))
        .unwrap();
    assert_eq!(
        [inbox::FROM_BEFORE, 0, 5].map(hop),
        [vec![-1], vec![0], vec![0]]
    );
}

#[test]
fn the_inbox_answers_and_stores_as_the_python() {
    let path = testdata("runtime-inbox.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() > 300);
    let (_dir, store) = open();
    for (i, step) in steps.iter().enumerate() {
        let op = step["op"].as_str().unwrap();
        let got = store.transaction(|tx| run(tx, op, &step["args"])).unwrap();
        assert_eq!(got, step["result"], "step {i}: {op} {}", step["args"]);
        if let Some(want) = step.get("tables") {
            let have = store.transaction(|tx| Ok(tables(tx))).unwrap();
            assert_eq!(&have, want, "step {i}: the tables after {op}");
        }
    }
}
