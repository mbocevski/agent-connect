//! Contract vector `testdata/runtime-queue.json`: the typed store's queue,
//! handled-ids and feed functions answer and store exactly what the Python
//! store's do (`agentconnect.store`), call by call, on the same copy of the
//! data-directory fixture: the rows of `adapter_events`, `handled`, `feed`
//! and `feed_restricted` and the feeds' purge marks as stored, payloads in
//! `json.dumps(..., sort_keys=True)`'s text (ADR-011: one database for both
//! runtimes). The Python side is `daemon/tests/test_runtime_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::limits::MAX_DEPTH;
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::queue::{self, Audience};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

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
        other => panic!("a column these tables don't hold: {other:?}"),
    }
}

fn rows(tx: &dyn Tx, sql: &str) -> Value {
    Value::Array(
        tx.query(sql, &[])
            .unwrap()
            .iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect(),
    )
}

fn tables(tx: &dyn Tx) -> Value {
    json!({
        "adapter_events": rows(tx, "SELECT * FROM adapter_events ORDER BY seq"),
        "handled": rows(tx, "SELECT * FROM handled ORDER BY seq"),
        "feed": rows(tx, "SELECT * FROM feed ORDER BY seq"),
        "feed_restricted": rows(tx, "SELECT * FROM feed_restricted ORDER BY seq"),
        "kv": rows(tx, "SELECT key, value FROM kv WHERE key LIKE 'feed_%' ORDER BY key"),
    })
}

fn pairs(items: Vec<(i64, Json)>) -> Value {
    Value::Array(
        items
            .into_iter()
            .map(|(seq, p)| json!([seq, Value::from(&p)]))
            .collect(),
    )
}

fn s<'a>(a: &'a Value, key: &str) -> &'a str {
    a[key].as_str().unwrap()
}

fn n(a: &Value, key: &str) -> i64 {
    a[key].as_i64().unwrap()
}

fn audience(a: &Value) -> Audience {
    match s(a, "audience") {
        "agent" => Audience::Agent,
        "restricted" => Audience::Restricted,
        other => panic!("an unknown audience: {other}"),
    }
}

fn payload(a: &Value) -> Json {
    pyjson::loads(s(a, "payload").as_bytes(), MAX_DEPTH).unwrap()
}

/// One step, run as the Python store ran it: its answer, as JSON.
fn run(tx: &mut dyn Tx, op: &str, a: &Value) -> Result<Value, StorageError> {
    let group = a["group_id"].as_str();
    let instances: Option<Vec<&str>> = a["instances"]
        .as_array()
        .map(|i| i.iter().map(|v| v.as_str().unwrap()).collect());
    Ok(match op {
        "add" => json!(queue::add(
            tx,
            s(a, "adapter"),
            s(a, "event_id"),
            &payload(a),
            n(a, "keep"),
            a["addressed"].as_bool().unwrap(),
        )?),
        "of" => pairs(queue::of(tx, s(a, "adapter"), group, n(a, "limit"))?),
        "groups" => json!(queue::groups(tx, s(a, "adapter"))?),
        "done" => {
            queue::done(tx, n(a, "seq"))?;
            Value::Null
        }
        "rows" => {
            let skip: Vec<i64> = a["skip"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_i64().unwrap())
                .collect();
            pairs(queue::rows(
                tx,
                s(a, "adapter"),
                group,
                &skip,
                n(a, "limit"),
                a["addressed"].as_bool().unwrap(),
                a["before"].as_i64(),
            )?)
        }
        "withdraw" => pairs(queue::withdraw(
            tx,
            s(a, "adapter"),
            s(a, "group_id"),
            s(a, "identity"),
            instances.as_deref(),
        )?),
        "finish" => json!(queue::finish(tx, s(a, "adapter"), n(a, "seq"))?),
        "handled_has" => json!(queue::handled_has(tx, s(a, "key"))?),
        "handled_add" => {
            queue::handled_add(tx, s(a, "key"), n(a, "keep"))?;
            Value::Null
        }
        "feed_add" => json!(queue::feed_add(
            tx,
            audience(a),
            s(a, "key"),
            group,
            &payload(a),
            n(a, "now"),
            n(a, "keep"),
        )?),
        "feed_purge" => json!(queue::feed_purge(tx, audience(a), n(a, "before"))?),
        "feed_purged" => json!(queue::feed_purged(tx, audience(a))?),
        "feed_withdraw" => pairs(queue::feed_withdraw(
            tx,
            audience(a),
            s(a, "group_id"),
            s(a, "identity"),
            instances.as_deref(),
        )?),
        "feed_since" => Value::Array(
            queue::feed_since(tx, audience(a), n(a, "after"), group, n(a, "limit"))?
                .into_iter()
                .map(|(seq, g, p)| json!([seq, g, Value::from(&p)]))
                .collect(),
        ),
        "feed_last" => json!(queue::feed_last(tx, audience(a))?),
        "end" => Value::Null,
        other => panic!("an unknown step: {other}"),
    })
}

#[test]
fn the_queue_and_feeds_answer_and_store_as_the_python() {
    let path = testdata("runtime-queue.json");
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
