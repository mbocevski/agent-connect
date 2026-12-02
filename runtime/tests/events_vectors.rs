//! Contract vector `testdata/runtime-events.json`: the typed store's event
//! functions answer and store exactly what the Python store's do
//! (`agentconnect.store`), call by call, on the same copy of the
//! data-directory fixture: the rows of `events` and `event_acks` and the
//! events' `kv` keys as stored, both agents' sequences and the purge marks
//! included (ADR-011: one database for both runtimes). The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::limits::MAX_DEPTH;
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson;
use agentconnect_runtime::store::events::{self, Event};
use agentconnect_runtime::store::{Store, kv};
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
        other => panic!("a column the event tables don't hold: {other:?}"),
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
        "events": rows(tx, "SELECT * FROM events ORDER BY seq"),
        "event_acks": rows(tx, "SELECT * FROM event_acks ORDER BY event_id, adapter"),
        "kv": rows(
            tx,
            "SELECT key, value FROM kv WHERE key LIKE 'events/%' \
             OR key = 'schema/agent_seq' ORDER BY key",
        ),
    })
}

fn listed(events: Vec<Event>) -> Value {
    Value::Array(
        events
            .into_iter()
            .map(|e| {
                json!({
                    "seq": e.seq,
                    "group_id": e.group_id,
                    "type": e.kind,
                    "data": Value::from(&e.data),
                    "at": e.at,
                    "event_id": e.event_id,
                })
            })
            .collect(),
    )
}

fn s<'a>(a: &'a Value, key: &str) -> &'a str {
    a[key].as_str().unwrap()
}

fn n(a: &Value, key: &str) -> i64 {
    a[key].as_i64().unwrap()
}

fn b(a: &Value, key: &str) -> bool {
    a[key].as_bool().unwrap()
}

fn strs(a: &Value, key: &str) -> Vec<String> {
    a[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}

/// One step, run as the Python store ran it: its answer, as JSON.
fn run(tx: &mut dyn Tx, op: &str, a: &Value) -> Result<Value, StorageError> {
    let group = a["group_id"].as_str();
    let hidden = a
        .get("hidden")
        .map(|_| strs(a, "hidden"))
        .unwrap_or_default();
    let hidden: Vec<&str> = hidden.iter().map(String::as_str).collect();
    Ok(match op {
        "add" => {
            let data = pyjson::loads(s(a, "data").as_bytes(), MAX_DEPTH).unwrap();
            json!(events::add(
                tx,
                group,
                s(a, "kind"),
                &data,
                n(a, "now"),
                s(a, "event_id"),
                b(a, "agent"),
                b(a, "restricted"),
            )?)
        }
        "number" => {
            events::number_agent_events(tx, &hidden)?;
            Value::Null
        }
        "reset_numbering" => {
            kv::set(tx, "schema/agent_seq", "0")?;
            Value::Null
        }
        "release" => listed(events::release(
            tx,
            s(a, "group_id"),
            &hidden,
            b(a, "restricted"),
        )?),
        "visible" => json!(events::agent_visible(tx, s(a, "event_id"))?),
        "unnotified" => listed(events::unnotified(tx)?),
        "notified" => json!(events::notified(tx, s(a, "event_id"))?),
        "mark_notified" => {
            events::mark_notified(tx, s(a, "event_id"))?;
            Value::Null
        }
        "purge" => {
            events::purge(tx, n(a, "before"), n(a, "keep"))?;
            Value::Null
        }
        "purged" => {
            let (seq, agent) = events::purged(tx)?;
            json!([seq, agent])
        }
        "restricted_purged" => json!(events::restricted_purged(tx)?),
        "read" => {
            events::read(tx, n(a, "seq"))?;
            Value::Null
        }
        "unnotified_groups" => {
            let mut groups = events::unnotified_groups(tx)?;
            // The Python sorts by str(): None reads as "None".
            groups.sort_by_key(|g| g.clone().unwrap_or_else(|| "None".into()));
            json!(groups)
        }
        "settle_unseen" => json!(events::settle_unseen(tx)?),
        "unnotified_for" => listed(events::unnotified_for(
            tx,
            group,
            s(a, "adapter"),
            n(a, "limit"),
        )?),
        "settle" => {
            let targets = strs(a, "targets");
            let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
            json!(events::settle(tx, group, &targets)?)
        }
        "marked" => json!(events::marked(tx, s(a, "event_id"), s(a, "adapter"))?),
        "mark" => {
            events::mark(tx, s(a, "event_id"), s(a, "adapter"))?;
            Value::Null
        }
        "all" => listed(events::all(tx, n(a, "after"), n(a, "limit"), group)?),
        "agent" => listed(events::agent(tx, n(a, "after"), n(a, "limit"), group)?),
        "restricted" => listed(events::restricted(tx, n(a, "after"), n(a, "limit"), group)?),
        "end" => Value::Null,
        other => panic!("an unknown step: {other}"),
    })
}

#[test]
fn the_events_answer_and_store_as_the_python() {
    let path = testdata("runtime-events.json");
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
