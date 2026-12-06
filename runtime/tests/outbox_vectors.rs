//! Contract vector `testdata/runtime-outbox.json`: the typed store's outbox
//! functions answer and store exactly what the Python store's do
//! (`agentconnect.store`), call by call, on the same copy of the
//! data-directory fixture: the rows of `outbox` as stored, each payload's
//! JSON text included (ADR-011: one database for both runtimes). The Python
//! side is `daemon/tests/test_send_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::outbox::{self, OutboxRow, STORED_DEPTH};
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
        other => panic!("a column the outbox doesn't hold: {other:?}"),
    }
}

fn tables(tx: &dyn Tx) -> Value {
    let rows = tx.query("SELECT * FROM outbox ORDER BY seq", &[]).unwrap();
    Value::Array(
        rows.iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect(),
    )
}

fn row(r: Option<OutboxRow>) -> Value {
    r.map_or(Value::Null, |r| {
        json!({
            "seq": r.seq,
            "kind": r.kind,
            "group_id": r.group_id,
            "payload": pyjson::dumps(&r.payload),
            "state": r.state,
        })
    })
}

fn rows(rs: Vec<OutboxRow>) -> Value {
    Value::Array(rs.into_iter().map(|r| row(Some(r))).collect())
}

fn s<'a>(args: &'a Value, key: &str) -> &'a str {
    args[key].as_str().unwrap()
}

fn n(args: &Value, key: &str) -> i64 {
    args[key].as_i64().unwrap()
}

/// A payload, from the JSON text the vectors keep it as (keys in order).
fn payload(args: &Value, key: &str) -> Option<Json> {
    args[key]
        .as_str()
        .map(|text| pyjson::loads(text.as_bytes(), STORED_DEPTH).unwrap())
}

/// One step, run as the Python store ran it: its answer, as JSON.
fn run(tx: &mut dyn Tx, op: &str, a: &Value) -> Result<Value, StorageError> {
    Ok(match op {
        "enqueue" => json!(outbox::enqueue(
            tx,
            s(a, "kind"),
            a["group_id"].as_str(),
            &payload(a, "payload").unwrap(),
            n(a, "now"),
        )?),
        "update" => {
            let new = payload(a, "payload");
            outbox::update(tx, n(a, "seq"), new.as_ref(), a["state"].as_str())?;
            Value::Null
        }
        "next" => row(outbox::next(tx)?),
        "lanes" => json!(outbox::lanes(tx)?),
        "row" => row(outbox::get(tx, n(a, "seq"))?),
        "outbox" => rows(outbox::in_state(tx, s(a, "state"))?),
        "state_of" => json!(outbox::state_of(tx, s(a, "msg_id"))?),
        "fail_queued_add" => {
            outbox::fail_queued_add(tx, s(a, "request_id"))?;
            Value::Null
        }
        "knock_add_built" => json!(outbox::knock_add_built(tx, s(a, "request_id"))?),
        "drop_queued_sas" => json!(outbox::drop_queued_sas(tx)?),
        "queued_removals" => rows(outbox::queued_removals(
            tx,
            s(a, "group_id"),
            s(a, "identity"),
        )?),
        "end" => Value::Null,
        other => panic!("an unknown step: {other}"),
    })
}

#[test]
fn the_outbox_answers_and_stores_as_the_python() {
    let path = testdata("runtime-outbox.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() > 400);
    let (_dir, store) = open();
    for (i, step) in steps.iter().enumerate() {
        let op = step["op"].as_str().unwrap();
        match store.transaction(|tx| run(tx, op, &step["args"])) {
            Ok(got) => {
                assert!(
                    step.get("error").is_none(),
                    "step {i}: {step}: answered {got}"
                );
                assert_eq!(got, step["result"], "step {i}: {op} {}", step["args"]);
            }
            Err(e) => assert!(step.get("error").is_some(), "step {i}: {step}: {e}"),
        }
        if let Some(want) = step.get("tables") {
            let have = store.transaction(|tx| Ok(tables(tx))).unwrap();
            assert_eq!(&have, want, "step {i}: the tables after {op}");
        }
    }
}

#[test]
fn the_vectors_reach_every_call_and_answer() {
    let path = testdata("runtime-outbox.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let steps = v["steps"].as_array().unwrap();
    let answered = |op: &str, f: &dyn Fn(&Value) -> bool| {
        steps.iter().any(|s| s["op"] == op && f(&s["result"]))
    };
    assert!(answered("knock_add_built", &|r| *r == json!(true)));
    assert!(answered("knock_add_built", &|r| *r == json!(false)));
    assert!(answered("drop_queued_sas", &|r| r.as_i64() > Some(0)));
    assert!(answered("queued_removals", &|r| r
        .as_array()
        .is_some_and(|a| !a.is_empty())));
    assert!(answered("state_of", &Value::is_string));
    assert!(answered("state_of", &Value::is_null));
    assert!(answered("next", &Value::is_object));
    // A lane named by each JSON type SQLite hands back.
    for lane in ["5", "1.5", "1e+20", "1", "{\"g\":1}", "[\"x\"]"] {
        assert!(
            answered("lanes", &|r| r
                .as_array()
                .unwrap()
                .iter()
                .any(|l| l[1] == json!(lane))),
            "{lane}"
        );
    }
    assert!(
        steps
            .iter()
            .any(|s| s["op"] == "queued_removals" && s.get("error").is_some())
    );
}

#[test]
fn a_row_of_the_wrong_type_is_refused() {
    let (_dir, store) = open();
    let bad = [
        "INSERT INTO outbox (kind, group_id, payload, created_at) VALUES ('app', NULL, 'not json', 1)",
        "INSERT INTO outbox (kind, group_id, payload, created_at) VALUES ('app', NULL, x'7b7d', 1)",
        "INSERT INTO outbox (kind, group_id, payload, created_at) VALUES (x'61', NULL, '{}', 1)",
        "INSERT INTO outbox (kind, group_id, payload, created_at) VALUES ('app', x'00', '{}', 1)",
        "INSERT INTO outbox (kind, group_id, payload, state, created_at) VALUES ('app', NULL, '{}', x'00', 1)",
    ];
    for sql in bad {
        store
            .transaction(|tx| {
                tx.execute("DELETE FROM outbox", &[])?;
                let seq = tx.execute(sql, &[])?.last_insert_rowid;
                assert!(outbox::get(tx, seq).is_err(), "{sql}");
                Ok(())
            })
            .unwrap();
    }
    // A lane SQLite answers as a BLOB isn't a group id.
    store
        .transaction(|tx| {
            tx.execute("DELETE FROM outbox", &[])?;
            tx.execute(
                "INSERT INTO outbox (kind, group_id, payload, created_at) \
                 VALUES ('frame', x'00', '{}', 1)",
                &[],
            )?;
            assert!(outbox::lanes(tx).is_err());
            Ok(())
        })
        .unwrap();
}
