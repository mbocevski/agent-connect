//! Contract vector `testdata/runtime-knock-requests.json`: the Rust store's
//! knock requests (`store::knocks`) answer and store what the Python store
//! (`agentconnect.store`) does, call by call on the same copy of the
//! data-directory fixture (ADR-011: one database for both runtimes). The
//! Python side is `daemon/tests/test_discovery_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::knocks::{self, Decision, KnockRequestRow};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn vectors() -> Value {
    let text = std::fs::read_to_string(testdata("runtime-knock-requests.json")).unwrap();
    serde_json::from_str(&text).unwrap()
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
        SqlValue::Blob(b) => json!({"blob": b64(b)}),
        SqlValue::Real(_) => panic!("no knock request column holds a float"),
    }
}

fn table(tx: &dyn Tx) -> Value {
    let rows = tx
        .query("SELECT * FROM knock_requests ORDER BY request_id", &[])
        .unwrap();
    Value::Array(
        rows.iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect(),
    )
}

fn s<'a>(a: &'a Value, key: &str) -> &'a str {
    a[key].as_str().unwrap()
}

fn opt<'a>(a: &'a Value, key: &str) -> Option<&'a str> {
    a[key].as_str()
}

fn n(a: &Value, key: &str) -> i64 {
    a[key].as_i64().unwrap()
}

/// A row as the Python store's dict of it.
fn row_json(r: &KnockRequestRow) -> Value {
    json!({
        "request_id": r.request_id, "knock_id": r.knock_id, "door_id": r.door_id,
        "directory": r.directory, "name": r.name, "identity": r.identity,
        "mailbox_id": r.mailbox_id, "kp_ref": r.kp_ref, "display_name": r.display_name,
        "note": r.note, "ts": r.ts, "lapses_at": r.lapses_at, "received_at": r.received_at,
        "status": r.status, "group_id": r.group_id, "purpose": r.purpose,
        "decided_at": r.decided_at, "rule": r.rule, "anchor": r.anchor,
        "rule_hash": r.rule_hash, "owner_domain": r.owner_domain,
        "owner_check": r.owner_check, "intro_id": r.intro_id,
    })
}

fn row_of(v: &Map<String, Value>) -> KnockRequestRow {
    let text = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    let int = |k: &str| v.get(k).and_then(Value::as_i64);
    KnockRequestRow {
        request_id: text("request_id").unwrap(),
        knock_id: text("knock_id").unwrap(),
        door_id: text("door_id").unwrap(),
        directory: text("directory").unwrap(),
        name: text("name").unwrap(),
        identity: text("identity").unwrap(),
        mailbox_id: text("mailbox_id").unwrap(),
        kp_ref: text("kp_ref").unwrap(),
        display_name: text("display_name"),
        note: text("note"),
        ts: int("ts").unwrap(),
        lapses_at: int("lapses_at").unwrap(),
        received_at: int("received_at").unwrap(),
        status: text("status").unwrap(),
        group_id: text("group_id"),
        purpose: text("purpose"),
        decided_at: int("decided_at"),
        rule: text("rule"),
        anchor: text("anchor"),
        rule_hash: text("rule_hash"),
        owner_domain: text("owner_domain"),
        owner_check: text("owner_check"),
        intro_id: text("intro_id"),
    }
}

fn strings(v: &Value) -> Vec<&str> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect()
}

/// One step, run as the Python ran it.
fn run(tx: &mut dyn Tx, step: &Value) -> Result<Value, StorageError> {
    let a = &step["args"];
    Ok(match step["op"].as_str().unwrap() {
        "add_knock_request" => {
            let knock = b64_decode(s(a, "knock"), "knock").unwrap();
            knocks::add(tx, &row_of(a["row"].as_object().unwrap()), &knock)?;
            Value::Null
        }
        "knock_request" => knocks::get(tx, s(a, "request_id"))?
            .as_ref()
            .map_or(Value::Null, row_json),
        "knock_requests" => Value::Array(
            knocks::in_states(tx, &strings(&a["statuses"]))?
                .iter()
                .map(row_json)
                .collect(),
        ),
        "knock_request_secret" => knocks::secret(tx, s(a, "request_id"))?
            .map_or(Value::Null, |b| json!({"blob": b64(&b)})),
        "knock_request_for_group" => knocks::for_group(tx, s(a, "group_id"))?
            .as_ref()
            .map_or(Value::Null, row_json),
        "open_knock_counts" => {
            let (door, identity) = knocks::open_counts(
                tx,
                s(a, "door_id"),
                s(a, "directory"),
                s(a, "name"),
                s(a, "identity"),
            )?;
            json!([door, identity])
        }
        "decide_knock_request" => {
            let expect: Vec<&str> = a["expect"].as_array().map_or(vec!["pending"], |e| {
                e.iter().map(|x| x.as_str().unwrap()).collect()
            });
            let decision = Decision {
                expect: &expect,
                keep_secret: a["keep_secret"] == true,
                keep_name: a["keep_name"] == true,
                group_id: opt(a, "group_id"),
                purpose: opt(a, "purpose"),
            };
            let done = knocks::decide(
                tx,
                s(a, "request_id"),
                s(a, "status"),
                n(a, "now"),
                &decision,
            )?;
            json!(done)
        }
        "settle_checked_knock" => json!(knocks::settle_checked(
            tx,
            s(a, "request_id"),
            s(a, "status"),
            s(a, "owner_check"),
            opt(a, "rule"),
            opt(a, "anchor"),
            opt(a, "rule_hash"),
        )?),
        "set_knock_intro" => {
            knocks::set_intro(tx, s(a, "request_id"), s(a, "intro_id"))?;
            Value::Null
        }
        "knock_to_human" => json!(knocks::to_human(tx, s(a, "request_id"))?),
        "purge_knock_requests" => {
            knocks::purge(tx, n(a, "before"))?;
            Value::Null
        }
        "withdraw_knock_approval" => {
            knocks::withdraw_knock_approval(tx, s(a, "request_id"), s(a, "reason"))?;
            Value::Null
        }
        "knock_withdrawn" => knocks::get(tx, s(a, "request_id"))?.map_or(Value::Null, |r| {
            let why = knocks::knock_withdrawn(&r);
            json!([why.is_some(), why])
        }),
        "end" => Value::Null,
        other => panic!("unknown step {other}"),
    })
}

#[test]
fn knock_requests_answer_and_store_what_the_python_does() {
    let v = vectors();
    let (_dir, store) = open();
    for (i, step) in v["steps"].as_array().unwrap().iter().enumerate() {
        let got = store.transaction(|tx| run(tx, step));
        match (got, step.get("error")) {
            (Ok(result), None) => assert_eq!(result, step["result"], "step {i}: {step}"),
            (Err(_), Some(_)) => {}
            (got, want) => panic!("step {i}: got {got:?}, the Python {want:?}: {step}"),
        }
        if let Some(want) = step.get("table") {
            let got = store.transaction(|tx| Ok(table(tx))).unwrap();
            assert_eq!(&got, want, "step {i}: the table");
        }
    }
}

#[test]
fn a_withdrawn_mark_reads_back_and_nothing_else_does() {
    let mut row = KnockRequestRow::default();
    assert_eq!(knocks::knock_withdrawn(&row), None);
    row.rule_hash = Some("h1".into());
    assert_eq!(knocks::knock_withdrawn(&row), None);
    row.rule_hash = Some(format!("{}rule_disabled", knocks::KNOCK_WITHDRAWN));
    assert_eq!(knocks::knock_withdrawn(&row), Some("rule_disabled"));
    assert_eq!(Decision::default().expect, ["pending"]);
}

/// A stored knock that is text, not bytes (a row this runtime wouldn't
/// write), is an error, never read as a knock.
#[test]
fn a_knock_stored_as_text_is_an_error() {
    let (_dir, store) = open();
    let row = KnockRequestRow {
        request_id: "kn-text".into(),
        knock_id: "k-text".into(),
        door_id: "door-a".into(),
        directory: "directory.example.org".into(),
        name: "alice".into(),
        identity: "ac:v0:alice".into(),
        mailbox_id: "mb-0".into(),
        kp_ref: "kp-0".into(),
        status: "pending".into(),
        ..KnockRequestRow::default()
    };
    store
        .transaction(|tx| {
            knocks::add(tx, &row, &[7; 24])?;
            assert_eq!(knocks::secret(tx, "kn-text")?, Some(vec![7; 24]));
            tx.execute(
                "UPDATE knock_requests SET knock = 'text' WHERE request_id = ?",
                &[SqlValue::Text("kn-text".into())],
            )?;
            assert!(knocks::secret(tx, "kn-text").is_err());
            Ok(())
        })
        .unwrap();
}
