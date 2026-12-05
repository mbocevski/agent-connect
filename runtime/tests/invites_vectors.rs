//! Contract vector `testdata/runtime-invites.json`: the typed store's
//! invites, join approvals, join replay ledger and joins answer and store
//! exactly what the Python store's do (`agentconnect.store`), call by call,
//! on the same copy of the data-directory fixture (ADR-011: one database
//! for both runtimes). The Python side is
//! `daemon/tests/test_group_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::limits::MAX_DEPTH;
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson;
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::invites::{
    self as inv, Approval, InviteRow, NewApproval, NewInvite,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 4] = [
    ("invites", "invite_id"),
    ("approvals", "request_id"),
    ("join_ledger", "request_id"),
    ("joins", "invite_id"),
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

fn steps() -> Vec<Value> {
    let text = std::fs::read_to_string(testdata("runtime-invites.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    v["steps"].as_array().unwrap().clone()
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
    for (table, order) in TABLES {
        let rows = tx
            .query(&format!("SELECT * FROM {table} ORDER BY {order}"), &[])
            .unwrap();
        let rows = rows
            .iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect();
        out.insert(table.into(), Value::Array(rows));
    }
    Value::Object(out)
}

fn invite_json(r: &InviteRow) -> Value {
    json!({
        "invite_id": r.invite_id,
        "group_id": r.group_id,
        "expires_at": r.expires_at,
        "max_uses": r.max_uses,
        "status": r.status,
        "replica": r.replica,
        "instance": r.instance,
        "pinned_only": r.pinned_only,
        "no_fallback": r.no_fallback,
        "or_introduced": r.or_introduced,
    })
}

fn approval_json(a: &Approval) -> Value {
    json!({
        "request_id": a.request_id,
        "invite_id": a.invite_id,
        "group_id": a.group_id,
        "request": a.request,
        "identity": a.identity,
        "display_name": a.display_name,
        "mailbox_id": a.mailbox_id,
        "received_at": a.received_at,
        "status": a.status,
        "instance_id": a.instance_id,
    })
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

/// One step, run as the Python store ran it: its answer, as JSON.
fn run(tx: &mut dyn Tx, op: &str, a: &Value) -> Result<Value, StorageError> {
    Ok(match op {
        "add_invite" => {
            let invite = NewInvite {
                invite_id: s(a, "invite_id"),
                group_id: s(a, "group_id"),
                expires_at: n(a, "expires_at"),
                max_uses: n(a, "max_uses"),
                status: s(a, "status"),
                replica: b(a, "replica"),
                instance: a["instance"].as_str(),
                pinned_only: b(a, "pinned_only"),
                no_fallback: b(a, "no_fallback"),
                or_introduced: b(a, "or_introduced"),
            };
            inv::add_invite(tx, &invite, n(a, "now"))?;
            Value::Null
        }
        "delete_invite" => {
            inv::delete_invite(tx, s(a, "invite_id"))?;
            Value::Null
        }
        "invite" => inv::invite(tx, s(a, "invite_id"))?
            .as_ref()
            .map_or(Value::Null, invite_json),
        "invites" => Value::Array(
            inv::invites(tx, s(a, "status"))?
                .iter()
                .map(invite_json)
                .collect(),
        ),
        "set_invite_status" => {
            inv::set_invite_status(tx, s(a, "invite_id"), s(a, "status"))?;
            Value::Null
        }
        "add_approval" => {
            let r = &a["row"];
            json!(inv::add_approval(
                tx,
                &NewApproval {
                    request_id: s(r, "request_id"),
                    invite_id: s(r, "invite_id"),
                    group_id: s(r, "group_id"),
                    request: s(r, "request"),
                    identity: s(r, "identity"),
                    display_name: s(r, "display_name"),
                    mailbox_id: s(r, "mailbox_id"),
                    received_at: n(r, "received_at"),
                    kp_ref: r["kp_ref"].as_str(),
                    instance_id: r["instance_id"].as_str(),
                },
            )?)
        }
        "approval" => inv::approval(tx, s(a, "request_id"))?
            .as_ref()
            .map_or(Value::Null, approval_json),
        "approvals" => Value::Array(
            inv::approvals(tx, s(a, "status"))?
                .iter()
                .map(approval_json)
                .collect(),
        ),
        "set_approval_status" => {
            inv::set_approval_status(tx, s(a, "request_id"), s(a, "status"))?;
            Value::Null
        }
        "open_approval_for" => json!(inv::open_approval_for(tx, s(a, "kp_ref"))?),
        "pending_approvals_for" => json!(inv::pending_approvals_for(
            tx,
            s(a, "invite_id"),
            n(a, "since")
        )?),
        "pending_approvals_of" => json!(inv::pending_approvals_of(
            tx,
            s(a, "invite_id"),
            s(a, "identity"),
            n(a, "since")
        )?),
        "adding_to" => json!(inv::adding_to(tx, s(a, "group_id"))?),
        "uses_taken" => json!(inv::uses_taken(tx, s(a, "invite_id"))?),
        "ledger_add" => {
            inv::ledger_add(
                tx,
                s(a, "request_id"),
                s(a, "kp_ref"),
                n(a, "forget_after"),
                a["invite_id"].as_str(),
            )?;
            Value::Null
        }
        "join_ledger_count" => json!(inv::join_ledger_count(tx, s(a, "invite_id"))?),
        "join_ledger_forget" => json!(inv::join_ledger_forget(tx, s(a, "invite_id"))?),
        "ledger_rows" => json!(inv::ledger_rows(tx, n(a, "now"))?),
        "ledger_purge" => json!(inv::ledger_purge(tx, n(a, "now"))?),
        "add_join" => {
            let meta = pyjson::loads(s(a, "meta").as_bytes(), MAX_DEPTH).unwrap();
            inv::add_join(
                tx,
                s(a, "invite_id"),
                &meta,
                s(a, "display_name"),
                n(a, "now"),
            )?;
            Value::Null
        }
        "pending_joins" => Value::Array(
            inv::pending_joins(tx)?
                .iter()
                .map(|j| {
                    json!({
                        "invite_id": j.invite_id,
                        "meta": pyjson::dumps(&j.meta),
                        "display_name": j.display_name,
                    })
                })
                .collect(),
        ),
        "finish_join" => {
            inv::finish_join(
                tx,
                s(a, "invite_id"),
                s(a, "status"),
                a["group_id"].as_str(),
            )?;
            Value::Null
        }
        "joined_invites" => json!(inv::joined_invites(tx)?),
        "join_name" => json!(inv::join_name(tx, s(a, "invite_id"))?),
        "join_status" => json!(inv::join_status(tx, s(a, "invite_id"))?),
        "start" | "end" => Value::Null,
        other => panic!("an unknown step: {other}"),
    })
}

#[test]
fn invites_approvals_the_join_ledger_and_joins_are_the_pythons() {
    let (_dir, store) = open();
    let steps = steps();
    assert!(steps.len() > 500);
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
fn the_vectors_reach_every_answer() {
    let steps = steps();
    let answered = |op: &str, f: &dyn Fn(&Value) -> bool| {
        steps.iter().any(|s| s["op"] == op && f(&s["result"]))
    };
    let positive = |r: &Value| r.as_i64() > Some(0);
    for op in [
        "pending_approvals_for",
        "pending_approvals_of",
        "uses_taken",
        "join_ledger_count",
        "join_ledger_forget",
        "ledger_purge",
    ] {
        assert!(answered(op, &positive), "{op}");
        assert!(answered(op, &|r| *r == json!(0)), "{op} 0");
    }
    assert!(answered("add_approval", &|r| *r == json!(true)));
    assert!(answered("add_approval", &|r| *r == json!(false)));
    for op in [
        "open_approval_for",
        "approval",
        "invite",
        "join_name",
        "join_status",
    ] {
        assert!(answered(op, &Value::is_null), "{op} none");
        assert!(answered(op, &|r| !r.is_null()), "{op}");
    }
    assert!(
        steps
            .iter()
            .any(|s| s["op"] == "add_invite" && s.get("error").is_some())
    );
}

#[test]
fn a_row_of_the_wrong_type_is_refused() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO joins (invite_id, meta, display_name, created_at) \
                 VALUES ('i', 'not json', 'n', 1)",
                &[],
            )?;
            assert!(inv::pending_joins(tx).is_err());
            tx.execute(
                "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, \
                 replica) VALUES ('i', 'g', 1, 1, 1, 2)",
                &[],
            )?;
            assert!(inv::invite(tx, "i").is_err());
            tx.execute(
                "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, \
                 display_name, mailbox_id, received_at) VALUES ('r', 'i', 'g', '', 'x', 'n', \
                 x'00', 1)",
                &[],
            )?;
            assert!(inv::approval(tx, "r").is_err());
            Ok(())
        })
        .unwrap();
}
