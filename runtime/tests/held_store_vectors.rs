//! Contract vector `testdata/runtime-held-store.json`: the typed store's
//! held-message and safety functions answer and store exactly what the
//! Python store's do (`agentconnect.store`), call by call, on the same copy
//! of the data-directory fixture: the rows of `held` and `group_safety` as
//! stored, a held send's payload text and the overrides' sorted JSON
//! included (ADR-011: one database for both runtimes). The Python side is
//! `daemon/tests/test_held_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::held::{self, HeldRow};
use agentconnect_runtime::store::policy;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 2] = [("held", "hold_id"), ("group_safety", "group_id")];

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

fn s(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

/// An item as the Python's `add_held` takes it: `instance` defaults to
/// `""`, `task_id`, `inbox_seq` and `payload` to `None`. `ordered` is the
/// same item read with its objects' members in order, for the payload,
/// whose text keeps them.
fn item(v: &Value, ordered: &Json) -> HeldRow {
    HeldRow {
        hold_id: s(&v["hold_id"]),
        group_id: s(&v["group_id"]),
        direction: s(&v["direction"]),
        sender: s(&v["sender"]),
        instance: v.get("instance").map_or_else(String::new, s),
        msg_id: s(&v["msg_id"]),
        kind: s(&v["kind"]),
        size: v["size"].as_i64().unwrap(),
        task_id: v["task_id"].as_str().map(str::to_owned),
        inbox_seq: v.get("inbox_seq").and_then(Value::as_i64),
        payload: ordered.get("payload").cloned(),
        created_at: v["created_at"].as_i64().unwrap(),
        expires_at: v["expires_at"].as_i64().unwrap(),
        // add_held ignores it: an item starts pending.
        status: "approved".into(),
    }
}

/// An item as the Python's `_held` hands it out.
fn shown(r: &HeldRow) -> Value {
    json!({
        "hold_id": r.hold_id,
        "group_id": r.group_id,
        "direction": r.direction,
        "sender": r.sender,
        "instance": r.instance,
        "msg_id": r.msg_id,
        "kind": r.kind,
        "size": r.size,
        "task_id": r.task_id,
        "inbox_seq": r.inbox_seq,
        "payload": r.payload.as_ref().map(Value::from),
        "created_at": r.created_at,
        "expires_at": r.expires_at,
        "status": r.status,
    })
}

fn step(tx: &mut dyn Tx, op: &str, args: &Value, ordered: &Json) -> Result<Value, StorageError> {
    let a = |k: &str| s(&args[k]);
    Ok(match op {
        "add_held" => {
            let ordered = ordered.get("args").and_then(|a| a.get("item")).unwrap();
            held::add_held(tx, &item(&args["item"], ordered))?;
            Value::Null
        }
        "set_held_status" => json!(held::set_held_status(tx, &a("hold_id"), &a("status"))?),
        "held" => held::held(tx, &a("hold_id"))?.map_or(Value::Null, |r| shown(&r)),
        "held_items" => Value::Array(
            held::held_items(tx, &a("status"))?
                .iter()
                .map(shown)
                .collect(),
        ),
        "held_load" => {
            let l = held::held_load(
                tx,
                &a("group_id"),
                &a("direction"),
                &a("instance"),
                &a("identity"),
            )?;
            json!([
                l.items,
                l.from_instance,
                l.from_identity,
                l.bytes,
                l.senders,
                l.identity_bytes
            ])
        }
        "safety_overrides" => Value::Object(policy::safety_overrides(tx, &a("group_id"))?),
        "set_safety_overrides" => {
            let overrides = args["overrides"].as_object().unwrap();
            policy::set_safety_overrides(tx, &a("group_id"), overrides)?;
            Value::Null
        }
        "end" => Value::Null,
        other => panic!("unknown op {other}"),
    })
}

#[test]
fn the_held_and_safety_tables_are_the_pythons_call_by_call() {
    let text = std::fs::read_to_string(testdata("runtime-held-store.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let Some(Json::Array(ordered)) = pyjson::loads(text.as_bytes(), 64)
        .unwrap()
        .get("steps")
        .cloned()
    else {
        panic!("no steps");
    };
    let steps = v["steps"].as_array().unwrap();
    assert!(
        steps
            .iter()
            .any(|s| s["op"] == "set_held_status" && s["result"] == true)
    );
    assert!(
        steps
            .iter()
            .any(|s| s["op"] == "set_held_status" && s["result"] == false)
    );
    let (_dir, store) = open();
    for (i, st) in steps.iter().enumerate() {
        let op = st["op"].as_str().unwrap();
        let (result, rows) = store
            .transaction(|tx| Ok((step(tx, op, &st["args"], &ordered[i])?, tables(tx))))
            .unwrap();
        assert_eq!(result, st["result"], "step {i} ({op}): result");
        if let Some(expected) = st.get("tables") {
            assert_eq!(&rows, expected, "step {i}: tables");
        }
    }
}

#[test]
fn a_row_the_python_store_wouldnt_write_is_refused() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO held (hold_id, group_id, direction, sender, msg_id, kind, size, \
                 payload, created_at, expires_at) \
                 VALUES ('h', 'g', 'out', 's', 'm', 'k', 1, 'not json', 0, 0)",
                &[],
            )?;
            assert!(held::held(tx, "h").is_err(), "a payload that isn't JSON");
            // Listed apart, failing no other row (`held_read`).
            assert!(held::held_items(tx, "pending")?.is_empty());
            let read = held::held_read(tx, "pending")?;
            assert_eq!(read.unreadable.len(), 1);
            assert_eq!(read.unreadable[0].hold_id, "h");
            tx.execute(
                "UPDATE held SET payload = NULL, size = 'x' WHERE hold_id = 'h'",
                &[],
            )?;
            assert!(held::held(tx, "h").is_err(), "a size that isn't a number");
            for odd in ["[1, 2]", "\"x\"", "not json"] {
                tx.execute(
                    "INSERT OR REPLACE INTO group_safety (group_id, settings) VALUES ('g', ?)",
                    &[SqlValue::Text(odd.into())],
                )?;
                assert!(policy::safety_overrides(tx, "g").is_err(), "{odd}");
            }
            Ok(())
        })
        .unwrap();
}
