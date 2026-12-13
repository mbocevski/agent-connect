//! Contract vector `testdata/runtime-held-queue.json`: the held queue
//! ([`held::hold_for_approval`]) answers what the Python runtime's
//! `SafetyPolicy._hold` does, step by step on the same copy of the
//! data-directory fixture: each answer, and the `held` and `task_decisions`
//! tables after it. The human's task decisions are `store::tasks`'s
//! `set_task_state`, and held items are added and leave the queue through
//! `store::held`. The Python side is `daemon/tests/test_runtime_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::held;
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, Tx};
use agentconnect_runtime::policy::{HoldRequest, Settings};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::held::HeldRow;
use agentconnect_runtime::store::{Store, tasks};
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

const TABLES: [(&str, &str); 2] = [
    (
        "held",
        "SELECT hold_id, group_id, direction, sender, instance, msg_id, kind, size, \
         task_id, status, created_at, expires_at FROM held ORDER BY hold_id",
    ),
    (
        "task_decisions",
        "SELECT * FROM task_decisions ORDER BY group_id, sender, task_id",
    ),
];

fn tables(tx: &dyn Tx) -> Value {
    let mut out = serde_json::Map::new();
    for (name, sql) in TABLES {
        let rows: Vec<Value> = tx
            .query(sql, &[])
            .unwrap()
            .iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect();
        out.insert(name.into(), Value::Array(rows));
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

fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn int(v: &Value) -> i64 {
    v.as_i64().unwrap()
}

/// One step: what it answered.
fn step(tx: &mut dyn Tx, op: &str, a: &Value) -> Value {
    match op {
        "hold" => {
            let settings = Settings::of(a["knobs"].as_object().unwrap()).unwrap();
            let request = HoldRequest {
                group_id: text(&a["group_id"]),
                sender: text(&a["sender"]),
                instance: text(&a["instance"]),
                inner: a["inner"].as_object().unwrap(),
                size: usize::try_from(int(&a["size"])).unwrap(),
                settings: &settings,
                trigger: a["trigger"].as_bool().unwrap(),
                direction: text(&a["direction"]),
            };
            let got = held::hold_for_approval(tx, int(&a["now"]), &request).unwrap();
            got.map_or(Value::Null, |d| json!([d.verdict.as_str(), d.reason]))
        }
        "decide" => {
            let state = if a["approved"].as_bool().unwrap() {
                "approved"
            } else {
                "rejected"
            };
            let (group, sender, task) = (
                text(&a["group_id"]),
                text(&a["sender"]),
                text(&a["task_id"]),
            );
            tasks::set_task_state(tx, group, sender, task, state, int(&a["now"])).unwrap();
            Value::Null
        }
        "release" => {
            let changed = agentconnect_runtime::store::held::set_held_status(
                tx,
                text(&a["hold_id"]),
                text(&a["status"]),
            )
            .unwrap();
            json!(changed)
        }
        "add_held" => {
            let row = HeldRow {
                hold_id: text(&a["hold_id"]).into(),
                group_id: text(&a["group_id"]).into(),
                direction: text(&a["direction"]).into(),
                sender: text(&a["sender"]).into(),
                instance: text(&a["instance"]).into(),
                msg_id: text(&a["msg_id"]).into(),
                kind: text(&a["kind"]).into(),
                size: int(&a["size"]),
                task_id: a["task_id"].as_str().map(str::to_owned),
                inbox_seq: None,
                payload: None::<Json>,
                created_at: int(&a["created_at"]),
                expires_at: int(&a["expires_at"]),
                status: "pending".into(),
            };
            agentconnect_runtime::store::held::add_held(tx, &row).unwrap();
            Value::Null
        }
        other => panic!("{other}"),
    }
}

#[test]
fn the_held_queue_answers_what_the_python_does_step_by_step() {
    let vectors: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-held-queue.json")).unwrap(),
    )
    .unwrap();
    for (r, run) in vectors["runs"].as_array().unwrap().iter().enumerate() {
        let (_dir, store) = open();
        for (i, s) in run["steps"].as_array().unwrap().iter().enumerate() {
            let op = text(&s["op"]);
            let (got, after) = store
                .transaction(|tx| {
                    let got = step(tx, op, &s["args"]);
                    Ok((got, tables(tx)))
                })
                .unwrap();
            assert_eq!(got, s["result"], "run {r} step {i}: {op} {}", s["args"]);
            assert_eq!(
                digest(&after),
                text(&s["digest"]),
                "run {r} step {i}: {op} {}",
                s["args"]
            );
        }
        let last = store.transaction(|tx| Ok(tables(tx))).unwrap();
        assert_eq!(last, run["tables"], "run {r}");
    }
}

/// A task state the store holds that is none of the three (`pending`,
/// `approved`, `rejected`) decides nothing, as the Python's `if` chain
/// passes it: the caps decide, and a first update is held.
#[test]
fn a_task_state_of_no_kind_decides_nothing() {
    let (_dir, store) = open();
    let settings = Settings::of(&serde_json::Map::new()).unwrap();
    let inner =
        json!({"kind": "a2a.task_status", "body": {"taskId": "t1", "status": {"state": "w"}}});
    let got = store
        .transaction(|tx| {
            tasks::set_task_state(tx, "g", "ac:v0:a", "t1", "paused", 100)?;
            let request = HoldRequest {
                group_id: "g",
                sender: "ac:v0:a",
                instance: "i",
                inner: inner.as_object().unwrap(),
                size: 10,
                settings: &settings,
                trigger: false,
                direction: "in",
            };
            held::hold_for_approval(tx, 110, &request)
        })
        .unwrap();
    assert_eq!(got.map(|d| d.reason), Some("require_approval".into()));
}
