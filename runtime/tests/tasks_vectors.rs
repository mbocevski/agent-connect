//! Contract vector `testdata/runtime-tasks.json`: the task bookkeeping
//! (`store::tasks`) answers and writes as the Python store does (SPEC 9.3,
//! 7.2): seeded runs on a copy of the data-directory fixture, each call's
//! answer and the task tables after it. The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlValue, Storage as _, Tx};
use agentconnect_runtime::store::tasks;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 5] = [
    (
        "task_requests",
        "SELECT * FROM task_requests ORDER BY group_id, msg_id",
    ),
    (
        "request_tasks",
        "SELECT * FROM request_tasks ORDER BY group_id, msg_id, responder",
    ),
    (
        "answered_tasks",
        "SELECT * FROM answered_tasks ORDER BY group_id, task_id",
    ),
    (
        "asked_requests",
        "SELECT * FROM asked_requests ORDER BY group_id, msg_id",
    ),
    (
        "task_decisions",
        "SELECT * FROM task_decisions ORDER BY group_id, sender, task_id",
    ),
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
    let opt = |k: &str| a[k].as_str();
    let n = |k: &str| a[k].as_i64().unwrap();
    let b = |k: &str| a[k].as_bool().unwrap();
    let list = |k: &str| -> Vec<&str> {
        a[k].as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect()
    };
    let g = s("group_id");
    match op {
        "record_request" => {
            tasks::record_request(
                tx,
                g,
                s("msg_id"),
                opt("task_id"),
                &list("asked"),
                opt("instance"),
                n("now"),
            )
            .unwrap();
            Value::Null
        }
        "request_asks" => {
            json!(tasks::request_asks(tx, g, s("msg_id"), s("identity"), s("instance")).unwrap())
        }
        "grant_task" => json!(
            tasks::grant_task(
                tx,
                g,
                &list("refs"),
                s("responder"),
                s("instance"),
                s("task_id"),
                n("now")
            )
            .unwrap()
        ),
        "granting_request" => json!(
            tasks::granting_request(tx, g, &list("refs"), s("responder"), s("task_id")).unwrap()
        ),
        "task_owner" => json!(tasks::task_owner(tx, g, s("task_id")).unwrap()),
        "task_triggers" => {
            json!(tasks::task_triggers(tx, g, s("request"), s("responder"), s("state")).unwrap())
        }
        "task_entered" => {
            tasks::task_entered(
                tx,
                g,
                s("request"),
                s("responder"),
                s("state"),
                b("terminal"),
            )
            .unwrap();
            Value::Null
        }
        "record_answered" => {
            tasks::record_answered(tx, g, s("task_id"), s("msg_id"), n("now")).unwrap();
            Value::Null
        }
        "touch_task" => {
            tasks::touch_task(tx, g, s("task_id"), n("now")).unwrap();
            Value::Null
        }
        "record_asked" => {
            tasks::record_asked(tx, g, s("msg_id"), opt("task_id"), s("sender"), n("now")).unwrap();
            Value::Null
        }
        "task_requester" => json!(tasks::task_requester(tx, g, s("task_id")).unwrap()),
        "answer_triggers" => {
            json!(tasks::answer_triggers(tx, g, s("msg_id"), s("task_id"), s("state")).unwrap())
        }
        "answered_asked" => {
            tasks::answered_asked(
                tx,
                g,
                s("msg_id"),
                s("task_id"),
                opt("state"),
                b("terminal"),
            )
            .unwrap();
            Value::Null
        }
        "answered_request" => json!(tasks::answered_request(tx, g, s("task_id")).unwrap()),
        "task_decision" => json!(tasks::task_decision(tx, g, s("sender"), s("task_id")).unwrap()),
        "task_state" => json!(tasks::task_state(tx, g, s("sender"), s("task_id")).unwrap()),
        "set_task_state" => {
            tasks::set_task_state(tx, g, s("sender"), s("task_id"), s("state"), n("now")).unwrap();
            Value::Null
        }
        "forget_task" => {
            tasks::forget_task(tx, g, s("sender"), s("task_id")).unwrap();
            Value::Null
        }
        other => panic!("a call: {other}"),
    }
}

#[test]
fn the_task_bookkeeping_is_the_pythons_after_every_call() {
    let v: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("runtime-tasks.json")).unwrap())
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
