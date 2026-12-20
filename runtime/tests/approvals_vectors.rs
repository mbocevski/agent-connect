//! Contract vector `testdata/runtime-approvals.json`: the human's decisions
//! on join requests (`approvals`) answer, ask and write as the Python
//! engine's do (SPEC 6.2, ADR-007 Decision 1): seeded runs on a copy of the
//! data-directory fixture, each call's answer or refusal, what it asked of
//! the services it doesn't own, and the tables after it. The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};

use agentconnect_runtime::approvals::{self, ApproveHost};
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::groups::GroupError;
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlValue, Storage as _, StorageError, Tx,
};
use agentconnect_runtime::store::invites;
use agentconnect_runtime::tokens::{Human, HumanDigest};
use agentconnect_runtime::trust::Introduced;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 4] = [
    ("invites", "SELECT * FROM invites ORDER BY invite_id"),
    ("approvals", "SELECT * FROM approvals ORDER BY request_id"),
    (
        "auto_connections",
        "SELECT * FROM auto_connections ORDER BY group_id, identity",
    ),
    ("outbox", "SELECT * FROM outbox ORDER BY seq"),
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

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a parameter the seed doesn't use: {other}"),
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

/// The engine's services the approvals don't own, as the Python's stand-ins
/// answered: the group's room scripted, the rest recorded.
struct Host {
    now: Cell<i64>,
    active: bool,
    room: Cell<Option<i64>>,
    calls: RefCell<Vec<Value>>,
}

impl ApproveHost for Host {
    fn now(&self) -> i64 {
        self.now.get()
    }

    fn rules_active(&self) -> bool {
        self.active
    }

    fn room(&self, _tx: &dyn Tx, group_id: &str) -> Result<Option<i64>, GroupError> {
        self.calls.borrow_mut().push(json!(["room", group_id]));
        Ok(self.room.get())
    }

    fn used_by(
        &self,
        _tx: &dyn Tx,
        intro_id: Option<&str>,
    ) -> Result<Vec<Introduced>, StorageError> {
        self.calls.borrow_mut().push(json!(["used_by", intro_id]));
        Ok(Vec::new())
    }

    fn withdraw_join(
        &self,
        _tx: &mut dyn Tx,
        group_id: &str,
        identity: &str,
        request_id: &str,
    ) -> Result<(), StorageError> {
        self.calls
            .borrow_mut()
            .push(json!(["withdraw_join", group_id, identity, request_id]));
        Ok(())
    }

    fn wake_outbox(&self) {
        self.calls.borrow_mut().push(json!(["wake"]));
    }
}

/// A call's answer as the vectors record it: `{"ok": …}`, or the refusal's
/// code and message.
fn answer(got: Result<Value, GroupError>) -> Value {
    match got {
        Ok(v) => json!({ "ok": v }),
        Err(GroupError::Refused(e)) => {
            assert_eq!(e.status, agentconnect_runtime::errors::status_for(&e.code));
            json!({ "error": e.code, "message": e.message })
        }
        Err(GroupError::Failed(why) | GroupError::Corrupt(why)) => {
            panic!("a failure the Python didn't have: {why}")
        }
        Err(GroupError::Locked) => panic!("a failure the Python didn't have: keystore"),
    }
}

fn run(
    h: &Host,
    human: &Human<'_>,
    tx: &mut dyn Tx,
    op: &str,
    a: &Value,
) -> Result<Value, GroupError> {
    let rid = || a["request_id"].as_str().unwrap();
    match op {
        "approve" => {
            approvals::approve(h, tx, rid(), a["purpose"].as_str(), human).map(|j| Value::from(&j))
        }
        "reject" => approvals::reject(tx, rid(), human).map(|j| Value::from(&j)),
        "recheck" => {
            let Some(approval) = invites::approval(&*tx, rid()).unwrap() else {
                return Ok(Value::Null);
            };
            let group = a["group_id"].as_str().unwrap();
            approvals::testing::rule_still_approves(h, tx, group, &approval).map(|()| Value::Null)
        }
        "list" => approvals::join_approvals(h, tx, human)
            .map(|all| Value::Array(all.iter().map(Value::from).collect())),
        other => panic!("an op the vectors don't make: {other}"),
    }
}

#[test]
fn the_join_approvals_are_the_pythons_call_by_call() {
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("runtime-approvals.json")).unwrap())
            .unwrap();
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let proof = HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    let mut steps = 0;
    for (r, story) in vectors["runs"].as_array().unwrap().iter().enumerate() {
        let dir = tempfile::tempdir().unwrap();
        for f in ["mls.sqlite3", "daemon.sqlite3"] {
            std::fs::copy(testdata("data-dir").join(f), dir.path().join(f)).unwrap();
        }
        let store = DataDir::open(dir.path(), &keys).unwrap().daemon;
        let seed: Vec<&Value> = story["seed_sql"]
            .as_array()
            .unwrap()
            .iter()
            .chain([&story["rule"]])
            .collect();
        store
            .transaction(|tx| {
                for s in &seed {
                    let params: Vec<SqlValue> =
                        s[1].as_array().unwrap().iter().map(sql_value).collect();
                    tx.execute(s[0].as_str().unwrap(), &params)?;
                }
                Ok(())
            })
            .unwrap();
        let h = Host {
            now: Cell::new(story["start"].as_i64().unwrap()),
            active: story["rules_active"].as_bool().unwrap(),
            room: Cell::new(None),
            calls: RefCell::new(Vec::new()),
        };
        for (i, step) in story["steps"].as_array().unwrap().iter().enumerate() {
            let (op, args) = (step["op"].as_str().unwrap(), &step["args"]);
            h.now.set(step["now"].as_i64().unwrap());
            h.room.set(args["room"].as_i64());
            h.calls.borrow_mut().clear();
            // Each call in a transaction of its own that commits, refused
            // or not: the Python's writes before a refusal are kept.
            let (got, after) = store
                .transaction(|tx| {
                    let got = run(&h, &human, tx, op, args);
                    Ok((answer(got), tables(&*tx)))
                })
                .unwrap();
            let at = format!("run {r} step {i}: {op} {args}");
            assert_eq!(got, step["result"], "{at}: the answer");
            assert_eq!(
                Value::Array(h.calls.borrow().clone()),
                step["calls"],
                "{at}: what it asked"
            );
            assert_eq!(json!(digest(&after)), step["digest"], "{at}: {after}");
            steps += 1;
        }
    }
    assert!(steps > 400, "{steps} steps");
}
