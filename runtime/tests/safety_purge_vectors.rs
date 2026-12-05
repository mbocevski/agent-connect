//! Contract vector `testdata/runtime-safety-purge.json`: the safety
//! policy's retention step (`violations::purge`) asks the store for what
//! the Python runtime's `SafetyPolicy.purge` asks, at the same times, and
//! the store purges (`store::policy`) leave the rows the Python store's
//! leave (ADR-011). The Python side is `daemon/tests/test_runtime_vectors.py`.

use std::path::Path;
use std::sync::Mutex;

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::inbound::{Failure, Kind};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlValue};
use agentconnect_runtime::retention::DAY_SECS;
use agentconnect_runtime::store::{Store, policy};
use agentconnect_runtime::violations::{
    self, MAX_AUDIT_ROWS, PURGE_EVERY_SECS, Purging, TASK_DECISION_DAYS, Violations,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-safety-purge.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_limits_are_the_pythons() {
    let v = vectors();
    let limits = &v["limits"];
    assert_eq!(limits["PURGE_EVERY_SECS"], json!(PURGE_EVERY_SECS));
    assert_eq!(limits["MAX_AUDIT_ROWS"], json!(MAX_AUDIT_ROWS));
    assert_eq!(limits["TASK_DECISION_DAYS"], json!(TASK_DECISION_DAYS));
    assert_eq!(limits["DAY_SECS"], json!(DAY_SECS));
}

/// The Python generator's recording store.
struct Recording<'a> {
    case: &'a Value,
    calls: Mutex<Vec<String>>,
}

impl Recording<'_> {
    fn call(&self, line: String) -> Result<(), Failure> {
        let mut calls = self.calls.lock().unwrap();
        calls.push(line);
        if self.case["fail_at"].as_u64() == Some(calls.len() as u64 - 1) {
            return Err(Failure {
                kind: Kind::Transient,
                group_id: None,
                reason: "injected".into(),
            });
        }
        Ok(())
    }
}

impl Purging for Recording<'_> {
    fn window(&self, _: &str) -> i64 {
        60
    }

    fn transcript_retention_days(&self, group_id: &str) -> i64 {
        // The Python's default for a group with no override.
        self.case["transcript_retention_days"][group_id]
            .as_i64()
            .unwrap_or(7)
    }

    fn task_states_purge(&self, before: i64) -> Result<(), Failure> {
        self.call(format!("task_states_purge:{before}"))
    }

    fn audit_purge(&self, before: i64, keep: i64) -> Result<(), Failure> {
        self.call(format!("audit_purge:{before}:{keep}"))
    }

    fn transcript_groups(&self) -> Result<Vec<String>, Failure> {
        self.call("transcript_groups".into())?;
        Ok(self.case["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g.as_str().unwrap().to_owned())
            .collect())
    }

    fn transcript_purge(&self, group_id: &str, before: i64) -> Result<(), Failure> {
        self.call(format!("transcript_purge:{group_id}:{before}"))
    }
}

#[test]
fn the_policy_purges_when_the_python_purges() {
    let v = vectors();
    let cases = v["steps"].as_array().unwrap();
    assert!(cases.len() >= 50);
    for case in cases {
        let host = Recording {
            case,
            calls: Mutex::new(Vec::new()),
        };
        let mut counters = Violations::default();
        let days = case["audit_retention_days"].as_i64().unwrap();
        for step in case["steps"].as_array().unwrap() {
            let before = host.calls.lock().unwrap().len();
            let now = step["now"].as_i64().unwrap();
            let result = violations::purge(&mut counters, now, days, &host);
            let calls = host.calls.lock().unwrap()[before..].to_vec();
            assert_eq!(json!(calls), step["calls"], "{case}");
            assert_eq!(result.is_err(), step["failed"].as_bool().unwrap(), "{case}");
            if let Ok(ran) = result {
                assert_eq!(ran, step["ran"].as_bool().unwrap(), "{case}");
            }
        }
    }
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a setup argument the vectors don't use: {other}"),
    }
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        other => panic!("a column these tables don't hold: {other:?}"),
    }
}

#[test]
fn the_store_purges_as_the_python_store_does() {
    let v = vectors();
    let cases = v["store"].as_array().unwrap();
    assert!(cases.len() >= 10);
    let dumps = v["dumps"].as_object().unwrap();
    for case in cases {
        let dir = tempfile::tempdir().unwrap();
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/data-dir");
        for name in ["mls.sqlite3", "daemon.sqlite3"] {
            std::fs::copy(data.join(name), dir.path().join(name)).unwrap();
        }
        let keys = MemoryKeyStore::new();
        keys.put(
            DB_KEY,
            &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
        )
        .unwrap();
        let store = Store::new(DataDir::open(dir.path(), &keys).unwrap().daemon);
        store
            .transaction(|tx| {
                for step in case["setup"].as_array().unwrap() {
                    let args: Vec<SqlValue> =
                        step[1].as_array().unwrap().iter().map(sql_value).collect();
                    tx.execute(step[0].as_str().unwrap(), &args)?;
                }
                Ok(())
            })
            .unwrap();
        let before = case["before"].as_i64().unwrap();
        let keep = case["keep"].as_i64().unwrap();
        let groups = store
            .transaction(|tx| {
                policy::task_states_purge(tx, before)?;
                policy::audit_purge(tx, before, keep)?;
                let groups = policy::transcript_groups(tx)?;
                for group in &groups {
                    policy::transcript_purge(tx, group, before)?;
                }
                Ok(groups)
            })
            .unwrap();
        assert_eq!(json!(groups), case["groups"], "{case}");
        for (table, sql) in dumps {
            let left = store
                .transaction(|tx| {
                    Ok(Value::Array(
                        tx.query(sql.as_str().unwrap(), &[])?
                            .iter()
                            .map(|r| Value::Array(r.iter().map(cell).collect()))
                            .collect(),
                    ))
                })
                .unwrap();
            assert_eq!(left, case["left"][table], "{table}: {case}");
        }
    }
}
