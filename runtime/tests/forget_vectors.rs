//! Contract vector `testdata/runtime-forget.json`: the typed store forgets
//! the hop-memory rows the Python store forgets (`Store.forget_hops`), on
//! the same copy of the data-directory fixture, and the engine's step asks
//! the same of the store and the core (`Engine._forget_old`). The Python
//! side is `daemon/tests/test_runtime_vectors.py`.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::inbound::{Failure, Kind};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue};
use agentconnect_runtime::retention::{Forgetting, forget};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::inbox::{HOP_MEMORY_TABLES, forget_hops};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-forget.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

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

fn sql(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("{other}"),
    }
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_hop_memory_rows_go_as_the_pythons_do() {
    let v = vectors();
    let tables = v["tables"].as_object().unwrap();
    let mut names: Vec<&str> = tables.keys().map(String::as_str).collect();
    names.sort_unstable();
    let mut ours = HOP_MEMORY_TABLES.to_vec();
    ours.sort_unstable();
    assert_eq!(names, ours, "the same tables");
    for case in v["stores"].as_array().unwrap() {
        let (_dir, store) = open();
        let before = case["before"].as_i64().unwrap();
        store
            .transaction(|tx| {
                for (table, rows) in case["rows"].as_object().unwrap() {
                    let columns: Vec<&str> = tables[table]["columns"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|c| c.as_str().unwrap())
                        .collect();
                    let marks = vec!["?"; columns.len()].join(", ");
                    for row in rows.as_array().unwrap() {
                        let args: Vec<SqlValue> = row.as_array().unwrap().iter().map(sql).collect();
                        tx.execute(
                            &format!(
                                "INSERT INTO {table} ({}) VALUES ({marks})",
                                columns.join(", ")
                            ),
                            &args,
                        )?;
                    }
                }
                forget_hops(tx, before)
            })
            .unwrap();
        for (table, spec) in tables {
            let columns: Vec<&str> = spec["columns"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap())
                .collect();
            let order = spec["order"].as_str().unwrap();
            let kept: Vec<Value> = store
                .transaction(|tx| {
                    tx.query(
                        &format!(
                            "SELECT {} FROM {table} ORDER BY {order}",
                            columns.join(", ")
                        ),
                        &[],
                    )
                })
                .unwrap()
                .iter()
                .map(|r| Value::Array(r.iter().map(cell).collect()))
                .collect();
            assert_eq!(
                Value::Array(kept),
                case["kept"][table],
                "{table} before {before}"
            );
        }
    }
}

struct Fake<'a> {
    case: &'a Value,
    calls: Mutex<Vec<String>>,
}

impl Forgetting for Fake<'_> {
    fn forget_hops(&self, before: i64) -> Result<(), Failure> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("forget_hops:{before}"));
        if self.case["store_fails"].as_bool().unwrap() {
            return Err(Failure {
                kind: Kind::Transient,
                group_id: None,
                reason: "injected".into(),
            });
        }
        Ok(())
    }

    fn journal_purge(&self, before: i64) -> agentconnect_core::Result<u64> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("journal_purge:{before}"));
        if self.case["core_fails"].as_bool().unwrap() {
            return Err(agentconnect_core::Error::Internal("injected"));
        }
        Ok(0)
    }
}

#[test]
fn forgetting_asks_the_store_and_the_core_as_the_python_does() {
    let v = vectors();
    for case in v["forget_old"].as_array().unwrap() {
        let fake = Fake {
            case,
            calls: Mutex::new(Vec::new()),
        };
        let result = forget(&fake, case["now"].as_i64().unwrap());
        let want: Vec<String> = case["want"]["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(*fake.calls.lock().unwrap(), want, "{case}");
        assert_eq!(
            result.is_err(),
            case["want"]["failed"].as_bool().unwrap(),
            "{case}"
        );
    }
}
