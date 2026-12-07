//! Contract vector `testdata/runtime-floor-store.json`: the typed store's
//! floor functions answer and store exactly what the Python store's do
//! (`agentconnect.store`), call by call, on the same copy of the
//! data-directory fixture: the rows of `floor_state` and `floor_writes` as
//! stored, the state's JSON text included (ADR-011: one database for both
//! runtimes). The Python side is `daemon/tests/test_floor_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::floor::{Key, Write, WriteKind};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::store::{Store, floor};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 2] = [
    ("floor_state", "group_id"),
    ("floor_writes", "group_id, epoch, counter, sender, instance"),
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

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        other => panic!("a column the floor tables don't hold: {other:?}"),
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

fn key(v: &Value) -> Key {
    Key {
        epoch: v[0].as_u64().unwrap(),
        counter: v[1].as_u64().unwrap(),
        sender: v[2].as_str().unwrap().to_owned(),
        instance: v[3].as_str().unwrap().to_owned(),
    }
}

fn write_json(w: &Write) -> Value {
    json!([
        w.key.epoch,
        w.key.counter,
        w.key.sender,
        w.key.instance,
        w.kind.as_str(),
        w.holder
    ])
}

fn step(tx: &mut dyn Tx, op: &str, args: &Value) -> Result<Value, StorageError> {
    let group = args["group_id"].as_str().unwrap_or_default();
    Ok(match op {
        "get" => floor::get(tx, group)?.map_or(Value::Null, |(h, s)| json!([h, s])),
        "set" => {
            floor::set(tx, group, args["holder"].as_str(), &args["state"])?;
            Value::Null
        }
        "writes" => Value::Array(floor::writes(tx, group)?.iter().map(write_json).collect()),
        "add" => floor::add_write(
            tx,
            group,
            &key(&args["key"]),
            WriteKind::parse(args["kind"].as_str().unwrap()).unwrap(),
            args["holder"].as_str(),
        )?
        .into(),
        "delete" => {
            floor::delete_write(tx, group, &key(&args["key"]))?;
            Value::Null
        }
        "drop" => {
            floor::drop_writes(tx, group, args["before_epoch"].as_u64().unwrap())?;
            Value::Null
        }
        "end" => Value::Null,
        other => panic!("unknown op {other}"),
    })
}

#[test]
fn the_floor_tables_are_the_pythons_call_by_call() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-floor-store.json")).unwrap(),
    )
    .unwrap();
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() > 100);
    let (_dir, store) = open();
    for (i, s) in steps.iter().enumerate() {
        let (got, rows) = store
            .transaction(|tx| {
                let got = step(tx, s["op"].as_str().unwrap(), &s["args"])?;
                Ok((got, tables(tx)))
            })
            .unwrap();
        assert_eq!(got, s["result"], "step {i}: {s}");
        if let Some(expected) = s.get("tables") {
            assert_eq!(&rows, expected, "step {i}: tables");
        }
    }
}

#[test]
fn a_row_the_python_store_wouldnt_write_is_refused() {
    let (_dir, store) = open();
    let g = "gFLOORAAAAAAAAAAAAAAAA";
    store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO floor_state (group_id, holder, state) VALUES (?, NULL, '[1]')",
                &[SqlValue::Text(g.into())],
            )?;
            assert!(floor::get(tx, g).is_err(), "a state that isn't an object");
            for (column, value) in [
                ("kind", "'grants'"),
                ("epoch", "-1"),
                ("counter", "'x'"),
            ] {
                tx.execute("DELETE FROM floor_writes", &[])?;
                let (epoch, counter, kind) = match column {
                    "kind" => ("1", "1", value),
                    "epoch" => (value, "1", "'grant'"),
                    _ => ("1", value, "'grant'"),
                };
                tx.execute(
                    &format!(
                        "INSERT INTO floor_writes VALUES (?, {epoch}, {counter}, 's', 'i', {kind}, NULL)"
                    ),
                    &[SqlValue::Text(g.into())],
                )?;
                assert!(floor::writes(tx, g).is_err(), "{column} = {value}");
            }
            let past = Key {
                epoch: u64::MAX,
                counter: 0,
                sender: String::new(),
                instance: String::new(),
            };
            assert!(floor::add_write(tx, g, &past, WriteKind::Reset, None).is_err());
            assert!(floor::delete_write(tx, g, &past).is_err());
            assert!(floor::drop_writes(tx, g, u64::MAX).is_err());
            Ok(())
        })
        .unwrap();
}

/// A register state that isn't a JSON object is a row no retry can read
/// (`StorageError::Corrupt`, named by its table and column): the message
/// that reads it fails alone, as the Python's `_load` raises on it.
#[test]
fn a_state_that_isnt_an_object_is_corrupt() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO floor_state (group_id, holder, state) VALUES ('g', NULL, '[]')",
                &[],
            )
            .map(drop)
        })
        .unwrap();
    let got = store.transaction(|tx| floor::get(tx, "g"));
    assert_eq!(got, Err(StorageError::Corrupt("floor_state.state".into())));
}
