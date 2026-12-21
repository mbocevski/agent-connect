//! Whether a delivery a waiting adapter holds may still reach its agent, on
//! the Rust runtime, as the Python engine answers it
//! (`runtime-deliverable.json`): still pending in the store, from that
//! sender, and its sender's connection not ending or ended for that
//! instance.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::node::deliverable_in;
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlValue, Storage as _};
use agentconnect_runtime::store::inbox;
use serde_json::Value;
use sha2::{Digest, Sha256};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a parameter the seed doesn't use: {other}"),
    }
}

fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap()
}

#[test]
fn a_delivery_is_deliverable_as_the_python_answers() {
    let vectors: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-deliverable.json")).unwrap(),
    )
    .unwrap();
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    // The answers the vectors reach: due, not stored as pending, and
    // pending but held back by an ending connection.
    let (mut due, mut not_pending, mut ending) = (0, 0, 0);
    for (c, case) in vectors["cases"].as_array().unwrap().iter().enumerate() {
        let dir = tempfile::tempdir().unwrap();
        for f in ["mls.sqlite3", "daemon.sqlite3"] {
            std::fs::copy(testdata("data-dir").join(f), dir.path().join(f)).unwrap();
        }
        let store = DataDir::open(dir.path(), &keys).unwrap().daemon;
        store
            .transaction(|tx| {
                for row in case["seed_sql"].as_array().unwrap() {
                    let params: Vec<SqlValue> =
                        row[1].as_array().unwrap().iter().map(sql_value).collect();
                    tx.execute(row[0].as_str().unwrap(), &params)?;
                }
                Ok(())
            })
            .unwrap();
        for (a, answer) in case["answers"].as_array().unwrap().iter().enumerate() {
            let (group, sender, instance, msg_id) = (
                text(answer, "group_id"),
                text(answer, "sender"),
                text(answer, "instance"),
                text(answer, "msg_id"),
            );
            let (got, pending) = store
                .transaction(|tx| {
                    Ok((
                        deliverable_in(&*tx, group, sender, instance, msg_id)?,
                        inbox::delivery_pending(&*tx, group, sender, msg_id)?,
                    ))
                })
                .unwrap();
            assert_eq!(
                got,
                answer["deliverable"].as_bool().unwrap(),
                "case {c}, answer {a}: {answer}"
            );
            match (got, pending) {
                (true, _) => due += 1,
                (false, false) => not_pending += 1,
                (false, true) => ending += 1,
            }
        }
    }
    assert!(
        due > 0 && not_pending > 0 && ending > 0,
        "{due} due, {not_pending} not pending, {ending} held back by an ending connection"
    );
}
