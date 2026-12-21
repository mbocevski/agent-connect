//! What an adapter's send answers and records on the Rust runtime, as the
//! Python engine does it (`runtime-adapter-send.json`): the group the adapter
//! sees (a restricted tier's endpoint its tier's groups, any other the
//! agent's), the receipt of what the agent's queue answered (a held send
//! names its hold), and `sent_via`, where a message's first adapter stays.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::node::api::Receipt;
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlValue, Storage as _};
use agentconnect_runtime::store::{groups, tasks};
use serde_json::{Value, json};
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

fn json_of(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        other => panic!("a column sent_via doesn't have: {other:?}"),
    }
}

#[test]
fn an_adapters_send_answers_and_records_as_the_pythons() {
    let vectors: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-adapter-send.json")).unwrap(),
    )
    .unwrap();
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let (mut refused, mut queued, mut held) = (0, 0, 0);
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
        let now = case["now"].as_i64().unwrap();
        for (s, send) in case["sends"].as_array().unwrap().iter().enumerate() {
            let group = send["group_id"].as_str().unwrap();
            let restricted = send["restricted"].as_bool().unwrap();
            let flags = store.transaction(|tx| groups::flags(tx, group)).unwrap();
            let seen = if restricted {
                groups::restricted(flags)
            } else {
                !groups::hidden(flags)
            };
            if seen {
                let msg_id = send["msg_id"].as_str().unwrap().to_owned();
                let receipt = Receipt::of(group, msg_id.clone(), send["status"].as_str().unwrap());
                let want = &send["receipt"];
                assert_eq!(
                    (
                        json!(receipt.msg_id),
                        json!(receipt.held),
                        json!(receipt.hold_id)
                    ),
                    (
                        want["msg_id"].clone(),
                        want["held"].clone(),
                        want["hold_id"].clone()
                    ),
                    "case {c}, send {s}: {send}"
                );
                if receipt.held {
                    held += 1;
                } else {
                    queued += 1;
                }
                store
                    .transaction(|tx| {
                        tasks::record_sent_via(
                            tx,
                            group,
                            &msg_id,
                            send["adapter"].as_str().unwrap(),
                            now,
                        )
                    })
                    .unwrap();
            } else {
                assert_eq!(send["refused"], "not_found", "case {c}, send {s}: {send}");
                refused += 1;
            }
            let rows = store
                .transaction(|tx| {
                    tx.query(
                        "SELECT group_id, msg_id, adapter, at FROM sent_via \
                         ORDER BY group_id, msg_id",
                        &[],
                    )
                })
                .unwrap();
            let rows: Vec<Value> = rows
                .iter()
                .map(|r| Value::Array(r.iter().map(json_of).collect()))
                .collect();
            assert_eq!(Value::Array(rows), send["sent_via"], "case {c}, send {s}");
        }
    }
    assert!(
        refused > 0 && queued > 0 && held > 0,
        "{refused} refused, {queued} queued, {held} held"
    );
}
