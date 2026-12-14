//! SPEC §10.4's gate on deliveries on the Rust runtime decides as the Python
//! engine's does (`runtime-gated.json`): hidden and tier groups, the core's
//! `require_verified` (or a policy it can't read, which holds), a stored one
//! of any JSON value for a group that isn't active, and the trust state.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::gated::gated;
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlValue, Storage as _};
use agentconnect_runtime::store::groups;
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

#[test]
fn the_gate_decides_as_the_pythons() {
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("runtime-gated.json")).unwrap())
            .unwrap();
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let mut held = 0;
    for (c, case) in vectors["cases"].as_array().unwrap().iter().enumerate() {
        let dir = tempfile::tempdir().unwrap();
        for f in ["mls.sqlite3", "daemon.sqlite3"] {
            std::fs::copy(testdata("data-dir").join(f), dir.path().join(f)).unwrap();
        }
        let store = DataDir::open(dir.path(), &keys).unwrap().daemon;
        store
            .transaction(|tx| {
                for s in case["seed_sql"].as_array().unwrap() {
                    let params: Vec<SqlValue> =
                        s[1].as_array().unwrap().iter().map(sql_value).collect();
                    tx.execute(s[0].as_str().unwrap(), &params)?;
                }
                Ok(())
            })
            .unwrap();
        for answer in case["answers"].as_array().unwrap() {
            let row = match answer["group_id"].as_str() {
                Some(g) => store.transaction(|tx| groups::get(tx, g)).unwrap(),
                None => None,
            };
            let core = || match &answer["core"] {
                Value::Bool(b) => Some(*b),
                Value::String(s) if s == "error" => None,
                other => panic!("the core was asked of a group it shouldn't be: {other}"),
            };
            let trust = || -> Result<_, ()> {
                Ok(answer["trust_state"]
                    .as_object()
                    .cloned()
                    .unwrap_or_default())
            };
            let got = gated(row.as_ref(), core, trust).unwrap();
            assert_eq!(Value::Bool(got), answer["gated"], "case {c}, {answer}");
            held += usize::from(got);
        }
    }
    assert!(held > 0, "the vectors hold something");
}
