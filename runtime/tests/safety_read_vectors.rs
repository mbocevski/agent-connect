//! A group's safety settings on the Rust runtime read as the Python
//! engine's do (`runtime-safety-read.json`): the human's
//! (`safety::safety_settings`) and the agent's
//! (`safety::agent_safety_settings`), on seeded copies of the data-directory
//! fixture. The agent's refusal for a group it doesn't see is the node's
//! (its tests); here, each group the agent was refused is one it doesn't see
//! or that isn't active.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::inbound::{Failure, Kind};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, Storage as _,
};
use agentconnect_runtime::policy::Settings;
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::safety::{self, SafetyError, SafetyHost};
use agentconnect_runtime::store::{groups, policy};
use agentconnect_runtime::tokens::HumanDigest;
use serde_json::{Map, Value, json};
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

fn failed(e: impl std::fmt::Display) -> Failure {
    Failure {
        kind: Kind::Transient,
        group_id: None,
        reason: e.to_string(),
    }
}

/// The routes' host over the case's store: the defaults with the stored
/// overrides (no tier clamp: the seeded tier groups have no rule connection).
struct Host<'a> {
    store: &'a SqlCipherStorage,
}

impl SafetyHost for Host<'_> {
    fn group_active(&self, group_id: &str) -> Result<bool, Failure> {
        self.store
            .transaction(|tx| groups::get(tx, group_id))
            .map(|g| g.is_some_and(|g| g.status == "active"))
            .map_err(failed)
    }
    fn settings(&self, group_id: &str) -> Result<Map<String, Value>, Failure> {
        Ok(Settings::default()
            .merged(&self.overrides(group_id)?)
            .as_json())
    }
    fn overrides(&self, group_id: &str) -> Result<Map<String, Value>, Failure> {
        self.store
            .transaction(|tx| policy::safety_overrides(tx, group_id))
            .map_err(failed)
    }
    fn set_overrides(&self, _: &str, _: &Map<String, Value>) -> Result<(), Failure> {
        unreachable!("the reads write nothing")
    }
}

fn answer(got: Result<Json, SafetyError>) -> Value {
    match got {
        Ok(json) => json!({ "ok": Value::from(&json) }),
        Err(SafetyError::Refused(e)) => json!({ "error": e.code, "message": e.message }),
        Err(SafetyError::Failed(f)) => panic!("the store failed: {}", f.reason),
    }
}

#[test]
fn the_safety_settings_read_as_the_pythons_for_both_callers() {
    let vectors: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-safety-read.json")).unwrap(),
    )
    .unwrap();
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let proof = HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    let mut refused = 0;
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
        let host = Host { store: &store };
        for read in case["reads"].as_array().unwrap() {
            let g = read["group_id"].as_str().unwrap();
            let at = format!("case {c}, {g}");
            let human_read = answer(safety::safety_settings(&host, &human, g));
            assert_eq!(human_read, read["human"], "{at}, human");
            let agent_read = answer(safety::agent_safety_settings(&host, g));
            if read["agent"].get("ok").is_some() {
                assert_eq!(agent_read, read["agent"], "{at}, agent");
                continue;
            }
            refused += 1;
            assert_eq!(read["agent"]["message"], "no such active group", "{at}");
            let row = store.transaction(|tx| groups::get(tx, g)).unwrap();
            let unseen = row.as_ref().is_none_or(|r| r.hidden || r.tier);
            assert!(
                unseen || human_read.get("error").is_some(),
                "{at}: refused to the agent, though it sees the active group"
            );
        }
    }
    assert!(refused > 0, "the vectors refuse the agent somewhere");
}
