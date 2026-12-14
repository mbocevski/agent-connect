//! Contract vector `testdata/runtime-held-safety.json`: the human's safety
//! routes (`safety::safety_settings`, `safety::update_safety`) answer and
//! store what the Python runtime's `Engine.safety_settings` and
//! `Engine.update_safety` do over its `SafetyPolicy` defaults, call by call
//! on the same copy of the data-directory fixture: the settings in force,
//! the overrides, the refusals, and the `group_safety` rows as stored. The
//! Python side is `daemon/tests/test_held_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::inbound::{Failure, Kind};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue};
use agentconnect_runtime::policy::Settings;
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::safety::{self, SafetyError, SafetyHost};
use agentconnect_runtime::store::{Store, policy};
use agentconnect_runtime::tokens::HumanDigest;
use serde_json::{Map, Value, json};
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

fn failed(e: impl std::fmt::Display) -> Failure {
    Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: e.to_string(),
    }
}

/// The stand-in: the policy's defaults over the real store, the groups'
/// status from the world.
struct Host<'a> {
    store: &'a Store<SqlCipherStorage>,
    groups: &'a Value,
}

impl SafetyHost for Host<'_> {
    fn group_active(&self, group_id: &str) -> Result<bool, Failure> {
        Ok(self.groups.get(group_id) == Some(&json!("active")))
    }

    fn settings(&self, group_id: &str) -> Result<Map<String, Value>, Failure> {
        let overrides = self.overrides(group_id)?;
        Ok(Settings::default().merged(&overrides).as_json())
    }

    fn overrides(&self, group_id: &str) -> Result<Map<String, Value>, Failure> {
        self.store
            .transaction(|tx| policy::safety_overrides(tx, group_id))
            .map_err(failed)
    }

    fn agent_sees(&self, _: &str) -> Result<bool, Failure> {
        unreachable!("the human's routes ask nothing of the agent's sight")
    }

    fn set_overrides(&self, group_id: &str, overrides: &Map<String, Value>) -> Result<(), Failure> {
        self.store
            .transaction(|tx| policy::set_safety_overrides(tx, group_id, overrides))
            .map_err(failed)
    }
}

fn rows(store: &Store<SqlCipherStorage>) -> Value {
    store
        .transaction(|tx| {
            let rows = tx.query("SELECT * FROM group_safety", &[])?;
            Ok(Value::Array(
                rows.iter()
                    .map(|r| {
                        Value::Array(
                            r.iter()
                                .map(|c| match c {
                                    SqlValue::Text(t) => json!(t),
                                    other => panic!("{other:?}"),
                                })
                                .collect(),
                        )
                    })
                    .collect(),
            ))
        })
        .unwrap()
}

#[test]
fn the_safety_routes_do_what_the_python_does_call_by_call() {
    let text = std::fs::read_to_string(testdata("runtime-held-safety.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    // The answers in the Python's key order, as the vectors' text has them.
    let Some(Json::Array(ordered)) = pyjson::loads(text.as_bytes(), 64)
        .unwrap()
        .get("steps")
        .cloned()
    else {
        panic!("no steps");
    };
    let groups = &v["world"][0]["groups"];
    let (_dir, store) = open();
    let host = Host {
        store: &store,
        groups,
    };
    let digest = HumanDigest::for_tests("human token");
    let human = digest.admit("human token").unwrap();
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.iter().any(|s| s["result"].get("error").is_some()));
    for (i, step) in steps.iter().enumerate() {
        let args = &step["args"];
        let group = args["group_id"].as_str().unwrap();
        let r = if step["op"] == "show" {
            safety::safety_settings(&host, &human, group)
        } else {
            let changes = args["changes"].as_object().unwrap();
            safety::update_safety(&host, &human, group, changes, args["sender"].as_str())
        };
        let result = match r {
            Ok(v) => Json::Object(vec![("ok".into(), v)]),
            Err(SafetyError::Refused(e)) => Json::Object(vec![(
                "error".into(),
                Json::Array(vec![Json::String(e.code), Json::String(e.message)]),
            )]),
            Err(SafetyError::Failed(f)) => panic!("{f:?}"),
        };
        let want = ordered[i].get("result").cloned().unwrap();
        assert_eq!(result, want, "step {i} ({args}): result");
        assert_eq!(rows(&store), step["rows"], "step {i}: rows");
    }
}
