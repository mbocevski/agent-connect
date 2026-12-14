//! The groups list on the Rust runtime answers what the Python engine's does
//! (`runtime-list-groups.json`): for the human, the agent and the restricted
//! tier's agent, on seeded copies of the data-directory fixture.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::freshness::FreshRead;
use agentconnect_runtime::node::api::groups::{Viewer, list};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlValue, Storage as _, StorageError, Tx,
};
use agentconnect_runtime::store::{GroupRow, MemberRow, groups, kv, members};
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

/// Freshness's reads over the case's store, at the case's time.
struct Host<'t> {
    tx: &'t dyn Tx,
    now: i64,
}

impl FreshRead for Host<'_> {
    fn kv_get(&self, key: &str) -> Result<Option<String>, StorageError> {
        kv::get(self.tx, key)
    }
    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, StorageError> {
        groups::get(self.tx, group_id)
    }
    fn groups(&self) -> Result<Vec<GroupRow>, StorageError> {
        groups::all(self.tx)
    }
    fn members(&self, group_id: &str) -> Result<Vec<MemberRow>, StorageError> {
        members::of(self.tx, group_id)
    }
    fn me(&self) -> String {
        "ac:v0:me".into()
    }
    fn instance_id_hex(&self) -> String {
        "00".repeat(16)
    }
    #[allow(clippy::cast_precision_loss)] // seconds since 1970
    fn now(&self) -> f64 {
        self.now as f64
    }
}

#[test]
fn the_groups_list_is_the_pythons_for_each_caller() {
    let vectors: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-list-groups.json")).unwrap(),
    )
    .unwrap();
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    for (c, case) in cases.iter().enumerate() {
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
        let now = case["now"].as_i64().unwrap();
        for (viewer, key) in [
            (Viewer::Human, "human"),
            (Viewer::Agent, "agent"),
            (Viewer::Restricted, "restricted"),
        ] {
            let got = store
                .transaction(|tx| list(&Host { tx: &*tx, now }, viewer))
                .unwrap();
            assert_eq!(Value::from(&got), case[key], "case {c}, {key}");
        }
    }
    assert!(cases.len() > 30, "the generator's cases");
}

/// The scripted case: a hidden group and the tier's groups never reach the
/// agent; the restricted tier's agent sees its visible tier group only.
#[test]
fn each_caller_sees_only_its_groups() {
    let vectors: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-list-groups.json")).unwrap(),
    )
    .unwrap();
    let scripted = vectors["cases"].as_array().unwrap().last().unwrap();
    let ids = |key: &str| -> Vec<String> {
        scripted[key]["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["group_id"].as_str().unwrap().to_owned())
            .collect()
    };
    let (human, agent, tier) = (ids("human"), ids("agent"), ids("restricted"));
    for g in ["gA", "gB", "gC", "gD", "gE", "gF"] {
        assert!(human.contains(&g.to_owned()), "{g}");
    }
    for g in ["gB", "gC", "gD"] {
        assert!(!agent.contains(&g.to_owned()), "{g} reached the agent");
    }
    assert_eq!(tier, ["gC"]);
}
