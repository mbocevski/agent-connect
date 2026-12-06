//! Contract vector `testdata/runtime-api.json`, its `trust` section: the
//! node's trust routes (`agentconnect_runtime::node::api`, ADR-011 §3)
//! answer as a Python runtime opened on the same data-directory fixture
//! does, one call after another, and leave the tables they write as the
//! Python's after every call. The Python side is
//! `daemon/tests/test_api_vectors.py`.
//!
//! The introduce route waits for the groups' port (porter2): it answers
//! `501 not_ported` here where the Python refused, and leaves every table
//! as it was.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::config::Config;
use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::identity::Seeded;
use agentconnect_runtime::introductions::Asker;
use agentconnect_runtime::node::api::{Access, Caller, Isolation, IsolationSet, Peer};
use agentconnect_runtime::node::{Node, Options};
use agentconnect_runtime::platform::{
    Clock, FakeClock, KeyStore, MemoryKeyStore, NativeTransport, SqlValue, Storage as _,
    TokioTimer, Tx,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::rules::DisableOptions;
use agentconnect_runtime::tokens::{
    API_TOKEN_FILE, HUMAN_TOKEN_FILE, Presented, RESTRICTED_TOKEN_FILE,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type Native = Node<NativeTransport, TokioTimer>;

/// The tables the trust routes write, as the generator reads them.
const TABLES: [(&str, &str); 8] = [
    ("trust_rules", "SELECT * FROM trust_rules ORDER BY name"),
    (
        "auto_connections",
        "SELECT * FROM auto_connections ORDER BY group_id, identity",
    ),
    ("rule_uses", "SELECT * FROM rule_uses ORDER BY rowid"),
    (
        "introductions",
        "SELECT * FROM introductions ORDER BY intro_id",
    ),
    ("outbox", "SELECT * FROM outbox ORDER BY seq"),
    (
        "events",
        "SELECT seq, group_id, type, data, at, notified FROM events ORDER BY seq",
    ),
    ("audit", "SELECT * FROM audit ORDER BY rowid"),
    (
        "kv",
        "SELECT * FROM kv WHERE key LIKE 'rules/%' OR key LIKE 'introductions/%' ORDER BY key",
    ),
];

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn json_file(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(testdata(name)).unwrap()).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        SqlValue::Blob(b) => json!({"hex": hex(b)}),
        other => panic!("a column these tables don't hold: {other:?}"),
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

/// A copy of the fixture, its tokens made from the run's seed.
fn open() -> (tempfile::TempDir, Native, String) {
    let dir = tempfile::tempdir().unwrap();
    for name in [MLS_DB, DAEMON_DB] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let token = |kind: &str| {
        b64(&Rng::for_test(&format!("node-api-trust/{kind}"))
            .array::<32>()
            .unwrap())
    };
    let human = token("human");
    for (file, text) in [
        (HUMAN_TOKEN_FILE, human.clone()),
        (API_TOKEN_FILE, token("agent")),
        (RESTRICTED_TOKEN_FILE, token("restricted")),
    ] {
        let path = dir.path().join(file);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let mut cfg = Config::from_tables(
        &serde_json::Map::new(),
        false,
        Path::new("/c/config.toml"),
        &BTreeMap::new(),
    )
    .unwrap();
    cfg.data_dir = dir.path().to_owned();
    cfg.relay_url = "ws://127.0.0.1:9".to_owned();
    cfg.relay_host = "relay.test".to_owned();
    let node = Node::open(
        &cfg,
        &keys,
        Arc::new(FakeClock::new(Duration::from_secs(1_735_689_600))) as Arc<dyn Clock>,
        Arc::new(TokioTimer),
        Arc::new(NativeTransport::new().unwrap()),
        Options {
            testing: Some(Seeded::new(
                json_file("data-dir.json")["seed"].as_u64().unwrap(),
            )),
            ..Options::default()
        },
    )
    .unwrap();
    (dir, node, human)
}

fn refusal(e: &ApiError) -> Value {
    json!({"status": e.status, "code": e.code, "message": e.message})
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a setup value: {other}"),
    }
}

fn store_tables(node: &Native) -> Value {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| Ok(tables(&*tx)))
        .unwrap()
}

#[tokio::test]
async fn the_trust_routes_answer_and_write_as_the_python_does() {
    let v = json_file("runtime-api.json")["trust"].clone();
    let (_dir, node, human_token) = open();
    let presented = Presented::new(human_token);
    let access = Access {
        human: true,
        restricted: false,
    };
    let peer = Peer {
        restricted_socket: false,
        human_allowed: true,
        restricted_allowed: false,
    };
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human token admits the human");
    };
    let mut seen_event_ids = std::collections::BTreeSet::new();
    for (i, step) in v["steps"].as_array().unwrap().iter().enumerate() {
        let a = &step["args"];
        let s = |k: &str| a[k].as_str().unwrap();
        let flag = |k: &str| a[k].as_bool().unwrap();
        let before = store_tables(&node);
        let got = match step["op"].as_str().unwrap() {
            "isolation" => {
                // Off is where the node starts; on, once, as the start-up
                // check sets it.
                if flag("rules_active") {
                    node.set_isolation(Isolation {
                        rules_active: true,
                        serves_restricted: false,
                    })
                    .unwrap();
                }
                continue;
            }
            "sql" => {
                node.databases()
                    .unwrap()
                    .store()
                    .transaction(|tx| {
                        for row in a.as_array().unwrap() {
                            let params: Vec<SqlValue> =
                                row[1].as_array().unwrap().iter().map(sql_value).collect();
                            tx.execute(row[0].as_str().unwrap(), &params)?;
                        }
                        Ok(())
                    })
                    .unwrap();
                continue;
            }
            "connections" => node.trust_connections(&human),
            "preview" => node.trust_rule_preview(&human, &Json::from(&a["body"])),
            "commit" => node.trust_rule_commit(&human, &Json::from(&a["body"])),
            "disable" => node.trust_rule_disable(
                &human,
                s("name"),
                DisableOptions {
                    end_connections: flag("end_connections"),
                    withdraw_listing: flag("withdraw_listing"),
                    withdraw: flag("withdraw"),
                },
            ),
            "remove" => node.trust_rule_remove(&human, s("name")),
            "agent_introductions" => node.agent_introductions(&human, s("group_id"), flag("allow")),
            "revoke" => node.trust_revoke(
                &human,
                s("group_id"),
                a["identity"].as_str(),
                flag("all_instances"),
                flag("abandon"),
            ),
            "revoke_introduced" => {
                let expect: Vec<String> = a["expect"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|g| g.as_str().unwrap().to_owned())
                    .collect();
                node.trust_revoke_introduced(&human, s("introducer"), &expect)
            }
            "introduce" => {
                let asker = if s("origin") == "human" {
                    Asker::Human(&human)
                } else {
                    Asker::Agent
                };
                let got =
                    node.introduce(asker, s("group_id"), s("identity"), flag("confirm_stale"));
                // The groups' port first: refused before anything, and
                // nothing written.
                let e = got.expect_err("introduce waits for the groups' port");
                assert_eq!((e.status, e.code.as_str()), (501, "not_ported"), "step {i}");
                assert_eq!(store_tables(&node), before, "step {i}: nothing kept");
                continue;
            }
            other => panic!("an operation: {other}"),
        };
        let got = match got {
            Ok(answer) => json!({"result": Value::from(&answer)}),
            Err(e) => json!({"error": refusal(&e)}),
        };
        let want = step
            .get("result")
            .map_or_else(|| json!({"error": step["error"]}), |r| json!({"result": r}));
        assert_eq!(got, want, "step {i}: {}", step["op"]);
        let now = store_tables(&node);
        assert_eq!(
            digest(&now),
            step["tables"].as_str().unwrap(),
            "step {i}: {}",
            step["op"]
        );
        // A refusal keeps nothing.
        if step.get("error").is_some() {
            assert_eq!(now, before, "step {i}: a refusal keeps nothing");
        }
        let ids = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query("SELECT event_id FROM events", &[]))
            .unwrap();
        for row in ids {
            if let SqlValue::Text(id) = &row[0] {
                seen_event_ids.insert(id.clone());
            }
        }
    }
    let end = store_tables(&node);
    assert_eq!(end, v["tables"]);
    assert_eq!(
        seen_event_ids.len(),
        end["events"].as_array().unwrap().len(),
        "every event has an id of its own"
    );
    assert_eq!(
        node.set_isolation(Isolation::default()),
        Err(IsolationSet),
        "the isolation is set once"
    );
    node.stop().await;
}
