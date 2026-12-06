//! Contract vector `testdata/runtime-owner-domain-schedule.json`: which
//! owner domains the Rust runtime fetches, and when (`owner_domains::due`,
//! `next_due`, `allowed`, `fetch_due`), is what the Python runtime's
//! `OwnerDomainChecks` answers, for seeded states of the rules, the open
//! connections, the waiting knocks and the last fetches: the domains, the
//! fetch table after, and the failure events with their ids. The Python side
//! is `daemon/tests/test_discovery_vectors.py`.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agentconnect_core::rng::Rng;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::emit::Recording;
use agentconnect_runtime::inbound::Failure;
use agentconnect_runtime::owner_domains::{
    self, CHECK_TTL_SECS, DomainHost, FAILURE_NOTICE_SECS, MAX_FETCHES, OpenAuto, RECHECK_SECS,
    Rule,
};
use agentconnect_runtime::ownerfile::OwnerFetch;
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::owner_domains as table;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn vectors() -> Value {
    let text = std::fs::read_to_string(testdata("runtime-owner-domain-schedule.json")).unwrap();
    serde_json::from_str(&text).unwrap()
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

fn rules(case: &Value) -> Vec<Rule> {
    case["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| Rule {
            name: r["name"].as_str().unwrap().to_owned(),
            kind: r["kind"].as_str().unwrap().to_owned(),
            enabled: r["enabled"].as_bool().unwrap(),
            domains: r["fields"]["domains"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d.as_str().unwrap().to_owned())
                .collect(),
        })
        .collect()
}

fn autos(case: &Value) -> Vec<OpenAuto> {
    case["autos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| OpenAuto {
            rule: c["rule"].as_str().unwrap().to_owned(),
            owner_domain: c["owner_domain"].as_str().map(str::to_owned),
        })
        .collect()
}

fn checking(case: &Value) -> Vec<Option<String>> {
    case["checking"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.as_str().map(str::to_owned))
        .collect()
}

/// The engine around one case: the store, the clock, each domain's fetch
/// as scripted, and the events recorded.
struct Host {
    store: Store<SqlCipherStorage>,
    now: i64,
    answers: HashMap<String, String>,
    rng: Rng,
    events: Mutex<Vec<Value>>,
}

impl Recording for Host {
    fn now(&self) -> i64 {
        self.now
    }

    fn hidden_from_agent(&self, _: Option<&str>) -> Result<bool, Failure> {
        Ok(false)
    }

    fn visible_to_restricted(&self, _: &str) -> Result<bool, Failure> {
        Ok(false)
    }

    fn add_event(
        &self,
        _: Option<&str>,
        kind: &str,
        data: &Json,
        _: i64,
        event_id: &str,
        _: bool,
        _: bool,
    ) -> Result<bool, Failure> {
        let line = json!([kind, pyjson::dumps(data), event_id]);
        self.events.lock().unwrap().push(line);
        Ok(true)
    }

    fn event_notified(&self, _: &str) -> Result<bool, Failure> {
        Ok(false)
    }

    fn agent_visible(&self, _: &str) -> Result<bool, Failure> {
        Ok(true)
    }

    fn mark_notified(&self, _: &str) -> Result<(), Failure> {
        Ok(())
    }

    fn wake_events(&self) {}

    fn pulse(&self) {}
}

impl DomainHost for Host {
    type Storage = SqlCipherStorage;

    fn store(&self) -> &Store<SqlCipherStorage> {
        &self.store
    }

    fn now(&self) -> i64 {
        self.now
    }

    async fn fetch(&self, domain: &str) -> OwnerFetch {
        match self.answers.get(domain).map(String::as_str) {
            None => OwnerFetch {
                data: Some(br#"{"owner": "file"}"#.to_vec()),
                failure: None,
            },
            Some("timeout") => OwnerFetch {
                data: None,
                failure: Some("timeout"),
            },
            Some(_) => OwnerFetch {
                data: None,
                failure: Some("blocked"),
            },
        }
    }

    fn events(&self) -> &dyn Recording {
        self
    }

    fn rng(&self) -> &Rng {
        &self.rng
    }
}

#[test]
fn the_limits_are_the_pythons() {
    let v = vectors();
    let limits = &v["limits"];
    assert_eq!(limits["check_ttl_secs"], CHECK_TTL_SECS);
    assert_eq!(limits["recheck_secs"], RECHECK_SECS);
    assert_eq!(limits["max_fetches"], MAX_FETCHES);
    assert_eq!(limits["failure_notice_secs"], FAILURE_NOTICE_SECS);
}

#[test]
fn which_domains_are_due_is_the_pythons() {
    let v = vectors();
    for (i, case) in v["cases"].as_array().unwrap().iter().enumerate() {
        let (rules, autos) = (rules(case), autos(case));
        let active = case["active"].as_bool().unwrap();
        let now = case["now"].as_i64().unwrap();
        for (domain, want) in case["allowed"].as_object().unwrap() {
            let got = owner_domains::allowed(active, &rules, Some(domain));
            assert_eq!(json!(got), *want, "case {i}: allowed {domain}");
        }
        assert_eq!(
            json!(owner_domains::allowed(active, &rules, None)),
            case["allowed_none"]
        );
        let waiting = owner_domains::waiting_domains(&checking(case));
        let connected = owner_domains::connected_domains(&rules, &autos);
        let fetches = case["fetches"].as_object().unwrap();
        let fetched_at = |d: &str| fetches.get(d).map(|f| f["fetched_at"].as_i64().unwrap());
        let due = owner_domains::due(active, &rules, &waiting, &connected, fetched_at, now);
        assert_eq!(json!(due), case["due"], "case {i}: due");
        let next = owner_domains::next_due(&waiting, &connected, fetched_at);
        assert_eq!(json!(next), case["next_due"], "case {i}: next_due");
    }
}

#[tokio::test]
async fn fetching_what_is_due_stores_and_tells_as_the_python_does() {
    let v = vectors();
    for (i, case) in v["cases"].as_array().unwrap().iter().enumerate() {
        let (_dir, store) = open();
        let fetches = case["fetches"].as_object().unwrap();
        store
            .transaction(|tx| {
                for (d, f) in fetches {
                    let at = f["fetched_at"].as_i64().unwrap();
                    table::put_fetch(tx, d, at, None, f["failure"].as_str())?;
                    if let Some(told) = f["failure_told_at"].as_i64() {
                        table::told_failure(tx, d, told)?;
                    }
                }
                Ok(())
            })
            .unwrap();
        let answers = case["answers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
            .collect();
        let now = case["now"].as_i64().unwrap();
        let host = Host {
            store,
            now,
            answers,
            rng: Rng::from_u64(1),
            events: Mutex::new(Vec::new()),
        };
        let (rules, autos) = (rules(case), autos(case));
        let waiting = owner_domains::waiting_domains(&checking(case));
        let connected = owner_domains::connected_domains(&rules, &autos);
        let active = case["active"].as_bool().unwrap();
        let fetched = owner_domains::fetch_due(&host, active, &rules, &waiting, &connected, now)
            .await
            .unwrap();
        assert_eq!(json!(fetched), case["fetched"], "case {i}: fetched");
        let after = host
            .store
            .transaction(|tx| {
                let mut out = serde_json::Map::new();
                let all: BTreeSet<&String> = case["after"].as_object().unwrap().keys().collect();
                for d in all {
                    let f = table::fetch(tx, d)?.unwrap();
                    let data = f.data.map(|b| String::from_utf8(b).unwrap());
                    out.insert(
                        d.clone(),
                        json!({
                            "fetched_at": f.fetched_at,
                            "data": data,
                            "failure": f.failure,
                            "failure_told_at": f.failure_told_at,
                        }),
                    );
                }
                Ok(Value::Object(out))
            })
            .unwrap();
        assert_eq!(after, case["after"], "case {i}: the fetch table");
        let events = host.events.lock().unwrap().clone();
        assert_eq!(Value::Array(events), case["events"], "case {i}: events");
    }
}
