//! The joiner's reconnect check of its pending joins makes the Python
//! engine's calls, in its order, and fails where it raises
//! (`runtime-check-joins.json`, `Engine.check_joins`).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use agentconnect_runtime::expire::PendingJoin;
use agentconnect_runtime::inbound::{BoxFuture, Failure};
use agentconnect_runtime::joins::check::{CheckJoinsHost, check_joins};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::relay::RelayError;
use serde_json::{Value, json};

/// A host over one case's seeded state, recording each call as the Python
/// stand-in engine records it.
struct Host<'c> {
    now: i64,
    case: &'c Value,
    kv: Mutex<BTreeMap<String, String>>,
    calls: Mutex<Vec<Value>>,
}

impl<'c> Host<'c> {
    fn new(now: i64, case: &'c Value) -> Self {
        let mut kv = BTreeMap::new();
        if let Some(waiting) = case["waiting"].as_str() {
            kv.insert("welcome_waiting".to_owned(), waiting.to_owned());
        }
        for join in case["joins"].as_array().unwrap() {
            if let Some(seen) = join["seen"].as_str() {
                let id = join["invite_id"].as_str().unwrap();
                kv.insert(format!("join_closed/{id}"), seen.to_owned());
            }
        }
        Self {
            now,
            case,
            kv: Mutex::new(kv),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn call(&self, call: Value) {
        self.calls.lock().unwrap().push(call);
    }

    fn join(&self, invite_id: &str) -> &'c Value {
        self.case["joins"]
            .as_array()
            .unwrap()
            .iter()
            .find(|j| j["invite_id"] == invite_id)
            .unwrap()
    }
}

impl CheckJoinsHost for Host<'_> {
    fn now(&self) -> i64 {
        self.now
    }

    fn kv_get(&self, key: &str) -> Result<Option<String>, Failure> {
        self.call(json!(["kv_get", key]));
        Ok(self.kv.lock().unwrap().get(key).cloned())
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), Failure> {
        self.call(json!(["kv_set", key, value]));
        self.kv
            .lock()
            .unwrap()
            .insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    fn pending_joins(&self) -> Result<Vec<PendingJoin>, Failure> {
        self.call(json!(["pending_joins"]));
        Ok(self.case["joins"]
            .as_array()
            .unwrap()
            .iter()
            .map(|j| PendingJoin {
                invite_id: j["invite_id"].as_str().unwrap().to_owned(),
                expires_at: j["meta"].get("expires_at").cloned(),
            })
            .collect())
    }

    fn invite_meta<'a>(&'a self, invite_id: &'a str) -> BoxFuture<'a, Result<Json, RelayError>> {
        self.call(json!(["invite_meta", invite_id]));
        let answer = &self.join(invite_id)["answer"];
        Box::pin(async move {
            match answer["error"].as_str() {
                Some(code) => Err(RelayError::Refused {
                    code: code.into(),
                    why: None,
                    current_epoch: None,
                    retry_after: None,
                }),
                None => Ok(Json::from(answer)),
            }
        })
    }

    fn join_status(&self, invite_id: &str) -> Result<Option<(String, Option<String>)>, Failure> {
        self.call(json!(["join_status", invite_id]));
        let state = &self.join(invite_id)["state"];
        Ok(state.as_array().map(|s| {
            (
                s[0].as_str().unwrap().to_owned(),
                s[1].as_str().map(str::to_owned),
            )
        }))
    }

    fn end_join(&self, invite_id: &str, status: &str) -> Result<bool, Failure> {
        self.call(json!(["finish_join", invite_id, status, null]));
        Ok(true)
    }

    fn forget_secret(&self, name: &str) -> Result<(), Failure> {
        self.call(json!(["forget_secret", name]));
        Ok(())
    }

    fn emit_join_failed(&self, data: Json) -> BoxFuture<'_, Result<(), Failure>> {
        self.call(json!(["emit", null, "join_failed", Value::from(&data)]));
        Box::pin(async { Ok(()) })
    }
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn the_pending_joins_are_checked_as_the_python_checks_them() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-check-joins.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let now = vectors["now"].as_i64().unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    let mut skipped = 0;
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let host = Host::new(now, case);
        let answer = block_on(check_joins(&host, case["ends"].as_i64()));
        let calls = host.calls.into_inner().unwrap();
        let expected = case["calls"].as_array().unwrap();
        let waiting_bad = case["waiting"]
            .as_str()
            .is_some_and(|w| !w.is_empty() && w.trim().parse::<i64>().is_err());
        if case["raised"].is_null() || waiting_bad {
            assert_eq!(&calls, expected, "{name}: the calls");
            assert_eq!(answer.is_err(), !case["raised"].is_null(), "{name}: raised");
            if let Ok(due) = answer {
                assert_eq!(json!(due), case["due"], "{name}: when to check again");
            }
        } else {
            // Deliberately unlike the Python, which raises at a join whose
            // kept first sight isn't a number and leaves every join after it
            // to the next connect: that join alone is skipped. Up to it, the
            // same calls.
            assert!(calls.starts_with(expected), "{name}: the calls up to it");
            assert!(answer.is_ok(), "{name}: the joins after it go on");
        }
        skipped += usize::from(!case["raised"].is_null() && !waiting_bad);
    }
    assert!(skipped > 0, "a bad first sight is drawn");
    // Every path is in the file: a join failed, one first seen closed, one
    // left alone, one skipped for the relay, and a raise.
    let all = Value::Array(
        cases
            .iter()
            .flat_map(|c| c["calls"].as_array().unwrap().clone())
            .collect(),
    );
    for op in [
        "finish_join",
        "kv_set",
        "invite_meta",
        "join_status",
        "emit",
    ] {
        assert!(
            all.as_array().unwrap().iter().any(|c| c[0] == op),
            "{op} is drawn"
        );
    }
    assert!(
        cases.iter().any(|c| !c["raised"].is_null()),
        "a raise is drawn"
    );
}
