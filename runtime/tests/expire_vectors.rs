//! Contract vector `testdata/runtime-expire.json`: the housekeeping pass
//! (`expire::expire`) makes the calls the Python runtime's `Engine.expire`
//! makes, in order, and leaves the same key-value entries (ADR-011). The
//! Python side is `daemon/tests/test_runtime_vectors.py`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

use agentconnect_runtime::expire::{
    self, Expiring, Invite, JOIN_CLOSED_GRACE_SECS, KEPT_SECRETS, PendingJoin, Undeleted,
    WELCOME_WAITING,
};
use agentconnect_runtime::inbound::{BoxFuture, Failure, Kind};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::retention::HOP_MEMORY_SECS;
use serde_json::{Value, json};

/// The Python generator's stand-in engine.
struct Engine<'a> {
    case: &'a Value,
    calls: RefCell<Vec<String>>,
    kv: RefCell<BTreeMap<String, String>>,
    parked: RefCell<bool>,
}

impl Engine<'_> {
    fn call(&self, line: String) -> Result<(), Failure> {
        let mut calls = self.calls.borrow_mut();
        calls.push(line);
        if self.case["fail_at"].as_u64() == Some(calls.len() as u64 - 1) {
            return Err(Failure {
                kind: Kind::Transient,
                group_id: None,
                reason: "injected".into(),
            });
        }
        Ok(())
    }
}

impl Expiring for Engine<'_> {
    fn connected(&self) -> bool {
        self.case["connected"].as_bool().unwrap()
    }

    fn note_online(&self) -> Result<(), Failure> {
        self.call("note_online".into())
    }

    fn kv_get(&self, key: &str) -> Result<Option<String>, Failure> {
        Ok(self.kv.borrow().get(key).cloned())
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), Failure> {
        self.call(format!("kv_set:{key}:{value}"))?;
        self.kv
            .borrow_mut()
            .insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    fn delete_secret(&self, name: &str) -> Result<(), Undeleted> {
        self.calls.borrow_mut().push(format!("delete:{name}"));
        match self.case["keystore"][name].as_str().unwrap_or("ok") {
            "deferred" => Err(Undeleted::Deferred),
            "refused" => Err(Undeleted::Refused),
            _ => Ok(()),
        }
    }

    fn open_invites(&self) -> Result<Vec<Invite>, Failure> {
        self.call("invites:open".into())?;
        Ok(self.case["invites"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| Invite {
                invite_id: i["invite_id"].as_str().unwrap().to_owned(),
                expires_at: i["expires_at"].as_i64().unwrap(),
            })
            .collect())
    }

    fn expire_invite(&self, invite_id: &str) -> Result<(), Failure> {
        self.call(format!("set_invite_status:{invite_id}:expired"))
    }

    fn forget_invite_requests(&self, invite_ids: &[String]) -> Result<(), Failure> {
        let ids = Json::Array(invite_ids.iter().cloned().map(Json::String).collect());
        self.call(format!("forget_invite_requests:{}", pyjson::dumps(&ids)))
    }

    fn pending_joins(&self) -> Result<Vec<PendingJoin>, Failure> {
        self.call("pending_joins".into())?;
        Ok(self.case["pending"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| PendingJoin {
                invite_id: p["invite_id"].as_str().unwrap().to_owned(),
                expires_at: p["meta"].get("expires_at").cloned(),
            })
            .collect())
    }

    fn expire_join(&self, invite_id: &str) -> Result<(), Failure> {
        self.call(format!("finish_join:{invite_id}:expired"))
    }

    fn join_failed<'a>(&'a self, invite_id: &'a str) -> BoxFuture<'a, Result<(), Failure>> {
        let result = self.call(format!("emit:join_failed:{invite_id}:expired"));
        Box::pin(async move { result })
    }

    fn parked(&self) -> bool {
        *self.parked.borrow()
    }

    fn may_join(&self) -> Result<bool, Failure> {
        self.calls.borrow_mut().push("may_join".into());
        Ok(self.case["may_join"].as_bool().unwrap())
    }

    fn clear_parked(&self) {
        *self.parked.borrow_mut() = false;
    }

    fn retention(&self, _now: i64) -> BoxFuture<'_, Result<(), Failure>> {
        let result = [
            "forget_old",
            "replay_purge",
            "expire_held",
            "safety_purge",
            "trim_tables",
        ]
        .into_iter()
        .try_for_each(|step| self.call(step.into()));
        Box::pin(async move { result })
    }
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-expire.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_limits_are_the_pythons() {
    let v = vectors();
    let limits = &v["limits"];
    assert_eq!(
        limits["JOIN_CLOSED_GRACE_SECS"],
        json!(JOIN_CLOSED_GRACE_SECS)
    );
    assert_eq!(limits["HOP_MEMORY_SECS"], json!(HOP_MEMORY_SECS));
    assert_eq!(limits["KEPT_SECRETS"], json!(KEPT_SECRETS));
    assert_eq!(limits["WELCOME_WAITING"], json!(WELCOME_WAITING));
}

#[test]
fn the_pass_does_what_the_python_does() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 300);
    let mut failures = 0;
    for case in cases {
        let kv = case["kv"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
            .collect();
        let engine = Engine {
            case,
            calls: RefCell::default(),
            kv: RefCell::new(kv),
            parked: RefCell::new(case["parked"].as_bool().unwrap()),
        };
        let result = block_on(expire::expire(&engine, case["now"].as_i64().unwrap()));
        assert_eq!(json!(engine.calls.into_inner()), case["calls"], "{case}");
        assert_eq!(json!(engine.kv.into_inner()), case["kv_after"], "{case}");
        assert_eq!(
            json!(engine.parked.into_inner()),
            case["parked_after"],
            "{case}"
        );
        assert_eq!(result.is_err(), case["failed"].as_bool().unwrap(), "{case}");
        failures += usize::from(result.is_err());
    }
    assert!(failures > 10, "{failures}");
}
