//! Contract vector `testdata/runtime-expire.json`: the housekeeping pass
//! (`expire::expire`) makes the calls the Python runtime's `Engine.expire`
//! makes, in order, and leaves the same key-value entries (ADR-011). The file, recorded
//! from the Python, is written by this suite now (`TESTING.md`).

#[path = "common/replay.rs"]
mod replay;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use agentconnect_runtime::expire::{
    self, Expiring, Invite, JOIN_CLOSED_GRACE_SECS, KEPT_SECRETS, PendingJoin, Undeleted,
    WELCOME_WAITING,
};
use agentconnect_runtime::inbound::{BoxFuture, Failure, Kind};
use agentconnect_runtime::log::{Collector, Record};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::retention::HOP_MEMORY_SECS;
use serde_json::{Value, json};

const FILE: &str = "runtime-expire.json";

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
        self.call(format!("finish_join:{invite_id}:expired"))?;
        self.call(format!("emit:join_failed:{invite_id}:expired"))
    }

    fn check_joins_at(&self, due: i64) {
        self.calls
            .borrow_mut()
            .push(format!("check_joins_at:{due}"));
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

    fn forget_old(&self, _now: i64) -> Result<(), Failure> {
        self.call("forget_old".into())
    }

    fn purge_join_ledger(&self, _now: i64) -> Result<(), Failure> {
        self.call("replay_purge".into())
    }

    fn expire_held(&self) -> BoxFuture<'_, Result<(), Failure>> {
        let result = self.call("expire_held".into());
        Box::pin(async move { result })
    }

    fn purge_safety(&self) -> Result<(), Failure> {
        self.call("safety_purge".into())
    }

    fn trim_tables(&self, _now: i64) -> Result<(), Failure> {
        self.call("trim_tables".into())
    }
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(FILE);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A mark of a waiting Welcome that isn't a number, or lies in the future, counts
/// from now: the pending joins stay for seven days, and then end, and the mark
/// goes. Written by hand: the Python stopped there at every pass.
#[test]
fn a_damaged_waiting_mark_keeps_the_joins_for_seven_days() {
    let now = 1_800_000_000;
    for damaged in ["soon", "99999999999999999999", "1800000001"] {
        let case = json!({
            "connected": false,
            "invites": [],
            "pending": [{"invite_id": "j0", "meta": {"expires_at": now - 100 - HOP_MEMORY_SECS}}],
            "keystore": {},
            "may_join": false,
        });
        let engine = Engine {
            case: &case,
            calls: RefCell::default(),
            kv: RefCell::new(BTreeMap::from([(
                WELCOME_WAITING.to_owned(),
                damaged.to_owned(),
            )])),
            parked: RefCell::new(false),
        };
        for (at, mark, over) in [
            (now, now.to_string(), false),
            (now + HOP_MEMORY_SECS - 1, now.to_string(), false),
            (now + HOP_MEMORY_SECS, String::new(), true),
        ] {
            block_on(expire::expire(&engine, at)).unwrap();
            assert_eq!(
                engine.kv.borrow()[WELCOME_WAITING],
                mark,
                "{damaged} at {at}"
            );
            let ended = engine.calls.borrow().iter().any(|c| c.contains("j0"));
            assert_eq!(ended, over, "{damaged} at {at}");
        }
    }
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

/// What the pass does in `case`: its calls, what it leaves, and whether it failed.
fn passed(case: &Value) -> Value {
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
    json!({
        "calls": engine.calls.into_inner(),
        "kv_after": engine.kv.into_inner(),
        "parked_after": engine.parked.into_inner(),
        "failed": result.is_err(),
    })
}

#[test]
fn the_pass_does_what_the_python_does() {
    replay::check(
        FILE,
        &["calls", "kv_after", "parked_after", "failed"],
        passed,
    );
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 300);
    let failures = cases.iter().filter(|c| c["failed"] == true).count();
    assert!(failures > 10, "{failures}");
}

/// A step that fails on every pass (here the kept secrets' list, which no
/// pass can read) holds up none of the steps after it: every pass still
/// expires the invites and joins, drops the parked frames and runs every
/// retention step, then answers that failure.
#[test]
fn a_step_failing_for_good_holds_up_none_after_it() {
    let now = 1_800_000_000;
    let case = json!({
        "connected": true,
        "invites": [{"invite_id": "i0", "expires_at": now - 1}],
        "pending": [{"invite_id": "j0", "meta": {"expires_at": now - 100 - HOP_MEMORY_SECS}}],
        "keystore": {},
        "may_join": false,
    });
    let engine = Engine {
        case: &case,
        calls: RefCell::default(),
        kv: RefCell::new(BTreeMap::from([(KEPT_SECRETS.to_owned(), "x".to_owned())])),
        parked: RefCell::new(true),
    };
    for _ in 0..2 {
        engine.calls.borrow_mut().clear();
        *engine.parked.borrow_mut() = true;
        let failure = block_on(expire::expire(&engine, now)).unwrap_err();
        assert_eq!(failure.kind, Kind::Fails);
        assert_eq!(
            *engine.calls.borrow(),
            [
                "note_online",
                "invites:open",
                "delete:invite/i0",
                "set_invite_status:i0:expired",
                "forget_invite_requests:[\"i0\"]",
                "pending_joins",
                "delete:join/j0",
                "finish_join:j0:expired",
                "emit:join_failed:j0:expired",
                "may_join",
                "forget_old",
                "replay_purge",
                "expire_held",
                "safety_purge",
                "trim_tables",
            ]
        );
        assert!(!*engine.parked.borrow());
    }
}

/// With the kept list unreadable, an expired invite whose secret the
/// keystore can't delete now stays open: ended, its secret would be left in
/// the keystore with nothing to delete it (SPEC §6.3). Another expired
/// invite, whose secret goes, still ends and its requests are forgotten;
/// the same holds for joins.
#[test]
fn an_invite_or_join_whose_secret_can_be_neither_deleted_nor_kept_stays() {
    let now = 1_800_000_000;
    let case = json!({
        "connected": false,
        "invites": [
            {"invite_id": "i0", "expires_at": now - 1},
            {"invite_id": "i1", "expires_at": now - 1},
        ],
        "pending": [
            {"invite_id": "j0", "meta": {"expires_at": now - 100 - HOP_MEMORY_SECS}},
            {"invite_id": "j1", "meta": {"expires_at": now - 100 - HOP_MEMORY_SECS}},
        ],
        "keystore": {"invite/i0": "deferred", "join/j0": "deferred"},
        "may_join": false,
    });
    let engine = Engine {
        case: &case,
        calls: RefCell::default(),
        kv: RefCell::new(BTreeMap::from([(KEPT_SECRETS.to_owned(), "x".to_owned())])),
        parked: RefCell::new(false),
    };
    let failure = block_on(expire::expire(&engine, now)).unwrap_err();
    assert_eq!(failure.kind, Kind::Fails);
    let calls = engine.calls.into_inner();
    assert_eq!(
        calls[..10],
        [
            "invites:open",
            "delete:invite/i0",
            "delete:invite/i1",
            "set_invite_status:i1:expired",
            "forget_invite_requests:[\"i1\"]",
            "pending_joins",
            "delete:join/j0",
            "delete:join/j1",
            "finish_join:j1:expired",
            "emit:join_failed:j1:expired",
        ]
    );
    assert!(
        !calls
            .iter()
            .any(|c| c.contains(":i0:") || c.contains(":j0:")),
        "{calls:?}"
    );
    assert_eq!(engine.kv.into_inner()[KEPT_SECRETS], "x", "never rewritten");
}

/// A secret kept for later that the keystore still can't delete is said on
/// each pass, once for each, never by its name: a name says whose join or
/// invite it was.
#[test]
fn a_kept_secret_that_still_cant_go_is_logged_without_its_name() {
    let case = json!({
        "connected": false,
        "invites": [],
        "pending": [],
        "keystore": {"join/marzipan": "deferred", "invite/marzipan": "refused"},
        "may_join": false,
    });
    let kept = r#"["invite/gone", "invite/marzipan", "join/marzipan"]"#;
    let engine = Engine {
        case: &case,
        calls: RefCell::default(),
        kv: RefCell::new(BTreeMap::from([(KEPT_SECRETS.to_owned(), kept.to_owned())])),
        parked: RefCell::new(false),
    };
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let logging =
        tracing::subscriber::set_default(Collector::new(tracing::Level::WARN, move |r| {
            sink.lock().unwrap().push(r);
        }));
    block_on(expire::expire(&engine, 1_800_000_000)).unwrap();
    drop(logging);
    let seen: Vec<Record> = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    for record in &seen {
        assert_eq!(record.event, "kept_secret_not_deleted");
        assert_eq!(
            record.fields,
            [("error".to_owned(), json!("KeyStoreError"))]
        );
    }
    assert!(!format!("{seen:?}").contains("marzipan"));
}
