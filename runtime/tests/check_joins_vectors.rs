//! The joiner's reconnect check of its pending joins makes the Python
//! engine's calls, in its order, and fails where it raises
//! (`Engine.check_joins`), but for the cases in which a kept time can't be right, a
//! join's first sight or the waiting Welcome's: at one that isn't a number the
//! Python stops, and for one in the future it waits, where the Rust counts from now. The file, recorded from the Python, is written by this suite now
//! (`TESTING.md`).

#[path = "common/replay.rs"]
mod replay;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use agentconnect_runtime::expire::PendingJoin;
use agentconnect_runtime::inbound::{BoxFuture, Failure};
use agentconnect_runtime::joins::check::{CheckJoinsHost, check_joins};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::relay::RelayError;
use serde_json::{Value, json};

const FILE: &str = "runtime-check-joins.json";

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

    fn fail_join(&self, invite_id: &str, status: &str, data: Json) -> Result<bool, Failure> {
        self.call(json!(["finish_join", invite_id, status, null]));
        self.call(json!(["emit", null, "join_failed", Value::from(&data)]));
        Ok(true)
    }

    fn forget_secret(&self, name: &str) -> Result<(), Failure> {
        self.call(json!(["forget_secret", name]));
        Ok(())
    }
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

/// The clock of every case.
const NOW: i64 = 1_740_000_000;

/// What the check does in `case`: its calls, whether it failed, and when it is
/// due again.
fn checked(case: &Value) -> Value {
    let host = Host::new(NOW, case);
    let answer = block_on(check_joins(&host, case["ends"].as_i64()));
    json!({
        "calls": host.calls.into_inner().unwrap(),
        "raised": answer.is_err().then_some("ValueError"),
        "due": answer.unwrap_or_default(),
    })
}

#[test]
fn the_pending_joins_are_checked_as_the_python_checks_them() {
    replay::check(FILE, &["calls", "raised", "due"], checked);
}

/// The file's cases, for what must be in it.
fn cases() -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(FILE);
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(vectors["now"], NOW);
    vectors["cases"].as_array().unwrap().clone()
}

/// Every path is in the file: a join failed, one first seen closed, one left
/// alone, and one skipped for the relay.
#[test]
fn the_cases_reach_every_path() {
    let cases = cases();
    let calls: Vec<&Value> = cases
        .iter()
        .flat_map(|c| c["calls"].as_array().unwrap())
        .collect();
    for op in [
        "finish_join",
        "kv_set",
        "invite_meta",
        "join_status",
        "emit",
    ] {
        assert!(calls.iter().any(|c| c[0] == op), "{op} is drawn");
    }
}

/// One pending join, whose invite the relay calls `status`.
fn one_join(status: &str, seen: Option<i64>, expires_at: Option<i64>) -> Value {
    json!({
        "invite_id": "inv-0",
        "meta": expires_at.map_or_else(|| json!({}), |at| json!({"expires_at": at})),
        "answer": {"status": status},
        "seen": seen.map(|at| at.to_string()),
        "state": ["pending", null],
    })
}

/// How the check ended the join, if it did, and when it is due again.
fn ended(join: &Value) -> (Option<String>, Value) {
    let done = checked(&json!({"waiting": "", "ends": NOW, "joins": [join]}));
    let status = done["calls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c[0] == "finish_join")
        .map(|c| c[2].as_str().unwrap().to_owned());
    (status, done["due"].clone())
}

/// A join waits 60 seconds for its Welcome after its invite was seen closed,
/// and after it expired: a second less keeps it, the 60th second ends it.
/// Written by hand, so the limit doesn't rest on values this suite wrote.
#[test]
fn a_join_ends_at_the_sixtieth_second_and_not_before() {
    for (ago, seen_closed, expired) in [
        (59, None, None),
        (60, Some("failed"), Some("expired")),
        (61, Some("failed"), Some("expired")),
    ] {
        let next = |end: Option<&str>| end.map_or(json!(NOW + 1), |_| Value::Null);
        assert_eq!(
            ended(&one_join("revoked", Some(NOW - ago), None)),
            (seen_closed.map(str::to_owned), next(seen_closed)),
            "seen closed {ago} s ago"
        );
        assert_eq!(
            ended(&one_join("open", None, Some(NOW - ago))),
            (expired.map(str::to_owned), next(expired)),
            "expired {ago} s ago"
        );
    }
}

/// A Welcome that waits for a locked keystore holds up the check for seven
/// days: until then the joins aren't looked at.
#[test]
fn a_waiting_welcome_holds_up_the_check_for_seven_days() {
    const DAYS: i64 = 604_800;
    for (ago, held_up) in [(DAYS - 1, true), (DAYS, false), (DAYS + 1, false)] {
        let done = checked(&json!({
            "waiting": (NOW - ago).to_string(),
            "ends": NOW,
            "joins": [one_join("revoked", Some(NOW - 60), None)],
        }));
        let calls = done["calls"].as_array().unwrap();
        assert_eq!(calls.len() == 1, held_up, "waiting for {ago} s: {calls:?}");
    }
}

/// A mark that isn't a number, or lies in the future, counts from now and is kept
/// again so: the check waits for seven days, and then ends the join.
#[test]
fn a_damaged_waiting_mark_holds_up_the_check_for_seven_days() {
    const DAYS: i64 = 604_800;
    let join = one_join("revoked", Some(NOW - 60), None);
    for damaged in ["soon", "99999999999999999999", "1740000001"] {
        let case = json!({"waiting": damaged, "ends": NOW, "joins": [join]});
        let mut host = Host::new(NOW, &case);
        for (now, over) in [(NOW, false), (NOW + DAYS - 1, false), (NOW + DAYS, true)] {
            host.now = now;
            block_on(check_joins(&host, Some(now))).unwrap();
            let kept = host.kv.lock().unwrap()["welcome_waiting"].clone();
            assert_eq!(kept, NOW.to_string(), "{damaged}");
            let calls = std::mem::take(&mut *host.calls.lock().unwrap());
            let ended = calls.iter().any(|c| c[0] == "finish_join");
            assert_eq!(ended, over, "{damaged} at {now}");
        }
    }
}

/// A join whose kept first sight isn't a number doesn't keep the joins after it
/// from being checked: the Python raised there and left them to the next connect.
#[test]
fn a_join_with_a_bad_first_sight_holds_up_none_after_it() {
    let mut bad = one_join("revoked", None, None);
    bad["seen"] = json!("soon");
    let mut late = one_join("revoked", Some(NOW - 60), None);
    late["invite_id"] = json!("inv-1");
    let done = checked(&json!({"waiting": "", "ends": NOW, "joins": [bad, late]}));
    assert_eq!(done["raised"], Value::Null);
    let ends: Vec<&Value> = done["calls"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c[0] == "finish_join")
        .collect();
    assert_eq!(ends, [&json!(["finish_join", "inv-1", "failed", null])]);
}
