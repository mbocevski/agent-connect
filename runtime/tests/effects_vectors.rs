//! Contract vector `testdata/runtime-effects.json`: one processed group
//! event's effects ask the same of the runtime's pieces, in the same order,
//! and record the same inbox state, as the Python runtime's
//! (`Engine._effects`).

use std::sync::Mutex;

use agentconnect_runtime::effects::{Effects, effects};
use agentconnect_runtime::inbound::{BoxFuture, Failure, Kind};
use agentconnect_runtime::make::Made;
use agentconnect_runtime::policy::{Decision, Verdict};
use agentconnect_runtime::pyjson::{self, Json};
use serde_json::Value;

#[path = "common/ordered.rs"]
mod ordered;

fn json(value: &Value) -> Json {
    pyjson::loads(value.to_string().as_bytes(), 64).unwrap()
}

/// `json.dumps(value, sort_keys=True)`.
fn dumps(value: &Value) -> String {
    pyjson::dumps_sorted(&json(value))
}

/// Python's `str()` of a boolean.
fn py_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

struct Runtime<'a> {
    case: &'a Value,
    /// The case's `made` delivery, its keys in the order the file has them.
    made_delivery: Json,
    calls: Mutex<Vec<String>>,
    /// This instance is leaving the group.
    out: bool,
}

impl Runtime<'_> {
    fn record_call(&self, call: String) {
        self.calls.lock().unwrap().push(call);
    }

    fn done(&self, call: String) -> BoxFuture<'_, Result<(), Failure>> {
        self.record_call(call);
        Box::pin(async { Ok(()) })
    }
}

impl Effects for Runtime<'_> {
    fn agent_is_out(&self) -> Result<bool, Failure> {
        Ok(self.out)
    }

    fn record(
        &self,
        state: &str,
        delivery: Option<&Json>,
        hop: Option<u64>,
    ) -> Result<(), Failure> {
        let delivery = delivery.map_or_else(|| "null".to_owned(), pyjson::dumps);
        let hop = hop.map_or_else(|| "None".to_owned(), |h| h.to_string());
        self.record_call(format!("record:{state}:{delivery}:{hop}"));
        Ok(())
    }

    fn emit<'a>(&'a self, kind: &'a str, data: Json) -> BoxFuture<'a, Result<(), Failure>> {
        // In the keys' order: the Python stores an event's data so.
        self.done(format!("emit:{kind}:{}", pyjson::dumps(&data)))
    }

    fn bump_messages(&self) -> Result<(), Failure> {
        self.record_call("bump".into());
        Ok(())
    }

    fn heard<'a>(
        &'a self,
        mailbox_id: &'a str,
        epoch: u64,
        replayed: bool,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let py = if replayed { "True" } else { "False" };
        self.record_call(format!("heard:{mailbox_id}:{epoch}:{py}"));
        Box::pin(async { Ok(()) })
    }

    fn daemon_only(&self, _: &Value) -> Result<bool, Failure> {
        self.record_call("daemon_only".into());
        Ok(self.case["daemon_only"].as_bool().unwrap_or(false))
    }

    fn on_beacon<'a>(
        &'a self,
        identity: &'a str,
        _mailbox: &'a str,
        epoch: u64,
        body: &'a Json,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        self.record_call(format!(
            "on_beacon:{identity}:{epoch}:{}",
            pyjson::dumps_sorted(body)
        ));
        Box::pin(async { Ok(()) })
    }

    fn make_delivery(&self, _: &Value, replayed: bool) -> Result<Made, Failure> {
        self.record_call(format!("make_delivery:{}", py_bool(replayed)));
        let made = &self.case["made"];
        if made.is_null() {
            return Err(Failure {
                kind: Kind::Fails,
                group_id: None,
                reason: "no delivery made".into(),
            });
        }
        let verdict = match made["verdict"].as_str().unwrap() {
            "deliver" => Verdict::Deliver,
            "deliver_as_context" => Verdict::DeliverAsContext,
            "hold_for_approval" => Verdict::HoldForApproval,
            _ => Verdict::Drop,
        };
        Ok(Made {
            delivery: Some(self.made_delivery.clone()).filter(|d| *d != Json::Null),
            decision: Decision {
                verdict,
                reason: made["reason"].as_str().unwrap().into(),
            },
            kind: made["kind"].as_str().unwrap().into(),
            hop: made["hop"].as_u64(),
        })
    }

    fn audit(
        &self,
        identity: &str,
        kind: &str,
        size: usize,
        decision: &Decision,
    ) -> Result<(), Failure> {
        self.record_call(format!(
            "audit:{identity}:{kind}:{size}:{}:{}",
            decision.verdict.as_str(),
            decision.reason
        ));
        Ok(())
    }

    fn max_turns(&self) -> u64 {
        self.case["max_turns"].as_u64().unwrap()
    }

    fn loop_guard<'a>(&'a self, identity: &'a str, hop: u64) -> BoxFuture<'a, Result<(), Failure>> {
        self.done(format!("loop_guard:{identity}:{hop}"))
    }

    fn floor_grant(&self, _: &Value) -> Option<Value> {
        Some(self.case["grant"].clone()).filter(|g| !g.is_null())
    }

    fn accept_floor<'a>(
        &'a self,
        _: &'a Value,
        grant: Value,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        self.done(format!("floor:{}", dumps(&grant)))
    }

    fn violation(&self, identity: &str, reason: &str) -> Result<Option<Json>, Failure> {
        self.record_call(format!("violation:{identity}:{reason}"));
        Ok(Some(self.case["alert"].clone())
            .filter(|a| !a.is_null())
            .map(|a| json(&a)))
    }

    fn hold<'a>(&'a self, _: &'a Json, size: usize) -> BoxFuture<'a, Result<(), Failure>> {
        self.done(format!("hold:{size}"))
    }

    fn transcribe(&self, _: &str, _: &Json) -> Result<(), Failure> {
        self.record_call("transcribe".into());
        Ok(())
    }

    fn defer_wake(&self) {
        self.record_call("defer_wake".into());
    }

    fn close_pending(&self) -> Result<(), Failure> {
        self.record_call("close_pending".into());
        Ok(())
    }

    fn own_confirmed(&self) -> Result<(), Failure> {
        self.record_call("own_confirmed".into());
        Ok(())
    }

    fn after_commit<'a>(&'a self, _: &'a Value, own: bool) -> BoxFuture<'a, Result<(), Failure>> {
        self.done(format!("after_commit:{}", py_bool(own)))
    }

    fn removed<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        self.done("removed".into())
    }

    fn leave_proposed<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        self.done("leave_proposed".into())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_groups_events_have_the_pythons_effects() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-effects.json"
    );
    let (v, ordered) = ordered::load(path);
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 300);
    for (case, ordered_case) in cases
        .iter()
        .zip(ordered::items(ordered::at(&ordered, "cases")))
    {
        let made_delivery = ordered::at(ordered::at(ordered_case, "made"), "delivery").clone();
        let rt = Runtime {
            case,
            made_delivery,
            calls: Mutex::new(Vec::new()),
            out: false,
        };
        let env = serde_json::json!({"sender": "s", "msg_id": "m", "epoch": case["env_epoch"]});
        let size = usize::try_from(case["size"].as_u64().unwrap()).unwrap();
        let state = effects(&rt, &env, &case["event"], size).await.ok();
        let want: Vec<String> = case["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(*rt.calls.lock().unwrap(), want, "{case}");
        assert_eq!(state.as_deref(), case["state"].as_str(), "{case}");
    }
}

/// While this instance is leaving, a message for its agent is dropped as it
/// arrives: no copy of it is stored, held or put in the transcript. What the
/// group needs of it still happens: the counts, the floor and the loop guard.
#[tokio::test(flavor = "current_thread")]
async fn a_message_that_arrives_during_a_leave_leaves_no_copy() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-effects.json"
    );
    let (v, ordered) = ordered::load(path);
    let mut dropped = 0;
    for (case, ordered_case) in v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .zip(ordered::items(ordered::at(&ordered, "cases")))
    {
        if !matches!(case["state"].as_str(), Some("pending" | "held")) {
            continue;
        }
        let rt = Runtime {
            case,
            made_delivery: ordered::at(ordered::at(ordered_case, "made"), "delivery").clone(),
            calls: Mutex::new(Vec::new()),
            out: true,
        };
        let env = serde_json::json!({"sender": "s", "msg_id": "m", "epoch": case["env_epoch"]});
        let size = usize::try_from(case["size"].as_u64().unwrap()).unwrap();
        let state = effects(&rt, &env, &case["event"], size).await.ok();
        assert_eq!(state.as_deref(), Some("dropped"), "{case}");
        // The case's own calls up to the point where the message is stored, with
        // the decision replaced.
        let mut want: Vec<String> = case["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .take_while(|c| !c.starts_with("record:"))
            .collect();
        let who = case["event"]["sender"]["identity"].as_str().unwrap();
        let kind = case["made"]["kind"].as_str().unwrap();
        for call in &mut want {
            if call.starts_with("audit:") {
                *call = format!("audit:{who}:{kind}:{size}:drop:leaving");
            }
        }
        want.push("record:dropped:null:None".into());
        want.push(format!("violation:{who}:leaving"));
        if !case["alert"].is_null() {
            let alert = ordered::at(ordered_case, "alert");
            want.push(format!("emit:repeated_violations:{}", pyjson::dumps(alert)));
        }
        assert_eq!(*rt.calls.lock().unwrap(), want, "{case}");
        dropped += 1;
    }
    assert!(dropped > 100);
}
