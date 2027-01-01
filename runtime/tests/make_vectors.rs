//! Contract vector `testdata/runtime-make.json`: a received application
//! message gets the same safety decision and becomes the same delivery as in
//! the Python runtime (`Engine._make_delivery`): the same questions to the
//! runtime in the same order, the same policy facts, and the same delivery
//! text, byte for byte, except a body a schema reshaped, whose keys come in
//! sorted order (see `runtime::make`).

use std::sync::Mutex;

use agentconnect_runtime::admissions::Instance;
use agentconnect_runtime::inbound::{Failure, Kind};
use agentconnect_runtime::make::{Made, Making, TaskFacts, make};
use agentconnect_runtime::policy::{Decision, Inbound, Verdict};
use agentconnect_runtime::pyjson::{self, Json};
use serde_json::{Map, Value};

#[path = "common/log_hygiene.rs"]
mod log_hygiene;

fn decision(answer: &Value) -> Option<Decision> {
    let a = answer.as_array()?;
    let verdict = match a[0].as_str().unwrap() {
        "deliver" => Verdict::Deliver,
        "deliver_as_context" => Verdict::DeliverAsContext,
        "hold_for_approval" => Verdict::HoldForApproval,
        _ => Verdict::Drop,
    };
    Some(Decision {
        verdict,
        reason: a[1].as_str().unwrap().into(),
    })
}

fn py_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

/// The policy facts as the Python's stand-in wrote them.
fn fields(m: &Inbound) -> String {
    let s = |v: &str| Json::String(v.into());
    let b = Json::Bool;
    let n = |v: u64| Json::Number(v.into());
    pyjson::dumps_sorted(&Json::Object(vec![
        ("group_id".into(), s(&m.group_id)),
        ("sender".into(), s(&m.sender)),
        ("instance".into(), s(&m.instance)),
        ("size".into(), n(m.size as u64)),
        ("owner".into(), m.owner.as_deref().map_or(Json::Null, s)),
        ("hop".into(), n(m.hop)),
        ("max_turns".into(), n(m.max_turns)),
        ("addressed".into(), b(m.addressed)),
        ("replayed".into(), b(m.replayed)),
        ("requested".into(), b(m.requested)),
        ("progress".into(), b(m.progress)),
        ("trigger".into(), b(m.trigger)),
        ("card_changed".into(), b(m.card_changed)),
        ("card_problem".into(), s(&m.card_problem)),
        ("admitted".into(), b(m.admitted)),
    ]))
}

struct Runtime<'a> {
    a: &'a Value,
    calls: Mutex<Vec<String>>,
    /// How many times the card was checked (`card_problem`).
    card_checks: Mutex<usize>,
}

impl Runtime<'_> {
    fn call(&self, call: String) {
        self.calls.lock().unwrap().push(call);
    }
}

impl Making for Runtime<'_> {
    fn group_id(&self) -> &str {
        "g"
    }
    fn me(&self) -> &str {
        "ac:v0:me"
    }
    fn owner(&self) -> Option<String> {
        Some("ac:v0:owner".into())
    }
    fn purpose(&self) -> String {
        "Ops".into()
    }
    fn max_turns(&self) -> u64 {
        self.a["max_turns"].as_u64().unwrap()
    }
    fn dropped_hop(&self, _: &Map<String, Value>) -> Option<u64> {
        self.a["dropped_hop"].as_u64()
    }
    fn task_facts(
        &self,
        identity: &str,
        instance: &str,
        _: &Map<String, Value>,
    ) -> Result<TaskFacts, Failure> {
        self.call(format!("task_facts:{identity}:{instance}"));
        let f = &self.a["facts"];
        if f.is_null() {
            return Err(Failure {
                kind: Kind::Fails,
                group_id: None,
                reason: "facts".into(),
            });
        }
        Ok(TaskFacts {
            hop: f["hop"].as_u64().unwrap(),
            addressed: f["addressed"].as_bool().unwrap(),
            granting: f["granting"].as_str().map(Into::into),
            state: f["state"].as_str().map(Into::into),
            trigger: f["trigger"].as_bool().unwrap(),
        })
    }
    fn ending(&self, identity: &str, _: &str) -> Option<Decision> {
        self.call(format!("ending:{identity}"));
        decision(&self.a["ending"])
    }
    fn admit(&self, m: &Inbound) -> Option<Decision> {
        self.call(format!("admit:{}", fields(m)));
        decision(&self.a["admit"])
    }
    fn inbound(&self, m: &Inbound) -> Decision {
        self.call(format!("inbound:{}", fields(m)));
        decision(&self.a["inbound"]).unwrap()
    }
    fn card_changed(&self, _: &str, _: &Map<String, Value>) -> bool {
        self.a["card_changed"].as_bool().unwrap()
    }
    fn card_problem(&self, _: &Map<String, Value>, _: &[u8]) -> String {
        *self.card_checks.lock().unwrap() += 1;
        self.a["card_problem"].as_str().unwrap().into()
    }
    fn floor_ignores(&self, epoch: u64, identity: &str, _: &str, _: &Map<String, Value>) -> bool {
        self.call(format!("floor:{epoch}:{identity}"));
        self.a["floor_ignores"].as_bool().unwrap()
    }
    fn record_hop(&self, msg_id: &str, hop: u64) -> Result<(), Failure> {
        self.call(format!("record_hop:{msg_id}:{hop}"));
        Ok(())
    }
    fn record_asked(
        &self,
        msg_id: &str,
        task_id: Option<&str>,
        sender: &str,
    ) -> Result<(), Failure> {
        self.call(format!(
            "record_asked:{msg_id}:{}:{sender}",
            task_id.unwrap_or("None")
        ));
        Ok(())
    }
    fn reset_loop_guard(&self) -> Result<(), Failure> {
        self.call("reset_loop_guard".into());
        Ok(())
    }
    fn pause_group(&self, _: &str, _: &str) -> Result<(), Failure> {
        Ok(())
    }
    fn triggered(&self, hop: u64, msg_id: &str, identity: &str) -> Result<(), Failure> {
        self.call(format!("triggered:{hop}:{msg_id}:{identity}"));
        Ok(())
    }
    fn task_entered(
        &self,
        granting: &str,
        identity: &str,
        state: &str,
        terminal: bool,
    ) -> Result<(), Failure> {
        self.call(format!(
            "task_entered:{granting}:{identity}:{state}:{}",
            py_bool(terminal)
        ));
        Ok(())
    }
    fn verified(&self, sender: &Instance) -> bool {
        // The Python's stand-in lists one member, `ac:v0:p`.
        sender.identity == "ac:v0:p" && self.a["verified"].as_bool().unwrap()
    }
    fn new_since_verified(&self, _: &Instance) -> Option<bool> {
        Some(false)
    }
    fn display_name(&self, _: &str) -> Option<String> {
        self.a["display_name"].as_str().map(Into::into)
    }
    fn trust_of(&self, _: &str, _: bool) -> (String, Option<String>) {
        let t = self.a["trust_of"].as_array().unwrap();
        (t[0].as_str().unwrap().into(), t[1].as_str().map(Into::into))
    }
    fn trust_state(&self) -> Json {
        Json::Object(vec![("verified".into(), Json::String("1 of 2".into()))])
    }
    fn frame_text(&self) -> bool {
        self.a["frame_text"].as_bool().unwrap()
    }
}

#[test]
fn messages_are_made_into_the_pythons_deliveries() {
    log_hygiene::capture();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/runtime-make.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 400);
    for case in cases {
        let rt = Runtime {
            a: &case["answers"],
            calls: Mutex::new(Vec::new()),
            card_checks: Mutex::new(0),
        };
        let plaintext = case["plaintext"].as_str().unwrap();
        let event = serde_json::json!({
            "epoch": 3,
            "sender": {"identity": case["identity"], "instance_id_hex": "0a"},
        });
        let got = make(
            &rt,
            "m1",
            &event,
            plaintext.as_bytes(),
            case["replayed"].as_bool().unwrap(),
        );
        let want = &case["made"];
        let calls: Vec<String> = want["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(*rt.calls.lock().unwrap(), calls, "{case}");
        let Ok(Made {
            delivery,
            decision,
            kind,
            hop,
        }) = got
        else {
            assert_eq!(want["raised"], Value::Bool(true), "{case}");
            continue;
        };
        assert_eq!(decision.verdict.as_str(), want["verdict"], "{case}");
        assert_eq!(decision.reason, want["reason"].as_str().unwrap(), "{case}");
        assert_eq!(kind, want["kind"].as_str().unwrap(), "{case}");
        assert_eq!(hop, want["hop"].as_u64(), "{case}");
        // The delivery's text, byte for byte: a reshaped body's keys come in
        // the order the Python schema lays them out, not sorted. The sender's
        // `new_since_verified` is newer than the recording.
        let text = delivery.as_ref().map(|d| {
            pyjson::dumps(d)
                .replacen(", \"new_since_verified\": false", "", 1)
                .replacen(", \"short_id\": \"\"", "", 1)
        });
        assert_eq!(text.as_deref(), want["delivery"].as_str(), "{case}");
    }
    log_hygiene::check(&v, &["message_dropped"]);
}

/// What the content check (or a group's ending) refuses never reaches the
/// card check: a card over the signature limit is dropped before any of its
/// signatures is verified, so the work spent on one is bounded by the
/// limit.
#[test]
fn a_message_refused_before_the_policy_is_never_card_checked() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/runtime-make.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut refused_cards = 0;
    for case in v["cases"].as_array().unwrap() {
        let answers = &case["answers"];
        if decision(&answers["ending"]).is_none() && decision(&answers["admit"]).is_none() {
            continue;
        }
        let rt = Runtime {
            a: answers,
            calls: Mutex::new(Vec::new()),
            card_checks: Mutex::new(0),
        };
        let plaintext = case["plaintext"].as_str().unwrap();
        let event = serde_json::json!({
            "epoch": 3,
            "sender": {"identity": case["identity"], "instance_id_hex": "0a"},
        });
        let _ = make(&rt, "m1", &event, plaintext.as_bytes(), false);
        assert_eq!(*rt.card_checks.lock().unwrap(), 0, "{case}");
        refused_cards += usize::from(plaintext.contains("a2a.agent_card"));
    }
    assert!(refused_cards > 0, "a refused card is among the cases");
}
