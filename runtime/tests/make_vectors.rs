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
use agentconnect_runtime::store::cards::Named;
use serde_json::{Map, Value};

#[path = "common/log_hygiene.rs"]
mod log_hygiene;
#[path = "common/replay.rs"]
mod replay;

const FILE: &str = "runtime-make.json";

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
    named: bool,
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
    fn dropped_hop(&self, _: &str, _: &Map<String, Value>) -> Option<u64> {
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
    fn card_held(&self, _: &Instance, _: &str, _: &Map<String, Value>) -> Option<String> {
        self.a["card_held"].as_str().map(Into::into)
    }
    fn renew_hold(&self, hold_id: &str) -> Result<(), Failure> {
        self.call(format!("renew_hold:{hold_id}"));
        Ok(())
    }
    fn record_card_name(
        &self,
        sender: &Instance,
        _: &str,
        name: &str,
        name_card: bool,
    ) -> Result<Option<Named>, Failure> {
        if self.a["fail_card_name"].as_bool() == Some(true) {
            return Err(Failure {
                kind: Kind::Transient,
                group_id: None,
                reason: "card_name".into(),
            });
        }
        if self.named {
            self.call(format!(
                "record_card_name:{}:{name}:{}",
                sender.identity,
                py_bool(name_card)
            ));
        }
        Ok(name_card.then(|| Named {
            new: Some(name.to_owned()),
            ..Named::default()
        }))
    }
    fn card_problem(&self, _: &Map<String, Value>, _: &[u8]) -> String {
        *self.card_checks.lock().unwrap() += 1;
        self.a["card_problem"].as_str().unwrap().into()
    }
    fn floor_ignores(&self, epoch: u64, identity: &str, _: &str, _: &Map<String, Value>) -> bool {
        self.call(format!("floor:{epoch}:{identity}"));
        self.a["floor_ignores"].as_bool().unwrap()
    }
    // The episodes have vectors of their own (`runtime-loop-episodes.json`).
    fn late(&self, _: &Map<String, Value>, _: u64) -> bool {
        false
    }
    // What a drop is remembered for has tests on the node (`decide.rs`).
    fn record_dropped(&self, _: &str, _: i64) -> Result<(), Failure> {
        Ok(())
    }
    fn record_hop(&self, msg_id: &str, hop: i64) -> Result<(), Failure> {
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
    assert!(v["cases"].as_array().unwrap().len() > 400);
    replay::check(FILE, &["made"], |case| {
        let rt = Runtime {
            a: &case["answers"],
            named: case.get("name").is_some(),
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
        let calls = rt.calls.lock().unwrap().clone();
        let Ok(Made {
            delivery,
            decision,
            kind,
            hop,
            ..
        }) = got
        else {
            return serde_json::json!({
                "made": {"calls": calls, "raised": true}
            });
        };
        // The delivery's text, byte for byte: a reshaped body's keys come in
        // the order the Python schema lays them out, not sorted. The sender's
        // `new_since_verified` is newer than the recording.
        let text = delivery.as_ref().map(|d| {
            pyjson::dumps(d)
                .replacen(", \"new_since_verified\": false", "", 1)
                .replacen(", \"short_id\": \"\"", "", 1)
        });
        serde_json::json!({
            "made": {
                "calls": calls,
                "delivery": text,
                "verdict": decision.verdict.as_str(),
                "reason": decision.reason,
                "kind": kind,
                "hop": hop,
            }
        })
    });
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
            named: false,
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

/// A copy of a card that waits renews its hold only if it is dropped for
/// being one.
#[test]
fn only_a_copy_that_is_dropped_renews_the_hold() {
    for (inbound, renews) in [
        (["drop", "card_pending"], true),
        (["drop", "bad_signature"], false),
        (["deliver_as_context", "card_changed"], false),
    ] {
        let answers = serde_json::json!({
            "facts": {"hop": 0, "addressed": false, "granting": null, "state": null, "trigger": false},
            "admit": null,
            "inbound": inbound,
            "ending": null,
            "floor_ignores": false,
            "dropped_hop": null,
            "card_changed": true,
            "card_held": "hold-1",
            "card_problem": "",
            "frame_text": true,
            "verified": false,
            "display_name": null,
            "trust_of": ["unverified", null],
            "max_turns": 20
        });
        let rt = Runtime {
            a: &answers,
            named: false,
            calls: Mutex::new(Vec::new()),
            card_checks: Mutex::new(0),
        };
        let event = serde_json::json!({"epoch": 3, "sender": {"identity": "ac:v0:p", "instance_id_hex": "0a"}});
        let plaintext = r#"{"kind": "a2a.agent_card", "body": {"name": "N", "version": "1"}}"#;
        make(&rt, "m1", &event, plaintext.as_bytes(), false).unwrap();
        let calls = rt.calls.lock().unwrap();
        let renewed = calls.contains(&"renew_hold:hold-1".to_owned());
        assert_eq!(renewed, renews, "{inbound:?}: {calls:?}");
    }
}

#[test]
fn a_name_card_is_checked_at_80_characters_and_leaves_no_delivery_or_hop() {
    for (len, is_name) in [(79usize, true), (80, true), (81, false)] {
        let name = "N".repeat(len);
        let plaintext =
            serde_json::json!({"kind": "a2a.agent_card", "hop": 30, "body": {"name": name}})
                .to_string();
        let answers = serde_json::json!({
            "facts": {"hop": 30, "addressed": true, "granting": null, "state": null, "trigger": false},
            "admit": if is_name { Value::Null } else { serde_json::json!(["drop", "malformed"]) },
            "inbound": ["deliver_as_context", "name"],
            "ending": null,
            "floor_ignores": false,
            "dropped_hop": null,
            "card_changed": true,
            "card_problem": "",
            "frame_text": true,
            "verified": false,
            "display_name": null,
            "trust_of": ["unverified", null],
            "max_turns": 20
        });
        let rt = Runtime {
            a: &answers,
            named: true,
            calls: Mutex::new(Vec::new()),
            card_checks: Mutex::new(0),
        };
        let event = serde_json::json!({"epoch": 3, "sender": {"identity": "ac:v0:p", "instance_id_hex": "0a"}});
        let made = make(&rt, "m1", &event, plaintext.as_bytes(), false).unwrap();
        assert_eq!(*rt.card_checks.lock().unwrap(), 0, "len {len}");
        assert!(made.delivery.is_none());
        if is_name {
            assert_eq!(made.decision, Decision::as_context("name"));
            assert_eq!(made.hop, None);
            assert_eq!(made.names.unwrap().new, Some(name.clone()), "for the audit");
            assert!(
                rt.calls
                    .lock()
                    .unwrap()
                    .contains(&format!("record_card_name:ac:v0:p:{name}:True"))
            );
        } else {
            assert_eq!(made.decision, Decision::drop("malformed"));
            assert_eq!(made.hop, None, "a card is no turn, malformed or not");
        }
    }
    let fail_answers = serde_json::json!({
        "facts": {"hop": 0, "addressed": false, "granting": null, "state": null, "trigger": false},
        "admit": null,
        "inbound": ["deliver_as_context", "name"],
        "ending": null,
        "floor_ignores": false,
        "dropped_hop": null,
        "card_changed": false,
        "card_problem": "",
        "fail_card_name": true,
        "frame_text": true,
        "verified": false,
        "display_name": null,
        "trust_of": ["unverified", null],
        "max_turns": 20
    });
    let event =
        serde_json::json!({"epoch": 3, "sender": {"identity": "ac:v0:p", "instance_id_hex": "0a"}});
    for body in [
        serde_json::json!({"name": "Scout"}),
        serde_json::json!({"name": "Scout", "description": "d"}),
    ] {
        let rt = Runtime {
            a: &fail_answers,
            named: true,
            calls: Mutex::new(Vec::new()),
            card_checks: Mutex::new(0),
        };
        let plaintext = serde_json::json!({"kind": "a2a.agent_card", "body": body}).to_string();
        assert!(make(&rt, "m1", &event, plaintext.as_bytes(), false).is_err());
    }
}
