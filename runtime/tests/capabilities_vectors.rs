//! What this instance tells a group it accepts and when it sends its own
//! Agent Card, as the Python runtime does (`testdata/runtime-capabilities.json`):
//! each case's adapters, send answer and store, replayed through
//! `capabilities` over a host that records what was queued, written and
//! logged, as the Python's stand-ins did.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

use agentconnect_runtime::capabilities::{self, CardHost};
use agentconnect_runtime::delivery::Capabilities;
use agentconnect_runtime::inbound::Failure;
use agentconnect_runtime::pyjson::Json;
use serde_json::{Value, json};

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-capabilities.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The case's runtime: its adapters, its send's answer and its store.
struct Host<'c> {
    case: &'c Value,
    sent: RefCell<Vec<Value>>,
    kv: RefCell<BTreeMap<String, String>>,
    logs: RefCell<Vec<Value>>,
}

impl<'c> Host<'c> {
    fn new(case: &'c Value) -> Self {
        let kv = case["kv"]
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            case,
            sent: RefCell::default(),
            kv: RefCell::new(kv),
            logs: RefCell::default(),
        }
    }
}

impl CardHost for Host<'_> {
    fn group_capabilities(&self, _: &str) -> Result<Vec<(String, Capabilities)>, Failure> {
        Ok(self.case["adapters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                let accepts = a["accepts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|w| w.as_str().unwrap().to_owned())
                    .collect();
                let card = (!a["card"].is_null()).then(|| Json::from(&a["card"]));
                (
                    a["name"].as_str().unwrap().to_owned(),
                    Capabilities {
                        accepts,
                        agent_card: card,
                        card_expected: false,
                        card_unavailable: None,
                        answers: true,
                    },
                )
            })
            .collect())
    }

    fn queue(
        &self,
        group_id: &str,
        kind: &str,
        body: &Json,
        to: Option<&[String]>,
    ) -> Result<Result<(), String>, Failure> {
        self.sent.borrow_mut().push(json!({
            "group": group_id,
            "body": Value::from(body),
            "to": to,
            "kind": kind,
            "internal": true,
        }));
        Ok(match self.case["refused"].as_str() {
            Some(code) => Err(code.to_owned()),
            None => Ok(()),
        })
    }

    fn kv_get(&self, key: &str) -> Result<Option<String>, Failure> {
        Ok(self.kv.borrow().get(key).cloned())
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), Failure> {
        self.kv
            .borrow_mut()
            .insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    fn kv_delete(&self, key: &str) -> Result<(), Failure> {
        self.kv.borrow_mut().remove(key);
        Ok(())
    }

    fn ending(&self, _: &str) -> Result<bool, Failure> {
        Ok(self.case["ending"].as_bool().unwrap_or(false))
    }

    fn warn(&self, event: &'static str, (key, value): (&'static str, &str)) {
        self.logs
            .borrow_mut()
            .push(json!({"level": "warning", "event": event, key: value}));
    }
}

#[test]
fn the_capabilities_and_the_card_go_as_the_python_sends_them() {
    let v = vectors();
    let group = v["group"].as_str().unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 20, "{} cases", cases.len());
    for recorded in cases {
        let case = &recorded["case"];
        let host = Host::new(case);
        match recorded["op"].as_str().unwrap() {
            "capabilities" => capabilities::send_capabilities(&host, group).unwrap(),
            "card" => {
                let to: Vec<String> = case["to"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| t.as_str().unwrap().to_owned())
                    .collect();
                capabilities::queue_card(&host, group, &to).unwrap();
            }
            _ => capabilities::card_after_hold(&host, group).unwrap(),
        }
        assert_eq!(
            Value::from(host.sent.into_inner()),
            recorded["sent"],
            "{case}"
        );
        assert_eq!(json!(host.kv.into_inner()), recorded["kv"], "{case}");
        assert_eq!(
            Value::from(host.logs.into_inner()),
            recorded["logs"],
            "{case}"
        );
    }
}

/// A card over this instance's rate is logged with its code; a runtime that
/// keeps no due cards does nothing more.
#[test]
fn a_card_over_the_rate_is_logged() {
    let case = json!({
        "adapters": [{"name": "a2a", "accepts": ["text"], "card": {"name": "Planner"}}],
        "refused": "rate_limited",
    });
    let host = Host::new(&case);
    capabilities::queue_card(&host, "g-1", &["*".to_owned()]).unwrap();
    assert_eq!(host.sent.borrow().len(), 1);
    assert!(host.kv.borrow().is_empty());
    assert_eq!(
        Value::from(host.logs.into_inner()),
        json!([{"level": "warning", "event": "own_card_refused", "code": "rate_limited"}])
    );
}

/// A card the A2A form doesn't read never leaves: nothing is queued, and
/// the refusal is logged with its code alone, never the card.
#[test]
fn a_card_the_form_refuses_is_never_queued() {
    let case = json!({
        "adapters": [{"name": "a2a", "accepts": ["text"], "card": {"name": 5, "secret": "s3cr3t"}}],
    });
    let host = Host::new(&case);
    capabilities::queue_card(&host, "g-1", &["*".to_owned()]).unwrap();
    assert!(host.sent.borrow().is_empty(), "nothing queued");
    let logs = Value::from(host.logs.into_inner());
    assert_eq!(
        logs,
        json!([{"level": "warning", "event": "own_card_refused", "code": "malformed"}])
    );
    assert!(!logs.to_string().contains("s3cr3t"));
}
