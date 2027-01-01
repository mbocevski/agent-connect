//! Contract vector `testdata/runtime-deliver.json`: a delivery worker and the
//! start of the workers ask the same of the runtime, in the same order, hand
//! over the same delivery text, and leave the same cursors and settled lists,
//! as the Python runtime's (`Engine._deliver_group`,
//! `Engine._start_deliveries`).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use agentconnect_core::rng::Rng;
use agentconnect_runtime::admissions::Instance;
use agentconnect_runtime::backoff::Backoff;
use agentconnect_runtime::deliver::{
    Checked, Cursors, Handed, Host, Member, Row, Settled, Workers, deliver_group, start,
};
use agentconnect_runtime::inbound::{BoxFuture, Failure, Kind};
use agentconnect_runtime::pyjson::{self, Json};
use serde_json::Value;

#[path = "common/log_hygiene.rs"]
mod log_hygiene;
#[path = "common/replay.rs"]
mod replay;

const FILE: &str = "runtime-deliver.json";

const START: i64 = 1_735_689_600;

fn json(value: &Value) -> Json {
    pyjson::loads(value.to_string().as_bytes(), 64).unwrap()
}

/// `json.dumps(names)`.
fn names(names: &[String]) -> String {
    pyjson::dumps(&Json::Array(
        names.iter().map(|n| Json::String(n.clone())).collect(),
    ))
}

fn py_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

fn py_opt<T: ToString>(v: Option<T>) -> String {
    v.map_or_else(|| "None".to_owned(), |v| v.to_string())
}

fn injected() -> Failure {
    Failure {
        kind: Kind::Transient,
        group_id: None,
        reason: "injected".into(),
    }
}

/// A stand-in runtime answering from the case, recording every call.
struct Fake<'a> {
    case: &'a Value,
    calls: Mutex<Vec<String>>,
    /// Kept as JSON text orders it: a stored delivery's keys, and the
    /// flags written back, are compared in order.
    answers: Mutex<HashMap<String, Vec<Json>>>,
    cursors: Cursors,
}

impl<'a> Fake<'a> {
    fn new(case: &'a Value, ordered: &Json) -> Self {
        let Some(Json::Object(answers)) = ordered.get("answers") else {
            panic!("answers");
        };
        let answers = answers
            .iter()
            .map(|(k, v)| {
                let Json::Array(queue) = v else { panic!("{k}") };
                (k.clone(), queue.clone())
            })
            .collect();
        let cursors = Cursors::default();
        if let Some(after) = case["cursor"].as_i64().filter(|a| *a != 0) {
            assert!(cursors.advance("g", "a", after, 0));
        }
        Self {
            case,
            calls: Mutex::new(Vec::new()),
            answers: Mutex::new(answers),
            cursors,
        }
    }

    /// Record `line`; fail if it is the case's failing call.
    fn call(&self, line: String) -> Result<(), Failure> {
        let mut calls = self.calls.lock().unwrap();
        calls.push(line);
        if self.case["fail_at"].as_u64() == Some(calls.len() as u64 - 1) {
            return Err(injected());
        }
        Ok(())
    }

    fn answer_json(&self, method: &str) -> Json {
        let mut answers = self.answers.lock().unwrap();
        match answers.get_mut(method) {
            Some(queue) if !queue.is_empty() => queue.remove(0),
            _ if method == "names" => json(&self.case["names"]),
            _ => json(&DEFAULTS(method)),
        }
    }

    fn answer(&self, method: &str) -> Value {
        Value::from(&self.answer_json(method))
    }

    fn ask(&self, line: String, method: &str) -> Result<Value, Failure> {
        self.call(line)?;
        Ok(self.answer(method))
    }

    fn ask_json(&self, line: String, method: &str) -> Result<Json, Failure> {
        self.call(line)?;
        Ok(self.answer_json(method))
    }

    fn strings(v: &Value) -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect()
    }
}

#[allow(non_snake_case)]
fn DEFAULTS(method: &str) -> Value {
    use serde_json::json;
    match method {
        "pending_groups" | "pending" | "take_unacked" | "members" => json!([]),
        "row_state" => json!("pending"),
        "pending_load" => json!([0, null]),
        "delivered_to" | "mark" | "gated" | "ending" | "tier" => json!(false),
        "settle" => json!(0),
        "view" => json!({"group_id": "g"}),
        "trust_of" => json!(["unverified", null]),
        "trust_state" => json!({"verified": false}),
        "deliver" => json!("ack"),
        "failed_report" => json!(1),
        _ => Value::Null,
    }
}

/// A delivery's text as recorded, from before its sender had
/// `new_since_verified`.
fn recorded(delivery: &Json) -> String {
    pyjson::dumps(delivery)
        .replacen(", \"new_since_verified\": false", "", 1)
        .replacen(", \"short_id\": \"\"", "", 1)
}

impl Host for Fake<'_> {
    fn now(&self) -> i64 {
        START
    }

    fn me(&self) -> &str {
        "ac:v0:me"
    }

    fn cursors(&self) -> &Cursors {
        &self.cursors
    }

    fn pending_groups(&self) -> Result<Vec<String>, Failure> {
        Ok(Self::strings(
            &self.ask("pending_groups".into(), "pending_groups")?,
        ))
    }

    fn pending(
        &self,
        group: &str,
        limit: i64,
        adapter: Option<&str>,
        after: i64,
    ) -> Result<Vec<Row>, Failure> {
        let line = format!("pending:{group}:{limit}:{}:{after}", py_opt(adapter));
        let Json::Array(rows) = self.ask_json(line, "pending")? else {
            panic!("rows");
        };
        Ok(rows
            .iter()
            .map(|r| {
                let v = Value::from(r);
                Row {
                    seq: v["seq"].as_i64().unwrap(),
                    sender: String::new(),
                    msg_id: v["msg_id"].as_str().unwrap().into(),
                    group_id: v["group_id"].as_str().map(Into::into),
                    delivery: r.get("delivery").filter(|d| **d != Json::Null).cloned(),
                }
            })
            .collect())
    }

    fn row_state(&self, seq: i64) -> Result<Option<String>, Failure> {
        let got = self.ask(format!("row_state:{seq}"), "row_state")?;
        Ok(got.as_str().map(Into::into))
    }

    fn pending_load(&self, group: &str) -> Result<(i64, Option<i64>), Failure> {
        let got = self.ask(format!("pending_load:{group}"), "pending_load")?;
        Ok((got[0].as_i64().unwrap(), got[1].as_i64()))
    }

    fn delivered_to(&self, seq: i64, adapter: &str) -> Result<bool, Failure> {
        let got = self.ask(format!("delivered_to:{seq}:{adapter}"), "delivered_to")?;
        Ok(got.as_bool().unwrap())
    }

    fn take_unacked(&self, group: &str, pending_too: bool) -> Result<Vec<String>, Failure> {
        let line = format!("take_unacked:{group}:{}", py_bool(pending_too));
        Ok(Self::strings(&self.ask(line, "take_unacked")?))
    }

    fn settle(&self, group: &str, list: &[String]) -> Result<i64, Failure> {
        let got = self.ask(format!("settle:{group}:{}", names(list)), "settle")?;
        Ok(got.as_i64().unwrap())
    }

    fn mark_delivered(&self, seq: i64, adapter: &str, list: &[String]) -> Result<bool, Failure> {
        let line = format!("mark:{seq}:{adapter}:{}", names(list));
        Ok(self.ask(line, "mark")?.as_bool().unwrap())
    }

    fn flags(&self, key: &str) -> Result<Option<Json>, Failure> {
        let got = self.ask_json(format!("flags:{key}"), "flags")?;
        Ok(Some(got).filter(|g| *g != Json::Null))
    }

    fn set_flags_and_record(
        &self,
        key: &str,
        text: &str,
        group: &str,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, Failure> {
        self.calls.lock().unwrap().push("tx".into());
        self.call(format!("kv_set:{key}:{text}"))?;
        let data = pyjson::dumps(data);
        let event = self.ask_json(format!("record:{group}:{kind}:{cause}:{data}"), "record")?;
        self.calls.lock().unwrap().push("commit".into());
        Ok(Some(event).filter(|e| *e != Json::Null))
    }

    fn drop_ending(
        &self,
        seq: i64,
        group: &str,
        sender: &str,
        msg_id: &str,
        kind: &str,
        size: usize,
    ) -> Result<(), Failure> {
        self.calls.lock().unwrap().push("tx".into());
        self.call(format!("set_state:{seq}:dropped"))?;
        self.call(format!(
            "audit:{group}:{sender}:{msg_id}:{kind}:{size}:drop:connection_ending"
        ))?;
        self.calls.lock().unwrap().push("commit".into());
        Ok(())
    }

    fn hold_if_gone(&self, _: &str, _: &Row) -> Result<Checked, Failure> {
        Ok(Checked::Passes) // no recorded group has a sender that is gone
    }

    fn put_card(&self, group: &str, identity: &str, body: &Json) -> Result<(), Failure> {
        let body = pyjson::dumps(body);
        self.call(format!("put_card:{group}:{identity}:{body}"))
    }

    fn set_display_name(&self, group: &str, identity: &str, name: &str) -> Result<(), Failure> {
        self.call(format!("display_name:{group}:{identity}:{name}"))
    }

    fn adapter_names(&self, group: &str) -> Result<Vec<String>, Failure> {
        Ok(Self::strings(&self.ask(format!("names:{group}"), "names")?))
    }

    fn unavailable(&self, group: &str) -> Result<Option<Vec<String>>, Failure> {
        let got = self.ask(format!("unavailable:{group}"), "unavailable")?;
        Ok(Some(&got).filter(|g| !g.is_null()).map(Self::strings))
    }

    fn gated(&self, group: &str) -> Result<bool, Failure> {
        Ok(self
            .ask(format!("gated:{group}"), "gated")?
            .as_bool()
            .unwrap())
    }

    fn ending(&self, group: &str, identity: &str, instance: &str) -> Result<bool, Failure> {
        let line = format!("ending:{group}:{identity}:{instance}");
        Ok(self.ask(line, "ending")?.as_bool().unwrap())
    }

    fn view(&self, group: &str) -> Result<Option<Json>, Failure> {
        let got = self.ask_json(format!("view:{group}"), "view")?;
        Ok(Some(got).filter(|g| *g != Json::Null))
    }

    fn member(&self, group: &str, sender: &Instance) -> Result<Option<Member>, Failure> {
        let got = self.ask(format!("members:{group}"), "members")?;
        Ok(got
            .as_array()
            .unwrap()
            .iter()
            .rfind(|m| m["identity"] == sender.identity)
            .map(|m| Member {
                verified: m["verified"].as_bool().unwrap(),
                new_since_verified: Some(false),
                display_name: m["display_name"].as_str().map(Into::into),
            }))
    }

    fn trust_of(
        &self,
        group: &str,
        identity: &str,
        verified: bool,
    ) -> Result<(String, Option<String>), Failure> {
        let line = format!("trust_of:{group}:{identity}:{}", py_bool(verified));
        let got = self.ask(line, "trust_of")?;
        Ok((
            got[0].as_str().unwrap().into(),
            got[1].as_str().map(Into::into),
        ))
    }

    fn trust_state(&self, group: &str) -> Result<Json, Failure> {
        self.ask_json(format!("trust_state:{group}"), "trust_state")
    }

    fn restricted(&self, group: &str) -> Result<bool, Failure> {
        Ok(self
            .ask(format!("tier:{group}"), "tier")?
            .as_bool()
            .unwrap())
    }

    fn triggered_adapter(&self, group: &str, delivery: &Json) -> Result<Option<String>, Failure> {
        let line = format!("triggered:{group}:{}", recorded(delivery));
        Ok(self.ask(line, "triggered")?.as_str().map(Into::into))
    }

    fn hand_over<'a>(
        &'a self,
        adapter: &'a str,
        view: &'a Json,
        delivery: &'a Json,
    ) -> BoxFuture<'a, Handed> {
        Box::pin(async move {
            let line = format!(
                "deliver:{adapter}:{}:{}",
                pyjson::dumps(view),
                recorded(delivery)
            );
            self.calls.lock().unwrap().push(line);
            match self.answer("deliver").as_str().unwrap() {
                "ack" => Handed::Ack,
                "ack_rewind" => {
                    self.cursors.rewind("g");
                    Handed::Ack
                }
                "raise" => Handed::Raised,
                "unicode" => Handed::Unencodable,
                _ => Handed::Retry,
            }
        })
    }

    fn failed_report(&self, group: &str, identity: &str) -> Option<i64> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("failed_report:{group}:{identity}"));
        self.answer("failed_report").as_i64()
    }

    fn failed_counted(&self, group: &str, identity: &str, reported: bool) {
        self.calls.lock().unwrap().push(format!(
            "failed_counted:{group}:{identity}:{}",
            py_bool(reported)
        ));
    }

    fn emit<'a>(
        &'a self,
        group: &'a str,
        kind: &'a str,
        cause: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        // The Python's call passes the cause first.
        let mut members = vec![("cause".to_owned(), Json::from(cause))];
        if let Json::Object(rest) = data {
            members.extend(rest);
        }
        let data = pyjson::dumps(&Json::Object(members));
        Box::pin(async move { self.call(format!("emit:{group}:{kind}:{data}")) })
    }

    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move { self.call(format!("ack:{msg_id}")) })
    }

    fn notify(&self, events: Vec<Json>) {
        let line = format!("notify:{}", pyjson::dumps(&Json::Array(events)));
        self.calls.lock().unwrap().push(line);
    }

    fn pulse(&self) {
        self.calls.lock().unwrap().push("pulse".into());
    }

    fn sleep(&self, _: Duration) -> BoxFuture<'_, ()> {
        self.calls.lock().unwrap().push("sleep".into());
        Box::pin(async {})
    }
}

/// The runner's workers: those the case says run, and each start recorded
/// in the fake's calls.
struct Running<'a> {
    fake: &'a Fake<'a>,
    running: Vec<(String, String)>,
}

impl Workers for Running<'_> {
    fn running(&self, group: &str, adapter: &str) -> bool {
        self.running.iter().any(|(g, a)| g == group && a == adapter)
    }

    fn start(&mut self, group: &str, adapter: &str) {
        self.fake
            .calls
            .lock()
            .unwrap()
            .push(format!("start:{group}:{adapter}"));
    }
}

#[test]
fn delivering_asks_what_the_python_asks() {
    log_hygiene::capture();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-deliver.json"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let ordered = pyjson::loads(text.as_bytes(), 64).unwrap();
    let Some(Json::Array(ordered)) = ordered.get("cases") else {
        panic!("cases");
    };
    assert!(v["cases"].as_array().unwrap().len() > 200);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut idx, mut failed, mut workers) = (0usize, 0usize, 0usize);
    replay::check(FILE, &["want"], |case| {
        let ordered_case = &ordered[idx];
        idx += 1;
        let fake = Fake::new(case, ordered_case);
        let mut want = serde_json::Map::new();
        let result = if case["run"] == "start" {
            let mut settled: Settled = case["settled"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(g, n)| (g.clone(), (Fake::strings(n), fake.cursors.generation(g))))
                .collect();
            let running: Vec<(String, String)> = case["running"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| (r[0].as_str().unwrap().into(), r[1].as_str().unwrap().into()))
                .collect();
            let mut running_workers = Running {
                fake: &fake,
                running,
            };
            let res = rt.block_on(start(&fake, &mut settled, &mut running_workers));
            let settled_json: serde_json::Map<String, Value> = settled
                .into_iter()
                .map(|(g, (n, _))| (g, serde_json::json!(n)))
                .collect();
            want.insert(
                "calls".into(),
                serde_json::json!(*fake.calls.lock().unwrap()),
            );
            want.insert("failed".into(), Value::Bool(res.is_err()));
            want.insert("settled".into(), Value::Object(settled_json));
            res
        } else {
            workers += 1;
            let mut backoff = Backoff::new(1.0, 300.0, 2.0, Rng::seeded([7; 32])).unwrap();
            let res = rt.block_on(deliver_group(&fake, "g", "a", &mut backoff));
            want.insert(
                "calls".into(),
                serde_json::json!(*fake.calls.lock().unwrap()),
            );
            want.insert("failed".into(), Value::Bool(res.is_err()));
            want.insert(
                "cursor".into(),
                serde_json::json!(fake.cursors.after("g", "a")),
            );
            want.insert(
                "generation".into(),
                serde_json::json!(fake.cursors.generation("g")),
            );
            res
        };
        failed += usize::from(result.is_err());
        serde_json::json!({"want": Value::Object(want)})
    });
    assert!(failed > 40 && workers > 70);
    log_hygiene::check(
        &v,
        &[
            "adapter_deliver_failed",
            "delivery_unencodable",
            "group_delivery_held",
            "group_delivery_stalled",
        ],
    );
}

#[tokio::test(flavor = "current_thread")]
async fn keep_card_sets_display_name_only_when_the_member_has_none() {
    for (existing, sets_name) in [(Value::Null, true), (serde_json::json!("Already"), false)] {
        let case = serde_json::json!({
            "run": "deliver_group",
            "names": ["a"],
            "cursor": 0,
            "answers": {
                "pending": [[{
                    "seq": 1,
                    "msg_id": "m1",
                    "group_id": "g",
                    "delivery": {
                        "group_id": "g",
                        "msg_id": "m1",
                        "kind": "a2a.agent_card",
                        "body": {"name": "CardName", "description": "d"},
                        "sender": {"identity": "ac:v0:p", "instance_id": "00", "verified": false, "trust": "unverified"},
                        "to": [],
                        "addressed_to_me": false,
                        "scope": "s",
                        "trust_state": {"verified": false},
                        "origin": "agent",
                        "hop": 0,
                        "inner": {"kind": "a2a.agent_card", "body": {"name": "CardName", "description": "d"}},
                        "untrusted": true,
                        "frame_text": true,
                        "tier": null
                    }
                }], []],
                "members": [[{"identity": "ac:v0:p", "verified": false, "display_name": existing}]]
            }
        });
        let ordered = json(&case);
        let fake = Fake::new(&case, &ordered);
        let mut backoff = Backoff::new(1.0, 300.0, 2.0, Rng::seeded([7; 32])).unwrap();
        deliver_group(&fake, "g", "a", &mut backoff).await.unwrap();
        let calls = fake.calls.lock().unwrap();
        assert!(calls.iter().any(|c| c.starts_with("put_card:g:ac:v0:p:")));
        assert_eq!(
            calls.contains(&"display_name:g:ac:v0:p:CardName".to_owned()),
            sets_name
        );
    }
}
