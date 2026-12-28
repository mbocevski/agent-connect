//! Contract vector `testdata/runtime-emit.json`: recording an event asks the
//! same of the runtime, in the same order, derives the same stable ids and
//! batches the same events as the Python runtime (`Engine.emit`).

use std::collections::HashMap;
use std::sync::Mutex;

use agentconnect_core::rng::Rng;
use agentconnect_runtime::emit::{Causes, HUMAN_EVENTS, Recording, emit, event_id};
use agentconnect_runtime::inbound::Failure;
use agentconnect_runtime::pyjson::{self, Json};
use serde_json::Value;

#[path = "common/log_hygiene.rs"]
mod log_hygiene;
#[path = "common/ordered.rs"]
mod ordered;

const START: i64 = 1_735_689_600;

fn json(value: &Value) -> Json {
    pyjson::loads(value.to_string().as_bytes(), 64).unwrap()
}

fn py_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

struct Fake {
    calls: Mutex<Vec<String>>,
    answers: Mutex<HashMap<String, Vec<bool>>>,
}

impl Fake {
    fn ask(&self, line: String, method: &str, default: bool) -> bool {
        self.calls.lock().unwrap().push(line);
        let mut answers = self.answers.lock().unwrap();
        match answers.get_mut(method) {
            Some(queue) if !queue.is_empty() => queue.remove(0),
            _ => default,
        }
    }

    fn call(&self, line: String) {
        self.calls.lock().unwrap().push(line);
    }
}

impl Recording for Fake {
    fn now(&self) -> i64 {
        START
    }

    fn hidden_from_agent(&self, group_id: Option<&str>) -> Result<bool, Failure> {
        let group = group_id.unwrap_or("None");
        Ok(self.ask(format!("hidden:{group}"), "hidden", false))
    }

    fn visible_to_restricted(&self, group_id: &str) -> Result<bool, Failure> {
        Ok(self.ask(format!("restricted:{group_id}"), "restricted", false))
    }

    fn add_event(
        &self,
        group_id: Option<&str>,
        kind: &str,
        data: &Json,
        now: i64,
        event_id: &str,
        agent: bool,
        restricted: bool,
    ) -> Result<bool, Failure> {
        let group = group_id.unwrap_or("None");
        let data = pyjson::dumps(data);
        let line = format!(
            "add:{group}:{kind}:{data}:{now}:{event_id}:{}:{}",
            py_bool(agent),
            py_bool(restricted)
        );
        Ok(self.ask(line, "new", true))
    }

    fn event_notified(&self, event_id: &str) -> Result<bool, Failure> {
        Ok(self.ask(format!("notified:{event_id}"), "notified", false))
    }

    fn agent_visible(&self, event_id: &str) -> Result<bool, Failure> {
        Ok(self.ask(format!("agent_visible:{event_id}"), "agent_visible", true))
    }

    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        self.call(format!("mark:{event_id}"));
        Ok(())
    }

    fn wake_events(&self) {
        self.call("wake".into());
    }

    fn pulse(&self) {
        self.call("pulse".into());
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

/// The ids the Rust runtime made at random (an event without a cause) are
/// the vectors' `ONE-OFF`.
fn one_offs(lines: &[String], ids: &[String], want: &str) -> Vec<String> {
    let mut lines = lines.to_vec();
    for id in ids {
        if !want.contains(id.as_str()) {
            assert_eq!(id.len(), 22, "a one-off's id: {id}");
            for line in &mut lines {
                *line = line.replace(id.as_str(), "ONE-OFF");
            }
        }
    }
    lines
}

#[test]
fn events_are_recorded_as_the_python_records_them() {
    log_hygiene::capture();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/runtime-emit.json");
    let (v, ordered) = ordered::load(path);
    // The Python's, and those the Rust runtime has added since.
    let mut human = strings(&v["human_events"]);
    human.extend(
        [
            "change_waiting",
            "changes_unseen",
            "clock_differs",
            "devices_unverified",
            "held_dropped",
            "verified_by_device",
            "member_silent",
            "queue_unserved",
            "removal_failed",
            "roles_held",
            "succession_vote_void",
        ]
        .map(str::to_owned),
    );
    human.sort();
    assert_eq!(human, HUMAN_EVENTS);
    let cases = v["cases"].as_array().unwrap();
    let ordered_cases = ordered::items(ordered::at(&ordered, "cases"));
    assert!(cases.len() > 200);
    let rng = Rng::for_test("emit-vectors");
    let mut one_off = 0;
    for (case, ordered_case) in cases.iter().zip(ordered_cases) {
        let answers = case["answers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                let queue = v.as_array().unwrap().iter().map(|b| b.as_bool().unwrap());
                (k.clone(), queue.collect())
            })
            .collect();
        let fake = Fake {
            calls: Mutex::new(Vec::new()),
            answers: Mutex::new(answers),
        };
        let mut causes = Causes::default();
        if let Some(scope) = case["scope"].as_str() {
            causes.enter(scope);
        }
        let mut batch = case["batch"].as_bool().unwrap().then(Vec::new);
        let ordered_emits = ordered::items(ordered::at(ordered_case, "emits"));
        for (e, ordered_emit) in case["emits"].as_array().unwrap().iter().zip(ordered_emits) {
            emit(
                &fake,
                e["group_id"].as_str(),
                e["kind"].as_str().unwrap(),
                e["cause"].as_str(),
                ordered::at(ordered_emit, "data"),
                &mut causes,
                &rng,
                batch.as_mut(),
            )
            .unwrap();
        }
        let want = &case["want"];
        let want_calls = strings(&want["calls"]);
        let calls = fake.calls.lock().unwrap().clone();
        let ids: Vec<String> = calls
            .iter()
            .filter_map(|l| l.strip_prefix("add:"))
            .map(|l| l.rsplit(':').nth(2).unwrap().to_owned())
            .collect();
        let want_text = want["calls"].to_string();
        let calls = one_offs(&calls, &ids, &want_text);
        one_off += usize::from(calls.iter().any(|l| l.contains("ONE-OFF")));
        assert_eq!(calls, want_calls, "{case}");
        let batched = batch.map(|b| {
            let ids: Vec<String> = b.into_iter().map(|e| e.event_id).collect();
            one_offs(&ids, &ids, &want_text)
        });
        let want_batch = (!want["batch"].is_null()).then(|| strings(&want["batch"]));
        assert_eq!(batched, want_batch, "{case}");
    }
    assert!(one_off > 20, "one-offs: {one_off}");
    log_hygiene::check(&v, &["event"]);
}

#[test]
fn a_scope_numbers_its_events_and_restores_what_was_before() {
    let mut causes = Causes::default();
    let rng = Rng::for_test("causes");
    let data = Json::Object(Vec::new());
    let outer = causes.enter("outer");
    assert_eq!(outer, None);
    let a = agentconnect_runtime::emit::event_id(None, "k", None, &data, &mut causes, &rng);
    let saved = causes.enter("inner");
    let b = agentconnect_runtime::emit::event_id(None, "k", None, &data, &mut causes, &rng);
    causes.restore(saved);
    let c = agentconnect_runtime::emit::event_id(None, "k", None, &data, &mut causes, &rng);
    let (a, b, c) = (a.unwrap(), b.unwrap(), c.unwrap());
    assert!(a != b && b != c && a != c, "outer#0, inner#0, outer#1");
    let again =
        agentconnect_runtime::emit::event_id(None, "k", Some("outer#1"), &data, &mut causes, &rng);
    assert_eq!(again.unwrap(), c, "a cause given is the scope's");
}

/// A cause field holding a list or an object, which no caller passes, is
/// refused rather than given an id the Python wouldn't make; a debug build
/// stops at it.
#[test]
fn a_list_or_object_cause_is_refused_loudly() {
    let debug = std::hint::black_box(cfg!(debug_assertions));
    for data in [r#"{"msg_id": [1]}"#, r#"{"epoch": {"n": 1}}"#] {
        let data = pyjson::loads(data.as_bytes(), 8).unwrap();
        let refused = std::panic::catch_unwind(|| {
            agentconnect_runtime::emit::event_id(
                None,
                "k",
                None,
                &data,
                &mut Causes::default(),
                &Rng::for_test("refused"),
            )
        });
        match refused {
            Err(_) => assert!(debug, "debug builds only panic"),
            Ok(id) => assert!(!debug && id.is_err(), "{id:?}"),
        }
    }
    let given = pyjson::loads(br#"{"msg_id": [1]}"#, 8).unwrap();
    let id = agentconnect_runtime::emit::event_id(
        None,
        "k",
        Some("c"),
        &given,
        &mut Causes::default(),
        &Rng::for_test("given"),
    );
    assert!(id.is_ok(), "a cause given isn't read from the data");
}

/// A cause field holding a list or an object is a caller's mistake the
/// Python runtime raises on: a debug build panics, and any other refuses
/// the event.
#[test]
#[cfg_attr(debug_assertions, should_panic(expected = "is a list or an object"))]
fn a_cause_that_is_a_list_or_an_object_is_refused() {
    let data = json(&serde_json::json!({"msg_id": [1]}));
    let got = event_id(
        Some("g"),
        "epoch_changed",
        None,
        &data,
        &mut Causes::default(),
        &Rng::for_test("emit"),
    );
    let failure = got.unwrap_err();
    assert!(failure.reason.contains("msg_id"), "{failure:?}");
}
