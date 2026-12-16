//! Contract vector `testdata/runtime-notify.json`: an events worker and
//! the start of the events workers ask the same of the runtime, in the same
//! order, and leave the same settled lists, as the Python runtime's
//! (`Engine._notify_group`, `Engine._start_event_workers`). The Python side
//! is `daemon/tests/test_runtime_vectors.py`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::backoff::Backoff;
use agentconnect_runtime::delivery::{
    Adapter, BoxFuture as Handing, Gate, Handlers, Handover, Outcome, Settings, View,
};
use agentconnect_runtime::emit::Event;
use agentconnect_runtime::inbound::{BoxFuture, Failure, Kind};
use agentconnect_runtime::json_object;
use agentconnect_runtime::notify::{Marks, Notifying, Row, Settled, Workers, notify_group, start};
use agentconnect_runtime::platform::ManualTimer;
use agentconnect_runtime::pyjson::{self, Json};
use serde_json::Value;

#[path = "common/log_hygiene.rs"]
mod log_hygiene;
#[path = "common/ordered.rs"]
mod ordered;

fn json(value: &Value) -> Json {
    pyjson::loads(value.to_string().as_bytes(), 64).unwrap()
}

fn py(group: Option<&str>) -> &str {
    group.unwrap_or("None")
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

/// A stand-in runtime answering from the case, recording every call.
struct Fake<'a> {
    case: &'a Value,
    calls: Arc<Mutex<Vec<String>>>,
    answers: Arc<Mutex<HashMap<String, Vec<Json>>>>,
    handlers: Arc<Handlers<Arc<FakeClock>, Arc<ManualTimer>>>,
}

/// The adapter "a", recording each event handed to it in the fake's calls
/// and answering from its `on_event` answers ("raise": it raised).
struct Recorder {
    calls: Arc<Mutex<Vec<String>>>,
    answers: Arc<Mutex<HashMap<String, Vec<Json>>>>,
}

impl Adapter for Recorder {
    fn name(&self) -> &'static str {
        "a"
    }

    fn deliver(&self, _: &View, _: &Json) -> Handover {
        unreachable!("no deliveries here")
    }

    fn on_event(&self, view: Option<&View>, event: &Event) -> Handover {
        let shown = view.map_or_else(|| "None".to_owned(), pyjson::dumps);
        let data = pyjson::dumps(&event.data);
        let line = format!(
            "on_event:a:{shown}:{}:{}:{data}:{}",
            event.kind,
            py(event.group_id.as_deref()),
            event.event_id
        );
        self.calls.lock().unwrap().push(line);
        let raised = {
            let mut answers = self.answers.lock().unwrap();
            match answers.get_mut("on_event") {
                Some(queue) if !queue.is_empty() => queue.remove(0) == Json::from("raise"),
                _ => false,
            }
        };
        let outcome = if raised { Outcome::Retry } else { Outcome::Ack };
        Handover {
            outcome: Box::pin(async move { outcome }),
            stopped: Box::pin(async {}),
        }
    }

    /// Keeps nothing after its ack: nothing to give back.
    fn withdraw(
        &self,
        _: &str,
        _: &str,
        _: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<
        agentconnect_runtime::delivery::Withdrawal,
        agentconnect_runtime::delivery::WithdrawRefused,
    > {
        Ok(agentconnect_runtime::delivery::Withdrawal::none())
    }

    fn idle(&self) -> Handing<()> {
        Box::pin(async {})
    }
}

impl<'a> Fake<'a> {
    fn new(case: &'a Value, ordered: &Json) -> Self {
        let answers = ordered::answers(ordered);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let answers = Arc::new(Mutex::new(answers));
        let recorder: Arc<dyn Adapter> = Arc::new(Recorder {
            calls: calls.clone(),
            answers: answers.clone(),
        });
        let clock = Arc::new(FakeClock::default());
        let timer = Arc::new(ManualTimer::new(clock.clone()));
        let gate = Gate::new(clock, timer, Settings::default()).unwrap();
        Self {
            case,
            calls,
            answers,
            handlers: Handlers::new(recorder, gate),
        }
    }

    fn call(&self, line: String) -> Result<(), Failure> {
        let mut calls = self.calls.lock().unwrap();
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

    fn answer(&self, method: &str) -> Json {
        let mut answers = self.answers.lock().unwrap();
        match answers.get_mut(method) {
            Some(queue) if !queue.is_empty() => queue.remove(0),
            _ => match method {
                "names" => json(&self.case["names"]),
                "view" => json_object! {"group_id": "g"},
                "on_event" => Json::from("ok"),
                "event_marked" => Json::Bool(true),
                "settle" => Json::from(0_i64),
                "unavailable" => Json::Null,
                _ => Json::Array(Vec::new()),
            },
        }
    }

    fn ask(&self, line: String, method: &str) -> Result<Value, Failure> {
        self.ask_json(line, method).map(|got| Value::from(&got))
    }

    fn ask_json(&self, line: String, method: &str) -> Result<Json, Failure> {
        self.call(line)?;
        Ok(self.answer(method))
    }
}

impl Marks for Fake<'_> {
    fn mark_event(&self, event_id: &str, adapter: &str) -> Result<(), Failure> {
        self.call(format!("mark_event:{event_id}:{adapter}"))
    }

    fn event_marked(&self, event_id: &str, adapter: &str) -> Result<bool, Failure> {
        let line = format!("event_marked:{event_id}:{adapter}");
        Ok(self.ask(line, "event_marked")?.as_bool().unwrap())
    }

    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        self.call(format!("mark_notified:{event_id}"))
    }
}

impl Notifying for Fake<'_> {
    type Clock = Arc<FakeClock>;
    type Timer = Arc<ManualTimer>;

    fn unnotified_groups(&self) -> Result<Vec<Option<String>>, Failure> {
        let got = self.ask("unnotified_groups".into(), "unnotified_groups")?;
        Ok(got
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g.as_str().map(Into::into))
            .collect())
    }

    fn adapter_names(&self, group_id: Option<&str>) -> Result<Vec<String>, Failure> {
        Ok(strings(
            &self.ask(format!("names:{}", py(group_id)), "names")?,
        ))
    }

    fn unavailable(&self, group_id: Option<&str>) -> Result<Option<Vec<String>>, Failure> {
        let got = self.ask(format!("unavailable:{}", py(group_id)), "unavailable")?;
        Ok(Some(&got).filter(|g| !g.is_null()).map(strings))
    }

    fn settle_events(&self, group_id: Option<&str>, names: &[String]) -> Result<i64, Failure> {
        let list = pyjson::dumps(&Json::Array(
            names.iter().map(|n| Json::String(n.clone())).collect(),
        ));
        let line = format!("settle:{}:{list}", py(group_id));
        Ok(self.ask(line, "settle")?.as_i64().unwrap())
    }

    fn unnotified_for(&self, group_id: Option<&str>, adapter: &str) -> Result<Vec<Row>, Failure> {
        let line = format!("unnotified_for:{}:{adapter}", py(group_id));
        let rows = self.ask_json(line, "unnotified_for")?;
        Ok(ordered::items(&rows)
            .iter()
            .map(|r| {
                let scalars = Value::from(r);
                Row {
                    event_id: scalars["event_id"].as_str().unwrap().into(),
                    kind: scalars["type"].as_str().unwrap().into(),
                    group_id: scalars["group_id"].as_str().map(Into::into),
                    data: ordered::at(r, "data").clone(),
                }
            })
            .collect())
    }

    fn view(&self, group_id: &str) -> Result<Option<Json>, Failure> {
        let got = self.ask_json(format!("view:{group_id}"), "view")?;
        Ok(Some(got).filter(|g| *g != Json::Null))
    }

    fn handlers(&self, adapter: &str) -> Option<&Handlers<Arc<FakeClock>, Arc<ManualTimer>>> {
        assert_eq!(adapter, "a");
        Some(&self.handlers)
    }

    fn transaction(
        &self,
        body: &mut dyn FnMut(&dyn Marks) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        self.calls.lock().unwrap().push("tx".into());
        body(self)?;
        self.calls.lock().unwrap().push("commit".into());
        Ok(())
    }

    fn pulse(&self) {
        self.calls.lock().unwrap().push("pulse".into());
    }

    fn sleep(&self, _: Duration) -> BoxFuture<'_, ()> {
        self.calls.lock().unwrap().push("sleep".into());
        Box::pin(async {})
    }
}

struct Running<'a> {
    fake: &'a Fake<'a>,
    running: Vec<(Option<String>, String)>,
}

impl Workers for Running<'_> {
    fn running(&self, group_id: Option<&str>, adapter: &str) -> bool {
        self.running
            .iter()
            .any(|(g, a)| g.as_deref() == group_id && a == adapter)
    }

    fn start(&mut self, group_id: Option<&str>, adapter: &str) {
        self.fake
            .calls
            .lock()
            .unwrap()
            .push(format!("start:{}:{adapter}", py(group_id)));
    }
}

fn settled_of(v: &Value) -> Settled {
    v.as_array()
        .unwrap()
        .iter()
        .map(|p| (p[0].as_str().map(Into::into), strings(&p[1])))
        .collect()
}

#[tokio::test(flavor = "current_thread")]
async fn events_are_handed_over_as_the_python_hands_them_over() {
    log_hygiene::capture();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-notify.json"
    );
    let (v, ordered) = ordered::load(path);
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 200);
    let (mut failed, mut workers) = (0, 0);
    for (case, ordered) in cases
        .iter()
        .zip(ordered::items(ordered::at(&ordered, "cases")))
    {
        let fake = Fake::new(case, ordered);
        let want = &case["want"];
        let result = if case["run"] == "start" {
            let mut settled = settled_of(&case["settled"]);
            let running = case["running"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| (r[0].as_str().map(Into::into), r[1].as_str().unwrap().into()))
                .collect();
            let mut table = Running {
                fake: &fake,
                running,
            };
            let result = start(&fake, &mut settled, &mut table);
            assert_eq!(settled, settled_of(&want["settled"]), "{case}");
            result
        } else {
            workers += 1;
            let mut backoff = Backoff::new(1.0, 300.0, 2.0, Rng::seeded([5; 32])).unwrap();
            notify_group(&fake, case["group_id"].as_str(), "a", &mut backoff).await
        };
        assert_eq!(
            *fake.calls.lock().unwrap(),
            strings(&want["calls"]),
            "{case}"
        );
        assert_eq!(result.is_err(), want["failed"].as_bool().unwrap(), "{case}");
        failed += usize::from(result.is_err());
    }
    assert!(failed > 50 && workers > 100, "{failed} {workers}");
    log_hygiene::check(&v, &["adapter_event_failed"]);
}
