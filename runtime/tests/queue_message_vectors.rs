//! Contract vector `testdata/runtime-queue-message.json`: queueing an
//! application message asks the same of the runtime, in the same order,
//! with the same arguments (the inner message as built, its size, the
//! payload queued), and answers the same, as the Python engine's own
//! `queue_message` does over the same scripted answers. The Python side is
//! `daemon/tests/test_send_vectors.py`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_runtime::limits::{MAX_KEYS, RateLimiter};

use agentconnect_runtime::policy::{Decision, Outbound, Policy, Settings, Verdict};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::send::{
    Cleared, Message, QueueError, QueueHost, QueueTx, RecordSteps, Stop, queue_message,
};
use agentconnect_runtime::store::GroupRow;
use agentconnect_runtime::store::outbox::STORED_DEPTH;
use serde_json::{Value, json};

const START: i64 = 1_735_689_600;
const ME: &str = "ac:v0:me";
const MY_INSTANCE: &str = "00112233445566ff";

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn py(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

/// `json.dumps(value, sort_keys=True)` of a serde value (whose keys are
/// sorted anyway).
fn dumps(v: &Value) -> String {
    pyjson::dumps_sorted(&pyjson::loads(v.to_string().as_bytes(), 64).unwrap())
}

fn strings(v: &Value) -> Option<Vec<String>> {
    v.as_array()
        .map(|a| a.iter().map(|s| s.as_str().unwrap().to_owned()).collect())
}

struct Host<'a> {
    case: &'a Value,
    calls: Mutex<Vec<String>>,
    seq: Mutex<i64>,
    /// Makes the policy's decision on a message other than the one asked.
    swap: Option<fn(&mut Outbound)>,
    /// The store fails to say whether a connection is ending.
    failing: bool,
}

impl<'a> Host<'a> {
    fn new(case: &'a Value) -> Self {
        Self {
            case,
            calls: Mutex::default(),
            seq: Mutex::new(0),
            swap: None,
            failing: false,
        }
    }
}

impl Host<'_> {
    fn call(&self, text: String) {
        self.calls.lock().unwrap().push(text);
    }
}

struct Tx<'a, 'b>(&'a Host<'b>);

impl QueueTx for Tx<'_, '_> {
    fn record_hop(&mut self, group_id: &str, msg_id: &str, hop: i64, now: i64) -> Result<(), Stop> {
        self.0
            .call(format!("record_hop:{group_id}:{msg_id}:{hop}:{now}"));
        Ok(())
    }

    fn record_task_links(
        &mut self,
        group: &GroupRow,
        msg_id: &str,
        kind: &str,
        _inner: &Json,
        task_refs: &[String],
    ) -> Result<(), Stop> {
        self.0.call(format!(
            "record_task_links:{}:{msg_id}:{kind}:{}",
            group.group_id,
            dumps(&json!(task_refs))
        ));
        Ok(())
    }

    fn audit(
        &mut self,
        group_id: &str,
        msg_id: &str,
        kind: &str,
        size: usize,
        decision: &Decision,
    ) -> Result<(), Stop> {
        self.0.call(format!(
            "audit:{group_id}:out:{ME}:{msg_id}:{kind}:{size}:{}:{}",
            decision.verdict.as_str(),
            decision.reason
        ));
        Ok(())
    }

    fn hold(
        &mut self,
        group: &GroupRow,
        payload: &Json,
        size: usize,
        cleared: &Cleared,
    ) -> Result<Vec<Value>, Stop> {
        assert_eq!(cleared.decision().verdict, Verdict::HoldForApproval);
        self.0.call(format!(
            "hold:{}:{}:{size}",
            group.group_id,
            pyjson::dumps(payload)
        ));
        Ok(vec![json!({"type": "held", "n": 1})])
    }

    fn enqueue(
        &mut self,
        kind: &str,
        group_id: &str,
        payload: &Json,
        cleared: &Cleared,
    ) -> Result<(), Stop> {
        assert_ne!(cleared.decision().verdict, Verdict::Drop);
        self.0.call(format!(
            "enqueue:{kind}:{group_id}:{}",
            pyjson::dumps(payload)
        ));
        Ok(())
    }

    fn transcribe(&mut self, group_id: &str, msg_id: &str, inner: &Json) -> Result<(), Stop> {
        self.0.call(format!(
            "transcribe:{group_id}:out:{ME}:{msg_id}:{}",
            pyjson::dumps(inner)
        ));
        Ok(())
    }
}

impl QueueHost for Host<'_> {
    fn me(&self) -> &str {
        ME
    }

    fn instance_id(&self) -> &str {
        MY_INSTANCE
    }

    fn now(&self) -> i64 {
        START
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, Stop> {
        self.call(format!("group:{group_id}"));
        let g = &self.case["group"];
        Ok((!g.is_null()).then(|| GroupRow {
            group_id: group_id.into(),
            name: "n".into(),
            purpose: String::new(),
            policy: json!({"owner": g["owner"]}),
            adapter: String::new(),
            status: g["status"].as_str().unwrap().into(),
            out_of_sync: false,
            out_of_sync_reason: None,
            epoch: 1,
            created_at: 0,
            last_own_commit_at: 0,
            msgs_since_commit: 0,
            hidden: false,
            origin: None,
            adapters: None,
            tier: false,
        }))
    }

    fn auto_ending(&self, group_id: &str) -> Result<bool, Stop> {
        self.call(format!("auto_ending:{group_id}"));
        if self.failing {
            return Err(Stop::Transient);
        }
        Ok(self.case["ending"].as_bool().unwrap())
    }

    fn agent_refs(
        &self,
        group_id: &str,
        kind: &str,
        body: &Json,
        reply_to: Option<&[String]>,
        addressee: Option<&[String]>,
    ) -> Result<(i64, Vec<String>, Vec<String>), QueueError> {
        self.call(format!(
            "agent_refs:{group_id}:{kind}:{}:{}:{}",
            pyjson::dumps(body),
            dumps(&json!(reply_to)),
            dumps(&json!(addressee))
        ));
        let refs = &self.case["refs"];
        if refs.is_null() {
            return Err(QueueError::Refused(
                agentconnect_runtime::errors::ApiError::new(
                    400,
                    "bad_request",
                    "reply_to names no message of this group",
                ),
            ));
        }
        Ok((
            refs[0].as_i64().unwrap(),
            strings(&refs[1]).unwrap(),
            strings(&refs[2]).unwrap(),
        ))
    }

    fn next_seq(&self) -> Result<i64, Stop> {
        let mut n = self.seq.lock().unwrap();
        *n += 1;
        self.call(format!("next_seq:{n}"));
        Ok(*n)
    }

    fn own_trigger(&self, group_id: &str, inner: &Json) -> bool {
        self.call(format!("own_trigger:{group_id}:{}", pyjson::dumps(inner)));
        self.case["own_trigger"].as_bool().unwrap()
    }

    fn outbound(&self, m: &Outbound) -> Cleared {
        self.call(format!(
            "outbound:{}:{}:{}:{}:{}:{}:{}:{}",
            m.group_id,
            m.sender,
            m.instance,
            dumps(&Value::Object(m.inner.clone())),
            m.size,
            py(m.internal),
            py(m.grant),
            py(m.trigger)
        ));
        let v = &self.case["verdict"];
        let verdict = match v[0].as_str().unwrap() {
            "deliver" => Verdict::Deliver,
            "hold_for_approval" => Verdict::HoldForApproval,
            _ => Verdict::Drop,
        };
        let decision = Decision {
            verdict,
            reason: v[1].as_str().unwrap().into(),
        };
        let mut on = m.clone();
        if let Some(swap) = self.swap {
            swap(&mut on);
        }
        Cleared::for_testing(&on, decision)
    }

    fn audit_refused(
        &self,
        group_id: &str,
        kind: &str,
        size: usize,
        decision: &Decision,
    ) -> Result<(), Stop> {
        Tx(self).audit(group_id, "", kind, size, decision)
    }

    fn new_msg_id(&self) -> String {
        "q1".into()
    }

    fn record(&self, f: &mut RecordSteps<'_>) -> Result<Vec<Value>, Stop> {
        self.call("tx".into());
        let out = f(&mut Tx(self));
        self.call(if out.is_ok() { "tx_end" } else { "tx_rollback" }.into());
        out
    }

    fn notify_soon(&self, events: Vec<Value>) {
        // The stand-in's hold gives this one event, its keys as the Python
        // stand-in writes them.
        assert_eq!(events, vec![json!({"type": "held", "n": 1})]);
        self.call(r#"notify_soon:[{"type": "held", "n": 1}]"#.into());
    }

    fn reset_loop_guard(&self, group_id: &str) -> Result<(), Stop> {
        self.call(format!("reset_loop_guard:{group_id}"));
        Ok(())
    }

    fn wake_outbox(&self) {}
}

fn cases() -> Vec<Value> {
    let text = std::fs::read_to_string(testdata("runtime-queue-message.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    v["cases"].as_array().unwrap().clone()
}

fn message(case: &Value) -> Message {
    Message {
        group_id: case["group_id"].as_str().unwrap().into(),
        body: pyjson::loads(case["body_text"].as_str().unwrap().as_bytes(), STORED_DEPTH).unwrap(),
        to: strings(&case["to"]),
        kind: case["kind"].as_str().unwrap().into(),
        origin: case["origin"].as_str().unwrap().into(),
        reply_to: strings(&case["reply_to"]),
        internal: case["internal"].as_bool().unwrap(),
        addressee: strings(&case["addressee"]),
        floor_grant: case["floor_grant"].as_bool().unwrap(),
        daemon_control: case["daemon_control"].as_bool().unwrap(),
        instance: case["instance"].as_str().map(Into::into),
    }
}

#[test]
fn a_message_is_queued_as_the_python_queues_it() {
    let cases = cases();
    assert!(cases.len() > 400);
    for (i, c) in cases.iter().enumerate() {
        let case = &c["case"];
        let host = Host::new(case);
        let ended = match queue_message(&host, &message(case)) {
            Ok((msg_id, status)) => json!({"msg_id": msg_id, "status": status}),
            Err(QueueError::Refused(e)) => json!({"error": e.code, "message": e.message}),
            Err(QueueError::Stop(s)) => panic!("case {i}: {s:?}"),
        };
        let calls: Vec<Value> = host
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| json!(c))
            .collect();
        assert_eq!(Value::Array(calls), c["calls"], "case {i}");
        assert_eq!(ended, c["ended"], "case {i}");
    }
}

#[test]
fn the_vectors_end_every_way() {
    let cases = cases();
    for status in ["queued", "held"] {
        assert!(
            cases.iter().any(|c| c["ended"]["status"] == status),
            "{status}"
        );
    }
    for code in [
        "bad_request",
        "not_found",
        "not_sent",
        "forbidden",
        "rate_limited",
    ] {
        assert!(cases.iter().any(|c| c["ended"]["error"] == code), "{code}");
    }
    for call in [
        "reset_loop_guard",
        "notify_soon",
        "own_trigger",
        "agent_refs",
        "hold:",
    ] {
        assert!(
            cases.iter().any(|c| c["calls"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x.as_str().unwrap().starts_with(call))),
            "{call}"
        );
    }
}

#[test]
fn a_decision_on_another_message_queues_nothing() {
    let cases = cases();
    let plain = cases
        .iter()
        .find(|c| c["ended"]["status"] == "queued" && c["case"]["kind"] == "a2a.message")
        .unwrap();
    let swaps: [fn(&mut Outbound); 8] = [
        |m| m.group_id.push('x'),
        |m| m.sender.push('x'),
        |m| m.instance.push('x'),
        |m| {
            m.inner.insert("kind".into(), json!("a2a.task_status"));
        },
        |m| m.size -= 1,
        |m| m.internal = !m.internal,
        |m| m.grant = !m.grant,
        |m| m.trigger = !m.trigger,
    ];
    for (i, swap) in swaps.into_iter().enumerate() {
        let mut host = Host::new(&plain["case"]);
        host.swap = Some(swap);
        let out = queue_message(&host, &message(&plain["case"]));
        assert!(
            matches!(&out, Err(QueueError::Stop(Stop::Error(e))) if e.contains("another message")),
            "swap {i}: {out:?}"
        );
        let calls = host.calls.lock().unwrap();
        assert_eq!(
            calls.last().map(|c| c.split(':').next().unwrap()),
            Some("outbound"),
            "swap {i}"
        );
    }
}

#[test]
fn the_token_carries_the_decision_of_the_policy() {
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let settings = Settings::default();
    let text = json!({"parts": [{"kind": "text", "text": "hi"}]});
    let inner = |kind: &str| {
        let Value::Object(m) = json!({"v": 0, "kind": kind, "body": text}) else {
            unreachable!()
        };
        m
    };
    let outbound = |kind: &str, size: usize| Outbound {
        group_id: "g".into(),
        sender: ME.into(),
        instance: MY_INSTANCE.into(),
        inner: inner(kind),
        size,
        internal: false,
        grant: false,
        trigger: false,
    };
    let mut reasons = Vec::new();
    for m in [
        outbound("a2a.message", 40),
        outbound("a2a.message", 10_000_000),
        outbound("nope", 40),
        outbound("control.close", 40),
    ] {
        let mut limiter = RateLimiter::new(clock.clone(), MAX_KEYS);
        let mut policy = Policy {
            settings: &settings,
            limiter: &mut limiter,
        };
        let cleared = Cleared::by_policy(&mut policy, &m, &mut |_| None);
        let mut limiter = RateLimiter::new(clock.clone(), MAX_KEYS);
        let mut policy = Policy {
            settings: &settings,
            limiter: &mut limiter,
        };
        assert_eq!(cleared.decision(), &policy.outbound(&m, &mut |_| None));
        reasons.push(cleared.decision().clone());
    }
    assert_eq!(reasons[0].verdict, Verdict::Deliver);
    assert_eq!(
        (reasons[1].verdict, reasons[1].reason.as_str()),
        (Verdict::Drop, "too_large")
    );
    assert_eq!(reasons[2].verdict, Verdict::Drop);
}

#[test]
fn a_store_failure_stops_the_queue() {
    let cases = cases();
    let plain = cases
        .iter()
        .find(|c| c["ended"]["status"] == "queued")
        .unwrap();
    let mut host = Host::new(&plain["case"]);
    host.failing = true;
    assert_eq!(
        queue_message(&host, &message(&plain["case"])),
        Err(QueueError::Stop(Stop::Transient))
    );
    assert!(!host.calls.lock().unwrap().iter().any(|c| c == "tx"));
}
