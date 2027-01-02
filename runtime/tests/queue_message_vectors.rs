//! Contract vector `testdata/runtime-queue-message.json`: queueing an
//! application message asks the same of the runtime, in the same order, with
//! the same arguments (the inner message as built, its size, the payload
//! queued), and answers the same, as the Python engine's own `queue_message`
//! does over the same scripted answers, but for what is no agent turn (SPEC
//! §10.3), which the Python counted. Recorded from the Python, and written by
//! this suite now (`TESTING.md`).

#[path = "common/replay.rs"]
mod replay;

use agentconnect_runtime::platform::{Executed, Rows, SqlValue, StorageError, Tx as StoreTx};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use agentconnect_runtime::json_object;
use agentconnect_runtime::policy::{Decision, Outbound, Verdict};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::send::{
    Cleared, Message, QueueError, QueueHost, QueueTx, Recipients, RecordSteps, Safety, Stop,
    queue_message,
};
use agentconnect_runtime::store::GroupRow;
use agentconnect_runtime::store::outbox::STORED_DEPTH;
use serde_json::{Value, json};

const FILE: &str = "runtime-queue-message.json";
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
    calls: Arc<Mutex<Vec<String>>>,
    seq: Mutex<i64>,
    /// The safety policy, answering the case's verdict.
    safety: Safety,
    /// The store fails to say whether a connection is ending.
    failing: bool,
}

impl<'a> Host<'a> {
    fn new(case: &'a Value) -> Self {
        let calls: Arc<Mutex<Vec<String>>> = Arc::default();
        let verdict = case["verdict"].clone();
        let record = calls.clone();
        let safety = Safety::scripted(Box::new(move |m: &Outbound| {
            record.lock().unwrap().push(format!(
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
            Decision {
                verdict: match verdict[0].as_str().unwrap() {
                    "deliver" => Verdict::Deliver,
                    "hold_for_approval" => Verdict::HoldForApproval,
                    _ => Verdict::Drop,
                },
                reason: verdict[1].as_str().unwrap().into(),
            }
        }));
        Self {
            case,
            calls,
            seq: Mutex::new(0),
            safety,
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
    ) -> Result<Vec<Json>, Stop> {
        assert_eq!(cleared.decision().verdict, Verdict::HoldForApproval);
        self.0.call(format!(
            "hold:{}:{}:{size}",
            group.group_id,
            pyjson::dumps(payload)
        ));
        Ok(vec![json_object! {"type": "held", "n": 1_i64}])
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

    fn agent_is_out(&self, _: &str) -> Result<bool, Stop> {
        Ok(false)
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

    // Who is a member is the node's to know (`node/api/send/tests.rs`).
    fn recipients(&self, m: &Message) -> Result<Recipients, QueueError> {
        Ok(Recipients {
            to: m.to.clone().unwrap_or_default(),
            addressee: m.addressee.clone(),
            not_members: Vec::new(),
        })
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

    fn safety(&self) -> &Safety {
        &self.safety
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

    fn lend_tx(
        &self,
        clear: &mut dyn FnMut(&mut dyn StoreTx) -> Result<Cleared, Stop>,
    ) -> Result<Cleared, Stop> {
        // The scripted policy reads no store.
        clear(&mut NoStore)
    }

    fn record(&self, f: &mut RecordSteps<'_>) -> Result<Vec<Json>, Stop> {
        self.call("tx".into());
        let out = f(&mut Tx(self));
        self.call(if out.is_ok() { "tx_end" } else { "tx_rollback" }.into());
        out
    }

    fn notify_soon(&self, events: Vec<Json>) {
        // The stand-in's hold gives this one event, its keys as the Python
        // stand-in writes them.
        assert_eq!(
            pyjson::dumps(&Json::Array(events)),
            r#"[{"type": "held", "n": 1}]"#
        );
        self.call(r#"notify_soon:[{"type": "held", "n": 1}]"#.into());
    }

    fn reset_loop_guard(&self, group_id: &str) -> Result<(), Stop> {
        self.call(format!("reset_loop_guard:{group_id}"));
        Ok(())
    }

    fn wake_outbox(&self) {}
}

fn cases() -> Vec<Value> {
    let text = std::fs::read_to_string(testdata(FILE)).unwrap();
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
    assert!(cases().len() > 400);
    replay::check(FILE, &["calls", "ended"], |c| {
        let case = &c["case"];
        let host = Host::new(case);
        let ended = match queue_message(&host, &message(case)) {
            Ok((msg_id, status)) => json!({"msg_id": msg_id, "status": status}),
            Err(QueueError::Refused(e)) => json!({"error": e.code, "message": e.message}),
            Err(QueueError::Stop(s)) => panic!("{s:?}"),
        };
        let calls: Vec<Value> = host
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| json!(c))
            .collect();
        json!({"calls": calls, "ended": ended})
    });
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

/// No store: the scripted policy reads none.
struct NoStore;

impl StoreTx for NoStore {
    fn query(&self, _sql: &str, _params: &[SqlValue]) -> Result<Rows, StorageError> {
        unreachable!("the scripted policy reads no store")
    }

    fn execute(&mut self, _sql: &str, _params: &[SqlValue]) -> Result<Executed, StorageError> {
        unreachable!("the scripted policy writes no store")
    }

    fn poison(&mut self) {}
}
