//! Contract vector `testdata/runtime-receive.json`: the Rust runtime routes a
//! delivered envelope where the Python runtime does
//! (`Engine._handle_env_inner`), and the engine calls that route makes, in
//! order, are the ones the Python made.

use std::fmt::Write as _;

use agentconnect_core::group::{MessageHeader, MessageKind};
use agentconnect_runtime::inbound::{BoxFuture, Failure, Kind};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::receive::{
    CoreRefusal, Dispatching, Finishing, Grouping, Handling, Lookups, Malforming, dispatch_frame,
    finish, frame_key, handle_env, malformed, on_group_message,
};
use serde_json::Value;

/// A runtime answering `_handle_env_inner`'s lookups from a case and
/// recording what it was asked to do, as the Python's stand-in did.
struct Router<'a>(&'a Value, std::sync::Mutex<Vec<String>>);

impl Router<'_> {
    fn push(&self, call: String) {
        self.1.lock().unwrap().push(call);
    }

    fn done<'a>(&'a self, call: String) -> BoxFuture<'a, Result<(), Failure>> {
        self.push(call);
        Box::pin(async { Ok(()) })
    }

    fn quiet<'a>(&'a self, call: String) -> BoxFuture<'a, ()> {
        self.push(call);
        Box::pin(async {})
    }
}

impl Lookups for Router<'_> {
    fn inbox_state(&self, sender: &str, _: &str) -> Result<Option<String>, Failure> {
        self.push(format!("inbox_state:{sender}"));
        Ok(self.0["inbox_state"].as_str().map(str::to_owned))
    }

    fn group_status(&self, _: &str) -> Result<Option<String>, Failure> {
        Ok(self.0["group_status"].as_str().map(str::to_owned))
    }

    fn may_join(&self) -> bool {
        self.0["may_join"].as_bool().unwrap()
    }

    fn rejoins(&self, _: &str, _: Option<u64>) -> Result<bool, Failure> {
        Ok(false)
    }

    fn follows(&self, _: &str) -> Result<bool, Failure> {
        Ok(self.0["follows"].as_bool().unwrap_or(false))
    }
}

impl Handling for Router<'_> {
    fn malformed<'a>(
        &'a self,
        _: &'a Value,
        problem: &'static str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        self.done(format!("malformed:{problem}"))
    }

    fn settle_recorded<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        self.done("settle".into())
    }

    fn ack_recorded<'a>(&'a self, _: &'a Value, state: &'a str) -> BoxFuture<'a, ()> {
        self.quiet(format!("ack_recorded:{state}"))
    }

    fn ack<'a>(&'a self, _: &'a str) -> BoxFuture<'a, ()> {
        self.quiet("ack".into())
    }

    fn knock<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        self.done("knock".into())
    }

    fn join_request<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        self.done("join_request".into())
    }

    fn welcome<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        self.done("welcome".into())
    }

    fn park(&self, group_id: &str, _: &Value) {
        self.push(format!("park:{group_id}"));
    }

    fn hold(&self, group_id: &str, _: &Value, _: bool) {
        self.push(format!("hold:{group_id}"));
    }

    fn follow<'a>(&'a self, _: &'a str, _: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        self.done("follow".into())
    }

    fn group_message<'a>(
        &'a self,
        group_id: &'a str,
        _: &'a Value,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        self.done(format!("group:{group_id}"))
    }
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn envelopes_are_routed_as_the_python_routes_them() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-receive.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 200);
    for case in cases {
        let router = Router(case, std::sync::Mutex::default());
        block_on(handle_env(&router, &case["env"])).unwrap();
        assert_eq!(
            router.1.into_inner().unwrap(),
            strings(&case["calls"]),
            "{case}"
        );
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The engine calls the checks' answer makes, as the Python's stand-in
/// recorded them, for the group `group` at the epoch this instance holds,
/// the core refusing with `core_error` if any.
/// A runtime answering `_on_group_message`'s questions from a case (the
/// MLS header, the core's epoch, the core's refusal) and recording what it
/// was asked to do, as the Python's stand-in did.
struct Grouper<'a>(&'a Value, std::sync::Mutex<Vec<String>>);

impl Grouper<'_> {
    fn done<'a>(&'a self, call: String) -> BoxFuture<'a, Result<(), Failure>> {
        self.1.lock().unwrap().push(call);
        Box::pin(async { Ok(()) })
    }
}

impl Grouping for Grouper<'_> {
    fn malformed<'a>(
        &'a self,
        _: &'a Value,
        problem: &'static str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        self.done(format!("malformed:{problem}"))
    }

    fn rejected<'a>(
        &'a self,
        _: &'a str,
        _: &'a Value,
        refusal: &'a CoreRefusal,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        // The core's refusal reaches `_rejected` as it came; a header that
        // doesn't parse, before the core, has no kind.
        let processed = self
            .1
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("process:"));
        let expected = self.0["core_error"].as_str().filter(|_| processed);
        assert_eq!(refusal.kind.as_deref(), expected);
        self.done("rejected".into())
    }

    fn ack<'a>(&'a self, _: &'a str) -> BoxFuture<'a, ()> {
        self.1.lock().unwrap().push("ack".into());
        Box::pin(async {})
    }

    fn misbehaving<'a>(
        &'a self,
        _: &'a str,
        reason: &'a str,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        self.done(format!("emit:relay_misbehaviour:{reason}:{cause}"))
    }

    fn out_of_sync<'a>(
        &'a self,
        _: &'a str,
        reason: &'a str,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        self.done(format!("out_of_sync:{reason}:{cause}"))
    }

    fn peek(&self, _: &[u8]) -> Option<MessageHeader> {
        let head = &self.0["head"];
        if head.is_null() {
            return None;
        }
        Some(MessageHeader {
            group_id: unhex(head["group_id"].as_str().unwrap()),
            epoch: head["epoch"].as_u64().unwrap(),
            content_type: match head["content_type"].as_str().unwrap() {
                "application" => MessageKind::Application,
                "proposal" => MessageKind::Proposal,
                _ => MessageKind::Commit,
            },
        })
    }

    fn core_epoch(&self, _: &[u8]) -> Result<u64, Failure> {
        self.1.lock().unwrap().push("core_epoch".into());
        match self.0["epoch_read"].as_str() {
            // A failure that may pass: the message is retried.
            Some("transient") => Err(Failure {
                kind: Kind::Transient,
                group_id: None,
                reason: "CoreError".into(),
            }),
            // A refusal: epoch 0.
            Some("refused") => Ok(0),
            _ => Ok(self.0["core_epoch"].as_u64().unwrap()),
        }
    }

    fn process(&self, _: &[u8], ct: &[u8], _: &Value, sender: &str) -> Result<Value, CoreRefusal> {
        self.1
            .lock()
            .unwrap()
            .push(format!("process:{}:{sender}", hex(ct)));
        match self.0["core_error"].as_str() {
            Some(kind) => Err(CoreRefusal {
                kind: Some(kind.to_owned()),
                detail: None,
            }),
            None => Ok(Value::Null),
        }
    }

    fn finish<'a>(&'a self, _: &'a Value, _: Value) -> BoxFuture<'a, Result<(), Failure>> {
        self.done("finish".into())
    }
}

#[test]
fn the_checks_before_the_core_answer_as_the_python() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-receive.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["before_core"].as_array().unwrap();
    assert!(cases.len() > 300);
    for case in cases {
        let env = &case["env"];
        let group = env["group_id"].as_str().unwrap();
        let epoch = case["core_epoch"].as_u64().unwrap();
        let grouper = Grouper(case, std::sync::Mutex::default());
        if let Err(failure) = block_on(on_group_message(&grouper, group, epoch, env)) {
            // Retried by the inbound worker: nothing judged, nothing acked.
            assert_eq!(failure.kind, Kind::Transient, "{case}");
            grouper.1.lock().unwrap().push("raised:transient".into());
        }
        // The one place the Rust is stricter: a message is acked after what
        // it leaves behind (a warning, a mark), where the Python acks first,
        // so a record that fails leaves it unacked. The calls are otherwise
        // the Python's, in its order.
        let mut want = strings(&case["calls"]);
        if let Some(ack) = want.iter().position(|c| c == "ack") {
            let ack = want.remove(ack);
            want.push(ack);
        }
        assert_eq!(grouper.1.into_inner().unwrap(), want, "{case}");
    }
}

/// A runtime that answers `_finish`'s questions from a case and records
/// what it was asked to do, as the Python's stand-in did.
struct Finisher<'a> {
    case: &'a Value,
    calls: std::sync::Mutex<Vec<String>>,
}

impl Finisher<'_> {
    fn record(&self, call: &str) {
        self.calls.lock().unwrap().push(call.to_owned());
    }

    fn outcome(&self) -> Result<String, Failure> {
        let outcome = self.case["outcome"].as_str().unwrap();
        let kind = match outcome {
            "transient" => Kind::Transient,
            "fails" => Kind::Fails,
            state => return Ok(state.to_owned()),
        };
        Err(Failure {
            kind,
            group_id: Some("g".into()),
            reason: "x".into(),
        })
    }
}

impl Finishing for Finisher<'_> {
    fn inbox_state(&self, _: &str, _: &str) -> Result<Option<String>, Failure> {
        Ok(self.case["recorded"].as_str().map(str::to_owned))
    }

    fn settle_recorded<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        self.record("settle");
        Box::pin(async { Ok(()) })
    }

    fn group_active(&self, _: &str) -> Result<bool, Failure> {
        Ok(self.case["group_status"].as_str() == Some("active"))
    }

    fn apply_dropped(&self, _: &str, _: &Value) -> Result<String, Failure> {
        self.record("apply");
        self.record("record_inbox:dropped");
        Ok("dropped".into())
    }

    fn apply_effects(&self, _: &str, _: &Value, _: &Value, _: bool) -> Result<String, Failure> {
        self.record("apply");
        self.record("effects");
        self.outcome()
    }

    fn refresh(&self, _: &str) {
        self.record("refresh");
    }

    fn fail_message<'a>(
        &'a self,
        _: &'a Value,
        _: &'a Value,
        failure: Failure,
    ) -> BoxFuture<'a, Result<String, Failure>> {
        assert_eq!(failure.kind, Kind::Fails);
        // The Python's stand-in names the error's type.
        self.record("fail_message:ValueError");
        Box::pin(async { Ok("failed".to_owned()) })
    }

    fn consume(&self, _: &Value) -> Result<(), Failure> {
        self.record("consume");
        Ok(())
    }

    fn wake_delivery(&self) {
        self.record("wake");
    }

    fn pending_over(&self, _: &str) -> bool {
        self.case["pending_over"].as_bool().unwrap()
    }

    fn mark_unacked(&self, _: &str, _: &str) {
        self.record("mark_unacked");
    }

    fn ack<'a>(&'a self, _: &'a str) -> BoxFuture<'a, ()> {
        self.record("ack");
        Box::pin(async {})
    }

    fn pulse(&self) {
        self.record("pulse");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn finishing_a_message_makes_the_pythons_calls() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-receive.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["finish"].as_array().unwrap();
    assert!(cases.len() > 100);
    let env = serde_json::json!({"group_id": "Zw", "sender": "s", "msg_id": "m"});
    for case in cases {
        let f = Finisher {
            case,
            calls: std::sync::Mutex::new(Vec::new()),
        };
        let from_relay = case["from_relay"].as_bool().unwrap();
        if finish(&f, &env, &Value::Null, from_relay, "receive")
            .await
            .is_err()
        {
            f.record("raised");
        }
        let want: Vec<String> = case["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(*f.calls.lock().unwrap(), want, "{case}");
    }
}

fn receive_vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-receive.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A runtime answering `_dispatch_frame`'s and `_malformed`'s questions
/// from a case and recording what it was asked to do, as the Python's
/// stand-in did.
struct Frames<'a> {
    case: &'a Value,
    calls: std::sync::Mutex<Vec<String>>,
    caught_up: std::sync::Mutex<u64>,
}

impl<'a> Frames<'a> {
    fn new(case: &'a Value) -> Self {
        Self {
            case,
            calls: std::sync::Mutex::default(),
            caught_up: std::sync::Mutex::new(0),
        }
    }

    fn push(&self, call: String) {
        self.calls.lock().unwrap().push(call);
    }

    fn done<'b>(&'b self, call: String) -> BoxFuture<'b, Result<(), Failure>> {
        self.push(call);
        Box::pin(async { Ok(()) })
    }

    fn held(&self) -> Option<u64> {
        self.case["group"]["epoch"].as_u64()
    }
}

impl Dispatching for Frames<'_> {
    fn replay_journal(&self) -> BoxFuture<'_, Result<(), Failure>> {
        self.done("replay_journal".into())
    }

    fn renotify(&self) -> BoxFuture<'_, Result<(), Failure>> {
        self.done("renotify".into())
    }

    fn handle_env<'b>(&'b self, _: &'b Value) -> BoxFuture<'b, Result<(), Failure>> {
        self.done("handle_env".into())
    }

    fn note_online(&self) {
        self.push("note_online:True".into());
    }

    fn gave_up(&self) -> u64 {
        self.case["gave_up"].as_u64().unwrap()
    }

    fn caught_up(&self, connection: u64) {
        *self.caught_up.lock().unwrap() = connection;
        self.push("outbox_wake".into());
    }

    fn wake_groups(&self) {
        self.push("groups_wake".into());
    }

    fn wake_mismatch_leaves(&self) {
        self.push("mismatch_leaves_wake".into());
    }

    fn group_epoch(&self, _: &str) -> Option<u64> {
        self.held()
    }

    /// The group was never rejoined.
    fn marker_from_before(&self, _: &str, _: &Value) -> Result<bool, Failure> {
        Ok(false)
    }

    /// No join is pending.
    fn holds_marker(&self, _: &str, _: &Value) -> Result<bool, Failure> {
        Ok(false)
    }

    fn emit<'b>(
        &'b self,
        _: &'b str,
        kind: &'b str,
        cause: &'b str,
        data: Json,
    ) -> BoxFuture<'b, Result<(), Failure>> {
        self.done(format!("emit:{kind}:{cause}:{}", pyjson::dumps(&data)))
    }

    fn out_of_sync<'b>(
        &'b self,
        _: &'b str,
        reason: &'b str,
        data: Json,
    ) -> BoxFuture<'b, Result<(), Failure>> {
        self.done(format!("out_of_sync:{reason}:{}", pyjson::dumps(&data)))
    }

    fn ack<'b>(&'b self, msg_id: &'b str) -> BoxFuture<'b, ()> {
        self.push(format!("ack:{msg_id}"));
        Box::pin(async {})
    }
}

impl Malforming for Frames<'_> {
    fn group_epoch(&self, _: &str) -> Result<Option<u64>, Failure> {
        Ok(self.held())
    }

    fn emit<'b>(
        &'b self,
        _: &'b str,
        kind: &'b str,
        cause: &'b str,
        data: Json,
    ) -> BoxFuture<'b, Result<(), Failure>> {
        self.done(format!("emit:{kind}:{cause}:{}", pyjson::dumps(&data)))
    }

    fn out_of_sync<'b>(
        &'b self,
        _: &'b str,
        reason: &'b str,
        cause: &'b str,
    ) -> BoxFuture<'b, Result<(), Failure>> {
        self.done(format!("out_of_sync:{reason}:{cause}"))
    }

    fn malformed_join<'b>(
        &'b self,
        _: &'b Value,
        kind: &'b str,
        problem: &'b str,
    ) -> BoxFuture<'b, Result<(), Failure>> {
        self.done(format!("malformed_join:{kind}:{problem}"))
    }

    fn ack<'b>(&'b self, msg_id: &'b str) -> BoxFuture<'b, ()> {
        self.push(format!("ack:{msg_id}"));
        Box::pin(async {})
    }
}

#[test]
fn frames_are_handled_as_the_python_handles_them() {
    let v = receive_vectors();
    let cases = v["dispatch"].as_array().unwrap();
    assert!(cases.len() >= 50);
    for case in cases {
        let frames = Frames::new(case);
        block_on(dispatch_frame(&frames, &case["frame"])).unwrap();
        assert_eq!(
            frames.calls.into_inner().unwrap(),
            strings(&case["calls"]),
            "{case}"
        );
        assert_eq!(
            *frames.caught_up.lock().unwrap(),
            case["caught_up"].as_u64().unwrap(),
            "{case}"
        );
    }
}

#[test]
fn malformed_envelopes_are_dropped_as_the_python_drops_them() {
    let v = receive_vectors();
    let cases = v["malformed"].as_array().unwrap();
    assert!(cases.len() >= 100);
    for case in cases {
        let frames = Frames::new(case);
        block_on(malformed(&frames, &case["env"], "ct")).unwrap();
        assert_eq!(
            frames.calls.into_inner().unwrap(),
            strings(&case["calls"]),
            "{case}"
        );
    }
}

#[test]
fn frames_are_keyed_as_the_python_keys_them() {
    let v = receive_vectors();
    let cases = v["frame_key"].as_array().unwrap();
    assert!(cases.len() >= 40);
    for case in cases {
        let recorded = case["recorded"].as_str().unwrap();
        let key = frame_key(&case["frame"], |_, _| match recorded {
            "raises" => Err(Failure {
                kind: Kind::Transient,
                group_id: None,
                reason: "store".into(),
            }),
            "recorded" => Ok(Some("done".into())),
            _ => Ok(None),
        });
        assert_eq!(key.as_deref(), case["key"].as_str(), "{case}");
    }
}
