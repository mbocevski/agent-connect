//! Contract vector `testdata/runtime-receive.json`: the Rust runtime routes
//! a delivered envelope where the Python runtime does
//! (`Engine._handle_env_inner`), and the engine calls that route makes, in
//! order, are the ones the Python made. The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::fmt::Write as _;

use agentconnect_core::group::{MessageHeader, MessageKind};
use agentconnect_runtime::inbound::{BoxFuture, Failure, Kind};
use agentconnect_runtime::receive::{
    BeforeCore, Finishing, Lookups, Refused, Route, before_core, epoch_ahead_cause, finish,
    header_cause, kind_mismatch_cause, proposal_cause, refused, route,
};
use serde_json::Value;

struct Answers<'a>(&'a Value, std::cell::RefCell<Vec<String>>);

impl Lookups for Answers<'_> {
    fn inbox_state(&self, sender: &str, _: &str) -> Option<String> {
        self.1.borrow_mut().push(format!("inbox_state:{sender}"));
        self.0["inbox_state"].as_str().map(str::to_owned)
    }

    fn group_status(&self, _: &str) -> Option<String> {
        self.0["group_status"].as_str().map(str::to_owned)
    }

    fn may_join(&self) -> bool {
        self.0["may_join"].as_bool().unwrap()
    }
}

/// The engine calls a route makes, as the Python's stand-in recorded them.
fn calls(route: Route) -> Vec<String> {
    match route {
        Route::Malformed(problem) => vec![format!("malformed:{problem}")],
        Route::Recorded(state) => vec!["settle".into(), format!("ack_recorded:{state}")],
        Route::Knock => vec!["knock".into()],
        Route::JoinRequest => vec!["join_request".into(), "ack".into()],
        Route::Welcome => vec!["welcome".into()],
        Route::Park(group) => vec![format!("park:{group}")],
        Route::Group(group) => vec![format!("group:{group}")],
        // No inbox row: nothing checked its sender.
        Route::Dropped => vec!["ack".into()],
    }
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
        let want: Vec<String> = case["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .collect();
        let answers = Answers(case, std::cell::RefCell::default());
        let routed = calls(route(&case["env"], &answers));
        let made = [answers.1.into_inner(), routed].concat();
        assert_eq!(made, want, "{case}");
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
fn before_calls(
    before: BeforeCore,
    group: &str,
    epoch: u64,
    core_error: Option<&str>,
) -> Vec<String> {
    let flag = |flagged: bool| {
        if flagged {
            let cause = header_cause(group, "group_mismatch", epoch);
            vec![format!("emit:relay_misbehaviour:group_mismatch:{cause}")]
        } else {
            vec![]
        }
    };
    // Acked with no inbox row: nothing checked its sender.
    let dropped = |reason: &str, cause: String| {
        vec![
            "ack".to_owned(),
            format!("emit:relay_misbehaviour:{reason}:{cause}"),
        ]
    };
    match before {
        BeforeCore::Malformed => vec!["malformed:ct".into()],
        BeforeCore::Rejected => vec!["rejected".into()],
        BeforeCore::Dropped {
            reason,
            out_of_sync,
        } => {
            let mut calls = dropped(reason, header_cause(group, reason, epoch));
            if out_of_sync {
                // The envelope's epoch, which is the core's here.
                let cause = kind_mismatch_cause(group, epoch);
                calls.push(format!("out_of_sync:kind_mismatch:{cause}"));
            }
            calls
        }
        BeforeCore::EpochAhead => vec![
            "ack".to_owned(),
            format!(
                "out_of_sync:epoch_ahead:{}",
                epoch_ahead_cause(group, epoch)
            ),
        ],
        BeforeCore::OutOfEpoch { flagged } => [
            flag(flagged),
            dropped("epoch_mismatch", proposal_cause(group, epoch)),
        ]
        .concat(),
        BeforeCore::Process {
            ct,
            flagged,
            sender,
        } => {
            let processed = format!("process:{}:{sender}", hex(&ct));
            let after = match core_error {
                None => vec!["finish".to_owned()],
                Some(kind) => match refused(Some(kind), group, epoch) {
                    Refused::SenderMismatch { cause } => vec![
                        "ack".to_owned(),
                        format!("emit:relay_misbehaviour:sender_mismatch:{cause}"),
                    ],
                    Refused::Rejected => vec!["rejected".to_owned()],
                },
            };
            [flag(flagged), vec![processed], after].concat()
        }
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
        let group_id =
            agentconnect_core::encoding::b64_decode(env["group_id"].as_str().unwrap(), "gid")
                .unwrap();
        let head = &case["head"];
        let peek = |_: &[u8]| -> Result<MessageHeader, ()> {
            if head.is_null() {
                return Err(());
            }
            Ok(MessageHeader {
                group_id: unhex(head["group_id"].as_str().unwrap()),
                epoch: head["epoch"].as_u64().unwrap(),
                content_type: match head["content_type"].as_str().unwrap() {
                    "application" => MessageKind::Application,
                    "proposal" => MessageKind::Proposal,
                    _ => MessageKind::Commit,
                },
            })
        };
        let core_epoch = case["core_epoch"].as_u64().unwrap();
        let want: Vec<String> = case["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .collect();
        let group = env["group_id"].as_str().unwrap();
        assert_eq!(
            before_calls(
                before_core(env, &group_id, core_epoch, peek, || core_epoch),
                group,
                core_epoch,
                case["core_error"].as_str(),
            ),
            want,
            "{case}"
        );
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
    fn inbox_state(&self, _: &str, _: &str) -> Option<String> {
        self.case["recorded"].as_str().map(str::to_owned)
    }

    fn settle_recorded<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, ()> {
        self.record("settle");
        Box::pin(async {})
    }

    fn group_active(&self, _: &str) -> bool {
        self.case["group_status"].as_str() == Some("active")
    }

    fn apply_dropped(&self, _: &str, _: &Value) -> Result<String, Failure> {
        self.record("apply");
        self.record("record_inbox:dropped");
        Ok("dropped".into())
    }

    fn apply_effects(&self, _: &str, _: &Value, _: bool) -> Result<String, Failure> {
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
        if finish(&f, &env, from_relay, "receive").await.is_err() {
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
