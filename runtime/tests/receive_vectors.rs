//! Contract vector `testdata/runtime-receive.json`: the Rust runtime routes
//! a delivered envelope where the Python runtime does
//! (`Engine._handle_env_inner`), and the engine calls that route makes, in
//! order, are the ones the Python made. The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::fmt::Write as _;

use agentconnect_core::group::{MessageHeader, MessageKind};
use agentconnect_runtime::receive::{BeforeCore, Lookups, Route, before_core, route};
use serde_json::Value;

struct Answers<'a>(&'a Value);

impl Lookups for Answers<'_> {
    fn inbox_state(&self, _: &str, _: &str) -> Option<String> {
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
        Route::Dropped => vec!["record_inbox:dropped".into(), "ack".into()],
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
        assert_eq!(calls(route(&case["env"], &Answers(case))), want, "{case}");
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
/// recorded them.
fn before_calls(before: BeforeCore) -> Vec<String> {
    let flag = |flagged: bool| {
        if flagged {
            vec!["emit:relay_misbehaviour:group_mismatch".to_owned()]
        } else {
            vec![]
        }
    };
    let dropped = |reason: &str| {
        vec![
            "record_inbox:dropped".to_owned(),
            "ack".to_owned(),
            format!("emit:relay_misbehaviour:{reason}"),
        ]
    };
    match before {
        BeforeCore::Malformed => vec!["malformed:ct".into()],
        BeforeCore::Rejected => vec!["rejected".into()],
        BeforeCore::Dropped(reason) => dropped(reason),
        BeforeCore::OutOfEpoch { flagged } => [flag(flagged), dropped("epoch_mismatch")].concat(),
        BeforeCore::Process { ct, flagged } => [
            flag(flagged),
            vec![format!("process:{}", hex(&ct)), "finish".into()],
        ]
        .concat(),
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
            agentconnect_runtime::pyb64::unb64(env["group_id"].as_str().unwrap()).unwrap();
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
        assert_eq!(
            before_calls(before_core(env, &group_id, peek, || core_epoch)),
            want,
            "{case}"
        );
    }
}
