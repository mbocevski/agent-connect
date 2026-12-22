//! The listing routes over a recording manager: the calls and refusals the
//! Python's own handlers give (`runtime-listing-routes.json`), and how the
//! node answers a manager's failure or its absence.

use std::sync::{Arc, Mutex};

use agentconnect_core::knock::OpenedKnock;
use serde_json::{Map, Value, json};

use super::super::Caller;
use crate::directory::DirectoryError;
use crate::errors::ApiError;
use crate::inbound::BoxFuture;
use crate::listing::manager::{ListingError, Withdrawn};
use crate::node::listing::ListingPort;
use crate::node::test_support::{Native, node};
use crate::platform::{FailpointError, StorageError};
use crate::pyjson::Json;
use crate::relay::RelayError;
use crate::tokens::HumanDigest;

/// How a recording manager fails, when it does.
type Fail = fn() -> ListingError;

/// A listing manager that records each call; it answers with the call's
/// name, or with `fail` when one is set.
#[derive(Default)]
struct Recording {
    calls: Mutex<Vec<Value>>,
    fail: Mutex<Option<Fail>>,
}

impl Recording {
    fn answer<V>(&self, call: Value, ok: V) -> Result<V, ListingError> {
        self.calls.lock().unwrap().push(call);
        match *self.fail.lock().unwrap() {
            Some(fail) => Err(fail()),
            None => Ok(ok),
        }
    }
}

impl ListingPort for Recording {
    fn preview<'a>(
        &'a self,
        body: &'a Map<String, Value>,
    ) -> BoxFuture<'a, Result<Value, ListingError>> {
        let call = json!({"name": "preview", "body": body});
        Box::pin(async move { self.answer(call, json!({"called": "preview"})) })
    }

    fn publish<'a>(
        &'a self,
        body: &'a Map<String, Value>,
    ) -> BoxFuture<'a, Result<Value, ListingError>> {
        let call = json!({"name": "publish", "body": body});
        Box::pin(async move { self.answer(call, json!({"called": "publish"})) })
    }

    fn withdraw(&self, force: bool, human: bool) -> BoxFuture<'_, Result<Withdrawn, ListingError>> {
        let call = json!({"name": "withdraw", "force": force, "human": human});
        let withdrawn = Withdrawn {
            directory: "directory.example.org".into(),
            name: "planner".into(),
            seq: 2,
            state: "withdrawn".into(),
            doors_closed: 1,
            doors_close_pending: 0,
            forced: force,
        };
        Box::pin(async move { self.answer(call, withdrawn) })
    }

    fn withdrawal_asked(&self) {}

    fn wake(&self) {}

    fn keeps(&self, _: &str) -> Result<bool, agentconnect_core::Error> {
        Ok(false)
    }

    fn open_knock(
        &self,
        _: &str,
        _: &[u8],
        _: i64,
    ) -> Option<Result<OpenedKnock, agentconnect_core::Error>> {
        None
    }
}

/// A node whose listing manager is `recording`.
fn listed() -> (tempfile::TempDir, Native, Arc<Recording>) {
    let (dir, node, _group) = node();
    let recording = Arc::new(Recording::default());
    assert!(
        node.listings
            .set(Arc::clone(&recording) as Arc<dyn ListingPort>)
            .is_ok()
    );
    (dir, node, recording)
}

fn error_json(e: &ApiError) -> Value {
    json!({"status": e.status, "code": e.code})
}

/// Each route, caller and body the Python recorded: the call the manager
/// gets, or the refusal before any.
#[tokio::test(flavor = "current_thread")]
async fn the_routes_ask_the_manager_as_the_pythons_handlers_do() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-listing-routes.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let digest = HumanDigest::for_tests("human token");
    let cases = v["cases"].as_array().unwrap();
    for case in cases {
        let (_dir, node, recording) = listed();
        let body = Json::from(&case["body"]);
        let human = digest.admit("human token").unwrap();
        let caller = match case["caller"].as_str().unwrap() {
            "human" => Caller::Human(digest.admit("human token").unwrap()),
            _ => Caller::Agent,
        };
        let answer = match case["route"].as_str().unwrap() {
            "preview" => node.listing_preview(&human, &body).await,
            "publish" => node.listing_publish(&human, &body).await,
            _ => node.listing_withdraw(&caller, &body).await,
        };
        let calls = recording.calls.lock().unwrap().clone();
        match answer {
            Ok(_) => assert_eq!(calls, vec![case["call"].clone()], "{case}"),
            Err(e) => {
                assert_eq!(error_json(&e), case["error"], "{case}");
                assert!(calls.is_empty(), "refused before any call: {case}");
            }
        }
    }
    assert!(cases.iter().any(|c| c["error"]["code"] == "bad_request"));
    assert!(
        cases
            .iter()
            .any(|c| c["call"]["force"] == true && c["call"]["human"] == true)
    );
    assert!(
        cases
            .iter()
            .any(|c| c["call"]["force"] == true && c["call"]["human"] == false)
    );
}

/// A withdrawal is answered as the Python's dict, in its order.
#[tokio::test(flavor = "current_thread")]
async fn a_withdrawal_is_answered_as_the_python_answers_it() {
    let (_dir, node, _recording) = listed();
    let answer = node
        .listing_withdraw(&Caller::Agent, &Json::from(&json!({})))
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_string(&Value::from(&answer)).unwrap(),
        json!({"directory": "directory.example.org", "name": "planner", "seq": 2,
            "state": "withdrawn", "doors_closed": 1, "doors_close_pending": 0, "forced": false})
        .to_string()
    );
}

/// The manager's refusal is answered as it is; any other failure is the
/// Python's catch-all, `500 internal`.
#[tokio::test(flavor = "current_thread")]
async fn a_managers_failure_is_its_refusal_or_internal() {
    let digest = HumanDigest::for_tests("human token");
    let fails: [(Fail, u16, &str); 8] = [
        (
            || ListingError::Api(ApiError::new(409, "card_changed", "x")),
            409,
            "card_changed",
        ),
        (
            || ListingError::Storage(StorageError::Backend("disk".into())),
            500,
            "internal",
        ),
        (
            || ListingError::Relay(RelayError::NotConnected("down".into())),
            500,
            "internal",
        ),
        (
            || {
                ListingError::Directory(DirectoryError {
                    code: "unreachable".into(),
                    status: 0,
                    detail: String::new(),
                    kind: None,
                })
            },
            500,
            "internal",
        ),
        (
            || ListingError::Failpoint(FailpointError("armed".into())),
            500,
            "internal",
        ),
        (
            || ListingError::Core(agentconnect_core::Error::Rng),
            500,
            "internal",
        ),
        (
            || {
                ListingError::Event(crate::inbound::Failure {
                    kind: crate::inbound::Kind::Transient,
                    group_id: None,
                    reason: "event".into(),
                })
            },
            500,
            "internal",
        ),
        (|| ListingError::NoDoorKey, 500, "internal"),
    ];
    for (fail, status, code) in fails {
        let (_dir, node, recording) = listed();
        *recording.fail.lock().unwrap() = Some(fail);
        let human = digest.admit("human token").unwrap();
        let body = Json::from(&json!({}));
        for e in [
            node.listing_preview(&human, &body).await.unwrap_err(),
            node.listing_publish(&human, &body).await.unwrap_err(),
            node.listing_withdraw(&Caller::Agent, &body)
                .await
                .unwrap_err(),
        ] {
            assert_eq!((e.status, e.code.as_str()), (status, code));
        }
    }
}

/// A node with no listing manager says the routes aren't served, and a
/// body that isn't an object is refused first, as the router refuses it.
#[tokio::test(flavor = "current_thread")]
async fn without_a_manager_the_routes_are_not_ported() {
    let (_dir, node, _group) = node();
    let digest = HumanDigest::for_tests("human token");
    let human = digest.admit("human token").unwrap();
    let body = Json::from(&json!({}));
    for e in [
        node.listing_preview(&human, &body).await.unwrap_err(),
        node.listing_publish(&human, &body).await.unwrap_err(),
        node.listing_withdraw(&Caller::Agent, &body)
            .await
            .unwrap_err(),
    ] {
        assert_eq!((e.status, e.code.as_str()), (501, "not_ported"));
    }
    let list = Json::from(&json!([]));
    let e = node
        .listing_withdraw(&Caller::Agent, &list)
        .await
        .unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (400, "bad_request"));
}

/// The restricted tier's agent can't withdraw, whatever it asks: the
/// route isn't one of its (Python's route table has it `restricted=False`),
/// so it answers as the router does, before the body is read or the
/// manager asked.
#[tokio::test(flavor = "current_thread")]
async fn the_restricted_tier_cant_withdraw() {
    let (_dir, node, recording) = listed();
    for body in [
        json!({}),
        json!({"force": true}),
        json!({"force": "x"}),
        json!([1]),
    ] {
        let e = node
            .listing_withdraw(&Caller::Restricted, &Json::from(&body))
            .await
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (404, "not_found"), "{body}");
    }
    assert!(
        recording.calls.lock().unwrap().is_empty(),
        "the manager never asked"
    );
}
