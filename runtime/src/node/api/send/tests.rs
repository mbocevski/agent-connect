//! The send route: the requests the Python's own handlers read
//! (`runtime-send-route.json`), and the route on a node: who may send to
//! which group, the answer, and a step whose port hasn't landed.

use serde_json::{Value, json};

use super::request;
use crate::errors::ApiError;
use crate::node::api::Caller;
use crate::node::test_support::{Native, node};
use crate::platform::{SqlValue, Storage as _};
use crate::pyjson::Json;
use crate::tokens::HumanDigest;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-send-route.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn error_json(e: &ApiError) -> Value {
    json!({"status": e.status, "code": e.code})
}

/// Every request the Python read: the message it queued, field by field,
/// or the refusal before any. A group the caller doesn't see is the
/// route's to refuse, after the request is read; those cases are the
/// node's test below.
#[test]
fn a_request_is_read_as_the_pythons_handlers_read_it() {
    let v = vectors();
    let group = v["group_id"].as_str().unwrap();
    let cases = v["cases"].as_array().unwrap();
    let mut replayed = 0;
    for case in cases {
        if case["error"]["code"] == "not_found" {
            continue;
        }
        let human = case["caller"] == "human";
        let b = case["body"].as_object().unwrap();
        let asked = std::cell::Cell::new(false);
        let id = || {
            asked.set(true);
            Ok(v["msg_id"].as_str().unwrap().to_owned())
        };
        match request(human, group, b, id) {
            Ok(m) => {
                let got = json!({
                    "group_id": m.group_id,
                    "body": Value::from(&m.body),
                    "to": m.to,
                    "kind": m.kind,
                    "origin": m.origin,
                    "reply_to": m.reply_to,
                    "addressee": m.addressee,
                    "instance": m.instance,
                });
                assert_eq!(got, case["call"], "{case}");
                // The body keeps its keys in the order they came.
                assert_eq!(
                    serde_json::to_string(&got["body"]).unwrap(),
                    serde_json::to_string(&case["call"]["body"]).unwrap(),
                    "{case}"
                );
                assert!(!m.internal && !m.daemon_control && !m.floor_grant);
            }
            Err(e) => assert_eq!(error_json(&e), case["error"], "{case}"),
        }
        let shorthand = matches!(b.get("body"), None | Some(Value::Null))
            && b.get("text").is_some_and(Value::is_string);
        assert_eq!(
            asked.get(),
            shorthand,
            "an id is drawn for the shorthand only: {case}"
        );
        replayed += 1;
    }
    assert!(replayed > 250, "{replayed}");
    for code in ["bad_request", "human_only", "not_found"] {
        assert!(cases.iter().any(|c| c["error"]["code"] == code), "{code}");
    }
}

fn flag(node: &Native, group: &str, sql: &str) {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.execute(sql, &[SqlValue::Text(group.into())]).map(drop))
        .unwrap();
}

fn queued(node: &Native) -> usize {
    node.tx(|tx| tx.query("SELECT 1 FROM outbox WHERE group_id IS NOT NULL", &[]))
        .unwrap()
        .len()
}

/// Who may send to a group with each flag, as the Python's cases say: the
/// human to any; the agent to one it sees; the tier's agent to its tier's
/// only. Each refused send queues nothing.
#[tokio::test(flavor = "current_thread")]
async fn only_a_group_the_caller_sees_takes_its_message() {
    let v = vectors();
    let digest = HumanDigest::for_tests("human token");
    let cases: Vec<&Value> = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["body"] == json!({"text": "hello"}))
        .collect();
    let pairs: std::collections::BTreeSet<(String, String)> = cases
        .iter()
        .map(|c| (c["caller"].to_string(), c["flags"].to_string()))
        .collect();
    assert_eq!(pairs.len(), 9, "each caller on each flag");
    for case in cases {
        let (_dir, node, group) = node();
        match case["flags"].as_str().unwrap() {
            "hidden" => flag(
                &node,
                &group,
                "UPDATE groups SET hidden = 1 WHERE group_id = ?",
            ),
            "tier" => flag(
                &node,
                &group,
                "UPDATE groups SET tier = 1 WHERE group_id = ?",
            ),
            _ => {}
        }
        let caller = match case["caller"].as_str().unwrap() {
            "human" => Caller::Human(digest.admit("human token").unwrap()),
            "agent" => Caller::Agent,
            _ => Caller::Restricted,
        };
        let before = queued(&node);
        let sent = node.send_message(&caller, &group, &Json::from(&json!({"text": "hello"})));
        match &case["error"] {
            Value::Null => {
                let answer = Value::from(&sent.unwrap());
                assert_eq!(answer["status"], "queued", "{case}");
                assert_eq!(queued(&node), before + 1, "{case}");
            }
            error => {
                assert_eq!(&error_json(&sent.unwrap_err()), error, "{case}");
                assert_eq!(queued(&node), before, "nothing queued: {case}");
            }
        }
    }
}

/// The answer is the queued message's: its id, `queued`, and `stale`
/// only for a group whose freshness holds it.
#[tokio::test(flavor = "current_thread")]
async fn the_answer_is_the_queued_messages() {
    let (_dir, node, group) = node();
    let answer = Value::from(
        &node
            .send_message(
                &Caller::Agent,
                &group,
                &Json::from(&json!({"text": "hello"})),
            )
            .unwrap(),
    );
    let id = answer["msg_id"].as_str().unwrap();
    assert_eq!(answer, json!({"msg_id": id, "status": "queued"}));
    let rows = node
        .tx(|tx| {
            tx.query(
                "SELECT payload FROM outbox WHERE group_id IS NOT NULL ORDER BY seq DESC LIMIT 1",
                &[],
            )
        })
        .unwrap();
    let SqlValue::Text(payload) = &rows[0][0] else {
        panic!("{rows:?}")
    };
    let payload: Value = serde_json::from_str(payload).unwrap();
    assert_eq!(payload["msg_id"], id);
    assert_eq!(payload["inner"]["body"]["role"], "ROLE_AGENT");
    assert_eq!(payload["inner"]["body"]["contextId"], json!(group));
}

/// A message in a `moderated` group goes: whom it asks is the floor
/// register's, read on the route's transaction, and one row is queued. A
/// body that isn't an object is refused before anything.
#[tokio::test(flavor = "current_thread")]
async fn a_moderated_groups_message_is_queued_and_a_bad_body_refused() {
    let (_dir, node, group) = node();
    flag(
        &node,
        &group,
        "UPDATE groups SET policy = json_set(policy, '$.floor', 'moderated') WHERE group_id = ?",
    );
    let before = queued(&node);
    let sent = Value::from(
        &node
            .send_message(
                &Caller::Agent,
                &group,
                &Json::from(&json!({"text": "hello"})),
            )
            .unwrap(),
    );
    assert_eq!(sent["status"], "queued");
    assert_eq!(queued(&node), before + 1);
    let e = node
        .send_message(&Caller::Agent, &group, &Json::from(&json!([1])))
        .unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (400, "bad_request"));
    assert_eq!(queued(&node), before + 1, "refused before anything");
}

/// An introduction is signed by the node for `POST .../introductions`, never
/// sent raw: a `control.introduction` the agent or the human asks to send
/// is an unknown kind, and nothing is queued.
#[tokio::test(flavor = "current_thread")]
async fn nobody_sends_a_raw_introduction() {
    let (_dir, node, group) = node();
    let before = queued(&node);
    let digest = HumanDigest::for_tests("human token");
    let human = Caller::Human(digest.admit("human token").unwrap());
    let raw = json!({"body": {"introduction": {}}, "kind": "control.introduction"});
    for caller in [Caller::Agent, human] {
        let e = node
            .send_message(&caller, &group, &Json::from(&raw))
            .unwrap_err();
        assert_eq!(
            (e.status, e.code.as_str(), e.message.as_str()),
            (400, "bad_request", "unknown message kind")
        );
    }
    assert_eq!(queued(&node), before);
}

/// A send whose queueing the store fails answers `500 internal`, and
/// nothing of it is kept.
#[tokio::test(flavor = "current_thread")]
async fn a_send_the_store_fails_answers_internal() {
    let (_dir, node, group) = node();
    let before = queued(&node);
    node.tx(|tx| {
        tx.execute("ALTER TABLE hops RENAME TO hops_off", &[])
            .map(drop)
    })
    .unwrap();
    let e = node
        .send_message(
            &Caller::Agent,
            &group,
            &Json::from(&json!({"text": "hello"})),
        )
        .unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (500, "internal"));
    node.tx(|tx| {
        tx.execute("ALTER TABLE hops_off RENAME TO hops", &[])
            .map(drop)
    })
    .unwrap();
    assert_eq!(queued(&node), before);
}

/// A stale group (SPEC 9.5: its freshness set, no peer heard): the agent's
/// message waits and the answer says `stale`; a control from the human
/// goes at once, so its answer doesn't.
#[tokio::test(flavor = "current_thread")]
async fn a_stale_groups_answer_says_so_unless_the_message_goes_at_once() {
    let (_dir, node, group) = node();
    flag(
        &node,
        &group,
        "UPDATE groups SET policy = json_set(policy, '$.freshness', \
         json('{\"interval\": 60, \"identities\": 1}')) WHERE group_id = ?",
    );
    let agents = Value::from(
        &node
            .send_message(
                &Caller::Agent,
                &group,
                &Json::from(&json!({"text": "hello"})),
            )
            .unwrap(),
    );
    assert_eq!(
        (&agents["status"], &agents["stale"]),
        (&json!("queued"), &json!(true))
    );
    let digest = HumanDigest::for_tests("human token");
    let human = Caller::Human(digest.admit("human token").unwrap());
    let resume = json!({"body": {}, "kind": "control.resume"});
    let humans = Value::from(
        &node
            .send_message(&human, &group, &Json::from(&resume))
            .unwrap(),
    );
    assert_eq!(humans["status"], "queued");
    assert!(humans.get("stale").is_none(), "{humans}");
}

/// A send the queue refuses answers the refusal, not a queued id: here the
/// tier's budget for the day is used up.
#[tokio::test]
async fn a_send_over_the_days_budget_answers_the_refusal() {
    use crate::budget::DAY_SECS;
    use crate::store::budgets::{self, Item};

    let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
    let limit = crate::tier::restricted_limits(None).unwrap()["endpoint_sends_per_day"];
    let spent = Item {
        key: format!("sends/{group}"),
        amount: limit,
        limit,
    };
    let day = node.now_secs().div_euclid(DAY_SECS);
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.execute("UPDATE groups SET tier = 1", &[])?;
            budgets::take(tx, &[spent], day)
        })
        .unwrap();
    let rows = || {
        node.tx(|tx| tx.query("SELECT 1 FROM outbox", &[]))
            .unwrap()
            .len()
    };
    let before = rows();
    let refused = node
        .send_message(
            &Caller::Restricted,
            &group,
            &Json::from(&json!({"text": "hello"})),
        )
        .unwrap_err();
    assert_eq!(
        (refused.status, refused.code.as_str()),
        (429, "rate_limited")
    );
    assert_eq!(rows(), before, "nothing queued");
}
