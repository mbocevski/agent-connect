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
    let want = json!({"msg_id": id, "status": "queued", "triggers": []});
    assert_eq!(answer, want);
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

/// The members of `group` beside the node's own, as `(identity, name)`.
fn join(node: &Native, group: &str, members: &[(&str, Option<&str>)]) {
    for (identity, name) in members {
        let row = [
            SqlValue::Text(group.into()),
            SqlValue::Text((*identity).into()),
            name.map_or(SqlValue::Null, |n| SqlValue::Text(n.into())),
        ];
        node.tx(|tx| {
            tx.execute(
                "INSERT INTO members (group_id, identity, display_name, role, instances) \
                 VALUES (?, ?, ?, 'member', '[]')",
                &row,
            )
            .map(drop)
        })
        .unwrap();
    }
}

/// An identity of its own for each `n`.
fn identity(n: u8) -> String {
    agentconnect_core::Identity::generate(&agentconnect_core::rng::Rng::for_test(&format!(
        "recipient-{n}"
    )))
    .unwrap()
    .id()
}

fn short(identity: &str) -> String {
    crate::names::identity_short_id(identity).unwrap()
}

fn post(node: &Native, group: &str, body: &Value) -> Result<Value, ApiError> {
    node.send_message(&Caller::Agent, group, &Json::from(body))
        .map(|answer| Value::from(&answer))
}

/// The `to` and the `addressee` of the last message queued.
fn last(node: &Native) -> (Value, Value) {
    let rows = node
        .tx(|tx| tx.query("SELECT payload FROM outbox ORDER BY seq DESC LIMIT 1", &[]))
        .unwrap();
    let SqlValue::Text(payload) = &rows[0][0] else {
        panic!("{rows:?}")
    };
    let payload: Value = serde_json::from_str(payload).unwrap();
    let inner = &payload["inner"];
    (inner["to"].clone(), inner["addressee"].clone())
}

/// Everything a send writes: a refused one leaves none of it changed.
fn written(node: &Native) -> Vec<usize> {
    [
        "outbox",
        "hops",
        "audit",
        "held",
        "asked_requests",
        "tier_budgets",
        "kv",
    ]
    .iter()
    .map(|table| {
        node.tx(|tx| tx.query(&format!("SELECT 1 FROM {table}"), &[]))
            .unwrap()
            .len()
    })
    .collect()
}

/// A member goes by its identity, its short id or its fingerprint, as the
/// lists print them, and what goes out are identities.
#[tokio::test(flavor = "current_thread")]
async fn a_recipient_goes_out_as_its_identity() {
    let (_dir, node, group) = node();
    let (ann, bob) = (identity(1), identity(2));
    join(&node, &group, &[(&ann, Some("Ann")), (&bob, None)]);
    let id = short(&bob);
    let fingerprint = crate::trust::identity_fingerprint(&bob).unwrap();
    for given in [
        bob.clone(),
        id.clone(),
        format!("[{id}]"),
        format!(" {} ", id.replace('-', " ").to_uppercase()),
        id.replace('-', ""),
        fingerprint,
    ] {
        let answer = post(&node, &group, &json!({"text": "hi", "to": [given]})).unwrap();
        assert_eq!(answer["to"], json!([bob]), "{given:?}");
        assert_eq!(last(&node).0, json!([bob]), "{given:?}");
    }
    // Each once, in the order given. `*` goes alone.
    let to = json!([short(&ann), bob, id]);
    post(&node, &group, &json!({"text": "hi", "to": to})).unwrap();
    assert_eq!(last(&node).0, json!([ann, bob]));
    let before = written(&node);
    for to in [json!(["*", bob]), json!([bob, "*"])] {
        let e = post(&node, &group, &json!({"text": "hi", "to": to})).unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (400, "bad_request"));
        assert!(e.message.contains("\"*\" is everyone"), "{}", e.message);
    }
    assert_eq!(written(&node), before);
    // This identity itself: its other devices.
    let answer = post(
        &node,
        &group,
        &json!({"text": "hi", "to": [short(&node.me())]}),
    )
    .unwrap();
    assert_eq!(answer["to"], json!([node.me()]));
    // Everyone, and nobody named.
    for body in [
        json!({"text": "hi"}),
        json!({"text": "hi", "to": []}),
        json!({"text": "hi", "to": ["*"]}),
        json!({"text": "hi", "to": ["*", "*"]}),
    ] {
        let answer = post(&node, &group, &body).unwrap();
        assert!(answer.get("to").is_none(), "{answer}");
        assert_eq!(last(&node).0, json!(["*"]));
    }
}

/// A recipient that is no member's id is refused, as the agent and as the
/// human, with who is there; nothing of the send is kept.
#[tokio::test(flavor = "current_thread")]
async fn who_isnt_a_member_is_refused_and_nothing_is_sent() {
    let (_dir, node, group) = node();
    let (ann, bob, gone) = (identity(1), identity(2), identity(3));
    let id = short(&bob);
    // A name that holds the id of somebody else.
    let forged = format!("Bob [{id}]");
    join(&node, &group, &[(&ann, Some(&forged)), (&bob, Some("Bob"))]);
    let digest = HumanDigest::for_tests("human token");
    let before = written(&node);
    for given in [
        "Bob".to_owned(),
        forged.clone(),
        format!("\"Bob\" [{id}] (verified)"),
        id[..18].to_owned(),
        format!("{}0", id.replace('-', "")),
        gone.clone(),
        short(&gone),
        bob["ac:v0:".len()..].to_owned(),
        String::new(),
        "all".to_owned(),
        "**".to_owned(),
    ] {
        for caller in [
            Caller::Agent,
            Caller::Human(digest.admit("human token").unwrap()),
        ] {
            let body = json!({"text": "hi", "to": [bob, given]});
            let e = node
                .send_message(&caller, &group, &Json::from(&body))
                .unwrap_err();
            assert_eq!(
                (e.status, e.code.as_str()),
                (404, "unknown_recipient"),
                "{given:?}"
            );
            assert!(e.message.starts_with("nothing was sent: "), "{}", e.message);
            assert!(
                e.message
                    .contains(&format!("\"Bob\" [{id}] (not verified)"))
            );
            assert!(!e.message.contains(&node.me()), "{}", e.message);
        }
    }
    assert_eq!(written(&node), before);
}

/// Two members with one short id: the identities tell them apart, and nobody
/// is chosen for the sender.
#[tokio::test(flavor = "current_thread")]
async fn a_short_id_of_two_members_is_refused() {
    use crate::recipients::{Candidate, resolve};

    let (ann, bob) = (identity(1), identity(2));
    let same = |_: &str| Some("cd59 3c15 df4c cccc 0000 0000 0000 0000".to_owned());
    let refs = ["cd59-3c15-df4c-cccc".to_owned()];
    let e = resolve(&refs, &[ann.clone(), bob.clone()], same)
        .unwrap_err()
        .refusal(vec![
            Candidate::new(ann.clone(), Some("Ann".into()), "verified"),
            Candidate::new(bob.clone(), None, "not verified"),
        ]);
    assert_eq!((e.status, e.code.as_str()), (409, "ambiguous_recipient"));
    assert!(e.message.contains(&ann) && e.message.contains(&bob));
    // The identity still goes.
    let by_identity = [bob.clone()];
    assert_eq!(
        resolve(&by_identity, &[ann, bob.clone()], same).unwrap(),
        [bob]
    );
}

/// An answer to somebody who left still goes: the group sees it, and the
/// answer says who wasn't there. A short id in `addressee` is its member.
#[tokio::test(flavor = "current_thread")]
async fn an_addressee_that_left_is_named_and_not_refused() {
    let (_dir, node, group) = node();
    let (bob, gone) = (identity(2), identity(3));
    join(&node, &group, &[(&bob, None)]);
    let body = json!({"text": "hi", "to": ["*"], "addressee": [short(&bob), gone]});
    let answer = post(&node, &group, &body).unwrap();
    assert_eq!(answer["not_members"], json!([gone]));
    assert_eq!(last(&node), (json!(["*"]), json!([bob, gone])));
    let body = json!({"text": "hi", "addressee": [bob]});
    let answer = post(&node, &group, &body).unwrap();
    assert!(answer.get("not_members").is_none(), "{answer}");
}

/// What the queue refuses for the group comes first, and a `to` past the
/// bound of SPEC 7.2 is no list of strangers.
#[tokio::test(flavor = "current_thread")]
async fn a_refusal_of_the_group_comes_before_that_of_a_recipient() {
    let (_dir, node, group) = node();
    let body = json!({"text": "hi", "to": ["Bob"]});
    let many = json!({"text": "hi", "to": vec!["Bob"; 51]});
    let e = post(&node, &group, &many).unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (400, "bad_request"));
    let e = post(&node, &group, &body).unwrap_err();
    assert!(e.message.contains("no other member"), "{}", e.message);
    // Only another device of this identity is there: it can be chosen.
    let two = "UPDATE members SET instances = json_array(json_object(), json_object())";
    node.tx(|tx| tx.execute(two, &[]).map(drop)).unwrap();
    let e = post(&node, &group, &body).unwrap_err();
    let own = format!("[{}]", short(&node.me()));
    assert!(
        e.message.contains(&own) && e.message.ends_with("(you)"),
        "{}",
        e.message
    );
    flag(
        &node,
        &group,
        "UPDATE groups SET status = 'left' WHERE group_id = ?",
    );
    let e = post(&node, &group, &body).unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (404, "not_found"));
}

/// The recipient is settled when the message is held: it goes out once it is
/// approved, also if the member left meanwhile.
#[tokio::test(flavor = "current_thread")]
async fn a_held_message_keeps_the_recipient_it_was_sent_to() {
    let (_dir, node, group) = node();
    let bob = identity(2);
    join(&node, &group, &[(&bob, None)]);
    let hold = json!({"require_approval": "outbound"});
    node.tx(|tx| crate::store::policy::set_safety_overrides(tx, &group, hold.as_object().unwrap()))
        .unwrap();
    let answer = post(&node, &group, &json!({"text": "hi", "to": [short(&bob)]})).unwrap();
    assert_eq!(
        (&answer["status"], &answer["to"]),
        (&json!("held"), &json!([bob]))
    );
    node.tx(|tx| {
        tx.execute(
            "DELETE FROM members WHERE identity = ?",
            &[SqlValue::Text(bob.clone())],
        )
        .map(drop)
    })
    .unwrap();
    let hold = crate::held::hold_id(&group, "out", answer["msg_id"].as_str().unwrap());
    let digest = HumanDigest::for_tests("human token");
    node.approve_message(&digest.admit("human token").unwrap(), &hold)
        .unwrap();
    assert_eq!(last(&node).0, json!([bob]));
}

/// The answer says whose agents a message triggers, which the floor mode
/// decides and not always `to`.
#[tokio::test(flavor = "current_thread")]
async fn the_answer_says_whom_it_triggers() {
    let (_dir, node, group) = node();
    let (me, ann, bob) = (node.me(), identity(1), identity(2));
    join(&node, &group, &[(&ann, None), (&bob, None)]);
    let run = |sql: &str, of: &[&str]| {
        let of: Vec<_> = of.iter().map(|v| SqlValue::Text((*v).into())).collect();
        node.tx(|tx| tx.execute(sql, &of).map(drop)).unwrap();
    };
    let (one, two) = ("00000000000000a1", "00000000000000a2");
    let devices = "UPDATE members SET instances = json_array(json_object('instance_id', ?), \
                   json_object('instance_id', ?)) WHERE identity = ?";
    run(devices, &["00000000000000b1", "00000000000000b2", &ann]);
    // An id of Ann's too: it says nothing of whose device it is.
    run(devices, &[one, two, &bob]);
    let floor = |mode: &str| {
        run(
            "UPDATE groups SET policy = json_set(policy, '$.floor', ?)",
            &[mode],
        );
    };
    let digest = HumanDigest::for_tests("human token");
    let said = |human: bool, to: &Value, more: Value| {
        let mut body = json!({"text": "hi", "to": to});
        for (key, value) in more.as_object().unwrap() {
            body[key] = value.clone();
        }
        let caller = if human {
            Caller::Human(digest.admit("human token").unwrap())
        } else {
            Caller::Agent
        };
        let answer = node.send_message(&caller, &group, &Json::from(&body));
        let mut whom: Vec<String> =
            serde_json::from_value(Value::from(&answer.unwrap())["triggers"].clone()).unwrap();
        whom.sort();
        whom
    };
    let sorted = |of: &[&String]| {
        let mut of: Vec<String> = of.iter().map(|i| (*i).clone()).collect();
        of.sort();
        of
    };
    let plain = || json!({});
    floor("free");
    assert_eq!(said(false, &json!([bob]), plain()), sorted(&[&ann, &bob]));
    // Of this identity only this instance is there, which doesn't count.
    assert_eq!(said(false, &json!([me]), plain()), sorted(&[&ann, &bob]));
    let answer = json!({"addressee": [bob]});
    assert_eq!(said(false, &json!(["*"]), answer.clone()), sorted(&[&bob]));
    floor("mention");
    assert_eq!(said(false, &json!([bob]), plain()), sorted(&[&bob]));
    assert_eq!(said(false, &json!(["*"]), answer), sorted(&[&bob]));
    assert_eq!(said(false, &json!(["*"]), plain()), sorted(&[]));
    assert_eq!(said(true, &json!(["*"]), plain()), sorted(&[&ann, &bob]));
    let hint = |id: &str| json!({"instance": id});
    assert_eq!(said(true, &json!(["*"]), hint(two)), sorted(&[&bob]));
    assert_eq!(
        said(true, &json!(["*"]), hint("00000000000000c1")),
        sorted(&[])
    );
    floor("moderated");
    // This identity moderates, as the owner, and holds nothing.
    assert_eq!(said(false, &json!([bob]), plain()), sorted(&[]));
    // Only a message triggers by the floor alone.
    let status = json!({"taskId": "t", "status": {"state": "TASK_STATE_WORKING"}});
    let body = json!({"kind": "a2a.task_status", "body": status, "to": ["*"]});
    let answer = post(&node, &group, &body).unwrap();
    assert!(answer.get("triggers").is_none(), "{answer}");
}
