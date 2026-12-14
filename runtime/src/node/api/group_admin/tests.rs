//! The policy, role and owner routes on a node over the fixture data
//! directory: its one group, whose owner is this instance.

use serde_json::{Value, json};

use super::*;
use crate::node::test_support::{node, query};
use crate::platform::SqlValue;
use crate::tokens::HumanDigest;

const TOKEN: &str = "human token";

fn body(v: &Value) -> Json {
    Json::from(v)
}

fn outbox_commits(node: &crate::node::test_support::Native) -> usize {
    query(node, "SELECT payload FROM outbox WHERE kind = 'commit'").len()
}

fn status(answer: &Json) -> Value {
    Value::from(answer)["status"].clone()
}

/// The human changes a field: the commit is queued in the outbox in the
/// route's transaction and the route says `committing`; asking for what
/// the policy already says is `unchanged`, and queues nothing.
#[tokio::test]
async fn the_humans_change_is_queued_as_a_commit() {
    let (_dir, node, group) = node();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    let before = outbox_commits(&node);
    let answer = node
        .change_policy(&human, &group, &body(&json!({"floor": "moderated"})))
        .unwrap();
    assert_eq!(status(&answer), "committing");
    assert_eq!(Value::from(&answer).get("warning"), None, "no anchor named");
    assert_eq!(outbox_commits(&node), before + 1);
    let payload = query(&node, "SELECT payload FROM outbox WHERE kind = 'commit'");
    let SqlValue::Text(text) = &payload[0][0] else {
        panic!("{payload:?}")
    };
    let payload: Value = serde_json::from_str(text).unwrap();
    assert_eq!(
        payload["intent"],
        json!({"type": "policy", "changes": {"floor": "moderated", "floor_pinned": true}})
    );
    let same = node
        .change_policy(&human, &group, &body(&json!({"require_verified": false})))
        .unwrap();
    assert_eq!(status(&same), "unchanged");
    assert_eq!(outbox_commits(&node), before + 1);
}

/// The human's anchor checks: a group can't anchor its freshness to itself
/// (`bad_request`, nothing queued).
#[tokio::test]
async fn an_anchor_on_the_group_itself_is_refused() {
    let (_dir, node, group) = node();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    let before = outbox_commits(&node);
    let refused = node
        .change_policy(
            &human,
            &group,
            &body(&json!({"freshness": {"anchor": group.clone()}})),
        )
        .unwrap_err();
    assert_eq!(
        (refused.status, refused.code.as_str()),
        (400, "bad_request")
    );
    assert_eq!(outbox_commits(&node), before);
}

/// The agent may only turn `require_verified` on, in a group it sees: on
/// is queued; off, any other field, or a group hidden from it is refused,
/// and nothing is queued.
#[tokio::test]
async fn the_agent_only_turns_require_verified_on_where_it_sees() {
    let (_dir, node, group) = node();
    let before = outbox_commits(&node);
    let on = node
        .change_policy(
            &Caller::Agent,
            &group,
            &body(&json!({"require_verified": true})),
        )
        .unwrap();
    assert_eq!(status(&on), "committing");
    assert_eq!(outbox_commits(&node), before + 1);
    for (b, want) in [
        (json!({"require_verified": false}), (403, "human_only")),
        (json!({"floor": "moderated"}), (403, "human_only")),
        (json!({"require_verified": "yes"}), (400, "bad_request")),
    ] {
        let refused = node
            .change_policy(&Caller::Agent, &group, &body(&b))
            .unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), want, "{b}");
    }
    node.tx(|tx| {
        tx.execute(
            "UPDATE groups SET hidden = 1 WHERE group_id = ?",
            &[SqlValue::Text(group.clone())],
        )
        .map(drop)
    })
    .unwrap();
    for caller in [Caller::Agent, Caller::Restricted] {
        let refused = node
            .change_policy(&caller, &group, &body(&json!({"require_verified": true})))
            .unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (404, "not_found"));
    }
    assert_eq!(outbox_commits(&node), before + 1);
}

/// A group that isn't there is the group service's `not_found`, for the
/// human as for the agent.
#[tokio::test]
async fn a_group_that_isnt_there_is_not_found() {
    let (_dir, node, _group) = node();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    let refused = node
        .change_policy(
            &human,
            "AAAAAAAAAAAAAAAAAAAAAA",
            &body(&json!({"floor": "moderated"})),
        )
        .unwrap_err();
    assert_eq!(refused.code, "not_found");
}

/// The human's role and owner changes: a member that isn't one is
/// `not_found`; the owner's own role changes only by handing ownership
/// over (`bad_request`); a request whose body isn't right is refused before
/// anything is read.
#[tokio::test]
async fn roles_and_the_owner_are_checked_against_the_members() {
    let (_dir, node, group) = node();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    let me = node.me();
    let code = |r: Result<Json, ApiError>| {
        let e = r.unwrap_err();
        (e.status, e.code)
    };
    assert_eq!(
        code(node.set_role(
            &human,
            &group,
            "ac:v0:nobody",
            &body(&json!({"role": "admin"}))
        )),
        (404, "not_found".into())
    );
    assert_eq!(
        code(node.set_role(&human, &group, &me, &body(&json!({"role": "member"})))),
        (400, "bad_request".into())
    );
    assert_eq!(
        code(node.set_role(&human, &group, &me, &body(&json!({"role": 3})))),
        (400, "bad_request".into())
    );
    assert_eq!(
        code(node.transfer_ownership(&human, &group, &body(&json!({"identity": "ac:v0:nobody"})))),
        (404, "not_found".into())
    );
    assert_eq!(
        code(node.transfer_ownership(&human, &group, &body(&json!({"keep_admin": "no"})))),
        (400, "bad_request".into())
    );
    assert_eq!(outbox_commits(&node), 0);
}

/// The human's change of an anchored freshness that can't hold the group
/// here answers freshness's warning beside its status: this instance isn't
/// in the anchor group.
#[tokio::test]
async fn an_anchor_that_cant_hold_the_group_is_warned_about() {
    let (_dir, node, group) = node();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    let fields = json!({"freshness": {"anchor": "AAAAAAAAAAAAAAAAAAAAAA", "identities": 2}});
    let answer = node.change_policy(&human, &group, &body(&fields));
    let answer = Value::from(&answer.unwrap());
    assert_eq!(
        answer["warning"],
        "this instance isn't in the anchor group: the group is stale here"
    );
    assert_eq!(answer["status"], "committing");
}

/// The human removes another member: the removal's commit is queued and
/// the route says `removing`. A member that isn't there, this identity as a
/// whole, or this instance among some instances is refused, and nothing is
/// queued.
#[tokio::test]
async fn a_member_is_removed_by_a_queued_commit() {
    let (_dir, node, group) = node();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    let peer = "ac:v0:peer";
    node.tx(|tx| {
        tx.execute(
            "INSERT INTO members (group_id, identity, instances) VALUES (?, ?, ?)",
            &[
                SqlValue::Text(group.clone()),
                SqlValue::Text(peer.into()),
                SqlValue::Text(r#"[{"instance_id": "0101010101010101"}]"#.into()),
            ],
        )
        .map(drop)
    })
    .unwrap();
    let me = node.me();
    let mine = node.instance.cert().instance_id_hex();
    let code = |r: Result<Json, ApiError>| {
        let e = r.unwrap_err();
        (e.status, e.code, e.message)
    };
    assert_eq!(
        code(node.remove_member(&human, &group, "ac:v0:nobody", &body(&json!({})))).2,
        "no such other member"
    );
    assert_eq!(
        code(node.remove_member(&human, &group, &me, &body(&json!({})))).2,
        "no such other member"
    );
    assert_eq!(
        code(node.remove_member(&human, &group, &me, &body(&json!({"instances": [mine]})))).0,
        400
    );
    assert_eq!(
        code(node.remove_member(&human, &group, peer, &body(&json!({"instances": "x"})))).0,
        400
    );
    assert_eq!(outbox_commits(&node), 0);
    let answer = node
        .remove_member(&human, &group, peer, &body(&json!({})))
        .unwrap();
    assert_eq!(status(&answer), "removing");
    let answer = node
        .remove_member(
            &human,
            &group,
            peer,
            &body(&json!({"instances": ["0101010101010101"]})),
        )
        .unwrap();
    assert_eq!(status(&answer), "removing");
    let payloads: Vec<Value> = query(
        &node,
        "SELECT payload FROM outbox WHERE kind = 'commit' ORDER BY seq",
    )
    .iter()
    .map(|r| match &r[0] {
        SqlValue::Text(t) => serde_json::from_str::<Value>(t).unwrap()["intent"].clone(),
        other => panic!("{other:?}"),
    })
    .collect();
    assert_eq!(
        payloads,
        [
            json!({"type": "remove", "identity": peer}),
            json!({"type": "remove_instances", "identity": peer, "instances": ["0101010101010101"]}),
        ]
    );
}
