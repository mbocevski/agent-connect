//! The policy, role and owner routes on a node over the fixture data
//! directory: its one group, whose owner is this instance.

use serde_json::{Value, json};

use std::cell::Cell;

use super::*;
use crate::node::test_support::{join_core, node, query};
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
        // A body that isn't an object turns nothing on.
        (json!(["require_verified"]), (403, "human_only")),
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

/// The human makes a member an admin and hands ownership over to it: each
/// commit is queued with its intent and the route says `committing`; a
/// role the member already has is `unchanged`, and queues nothing.
#[tokio::test]
async fn a_role_and_the_ownership_are_changed_by_queued_commits() {
    let (_dir, node, group) = node();
    let peer = core_peer(&node, &group);
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    let unchanged = node
        .set_role(&human, &group, &peer, &body(&json!({"role": "member"})))
        .unwrap();
    assert_eq!(status(&unchanged), "unchanged");
    assert_eq!(outbox_commits(&node), 0);
    let admin = node
        .set_role(&human, &group, &peer, &body(&json!({"role": "admin"})))
        .unwrap();
    assert_eq!(status(&admin), "committing");
    let owner = node
        .transfer_ownership(
            &human,
            &group,
            &body(&json!({"identity": peer, "keep_admin": false})),
        )
        .unwrap();
    assert_eq!(status(&owner), "committing");
    let intents: Vec<Value> = query(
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
        intents,
        [
            json!({"type": "role", "identity": peer, "role": "admin"}),
            json!({"type": "owner", "identity": peer, "keep_admin": false}),
        ]
    );
}

/// A member in a browser can't do what an owner has to, so the ownership isn't
/// handed to one: the human hears what to do instead. With a native instance
/// of the same identity it is.
#[tokio::test]
async fn the_ownership_isnt_handed_to_a_browser() {
    let (_dir, node, group) = node();
    let rng = agentconnect_core::Rng::for_test("owner-in-a-browser");
    let peer = agentconnect_core::Identity::generate(&rng).unwrap();
    join_core(&node, &group, &peer, "owner-in-a-browser-1", true);
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    let hand_over =
        || node.transfer_ownership(&human, &group, &body(&json!({"identity": peer.id()})));
    let refused = hand_over().unwrap_err();
    assert_eq!(
        (refused.status, refused.code.as_str()),
        (409, "owner_in_browser")
    );
    for help in ["isn't in a browser", "choose another member"] {
        assert!(refused.message.contains(help), "{}", refused.message);
    }
    assert_eq!(outbox_commits(&node), 0);
    join_core(&node, &group, &peer, "owner-in-a-browser-2", false);
    assert_eq!(status(&hand_over().unwrap()), "committing");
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

/// A peer that joins the fixture group's core through an invite of this
/// instance's, and is in the store too: its identity.
fn core_peer(node: &crate::node::test_support::Native, group: &str) -> String {
    use std::sync::Arc;
    use std::time::Duration;

    use agentconnect_core::clock::FakeClock;
    use agentconnect_core::group::Client;
    use agentconnect_core::rng::Rng;
    use agentconnect_core::{Identity, Invite, MemoryStore};

    let gid = agentconnect_core::encoding::b64_decode(group, "group_id").unwrap();
    let databases = node.databases().unwrap();
    let (them, instance) = {
        let client = databases.client().lock().unwrap();
        let rng = Rng::for_test("node/leave peer");
        let id = Identity::generate(&rng).unwrap();
        let inst = id.create_instance(&rng, client.clock()).unwrap();
        let joiner = Client::new(
            MemoryStore::new(),
            Rng::for_test("node/leave peer client"),
            inst,
            Arc::new(FakeClock::new(Duration::from_hours(482_136))),
        )
        .unwrap();
        let invite = Invite::create(
            client.rng(),
            client.clock(),
            "relay.example.org",
            Duration::from_secs(60),
        )
        .unwrap();
        let request = joiner.create_join_request(invite.secret(), "j").unwrap();
        let verified = client
            .verify_join_request(&request, &invite, &request.mailbox_id)
            .unwrap();
        let mut g = client.load_group(&gid).unwrap().unwrap();
        let out = g.add_member(&client, &verified, &invite, true).unwrap();
        g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        (
            joiner.instance().identity().to_owned(),
            format!("{:016x}", joiner.instance().instance_id()),
        )
    };
    node.tx(|tx| {
        tx.execute(
            "INSERT INTO members (group_id, identity, role, instances) VALUES (?, ?, 'member', ?)",
            &[
                SqlValue::Text(group.into()),
                SqlValue::Text(them.clone()),
                SqlValue::Text(json!([{"instance_id": instance}]).to_string()),
            ],
        )
        .map(drop)
    })
    .unwrap();
    them
}

/// Hand the core's ownership of the group over to `identity`, by a policy
/// commit of this instance's.
fn core_owner(node: &crate::node::test_support::Native, group: &str, identity: &str) {
    let databases = node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    let gid = agentconnect_core::encoding::b64_decode(group, "group_id").unwrap();
    let mut g = client.load_group(&gid).unwrap().unwrap();
    let mut policy = g.policy().unwrap();
    policy.owner = identity.into();
    let out = g.set_policy(&client, &policy).unwrap();
    g.confirm_pending_commit(&client, &out.msg_id).unwrap();
}

fn kv_of(node: &crate::node::test_support::Native, key: &str) -> Option<String> {
    node.tx(|tx| crate::store::kv::get(tx, key)).unwrap()
}

fn outbox_kinds(node: &crate::node::test_support::Native) -> Vec<String> {
    query(node, "SELECT kind FROM outbox ORDER BY seq")
        .iter()
        .map(|r| match &r[0] {
            SqlValue::Text(k) => k.clone(),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// A sole member's leave ends the group on the node, its held messages
/// dropped with it, and queues the relay's `group.delete` (SPEC §8.3).
#[tokio::test]
async fn a_sole_members_leave_ends_the_group() {
    let (_dir, node, group) = node();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    let mut before = outbox_kinds(&node);
    let left = node.leave(&human, &group).unwrap();
    assert_eq!(Value::from(&left), json!({"status": "left"}));
    let status = query(&node, "SELECT status FROM groups");
    assert_eq!(status, [[SqlValue::Text("left".into())]]);
    before.push("frame".into());
    assert_eq!(outbox_kinds(&node), before, "group.delete queued");
}

/// The relay's release is queued in the sole member's leave: when it can't
/// be, the leave is undone with it, and the group stays.
#[tokio::test]
async fn a_sole_members_leave_and_its_release_are_stored_together() {
    let (_dir, node, group) = node();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    let run = |sql: &str| node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
    let kinds = outbox_kinds(&node);
    run(
        "CREATE TRIGGER refuse BEFORE INSERT ON outbox WHEN NEW.kind = 'frame' \
         BEGIN SELECT RAISE(ABORT, 'refused'); END",
    );
    assert_eq!(node.leave(&human, &group).unwrap_err().status, 500);
    let status = query(&node, "SELECT status FROM groups");
    assert_eq!(status, [[SqlValue::Text("active".into())]]);
    assert_eq!(outbox_kinds(&node), kinds, "nothing queued");
    run("DROP TRIGGER refuse");
    assert_eq!(
        Value::from(&node.leave(&human, &group).unwrap()),
        json!({"status": "left"})
    );
    assert_eq!(outbox_kinds(&node).len(), kinds.len() + 1);
}

/// While the owner's close waits for the human, the agent may not leave
/// (`409 human_decides`); a group hidden from the agent isn't there for
/// either caller of this route.
#[tokio::test]
async fn the_agents_leave_waits_for_the_human_and_hidden_groups_arent_there() {
    let (_dir, node, group) = node();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    node.tx(|tx| crate::store::kv::set(tx, &format!("close_pending/{group}"), "1"))
        .unwrap();
    let refused = node.leave(&Caller::Agent, &group).unwrap_err();
    assert_eq!(
        (refused.status, refused.code.as_str()),
        (409, "human_decides")
    );
    node.tx(|tx| {
        tx.execute(
            "UPDATE groups SET hidden = 1 WHERE group_id = ?",
            &[SqlValue::Text(group.clone())],
        )
        .map(drop)
    })
    .unwrap();
    for caller in [&human, &Caller::Agent, &Caller::Restricted] {
        let refused = node.leave(caller, &group).unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (404, "not_found"));
    }
    assert_eq!(
        kv_of(&node, &format!("close_pending/{group}")).as_deref(),
        Some("1")
    );
}

/// With a peer in the group, its owner must hand ownership over first
/// (`403 forbidden`). A member that isn't the owner starts its leave:
/// its flags, the `control.leave` notice and the leave proposal queued,
/// and the owner's close answered; a second leave adds nothing.
#[tokio::test]
async fn a_member_starts_its_leave_once_and_the_owner_hands_over_first() {
    let (_dir, node, group) = node();
    let peer = core_peer(&node, &group);
    let refused = node.leave(&Caller::Agent, &group).unwrap_err();
    assert_eq!((refused.status, refused.code.as_str()), (403, "forbidden"));
    core_owner(&node, &group, &peer);
    node.tx(|tx| crate::store::kv::set(tx, &format!("close_pending/{group}"), "1"))
        .unwrap();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    assert_eq!(status(&node.leave(&human, &group).unwrap()), "leaving");
    assert_eq!(
        kv_of(&node, &format!("leaving/{group}")).as_deref(),
        Some("1")
    );
    assert!(kv_of(&node, &format!("leaving_since/{group}")).is_some());
    assert_eq!(
        kv_of(&node, &format!("leave_blocked/{group}")).as_deref(),
        Some("")
    );
    assert_eq!(
        kv_of(&node, &format!("close_pending/{group}")).as_deref(),
        Some("")
    );
    let kinds = outbox_kinds(&node);
    assert_eq!(kinds.last().map(String::as_str), Some("proposal"));
    let leave = query(&node, "SELECT payload FROM outbox WHERE kind != 'proposal'");
    assert!(
        leave
            .iter()
            .any(|r| matches!(&r[0], SqlValue::Text(t) if t.contains("control.leave"))),
        "the notice: {leave:?}"
    );
    assert_eq!(
        status(&node.leave(&Caller::Agent, &group).unwrap()),
        "leaving"
    );
    assert_eq!(outbox_kinds(&node), kinds, "nothing new");

    let sent = crate::pyjson::loads(br#"{"intent": {"type": "update"}, "env": {}}"#, 8).unwrap();
    node.stored(|tx| outbox::enqueue(tx, "commit", Some(&group), &sent, 0).map(drop))
        .unwrap();
    let waits = json!({"status": "leaving", "waiting": true});
    assert_eq!(Value::from(&node.leave(&human, &group).unwrap()), waits);
}

/// A send path's seam is the route's (`501 not_ported`); any other failure
/// of it is the store's.
#[test]
fn a_send_seam_is_the_routes() {
    let sent = Cell::new(None);
    let seam = crate::inbound::Failure {
        kind: crate::inbound::Kind::WaitsUnbounded,
        group_id: None,
        reason: "not_ported:queue".into(),
    };
    assert!(matches!(super::send_failure(seam, &sent), Stop::Storage(_)));
    assert_eq!(sent.get(), Some(super::SEND_PATH));
    let other = crate::inbound::Failure {
        kind: crate::inbound::Kind::Transient,
        group_id: None,
        reason: "StorageError".into(),
    };
    let sent = Cell::new(None);
    let _ = super::send_failure(other, &sent);
    assert_eq!(sent.get(), None);
}

/// The restricted tier's token leaves only its tier's groups: a group the
/// agent sees and the tier doesn't isn't there for it, and nothing changes.
#[tokio::test]
async fn a_restricted_leave_is_judged_by_the_tiers_view() {
    let (_dir, node, group) = node();
    let peer = core_peer(&node, &group);
    core_owner(&node, &group, &peer);
    let before = outbox_kinds(&node);
    let refused = node.leave(&Caller::Restricted, &group).unwrap_err();
    assert_eq!((refused.status, refused.code.as_str()), (404, "not_found"));
    assert_eq!(kv_of(&node, &format!("leaving/{group}")), None);
    assert_eq!(outbox_kinds(&node), before, "nothing queued");
    // The agent, which sees it, starts its leave.
    assert_eq!(
        status(&node.leave(&Caller::Agent, &group).unwrap()),
        "leaving"
    );
}

/// The human's answer to the owner's close (`Engine.stay`): the close no
/// longer waits, so the agent may leave on its own again; the answer is
/// `staying`. A group that isn't active is `404 not_found`, and nothing is
/// written.
#[tokio::test]
async fn the_human_stays_and_the_agent_may_leave_again() {
    let (_dir, node, group) = node();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    node.tx(|tx| crate::store::kv::set(tx, &format!("close_pending/{group}"), "1"))
        .unwrap();
    let answer = node.stay(&human, &group).unwrap();
    assert_eq!(Value::from(&answer), json!({"status": "staying"}));
    assert_eq!(
        kv_of(&node, &format!("close_pending/{group}")).as_deref(),
        Some("")
    );
    assert_ne!(
        node.leave(&Caller::Agent, &group).map_err(|e| e.code),
        Err("human_decides".to_owned())
    );
    node.tx(|tx| {
        tx.execute(
            "UPDATE groups SET status = 'left' WHERE group_id = ?",
            &[SqlValue::Text(group.clone())],
        )
        .map(drop)
    })
    .unwrap();
    node.tx(|tx| crate::store::kv::set(tx, &format!("close_pending/{group}"), "1"))
        .unwrap();
    for gid in [group.as_str(), "nowhere"] {
        let refused = node.stay(&human, gid).unwrap_err();
        assert_eq!(
            (
                refused.status,
                refused.code.as_str(),
                refused.message.as_str()
            ),
            (404, "not_found", "no such active group")
        );
    }
    assert_eq!(
        kv_of(&node, &format!("close_pending/{group}")).as_deref(),
        Some("1")
    );
}

/// A store that fails under `stay` answers `500` and writes nothing: its
/// group's row can't be read, or its close can't be answered.
#[tokio::test]
async fn a_store_failure_under_stay_is_internal() {
    for table in ["groups", "kv"] {
        let (_dir, node, group) = node();
        let proof = HumanDigest::for_tests(TOKEN);
        let human = proof.admit(TOKEN).unwrap();
        node.tx(|tx| tx.execute(&format!("DROP TABLE {table}"), &[]).map(drop))
            .unwrap();
        let refused = node.stay(&human, &group).unwrap_err();
        assert_eq!(refused.status, 500, "{table}");
    }
}

/// A leave whose group the store holds active but the core can't load (its
/// id not one the core can read, or a group it doesn't have) answers `500`;
/// so does one whose close can't be read.
#[tokio::test]
async fn a_leave_the_core_or_the_store_cant_follow_is_internal() {
    let (_dir, node, group) = node();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = Caller::Human(proof.admit(TOKEN).unwrap());
    for gid in ["not base64!", "AAAAAAAAAAAAAAAAAAAAAA"] {
        node.tx(|tx| {
            tx.execute(
                "INSERT INTO groups (group_id, name, purpose, adapter, created_at, \
                 last_own_commit_at) VALUES (?, 'n', 'p', 'a2a', 0, 0)",
                &[SqlValue::Text(gid.to_owned())],
            )
            .map(drop)
        })
        .unwrap();
        let refused = node.leave(&human, gid).unwrap_err();
        assert_eq!(refused.status, 500, "{gid}");
    }
    node.tx(|tx| tx.execute("DROP TABLE kv", &[]).map(drop))
        .unwrap();
    assert_eq!(node.leave(&human, &group).unwrap_err().status, 500);
}

/// A leave whose flags can't be written answers `500`, and its whole
/// transaction is undone: the leave being started, or the owner's close
/// answered on a leave already under way.
#[tokio::test]
async fn a_leave_whose_flags_cant_be_written_is_internal_and_undone() {
    for refused_key in ["leaving/%", "close_pending/%"] {
        let (_dir, node, group) = node();
        let peer = core_peer(&node, &group);
        core_owner(&node, &group, &peer);
        let proof = HumanDigest::for_tests(TOKEN);
        let human = Caller::Human(proof.admit(TOKEN).unwrap());
        if refused_key == "close_pending/%" {
            assert_eq!(status(&node.leave(&human, &group).unwrap()), "leaving");
        }
        let kinds = outbox_kinds(&node);
        node.tx(|tx| {
            tx.execute(
                &format!(
                    "CREATE TRIGGER refuse BEFORE INSERT ON kv WHEN NEW.key LIKE \
                     '{refused_key}' BEGIN SELECT RAISE(ABORT, 'refused'); END"
                ),
                &[],
            )
            .map(drop)
        })
        .unwrap();
        let refused = node.leave(&human, &group).unwrap_err();
        assert_eq!(refused.status, 500, "{refused_key}");
        assert_eq!(outbox_kinds(&node), kinds, "{refused_key}: nothing queued");
    }
}

/// A change that has to wait for the relay's answer to an earlier commit says
/// so. One that is queued behind a commit that wasn't sent, or that changes
/// nothing, doesn't.
#[tokio::test]
async fn a_change_behind_an_unanswered_commit_says_that_it_waits() {
    let sent = r#"{"intent": {"type": "update"}, "env": {}}"#;
    let cases = [
        (sent, true),
        (r#"{"intent": {"type": "update"}}"#, false),
        (
            r#"{"intent": {"type": "update"}, "env": {}, "unsent": true}"#,
            false,
        ),
        (
            r#"{"intent": {"type": "add"}, "env": {}, "confirmed": true}"#,
            false,
        ),
    ];
    let proof = HumanDigest::for_tests(TOKEN);
    let admitted = || proof.admit(TOKEN).unwrap();
    for (row, waits) in cases {
        let (_dir, node, group) = node();
        let peer = core_peer(&node, &group);
        let queue = |state: &str| {
            let row = crate::pyjson::loads(row.as_bytes(), 8).unwrap();
            node.stored(|tx| {
                let seq = outbox::enqueue(tx, "commit", Some(&group), &row, 0)?;
                outbox::update(tx, seq, None, Some(state))
            })
            .unwrap();
        };
        let expected = |status: &str| {
            let mut answer = json!({"status": status});
            if waits {
                answer["waiting"] = json!(true);
            }
            answer
        };
        queue(outbox::REFUSED);
        let policy = |on: bool| {
            let change = body(&json!({"floor_pinned": on}));
            let human = Caller::Human(admitted());
            Value::from(&node.change_policy(&human, &group, &change).unwrap())
        };
        assert_eq!(policy(true), json!({"status": "committing"}), "refused");
        queue("queued");
        assert_eq!(policy(true), expected("committing"), "{row}");
        assert_eq!(policy(false), json!({"status": "unchanged"}));
        let role = body(&json!({"role": "admin"}));
        let role = node.set_role(&admitted(), &group, &peer, &role).unwrap();
        assert_eq!(Value::from(&role), expected("committing"), "{row}");
        let owner = body(&json!({"identity": peer}));
        let owner = node
            .transfer_ownership(&admitted(), &group, &owner)
            .unwrap();
        assert_eq!(Value::from(&owner), expected("committing"), "{row}");
        let removed = node.remove_member(&admitted(), &group, &peer, &body(&json!({})));
        let mut removing = expected("removing");
        removing["let_in"] = json!([]);
        assert_eq!(Value::from(&removed.unwrap()), removing, "{row}");
    }
}

/// Removing instances of somebody who isn't in the group is refused, and
/// nothing is queued.
#[tokio::test]
async fn instances_of_a_non_member_cant_be_removed() {
    let (_dir, node, group) = node();
    let proof = HumanDigest::for_tests(TOKEN);
    let human = proof.admit(TOKEN).unwrap();
    let before = outbox_commits(&node);
    let refused = node
        .remove_member(
            &human,
            &group,
            "ac:v0:nobody",
            &body(&json!({"instances": ["0101010101010101"]})),
        )
        .unwrap_err();
    assert_eq!(
        (
            refused.status,
            refused.code.as_str(),
            refused.message.as_str()
        ),
        (404, "not_found", "no such member")
    );
    assert_eq!(outbox_commits(&node), before);
}
