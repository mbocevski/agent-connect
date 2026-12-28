//! What the agent's counts leave out: rows of a group that is hidden from it
//! or gone, whether the row names the group or its frame does.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use serde_json::{Value, json};

use super::FrameKind;
use crate::node::Node;
use crate::node::api::Caller;
use crate::node::test_support::node_on;
use crate::platform::{NativeTransport, SqlValue, TokioTimer};

type TestNode = Node<NativeTransport, TokioTimer>;

fn run(node: &TestNode, sql: &str, params: &[&str]) {
    let params: Vec<SqlValue> = params
        .iter()
        .map(|p| SqlValue::Text((*p).to_owned()))
        .collect();
    node.tx(|tx| tx.execute(sql, &params).map(drop)).unwrap();
}

/// `count` in the status, as the agent and the human read it.
fn counts(node: &TestNode, count: &str) -> [i64; 2] {
    let proof = crate::tokens::HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    [Caller::Agent, Caller::Human(human)].map(|caller| {
        Value::from(&node.status(&caller).unwrap())[count]
            .as_i64()
            .unwrap()
    })
}

/// A node with the groups `shown`, `hidden` and `tier`, and nothing queued.
/// No row has the group `gone`.
fn world() -> (tempfile::TempDir, TestNode) {
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let (dir, node, _) = node_on(clock, Arc::new(TokioTimer));
    for table in ["outbox", "inbox", "approvals"] {
        run(&node, &format!("DELETE FROM {table}"), &[]);
    }
    for (group, hidden, tier) in [("shown", 0, 0), ("hidden", 1, 0), ("tier", 0, 1)] {
        let sql = format!(
            "INSERT INTO groups (group_id, name, purpose, adapter, created_at, \
             last_own_commit_at, hidden, tier) VALUES (?, 'n', 'p', 'none', 0, 0, {hidden}, {tier})"
        );
        run(&node, &sql, &[group]);
    }
    (dir, node)
}

fn queue(node: &TestNode, kind: &str, group: Option<&str>, payload: &str) {
    run(node, "DELETE FROM outbox", &[]);
    let mut params = vec![kind, payload];
    params.extend(group);
    let group = if group.is_some() { "?" } else { "NULL" };
    let sql = format!(
        "INSERT INTO outbox (kind, payload, group_id, created_at) VALUES (?, ?, {group}, 0)"
    );
    run(node, &sql, &params);
}

/// Keeps a join of `invite`, which joined `group` if any.
fn join(node: &TestNode, invite: &str, group: Option<&str>) {
    let mut params = vec![invite];
    params.extend(group);
    let group = if group.is_some() { "?" } else { "NULL" };
    let sql = format!(
        "INSERT INTO joins (invite_id, meta, display_name, created_at, group_id) \
         VALUES (?, '{{}}', 'n', 0, {group})"
    );
    run(node, &sql, &params);
}

/// Each kind of frame is the agent's to count only for a group it sees.
#[test]
fn a_frame_counts_for_the_agent_only_if_it_sees_its_group() {
    let (_dir, node) = world();
    for (group, seen) in [("shown", 1), ("hidden", 0), ("tier", 0), ("gone", 0)] {
        let invite = format!("invite-{group}");
        run(
            &node,
            "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, status, created_at) \
             VALUES (?, ?, 9999999999, 1, 'open', 0)",
            &[&invite, group],
        );
        let target = json!({"created_by": "ac:v0:x", "group_id": group, "roster": ["ac:v0:x"]});
        run(
            &node,
            "INSERT INTO kv (key, value) VALUES ('join_rejoin/again-' || ?, ?)",
            &[group, &target.to_string()],
        );
        join(&node, &format!("again-{group}"), None);
        // Its Welcome came, before the answer to the request.
        join(&node, &format!("in-{group}"), Some(group));
        for frame in [
            json!({"t": "group.create", "group_id": group, "epoch": 0}),
            json!({"t": "group.delete", "group_id": group}),
            json!({"t": "send", "env": {"kind": "proposal", "group_id": group}}),
            json!({"t": "invite.consume", "invite_id": invite}),
            json!({"t": "join", "invite_id": format!("again-{group}"), "env": {}}),
            json!({"t": "join", "invite_id": format!("in-{group}"), "env": {}}),
        ] {
            let payload = json!({"frame": frame, "msg_id": "m"}).to_string();
            queue(&node, "frame", None, &payload);
            assert_eq!(
                counts(&node, "outbox_queued"),
                [seen, 1],
                "{group}: {frame}"
            );
        }
    }
}

/// A first join and a knock are of no group here yet: always counted. What
/// names no group that can be found never is.
#[test]
fn a_frame_of_no_known_group_counts_only_as_a_first_join_or_a_knock() {
    let (_dir, node) = world();
    run(
        &node,
        "INSERT INTO kv (key, value) VALUES ('join_rejoin/odd', '[]')",
        &[],
    );
    join(&node, "first", None);
    join(&node, "odd", None);
    for (frame, seen) in [
        (json!({"t": "join", "invite_id": "first", "env": {}}), 1),
        (json!({"t": "join", "invite_id": "unknown", "env": {}}), 0),
        (json!({"t": "knock", "door_id": "d", "env": {}}), 1),
        (json!({"t": "join", "invite_id": "odd", "env": {}}), 0),
        (json!({"t": "join", "env": {}}), 0),
        (json!({"t": "invite.consume", "invite_id": "forgotten"}), 0),
        (json!({"t": "invite.consume"}), 0),
        (json!({"t": "group.create"}), 0),
        (json!({"t": "group.delete", "group_id": 5}), 0),
        (json!({"t": "send", "env": {"kind": "welcome"}}), 0),
        (json!({"t": "marzipan", "group_id": "shown"}), 0),
        (json!({"group_id": "shown"}), 0),
        (json!("knock"), 0),
    ] {
        let payload = json!({"frame": frame, "msg_id": "m"}).to_string();
        queue(&node, "frame", None, &payload);
        assert_eq!(counts(&node, "outbox_queued"), [seen, 1], "{frame}");
    }
    queue(&node, "app", None, "{}");
    assert_eq!(
        counts(&node, "outbox_queued"),
        [0, 1],
        "a message of no group"
    );
}

/// A row that names its group counts for the agent only while the group is
/// there and visible, in each of the three counts.
#[test]
fn a_row_of_a_group_that_is_gone_isnt_the_agents_to_count() {
    let (_dir, node) = world();
    for (group, seen) in [("shown", 1), ("hidden", 0), ("tier", 0), ("gone", 0)] {
        queue(&node, "commit", Some(group), "{}");
        assert_eq!(counts(&node, "outbox_queued"), [seen, 1], "{group}");
        run(&node, "DELETE FROM inbox", &[]);
        run(
            &node,
            "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) \
             VALUES ('s', 'm', ?, '{}', 'pending', 0)",
            &[group],
        );
        assert_eq!(counts(&node, "inbox_pending"), [seen, 1], "{group}");
        run(&node, "DELETE FROM approvals", &[]);
        let now = node.now_secs();
        let sql = format!(
            "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, \
             display_name, mailbox_id, received_at) \
             VALUES ('r', 'i', ?, '', 'ac:v0:j', 'J', 'mb', {now})"
        );
        run(&node, &sql, &[group]);
        assert_eq!(counts(&node, "pending_approvals"), [seen, 1], "{group}");
    }
}

/// Every frame a client may send the relay is one of [`FrameKind`], or one
/// that is never queued: a new one needs a decision on whose count it is in.
#[test]
fn every_client_frame_is_decided_on() {
    let proto = Path::new(env!("CARGO_MANIFEST_DIR")).join("../relay/src/proto.rs");
    let proto = std::fs::read_to_string(proto).unwrap();
    let frames = proto.split("pub enum ClientFrame {").nth(1).unwrap();
    let frames = frames.split("\n}").next().unwrap();
    let kinds: Vec<&str> = frames
        .split("#[serde(rename = \"")
        .skip(1)
        .map(|rest| rest.split('\"').next().unwrap())
        .collect();
    let queued: Vec<&str> = kinds
        .iter()
        .copied()
        .filter(|kind| !["auth", "ack", "ping"].contains(kind))
        .collect();
    assert_eq!(kinds.len(), queued.len() + 3, "{kinds:?}");
    assert!(queued.contains(&"group.create"), "{queued:?}");
    for kind in queued {
        assert!(FrameKind::of(kind).is_some(), "undecided: {kind}");
    }
}
