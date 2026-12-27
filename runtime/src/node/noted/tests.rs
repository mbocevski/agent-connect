//! Every removal that this instance queues is noted in the core first.

use serde_json::{Value, json};

use super::*;
use crate::commit::CommitHost;
use crate::node::commits::Committer;
use crate::node::group_timer::tests::core_peer;
use crate::node::test_support::{Native, node, query};
use crate::platform::SqlValue;
use crate::rules::connections::ConnectionsHost;
use crate::store::invites::Approval;
use crate::tokens::HumanDigest;

const TOKEN: &str = "human token";

/// A node whose core keeps what a re-sync needs, and a member of its group:
/// identity, instance id and mailbox.
struct World {
    _dir: tempfile::TempDir,
    node: Native,
    group: String,
    peer: String,
    instance: String,
    mailbox: String,
}

fn world() -> World {
    let (dir, node, group) = node();
    node.databases()
        .unwrap()
        .client()
        .lock()
        .unwrap()
        .keep_epoch_keys_for_testing(true);
    let peer = core_peer(&node, &group);
    let (instance, mailbox) = in_core(&node, &group, |g, _| {
        let members = g.members().unwrap();
        let m = members.iter().find(|m| m.identity == peer).unwrap();
        (m.instance_id_hex(), m.mailbox_id.clone())
    });
    let instances = json!([{"instance_id": instance}]).to_string();
    node.tx(|tx| {
        tx.execute(
            "INSERT INTO members (group_id, identity, instances) VALUES (?, ?, ?)",
            &[&group, &peer, &instances].map(|v| SqlValue::Text(v.clone())),
        )
    })
    .unwrap();
    World {
        _dir: dir,
        node,
        group,
        peer,
        instance,
        mailbox,
    }
}

fn in_core<R>(
    node: &Native,
    group: &str,
    f: impl FnOnce(
        &mut agentconnect_core::Group,
        &agentconnect_core::Client<agentconnect_core::SqliteStore>,
    ) -> R,
) -> R {
    let databases = node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    let gid = b64_decode(group, "group_id").unwrap();
    f(&mut client.load_group(&gid).unwrap().unwrap(), &client)
}

impl World {
    /// The core's notes, and the removals in the outbox.
    fn state(&self) -> (Vec<(String, Option<String>)>, Vec<Value>) {
        let noted = in_core(&self.node, &self.group, |g, c| g.noted_removals(c).unwrap());
        let rows = query(
            &self.node,
            "SELECT json_extract(payload, '$.intent') FROM outbox WHERE kind = 'commit'",
        );
        let intents = rows.into_iter().map(|mut r| match r.remove(0) {
            SqlValue::Text(intent) => serde_json::from_str(&intent).unwrap(),
            other => panic!("{other:?}"),
        });
        (
            noted.into_iter().map(|n| (n.identity, n.mailbox)).collect(),
            intents.collect(),
        )
    }

    fn one(&self) -> Value {
        json!({"type": "remove_instances", "identity": self.peer, "instances": [self.instance]})
    }

    fn all(&self) -> Value {
        json!({"type": "remove", "identity": self.peer})
    }

    /// Exactly this instance is noted, and its removal queued.
    fn one_is_noted(&self) {
        let noted = vec![(self.peer.clone(), Some(self.mailbox.clone()))];
        assert_eq!(self.state(), (noted, vec![self.one()]));
    }
}

/// The human removes a member, or only one of its instances.
#[tokio::test]
async fn a_persons_removal_is_noted() {
    for body in [json!({}), json!({"instances": true})] {
        let w = world();
        let one = body["instances"] == true;
        let body = if one {
            json!({"instances": [w.instance]})
        } else {
            body
        };
        let proof = HumanDigest::for_tests(TOKEN);
        let human = proof.admit(TOKEN).unwrap();
        w.node
            .remove_member(&human, &w.group, &w.peer, &Json::from(&body))
            .unwrap();
        if one {
            w.one_is_noted();
        } else {
            assert_eq!(w.state(), (vec![(w.peer.clone(), None)], vec![w.all()]));
        }
    }
}

/// A rule's connection ends.
#[tokio::test]
async fn the_removal_that_ends_a_connection_is_noted() {
    let w = world();
    let intent = Json::from(&w.one());
    w.node
        .transact(None, |t| {
            let host = crate::node::api::hosts::ApiHost::new(t);
            t.stored(|tx| host.enqueue_commit(tx, &w.group, &intent))
        })
        .unwrap();
    w.one_is_noted();
}

/// A join is undone: its rule was withdrawn, or its Welcome can't be sent.
#[tokio::test]
async fn the_removal_that_undoes_a_join_is_noted() {
    for withdrawn in [true, false] {
        let w = world();
        let approval = Approval {
            request_id: "req-1".into(),
            invite_id: "i-1".into(),
            group_id: w.group.clone(),
            request: String::new(),
            identity: w.peer.clone(),
            display_name: "peer".into(),
            mailbox_id: w.mailbox.clone(),
            received_at: 0,
            status: "approving".into(),
            instance_id: Some(w.instance.clone()),
        };
        let group = w
            .node
            .tx(|tx| crate::store::groups::get(tx, &w.group))
            .unwrap()
            .unwrap();
        let c = Committer::new(&w.node);
        if withdrawn {
            c.undo_join(7, &group, &Json::Null, &approval).unwrap();
        } else {
            c.welcome_failed(7, &group, &Json::Null, &approval).unwrap();
        }
        w.one_is_noted();
    }
}

/// The transaction that queues the removal is rolled back, as by a crash: the
/// note is there, and never a row without one.
#[tokio::test]
async fn a_crash_leaves_a_note_too_many() {
    let w = world();
    let payload = Json::from(&json!({"intent": w.one()}));
    let databases = w.node.databases().unwrap();
    let done = w.node.tx(|tx| {
        enqueue_commit(&databases, tx, &w.group, &payload, 0)?;
        Err::<(), _>(StorageError::Backend("crash".into()))
    });
    assert!(done.is_err());
    let noted = vec![(w.peer.clone(), Some(w.mailbox.clone()))];
    assert_eq!(w.state(), (noted, vec![]));
}

impl World {
    /// A commit's row as an earlier version left it, with no note.
    fn old_row(&self, payload: &str, state: &str) {
        let row = [&self.group, payload, state].map(|v: &str| SqlValue::Text(v.to_owned()));
        let queue = "INSERT INTO outbox (kind, group_id, payload, state, created_at) \
             VALUES ('commit', ?, ?, ?, 0)";
        self.node.tx(|tx| tx.execute(queue, &row)).unwrap();
    }

    fn keep_notes(&self, on: bool) {
        let databases = self.node.databases().unwrap();
        let mut client = databases.client().lock().unwrap();
        client.keep_epoch_keys_for_testing(on);
    }

    fn noted(&self) -> Vec<Option<String>> {
        let noted = in_core(&self.node, &self.group, |g, c| g.noted_removals(c).unwrap());
        noted.into_iter().map(|n| n.mailbox).collect()
    }
}

/// Removals that were queued, or refused by the relay, before the core kept
/// notes are noted at the first start at which it does, not at one before it.
/// A row that can't be read keeps no other from it.
#[tokio::test]
async fn removals_from_before_the_notes_are_noted_at_the_start() {
    for state in ["queued", "refused"] {
        let w = world();
        w.old_row("{", state);
        w.old_row(&json!({"intent": w.one()}).to_string(), state);
        w.keep_notes(false);
        w.node.recover();
        w.keep_notes(true);
        assert_eq!(w.noted(), [], "{state}: nothing is kept yet");
        w.node.recover();
        assert_eq!(w.noted(), [Some(w.mailbox.clone())], "{state}");
    }
}

/// A note that ended, as when the person took the removal back or added the
/// member again, doesn't come back at a later start: the refused row is still
/// there.
#[tokio::test]
async fn a_note_that_ended_stays_ended_after_a_restart() {
    let w = world();
    w.old_row(&json!({"intent": w.one()}).to_string(), "refused");
    w.node.recover();
    in_core(&w.node, &w.group, |g, c| {
        let mailboxes = [w.mailbox.clone()];
        g.withdraw_removal(c, &w.peer, Some(&mailboxes)).unwrap();
    });
    w.node.recover();
    assert_eq!(w.noted(), []);
}

/// Other commits note nobody. Nor does an instance that isn't in the group, or
/// a group the core doesn't have: the commit fails by itself later.
#[tokio::test]
async fn what_removes_nobody_is_queued_without_a_note() {
    let w = world();
    let gone = json!({
        "type": "remove_instances", "identity": w.peer, "instances": ["0000000000000000"],
    });
    let databases = w.node.databases().unwrap();
    for intent in [json!({"type": "update"}), gone] {
        let payload = Json::from(&json!({"intent": intent}));
        w.node
            .tx(|tx| enqueue_commit(&databases, tx, &w.group, &payload, 0))
            .unwrap();
    }
    let payload = Json::from(&json!({"intent": w.all()}));
    w.node
        .tx(|tx| enqueue_commit(&databases, tx, "bm9uZQ", &payload, 0))
        .unwrap();
    let (noted, queued) = w.state();
    assert_eq!((noted, queued.len()), (vec![], 3));
}
