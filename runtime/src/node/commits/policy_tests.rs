//! A policy commit while another member's commit is applied, with a second
//! real member.

use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::group::{Client, CommitOut};
use agentconnect_core::policy::{Floor, InvitePermission, RemovePermission};
use agentconnect_core::{GroupPolicy, Identity, Invite, MemoryStore, Rng};

use super::*;
use crate::node::Databases;
use crate::node::mismatch_leave::tests::World;

impl World {
    /// The other member commits `change` of the policy, and the node's core
    /// applies it.
    fn they_change(&mut self, change: impl FnOnce(&mut GroupPolicy)) {
        let commit = self.their_change(change);
        applied(&self.node.databases().unwrap(), &self.id, &commit);
    }

    /// The commit of `change`, merged on their side only.
    fn their_change(&mut self, change: impl FnOnce(&mut GroupPolicy)) -> Vec<u8> {
        let mut policy = self.theirs.policy().unwrap();
        change(&mut policy);
        let out = self.theirs.set_policy(&self.them, &policy).unwrap();
        self.theirs
            .confirm_pending_commit(&self.them, &out.msg_id)
            .unwrap();
        out.commit
    }

    /// Build the node's policy change (`changes`) while `commit` is applied,
    /// right after the change was planned.
    fn build_while_applying(&self, changes: &str, commit: Vec<u8>) -> Result<Built, NotBuilt> {
        let intent = format!(r#"{{"type": "policy", "changes": {changes}}}"#);
        self.intent_while_applying(&intent, commit)
    }

    /// Build the node's `intent` while `commit` is applied.
    fn intent_while_applying(&self, intent: &str, commit: Vec<u8>) -> Result<Built, NotBuilt> {
        let (databases, id) = (self.node.databases().unwrap(), self.id.clone());
        PLANNED.set(Some(Box::new(move || {
            drop(applied(&databases, &id, &commit));
        })));
        let intent = pyjson::loads(intent.as_bytes(), 16).unwrap();
        let built = Committer::new(&self.node).build(&self.id, &intent);
        assert!(PLANNED.take().is_none(), "the commit was applied meanwhile");
        built
    }

    /// The other member adds a third one, which the node's core applies: its
    /// identity.
    fn they_add_a_third(&mut self) -> String {
        let (third, out) = self.their_add(1);
        applied(&self.node.databases().unwrap(), &self.id, &out.commit);
        third
    }

    /// The commit that adds instance `n` of a third member, merged on their
    /// side only, and its identity.
    pub(super) fn their_add(&mut self, n: u8) -> (String, CommitOut) {
        let id = Identity::generate(&Rng::for_test("node/policy commit third")).unwrap();
        let rng = Rng::for_test(&format!("node/policy commit third {n}"));
        let instance = id.create_instance(&rng, self.them.clock()).unwrap();
        let clock = agentconnect_core::clock::FakeClock::new(Duration::from_hours(482_136));
        let third = Client::new(MemoryStore::new(), rng, instance, Arc::new(clock)).unwrap();
        let (rng, clock) = (self.them.rng(), self.them.clock());
        let hour = Duration::from_hours(1);
        let invite = Invite::create(rng, clock, "relay.example.org", hour).unwrap();
        let request = third.create_join_request(invite.secret(), "third").unwrap();
        let verified = self
            .them
            .verify_join_request(&request, &invite, &request.mailbox_id)
            .unwrap();
        let out = self
            .theirs
            .add_member(&self.them, &verified, &invite, true)
            .unwrap();
        self.theirs
            .confirm_pending_commit(&self.them, &out.msg_id)
            .unwrap();
        (third.instance().identity().to_owned(), out)
    }

    /// The other member applies the node's commit: the policy it leaves.
    pub(super) fn after(&mut self, built: &Built) -> GroupPolicy {
        self.theirs.process(&self.them, &built.commit).unwrap();
        self.theirs.policy().unwrap()
    }
}

/// The node's core applies a member's commit, as its inbound worker does.
fn applied(databases: &Arc<Databases>, id: &str, commit: &[u8]) -> Event {
    let client = databases.client().lock().unwrap();
    let gid = b64_decode(id, "group_id").unwrap();
    let mut group = client.load_group(&gid).unwrap().unwrap();
    group.process(&client, commit).unwrap()
}

/// An admin's change is built while the owner's commit is applied: it goes on
/// top of the owner's. Regression: the policy planned before would have
/// undone the owner's change, so the core refused it, and the admin's change
/// was given up as one it may not make.
#[tokio::test]
async fn an_admins_change_is_built_on_the_commit_applied_meanwhile() {
    let mut w = World::new().await;
    let me = w.node.me();
    w.they_change(|p| p.admins = vec![me]);
    let commit = w.their_change(|p| p.loop_guard.max_agent_turns = 7);
    let built = w
        .build_while_applying(r#"{"floor_pinned": true}"#, commit)
        .expect("the admin may pin the floor");
    let policy = w.after(&built);
    assert!(policy.floor_pinned);
    assert_eq!(policy.loop_guard.max_agent_turns, 7);
}

/// The owner's change is built while an admin's commit is applied: the
/// admin's stays. Regression: the owner may change everything, so its commit
/// undid the admin's change, and nobody was told.
#[tokio::test]
async fn an_owners_change_keeps_the_commit_applied_meanwhile() {
    let mut w = World::new().await;
    let me = w.node.me();
    w.they_change(|p| {
        p.admins = vec![std::mem::replace(&mut p.owner, me)];
    });
    let commit = w.their_change(|p| p.floor = Floor::Moderated);
    let built = w
        .build_while_applying(r#"{"loop_guard": {"max_agent_turns": 7}}"#, commit)
        .expect("the owner may change the loop guard");
    let policy = w.after(&built);
    assert_eq!(policy.floor, Floor::Moderated, "the admin's change");
    assert_eq!(policy.loop_guard.max_agent_turns, 7);
}

/// A member is removed while the owner's grant of a role to it is built: the
/// grant is refused. Regression: it was planned while the member was in the
/// group, and a member that had left became an admin.
#[tokio::test]
async fn a_member_removed_meanwhile_is_given_no_role() {
    let mut w = World::new().await;
    let me = w.node.me();
    w.they_change(|p| {
        p.admins = vec![std::mem::replace(&mut p.owner, me)];
        p.invite = InvitePermission::Admins;
        p.remove = RemovePermission::Admins;
    });
    let third = w.they_add_a_third();
    let out = w.theirs.remove(&w.them, &third).unwrap();
    w.theirs
        .confirm_pending_commit(&w.them, &out.msg_id)
        .unwrap();
    let intent = format!(r#"{{"type": "role", "identity": "{third}", "role": "admin"}}"#);
    let built = w.intent_while_applying(&intent, out.commit);
    assert!(matches!(built, Err(NotBuilt::Refused)), "it isn't there");
}

/// The hand-over of a reported mismatch, built while an admin's commit is
/// applied, keeps the admin's change too.
#[tokio::test]
async fn a_hand_over_keeps_the_commit_applied_meanwhile() {
    let mut w = World::new().await;
    let me = w.node.me();
    w.they_change(|p| {
        p.admins = vec![std::mem::replace(&mut p.owner, me)];
    });
    let commit = w.their_change(|p| p.floor = Floor::Moderated);
    let (databases, id) = (w.node.databases().unwrap(), w.id.clone());
    PLANNED.set(Some(Box::new(move || {
        drop(applied(&databases, &id, &commit));
    })));
    let them = w.them.instance().identity().to_owned();
    let hand_over = w
        .node
        .transact(None, |t| {
            let host = crate::node::groups::GroupsHost::new(t);
            Ok(crate::groups::build_hand_over(&host, &w.id, &them))
        })
        .unwrap();
    assert!(PLANNED.take().is_none(), "the commit was applied meanwhile");
    let (env, _) = hand_over.built.expect("the owner may hand over");
    let Some(Json::String(ct)) = env.get("ct") else {
        panic!("no commit")
    };
    let commit = b64_decode(ct, "ct").unwrap();
    w.theirs.process(&w.them, &commit).unwrap();
    let policy = w.theirs.policy().unwrap();
    assert_eq!(policy.owner, them);
    assert_eq!(policy.floor, Floor::Moderated, "the admin's change");
}
