//! A removal and the Add that follows it, recorded in another order than the
//! core applied them.

use agentconnect_core::group::CommitOut;
use agentconnect_core::policy::{InvitePermission, RemovePermission};
use serde_json::json;

use super::*;
use crate::node::mismatch_leave::tests::World;

/// A group the node owns, with two admins, and the commits the core applied
/// already: the node's removal of the third member, and the other admin's Add
/// that brings it back.
struct AddedBack {
    w: World,
    third: String,
    removal: (Value, Event),
    add: (Value, Event),
}

impl AddedBack {
    async fn new() -> Self {
        let mut w = World::new().await;
        let (third, out) = w.their_add(1);
        let event = applies(&w, &out);
        follows(&w, &their_env(&w, &out), &event).await;
        let mut policy = w.theirs.policy().unwrap();
        let them = std::mem::replace(&mut policy.owner, w.node.me());
        policy.admins = vec![them, third.clone()];
        policy.invite = InvitePermission::Admins;
        policy.remove = RemovePermission::Admins;
        let out = w.theirs.set_policy(&w.them, &policy).unwrap();
        w.theirs
            .confirm_pending_commit(&w.them, &out.msg_id)
            .unwrap();
        let event = applies(&w, &out);
        follows(&w, &their_env(&w, &out), &event).await;

        // One that leaves the role, as a node that doesn't clean up builds.
        let built = built(in_core(&w, |c, g| g.remove(c, &third)));
        let env = json!({
            "v": 0, "kind": "commit", "group_id": w.id, "epoch": built.epoch,
            "msg_id": built.msg_id, "sender": w.node.mailbox(),
            "ct": agentconnect_core::encoding::b64(&built.commit),
        });
        let merged = in_core(&w, |c, g| g.confirm_pending_commit(c, &built.msg_id));
        let removal = (env, Event::OwnCommitConfirmed(merged));
        w.theirs.process(&w.them, &built.commit).unwrap();
        let (_, out) = w.their_add(2);
        let add = (their_env(&w, &out), applies(&w, &out));
        Self {
            w,
            third,
            removal,
            add,
        }
    }

    /// The cleanup is queued, and what it builds takes the role away.
    fn loses_the_role(self) {
        let Self { mut w, third, .. } = self;
        assert!(w.theirs.policy().unwrap().admins.contains(&third));
        let queued = cleanups(&w);
        let [queued] = queued.as_slice() else {
            panic!("one cleanup is queued: {queued:?}");
        };
        let built = Committer::new(&w.node).build(&w.id, queued).unwrap();
        assert!(!w.after(&built).admins.contains(&third));
    }
}

/// The queued commits that take departed roles away.
pub(super) fn cleanups(w: &World) -> Vec<Json> {
    w.node
        .stored(|tx| store::outbox::in_state(tx, "queued"))
        .unwrap()
        .into_iter()
        .filter_map(|row| row.payload.get("intent").cloned())
        .filter(|i| i.get("type") == Some(&Json::from("drop_roles")))
        .collect()
}

pub(super) fn in_core<R>(
    w: &World,
    f: impl FnOnce(
        &agentconnect_core::group::Client<agentconnect_core::SqliteStore>,
        &mut agentconnect_core::group::Group,
    ) -> agentconnect_core::Result<R>,
) -> R {
    let databases = w.node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    let gid = b64_decode(&w.id, "group_id").unwrap();
    f(&client, &mut client.load_group(&gid).unwrap().unwrap()).unwrap()
}

/// The node's core applies their commit `out`.
pub(super) fn applies(w: &World, out: &CommitOut) -> Event {
    in_core(w, |c, g| g.process(c, &out.commit))
}

pub(super) fn their_env(w: &World, out: &CommitOut) -> Value {
    w.forwarded("commit", out.epoch, &out.msg_id, &out.commit)
}

/// The node records what follows from the commit in `env`.
pub(super) async fn follows(w: &World, env: &Value, event: &Event) {
    let event = crate::node::event::event_value(event, false);
    crate::receive::finish(&w.node, env, &event, false, "receive")
        .await
        .unwrap();
}

/// The Add is applied before the removal was followed: the member still loses
/// its role. Regression: the removal's follow-up found the member in the
/// group, so it recorded no departure and the member stayed an admin.
#[tokio::test]
async fn an_admin_added_back_before_its_removal_is_followed_loses_the_role() {
    let it = AddedBack::new().await;
    follows(&it.w, &it.removal.0, &it.removal.1).await;
    follows(&it.w, &it.add.0, &it.add.1).await;
    it.loses_the_role();
}

/// The same when the removal's follow-up failed and is tried again after the
/// Add's.
#[tokio::test]
async fn an_admin_added_back_whose_removal_is_followed_last_loses_the_role() {
    let it = AddedBack::new().await;
    follows(&it.w, &it.add.0, &it.add.1).await;
    follows(&it.w, &it.removal.0, &it.removal.1).await;
    it.loses_the_role();
}

/// Another instance of an admin that is in the group takes nothing from it.
#[tokio::test]
async fn an_admins_second_instance_changes_no_role() {
    let mut w = World::new().await;
    let (third, out) = w.their_add(1);
    follows(&w, &their_env(&w, &out), &applies(&w, &out)).await;
    let mut policy = w.theirs.policy().unwrap();
    policy.admins = vec![third.clone()];
    let out = w.theirs.set_policy(&w.them, &policy).unwrap();
    w.theirs
        .confirm_pending_commit(&w.them, &out.msg_id)
        .unwrap();
    follows(&w, &their_env(&w, &out), &applies(&w, &out)).await;
    let (_, out) = w.their_add(2);
    follows(&w, &their_env(&w, &out), &applies(&w, &out)).await;
    let kept = w
        .node
        .stored(|tx| store::kv::get(tx, &format!("departed_roles/{}", w.id)))
        .unwrap();
    assert_eq!(kept.unwrap_or_default(), "");
}

/// The owner may name a moderator before it joins: joining takes nothing from
/// it. Regression: it was taken for one that came back with its old role.
#[tokio::test]
async fn a_moderator_named_before_it_joins_stays_the_moderator() {
    let mut w = World::new().await;
    let mut policy = w.theirs.policy().unwrap();
    policy.owner = w.node.me();
    policy.admins = vec![w.them.instance().identity().to_owned()];
    policy.invite = InvitePermission::Admins;
    let named = agentconnect_core::Identity::generate(&agentconnect_core::Rng::for_test(
        "node/policy commit third",
    ));
    policy.floor_moderator = Some(named.unwrap().id());
    let out = w.theirs.set_policy(&w.them, &policy).unwrap();
    w.theirs
        .confirm_pending_commit(&w.them, &out.msg_id)
        .unwrap();
    follows(&w, &their_env(&w, &out), &applies(&w, &out)).await;
    let (third, out) = w.their_add(1);
    assert_eq!(policy.floor_moderator.as_ref(), Some(&third));
    follows(&w, &their_env(&w, &out), &applies(&w, &out)).await;
    assert_eq!(cleanups(&w), []);
}

/// A member that is made an admin right after it was added keeps the role,
/// also when both commits were applied before the first was followed.
#[tokio::test]
async fn a_role_granted_right_after_the_add_is_kept() {
    for together in [false, true] {
        let mut w = World::new().await;
        let mut policy = w.theirs.policy().unwrap();
        let them = std::mem::replace(&mut policy.owner, w.node.me());
        policy.admins = vec![them];
        policy.invite = InvitePermission::Admins;
        let out = w.theirs.set_policy(&w.them, &policy).unwrap();
        w.theirs
            .confirm_pending_commit(&w.them, &out.msg_id)
            .unwrap();
        follows(&w, &their_env(&w, &out), &applies(&w, &out)).await;

        let (third, out) = w.their_add(1);
        let add = (their_env(&w, &out), applies(&w, &out));
        if !together {
            follows(&w, &add.0, &add.1).await;
        }
        let intent = json!({"type": "role", "identity": third, "role": "admin"});
        let built = Committer::new(&w.node)
            .build(&w.id, &Json::from(&intent))
            .unwrap();
        let merged = in_core(&w, |c, g| g.confirm_pending_commit(c, &built.msg_id));
        let env = json!({
            "v": 0, "kind": "commit", "group_id": w.id, "epoch": built.epoch,
            "msg_id": built.msg_id, "sender": w.node.mailbox(),
            "ct": agentconnect_core::encoding::b64(&built.commit),
        });
        if together {
            follows(&w, &add.0, &add.1).await;
            assert_eq!(cleanups(&w), []);
        }
        follows(&w, &env, &Event::OwnCommitConfirmed(merged)).await;
        assert_eq!(cleanups(&w), []);
        let kept = w
            .node
            .stored(|tx| store::kv::get(tx, &format!("departed_roles/{}", w.id)))
            .unwrap();
        assert_eq!(kept.unwrap_or_default(), "", "together: {together}");
        assert!(w.after(&built).admins.contains(&third));
    }
}
