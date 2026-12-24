//! The owner's removal of a member with a role takes the role in the same
//! commit, whatever became of the member before the commit is built.

use agentconnect_core::policy::{InvitePermission, RemovePermission};
use serde_json::json;

use super::order_tests::{applies, follows, in_core, their_env};
use super::*;
use crate::node::mismatch_leave::tests::World;

/// A group the node owns, whose other member and a third are admins; the
/// third is the floor's moderator too.
async fn owned() -> (World, String) {
    let mut w = World::new().await;
    let (third, out) = w.their_add(1);
    follows(&w, &their_env(&w, &out), &applies(&w, &out)).await;
    let mut policy = w.theirs.policy().unwrap();
    let them = std::mem::replace(&mut policy.owner, w.node.me());
    policy.admins = vec![them, third.clone()];
    policy.floor_moderator = Some(third.clone());
    policy.invite = InvitePermission::Admins;
    policy.remove = RemovePermission::Admins;
    let out = w.theirs.set_policy(&w.them, &policy).unwrap();
    lands(&mut w, &out).await;
    (w, third)
}

/// Their commit lands everywhere, and the node records what follows.
async fn lands(w: &mut World, out: &CommitOut) {
    w.theirs
        .confirm_pending_commit(&w.them, &out.msg_id)
        .unwrap();
    follows(w, &their_env(w, out), &applies(w, out)).await;
}

fn instances(w: &World, identity: &str) -> Vec<String> {
    in_core(w, |_, g| g.members())
        .iter()
        .filter(|m| m.identity == identity)
        .map(agentconnect_core::group::MemberInfo::instance_id_hex)
        .collect()
}

fn intents(third: &str, instances: &[String]) -> [Json; 2] {
    [
        Json::from(&json!({"type": "remove", "identity": third})),
        Json::from(&json!({
            "type": "remove_instances", "identity": third, "instances": instances
        })),
    ]
}

fn builds(w: &World, intent: &Json) -> Built {
    Committer::new(&w.node).build(&w.id, intent).unwrap()
}

/// What the other member sees once the node's commit lands: whether the third
/// is in the group, and whether it holds either role.
fn seen(w: &mut World, built: &Built, third: &str) -> (bool, bool, bool) {
    let policy = w.after(built);
    let members = w.theirs.members().unwrap();
    (
        members.iter().any(|m| m.identity == third),
        policy.admins.iter().any(|a| a == third),
        policy.floor_moderator.as_deref() == Some(third),
    )
}

#[tokio::test]
async fn a_removal_takes_the_roles_with_it() {
    for which in [0, 1] {
        let (mut w, third) = owned().await;
        let intent = &intents(&third, &instances(&w, &third))[which];
        let built = builds(&w, intent);
        assert_eq!(seen(&mut w, &built, &third), (false, false, false));
    }
}

/// A crash right after the core built the commit, before the row kept it: the
/// start discards it. Neither the member nor a role has gone by then, and the
/// commit built again takes both, also if the member went meanwhile.
#[tokio::test]
async fn a_removal_built_and_never_stored_leaves_both_for_the_next_try() {
    for gone in [false, true] {
        let (mut w, third) = owned().await;
        let intent = &intents(&third, &[])[0];
        let _lost = builds(&w, intent);
        let held = |w: &World| {
            let policy = in_core(w, |_, g| g.policy());
            (
                !instances(w, &third).is_empty(),
                policy.admins.contains(&third),
                policy.floor_moderator.as_ref() == Some(&third),
            )
        };
        assert_eq!(held(&w), (true, true, true));
        Committer::new(&w.node).discard_pending_commit(&w.id);
        assert_eq!(held(&w), (true, true, true));
        if gone {
            let out = w.theirs.remove(&w.them, &third).unwrap();
            lands(&mut w, &out).await;
        }
        let built = builds(&w, intent);
        assert_eq!(seen(&mut w, &built, &third), (false, false, false));
    }
}

/// Another admin's removal landed first. Regression: the owner's had nobody
/// left to remove, so it failed and the roles stayed.
#[tokio::test]
async fn a_removal_that_comes_second_still_takes_the_roles() {
    for which in [0, 1] {
        let (mut w, third) = owned().await;
        let intent = &intents(&third, &instances(&w, &third))[which];
        let out = w.theirs.remove(&w.them, &third).unwrap();
        lands(&mut w, &out).await;
        assert!(w.theirs.policy().unwrap().admins.contains(&third));
        let built = builds(&w, intent);
        assert_eq!(seen(&mut w, &built, &third), (false, false, false));
    }
}

/// The member came back between: the removal is of who is there now, with the
/// roles. One of named instances finds none of them, and isn't built.
#[tokio::test]
async fn a_removal_built_after_the_member_came_back_takes_member_and_roles() {
    let (mut w, third) = owned().await;
    let [whole, named] = intents(&third, &instances(&w, &third));
    let out = w.theirs.remove(&w.them, &third).unwrap();
    lands(&mut w, &out).await;
    let (_, out) = w.their_add(2);
    follows(&w, &their_env(&w, &out), &applies(&w, &out)).await;
    assert!(Committer::new(&w.node).build(&w.id, &named).is_err());
    let built = builds(&w, &whole);
    assert_eq!(seen(&mut w, &built, &third), (false, false, false));
}

/// Another instance came between the order and the commit: the identity stays,
/// and so do its roles.
#[tokio::test]
async fn a_removal_of_the_instances_there_were_keeps_the_roles_of_a_newer_one() {
    let (mut w, third) = owned().await;
    let [_, named] = intents(&third, &instances(&w, &third));
    let (_, out) = w.their_add(2);
    follows(&w, &their_env(&w, &out), &applies(&w, &out)).await;
    let built = builds(&w, &named);
    assert_eq!(seen(&mut w, &built, &third), (true, true, true));
}

/// `groups.cleanup_departed_roles = false` leaves the roles in place here too.
#[tokio::test]
async fn without_the_cleanup_a_removal_leaves_the_roles() {
    let (mut w, third) = owned().await;
    w.node.cleanup_departed_roles = false;
    let built = builds(&w, &intents(&third, &[])[0]);
    assert_eq!(seen(&mut w, &built, &third), (false, true, true));
}

/// A member that is gone with a role left can be made a plain member by hand,
/// also where its departure was never recorded, and nothing else.
#[tokio::test]
async fn the_role_of_one_that_is_gone_is_taken_by_hand() {
    let (mut w, third) = owned().await;
    let out = w.theirs.remove(&w.them, &third).unwrap();
    lands(&mut w, &out).await;
    w.node
        .transact(None, |t| {
            t.stored(|tx| store::kv::set(tx, &format!("departed_roles/{}", w.id), "{}"))?;
            let host = crate::node::groups::GroupsHost::new(t);
            let refused = crate::groups::set_role(&host, &w.id, &third, "admin").unwrap_err();
            assert!(format!("{refused:?}").contains("not_found"), "{refused:?}");
            let done = crate::groups::set_role(&host, &w.id, &third, "member").unwrap();
            assert_eq!(done, "committing");
            Ok(())
        })
        .unwrap();
    let queued = super::order_tests::cleanups(&w).pop().unwrap();
    let built = builds(&w, &queued);
    assert_eq!(seen(&mut w, &built, &third), (false, false, false));
}
