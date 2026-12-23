//! The owner's removal of an identity's last instance takes its roles away
//! in the same commit (SPEC §9.2, "Departed roles"): there is no epoch in
//! which it is gone and its role is left.

mod common;

use agentconnect_core::policy::Succession;
use agentconnect_core::{CommitOut, Error, Group, GroupPolicy};
use common::*;

/// Every group but the committer's merges `out`, and the committer confirms.
fn land(peers: &[Peer], groups: &mut [Group], by: usize, out: &CommitOut) {
    for (i, g) in groups.iter_mut().enumerate() {
        if i == by {
            g.confirm_pending_commit(&peers[i].client, &out.msg_id)
                .unwrap();
        } else if g.is_active() {
            g.process(&peers[i].client, &out.commit).unwrap();
        }
    }
}

fn set(peers: &[Peer], groups: &mut [Group], change: impl FnOnce(&mut GroupPolicy)) {
    let mut policy = groups[0].policy().unwrap();
    change(&mut policy);
    let out = groups[0].set_policy(&peers[0].client, &policy).unwrap();
    land(peers, groups, 0, &out);
}

/// The owner, a plain admin and the admin that goes, who moderates too.
fn owner_and_two_admins() -> (Vec<Peer>, Vec<Group>) {
    let (peers, mut groups) = group_of(3, &clock());
    let ids: Vec<String> = peers.iter().map(|p| p.identity.id()).collect();
    set(&peers, &mut groups, |p| {
        p.admins = vec![ids[1].clone(), ids[2].clone()];
        p.floor_moderator = Some(ids[2].clone());
        p.remove = agentconnect_core::policy::RemovePermission::Admins;
        p.invite = agentconnect_core::policy::InvitePermission::Admins;
    });
    (peers, groups)
}

/// `g`'s policy names `gone` in no role, and nothing else changed.
fn without(g: &Group, before: &GroupPolicy, gone: &str) {
    let expected = GroupPolicy {
        admins: before
            .admins
            .iter()
            .filter(|a| *a != gone)
            .cloned()
            .collect(),
        floor_moderator: before.floor_moderator.clone().filter(|m| m != gone),
        ..before.clone()
    };
    assert_ne!(&expected, before);
    assert_eq!(g.policy().unwrap(), expected);
}

#[test]
fn the_owners_removal_takes_both_roles_in_one_commit() {
    let (peers, mut groups) = owner_and_two_admins();
    let (gone, before) = (peers[2].identity.id(), groups[0].policy().unwrap());
    let epoch = groups[0].epoch();
    let out = groups[0]
        .remove_and_drop_roles(&peers[0].client, &gone)
        .unwrap();
    land(&peers, &mut groups, 0, &out);
    assert_eq!(groups[1].epoch(), epoch + 1);
    for g in &groups[..2] {
        assert!(g.members().unwrap().iter().all(|m| m.identity != gone));
        without(g, &before, &gone);
    }
    assert!(!groups[2].is_active());
}

/// The one to remove went another way first: the role alone is taken.
#[test]
fn one_that_is_gone_already_still_loses_its_roles() {
    let (peers, mut groups) = owner_and_two_admins();
    let (gone, before) = (peers[2].identity.id(), groups[0].policy().unwrap());
    let out = groups[1].remove(&peers[1].client, &gone).unwrap();
    land(&peers, &mut groups, 1, &out);
    assert_eq!(groups[0].policy().unwrap(), before, "an admin's takes none");
    let out = groups[0]
        .remove_and_drop_roles(&peers[0].client, &gone)
        .unwrap();
    land(&peers, &mut groups, 0, &out);
    without(&groups[1], &before, &gone);
    // With no role left there is nothing to do, as for any stranger.
    assert_eq!(
        groups[0].remove_and_drop_roles(&peers[0].client, &gone),
        Err(Error::UnknownMember)
    );
}

#[test]
fn an_identity_that_keeps_an_instance_keeps_its_roles() {
    let clock = clock();
    let (mut peers, mut groups) = owner_and_two_admins();
    let second = replica(&peers[2].identity, 77, &clock);
    let (g, out) = join(&peers[0], &mut groups[0], &second);
    for i in 1..3 {
        groups[i].process(&peers[i].client, &out.commit).unwrap();
    }
    groups.push(g);
    peers.push(second);
    let before = groups[0].policy().unwrap();
    let (first, second) = (groups[2].own_leaf_index(), groups[3].own_leaf_index());
    let out = groups[0]
        .remove_instances_and_drop_roles(&peers[0].client, &[first])
        .unwrap();
    land(&peers, &mut groups, 0, &out);
    assert_eq!(groups[1].policy().unwrap(), before, "one instance is left");
    let out = groups[0]
        .remove_instances_and_drop_roles(&peers[0].client, &[second])
        .unwrap();
    land(&peers, &mut groups, 0, &out);
    without(&groups[1], &before, &peers[2].identity.id());
}

/// Only the owner may change roles, so an admin's removal is a plain one.
#[test]
fn an_admins_removal_changes_no_role() {
    let (peers, mut groups) = owner_and_two_admins();
    let before = groups[0].policy().unwrap();
    let out = groups[1]
        .remove_and_drop_roles(&peers[1].client, &peers[2].identity.id())
        .unwrap();
    land(&peers, &mut groups, 1, &out);
    assert_eq!(groups[0].policy().unwrap(), before);
    assert_eq!(
        groups[1].remove_and_drop_roles(&peers[1].client, &peers[2].identity.id()),
        Err(Error::UnknownMember)
    );
}

/// A leave the owner commits takes the roles too, alone or beside a removal.
#[test]
fn a_leave_the_owner_commits_takes_the_roles() {
    let (peers, mut groups) = owner_and_two_admins();
    let before = groups[0].policy().unwrap();
    let leave = groups[2].propose_leave(&peers[2].client).unwrap();
    for i in 0..2 {
        groups[i].process(&peers[i].client, &leave).unwrap();
    }
    let out = groups[0]
        .commit_pending_proposals_and_drop_roles(&peers[0].client)
        .unwrap();
    land(&peers, &mut groups, 0, &out);
    without(&groups[1], &before, &peers[2].identity.id());

    let (peers, mut groups) = owner_and_two_admins();
    let leave = groups[2].propose_leave(&peers[2].client).unwrap();
    for i in 0..2 {
        groups[i].process(&peers[i].client, &leave).unwrap();
    }
    let out = groups[0]
        .remove_and_drop_roles(&peers[0].client, &peers[1].identity.id())
        .unwrap();
    land(&peers, &mut groups, 0, &out);
    let after = groups[0].policy().unwrap();
    assert_eq!((after.admins, after.floor_moderator), (vec![], None));
}

/// The owner may name a moderator before it joins: another member's removal
/// takes nothing from it.
#[test]
fn a_moderator_that_hasnt_joined_yet_keeps_its_role() {
    let (peers, mut groups) = owner_and_two_admins();
    let named = peer(400, &clock()).identity.id();
    set(&peers, &mut groups, |p| {
        p.floor_moderator = Some(named.clone());
    });
    let out = groups[0]
        .remove_and_drop_roles(&peers[0].client, &peers[2].identity.id())
        .unwrap();
    land(&peers, &mut groups, 0, &out);
    let after = groups[1].policy().unwrap();
    assert_eq!(after.admins, vec![peers[1].identity.id()]);
    assert_eq!(after.floor_moderator, Some(named));
}

/// The commit for one that went another way first takes its role and nobody
/// else's: not another admin's, not that of a moderator still to join.
#[test]
fn the_role_of_one_that_is_gone_goes_alone() {
    let (peers, mut groups) = owner_and_two_admins();
    let named = peer(400, &clock()).identity.id();
    set(&peers, &mut groups, |p| {
        p.floor_moderator = Some(named.clone());
    });
    let gone = peers[2].identity.id();
    let out = groups[1].remove(&peers[1].client, &gone).unwrap();
    land(&peers, &mut groups, 1, &out);
    let out = groups[0]
        .remove_and_drop_roles(&peers[0].client, &gone)
        .unwrap();
    land(&peers, &mut groups, 0, &out);
    let after = groups[1].policy().unwrap();
    assert_eq!(after.admins, vec![peers[1].identity.id()]);
    assert_eq!(after.floor_moderator, Some(named));
}

/// SPEC §9.2: an owner commit raises the round by one, whatever it changes.
#[test]
fn the_round_is_raised_once_with_succession_on() {
    let (peers, mut groups) = owner_and_two_admins();
    set(&peers, &mut groups, |p| {
        p.succession = Some(Succession { quorum: 1 });
        p.succession_round += 1;
    });
    let before = groups[0].policy().unwrap();
    let out = groups[0]
        .remove_and_drop_roles(&peers[0].client, &peers[2].identity.id())
        .unwrap();
    land(&peers, &mut groups, 0, &out);
    let after = groups[1].policy().unwrap();
    assert_eq!(after.succession_round, before.succession_round + 1);
    assert_eq!(after.vote_seq, before.vote_seq);
    assert_eq!(after.admins, vec![peers[1].identity.id()]);
}
