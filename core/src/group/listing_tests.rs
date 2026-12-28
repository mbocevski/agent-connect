//! What a leaf that lists `ac_resync` means for its group (ADR-014, "From when
//! on" and "Members on 0.2.x"): beside one that doesn't, an instance keeps no
//! old key of its own leaf, since it couldn't use it.

use std::sync::Arc;

use super::leaf_key_tests::{C, World, client};
use super::resync_ask::tests::{answered, ask, back};
use super::resync_commit_tests::{FAR, answer, deliver, mailbox, missed_by, world};
use super::*;
use crate::clock::FakeClock;
use crate::policy::InvitePermission;
use crate::resync::MAX_LEAVES;

/// An instance as an earlier version has it: it keeps nothing either.
fn older(label: &str) -> C {
    let mut c = client(label, &Arc::new(FakeClock::default()));
    c.list_as_0_2_0_for_testing();
    c.keep_leaf_keys_for_testing(false);
    c
}

/// Members 0 and 1, and member 2 on an earlier version. Nothing is kept yet.
fn with_an_older_one(label: &str) -> World {
    let mut w = World::of(&[&format!("{label}-a"), &format!("{label}-b")]);
    w.join(older(&format!("{label}-old")));
    w.all_heard();
    assert_eq!(w.kept(0), 0);
    w
}

fn upgrade(w: &mut World, i: usize) {
    w.cs[i].list_as_now_for_testing();
    w.cs[i].list_resync_for_testing();
    w.cs[i].keep_leaf_keys_for_testing(true);
}

fn keeps_keys(w: &World, i: usize) -> bool {
    w.gs[i].own_leaf(&w.cs[i]).unwrap().keeps_keys
}

/// Whatever the relay says about an own commit.
#[test]
fn no_key_is_kept_beside_a_leaf_that_doesnt_list_it() {
    let mut w = with_an_older_one("beside");
    assert!(!keeps_keys(&w, 0));
    let out = w.update(0);
    assert!(!keeps_keys(&w, 0), "nor that of the pending commit");
    w.accept_alone(0, &out);
    assert_eq!(w.kept(0), 0);
    w.update(0);
    w.discard(0);
    assert_eq!(w.kept(0), 0);
    assert_eq!(w.gs[0].changes_unseen(&w.cs[0]).unwrap(), None);

    // A commit of another member that ends the own one's epoch.
    let mut w = with_an_older_one("loses");
    w.update(0);
    let out = w.update(1);
    w.accept(1, &out);
    assert_eq!(w.kept(0), 0);

    // It counts from the older one's own first commit on.
    upgrade(&mut w, 2);
    assert!(!keeps_keys(&w, 0));
    let out = w.update(2);
    w.accept(2, &out);
    assert!(keeps_keys(&w, 0));
    let out = w.update(0);
    w.accept_alone(0, &out);
    assert_eq!(w.kept(0), 1);
    assert!(w.opens(0, 1));
}

/// The relay may lie about the very commit that brings the own capability.
#[test]
fn the_own_leaf_doesnt_count() {
    for refused in [false, true] {
        let mut w = with_an_older_one("own");
        let other = w.gs[1].own_leaf_index();
        let out = w.gs[0].remove_instances(&w.cs[0], &[other]).unwrap();
        w.accept(0, &out);
        w.all_heard();
        // Member 2 is the only one that didn't list it, and upgrades now.
        upgrade(&mut w, 2);
        assert!(keeps_keys(&w, 2));
        let out = w.update(2);
        assert!(keeps_keys(&w, 2));
        if refused {
            w.discard(2);
        } else {
            w.accept_alone(2, &out);
        }
        assert_eq!(w.kept(2), 1);
    }
}

/// The view before the commit or the one after it is enough, as nobody may ever
/// see the commit, or everybody. So is that of the last epoch in which another
/// member was heard, which a request goes by.
#[test]
fn one_view_in_which_the_others_list_it_is_enough() {
    for refused in [false, true] {
        // It removes the last one that doesn't.
        let mut w = with_an_older_one("last");
        let old = w.gs[2].own_leaf_index();
        let out = w.gs[0].remove_instances(&w.cs[0], &[old]).unwrap();
        assert!(keeps_keys(&w, 0));
        if refused {
            w.discard(0);
            assert!(!keeps_keys(&w, 0), "it is still there");
        } else {
            w.accept_alone(0, &out);
        }
        assert_eq!(w.kept(0), 1);

        // It adds the first one.
        let mut w = World::of(&["first-a", "first-b", "first-c"]);
        let (_, out) = w.commit_add(&older("first-old"));
        assert!(keeps_keys(&w, 0));
        if refused {
            w.discard(0);
            assert_eq!(w.kept(0), 1);
            continue;
        }
        w.accept(0, &out);
        assert_eq!(w.kept(0), 1);
        assert!(keeps_keys(&w, 0), "nobody was heard since");
        // Once somebody is, the next commit keeps none, and what was kept before
        // stays: this decides what is kept, never what is erased.
        w.hear(0, 1);
        assert!(!keeps_keys(&w, 0));
        let out = w.update(0);
        w.accept_alone(0, &out);
        assert_eq!(w.kept(0), 1);
    }
}

/// Member 0 asks, and member 1 lets it back in: the request names the leaf that
/// the group has, and its key is there to open the Welcome.
fn can_come_back(w: &mut World) {
    let asked = w.gs[0].request_resync(&w.cs[0], 7 * 24 * 3600).unwrap();
    let sender = mailbox(w, 0);
    let opened = w.gs[1]
        .open_resync(&w.cs[1], &sender, asked.epoch, &asked.ct)
        .unwrap()
        .unwrap();
    answer(w, 1, &opened).unwrap();
    assert!(w.opens(0, 1));
}

/// Everyone sees that an older instance was added, but not the next own commit.
/// Once that instance is upgraded, the way back is open.
#[test]
fn a_key_is_kept_after_an_own_add_of_an_older_one() {
    let mut w = world(&["then-a", "then-b", "then-c"]);
    w.all_heard();
    w.join(older("then-old"));
    let out = w.update(0);
    w.accept_alone(0, &out);
    upgrade(&mut w, 3);
    w.cs[3].end_resync_at_for_testing(FAR);
    let out = w.update(3);
    deliver(&mut w, &out, &[0, 3]);
    w.accept_alone(3, &out);
    can_come_back(&mut w);
}

/// With many old keys an Add brings none, so the next commit replaces the leaf
/// that the group has. The relay delivers neither.
#[test]
fn a_key_is_kept_after_an_add_that_renewed_no_leaf() {
    let mut w = world(&["many-a", "many-b", "many-c"]);
    w.all_heard();
    w.fill(QUIET_AT_KEYS);
    let (_, out) = w.commit_add(&older("many-old"));
    w.accept_alone(0, &out);
    assert!(w.opens(0, 1));
    let out = w.update(0);
    w.accept_alone(0, &out);
    missed_by(&mut w, 0, 1);
    can_come_back(&mut w);
}

/// An unconfirmed group may be one that the relay and a member made up. The one
/// from before counts, whoever is added since, by itself or by another.
#[test]
fn a_key_is_kept_in_an_unconfirmed_group() {
    for by in [0, 2] {
        let mut w = world(&["made-a", "made-b", "made-c"]);
        let admin = w.cs[2].instance().identity().to_owned();
        let policy = GroupPolicy {
            admins: vec![admin],
            invite: InvitePermission::Admins,
            ..w.gs[0].policy().unwrap()
        };
        let out = w.gs[0].set_policy(&w.cs[0], &policy).unwrap();
        w.accept(0, &out);
        w.all_heard();
        missed_by(&mut w, 0, 1);
        let asked = ask(&mut w, 0);
        let welcome = answered(&mut w, 1, 0, &asked);
        back(&mut w, 0, &welcome, "made");

        w.cs.swap(0, by);
        w.gs.swap(0, by);
        let (_, out) = w.commit_add(&older("made-old"));
        w.cs.swap(0, by);
        w.gs.swap(0, by);
        if by == 0 {
            w.accept_alone(0, &out);
        } else {
            w.gs[0].process(&w.cs[0], &out.commit).unwrap();
        }
        for _ in 0..2 {
            let out = w.update(0);
            w.accept_alone(0, &out);
            assert!(w.opens(0, 1));
        }
        can_come_back(&mut w);
    }
}

/// A message may come late from the epoch before, and then a request goes by
/// that one.
#[test]
fn a_key_is_kept_if_a_view_still_held_allows_it() {
    let mut w = with_an_older_one("late");
    let old = w.gs[2].own_leaf_index();
    let out = w.gs[0].remove_instances(&w.cs[0], &[old]).unwrap();
    w.accept(0, &out);
    let late = w.sealed(1);
    let (_, out) = w.commit_add(&older("late-more"));
    w.accept_alone(0, &out);
    let kept = w.kept(0);
    w.update(0);
    w.discard(0);
    assert_eq!(w.kept(0), kept + 1);
    w.gs[0].process(&w.cs[0], &late).unwrap();
    assert!(w.gs[0].request_resync(&w.cs[0], 3600).is_ok());
}

/// A removal of one of two that don't list it changes nothing, nor does one
/// that brings another of the kind.
#[test]
fn a_commit_that_leaves_one_that_doesnt_list_it_keeps_no_key() {
    let mut w = with_an_older_one("two");
    w.join(older("two-more"));
    w.all_heard();
    let old = w.gs[2].own_leaf_index();
    let out = w.gs[0].remove_instances(&w.cs[0], &[old]).unwrap();
    assert!(!keeps_keys(&w, 0));
    w.accept_alone(0, &out);
    assert_eq!(w.kept(0), 0);
}

/// Nor does one commit that removes the last such member and adds another. One
/// that adds a member that lists it does.
#[test]
fn a_member_that_comes_with_the_removal_counts() {
    for lists_it in [false, true] {
        let mut w = with_an_older_one("both");
        let new = if lists_it {
            client("both-new", &Arc::new(FakeClock::default()))
        } else {
            older("both-new")
        };
        let bytes = new.new_key_package().unwrap();
        let old = LeafNodeIndex::new(w.gs[2].own_leaf_index());
        let (c, g) = (&w.cs[0], &mut w.gs[0]);
        let (package, _) = validate_key_package(c.provider.crypto(), &bytes).unwrap();
        let signer = c.signer();
        g.mls
            .commit_builder()
            .propose_adds([package])
            .propose_removals([old])
            .load_psks(c.provider.storage())
            .unwrap()
            .build(c.provider.rand(), c.provider.crypto(), &signer, |_| true)
            .unwrap()
            .stage_commit(&c.provider)
            .unwrap();
        assert_eq!(keeps_keys(&w, 0), lists_it);
    }
}

/// Members that never heard of `ac_resync` take a leaf that lists it, and once
/// one doesn't list it, another may stop to as well.
#[test]
fn a_group_of_an_earlier_version_takes_the_new_leaf() {
    let clock = Arc::new(FakeClock::default());
    let mut owner = client("stored-a", &clock);
    owner.list_as_0_2_0_for_testing();
    owner.keep_leaf_keys_for_testing(false);
    let mut w = World::new(owner, None);
    w.join(older("stored-b"));
    w.join(older("stored-c"));
    let gid = w.gs[1].group_id().to_vec();
    w.gs[1] = w.cs[1].load_group(&gid).unwrap().unwrap();
    upgrade(&mut w, 1);
    assert!(!w.gs[1].own_leaf(&w.cs[1]).unwrap().is_current);
    let out = w.update(1);
    w.accept(1, &out);
    assert!(w.gs[1].own_leaf(&w.cs[1]).unwrap().is_current);
    for g in &w.gs {
        assert_eq!(g.members_without_resync().unwrap().len(), 2);
    }
    // Back to the earlier version, which everyone takes too.
    w.cs[1].list_as_0_2_0_for_testing();
    let out = w.update(1);
    w.accept(1, &out);
    for g in &w.gs {
        assert_eq!(g.members_without_resync().unwrap().len(), 3);
    }
}

/// An instance that renewed its leaf after an earlier upgrade has to do so once
/// more: a leaf that lists all that version had isn't enough.
#[test]
fn a_leaf_renewed_after_an_earlier_upgrade_is_to_be_renewed_again() {
    let mut w = World::of(&["again-a"]);
    w.join(older("again-b"));
    let own = |w: &World| {
        let leaf = w.gs[1].own_leaf(&w.cs[1]).unwrap();
        (leaf.is_current, leaf.lacks_resync)
    };
    w.cs[1].list_as_now_for_testing();
    let out = w.update(1);
    w.accept(1, &out);
    assert_eq!(own(&w), (true, false), "this version has no `ac_resync`");
    upgrade(&mut w, 1);
    assert_eq!(own(&w), (false, true));
    let out = w.update(1);
    w.accept(1, &out);
    assert_eq!(own(&w), (true, false));
}

/// Whether every member sees that `who` runs in a browser and takes a re-sync.
fn sees_a_browser_that_lists_it(w: &World, who: usize) -> bool {
    let index = LeafNodeIndex::new(w.gs[who].own_leaf_index());
    w.gs.iter().all(|g| {
        let leaf = g.mls.public_group().leaf(index).unwrap();
        lists(leaf, EXT_RESYNC) && lists(leaf, EXT_BROWSER)
    })
}

/// A browser's leaf lists what it is besides, and that keeps nobody out.
#[test]
fn a_device_comes_back_into_a_group_with_a_browser() {
    let mut w = world(&["browser-a", "browser-b", "browser-c"]);
    let mut web = client("browser-web", &Arc::new(FakeClock::default())).in_a_browser();
    web.list_resync_for_testing();
    web.end_resync_at_for_testing(FAR);
    w.join(web);
    w.all_heard();
    assert!(sees_a_browser_that_lists_it(&w, 3));

    missed_by(&mut w, 1, 0);
    let asked = ask(&mut w, 1);
    // The browser answers: it is a member like any other.
    let welcome = answered(&mut w, 3, 1, &asked);
    let by = back(&mut w, 1, &welcome, "browser-back");
    assert_eq!(by.leaf_index, w.gs[3].own_leaf_index());
    w.all_heard();
    // And the browser comes back itself, still as one.
    missed_by(&mut w, 3, 0);
    let asked = ask(&mut w, 3);
    let welcome = answered(&mut w, 0, 3, &asked);
    back(&mut w, 3, &welcome, "browser-back-too");
    w.all_heard();
    assert!(sees_a_browser_that_lists_it(&w, 3));
}

/// While a group of 30 is set up, its owner stays far from the number of keys
/// at which its person is told, even if each of the others speaks only once,
/// right after it joined.
#[test]
fn setting_up_a_group_for_thirty_stays_far_from_the_notice() {
    let mut w = World::of(&["thirty-0"]);
    for i in 1..30 {
        let joiner = client(&format!("thirty-{i}"), &Arc::new(FakeClock::default()));
        let hi = w.join_alone(&joiner);
        w.gs[0].process(&w.cs[0], &hi).unwrap();
        let unseen = w.gs[0].changes_unseen(&w.cs[0]).unwrap();
        let keys = unseen.map_or(0, |u| u.leaf_keys);
        assert!(keys <= i && keys < QUIET_AT_KEYS / 2, "{keys} after {i}");
    }
}

/// Two members that were there from the start say nothing, and others come and
/// go. Whoever joins later shows nothing about those two. A round brings two
/// keys, and from 64 on one, as an Add brings none then. The human is told in
/// the 32nd round, and would be again in the 223rd. The key of the leaf that the
/// silent ones know is there in the end.
#[test]
fn rounds_of_a_join_and_a_removal_end_at_the_limit_with_the_first_key() {
    let mut w = World::of(&["rounds-0", "rounds-silent-1", "rounds-silent-2"]);
    let known = w.gs[0].leaf_key_hashes(&w.cs[0]).unwrap();
    assert_eq!(known.len(), 1);
    let keys = |w: &World| {
        let unseen = w.gs[0].changes_unseen(&w.cs[0]).unwrap();
        unseen.unwrap().leaf_keys
    };
    for round in 1..=40 {
        let guest = client(&format!("rounds-{round}"), &Arc::new(FakeClock::default()));
        let hi = w.join_alone(&guest);
        w.gs[0].process(&w.cs[0], &hi).unwrap();
        let out = w.gs[0].remove(&w.cs[0], guest.instance().identity());
        w.accept_alone(0, &out.unwrap());
        let expected = if round < 32 {
            1 + 2 * round
        } else {
            33 + round
        };
        assert_eq!(keys(&w), expected, "round {round}");
    }
    // The rest without the joins, which bring no key.
    for round in 41..=223 {
        let out = w.update(0);
        w.accept_alone(0, &out);
        assert_eq!(keys(&w), 33 + round);
    }
    assert_eq!(keys(&w), MAX_LEAVES);
    // One more pushes out another than the first.
    let out = w.update(0);
    w.accept_alone(0, &out);
    let kept = w.gs[0].leaf_key_hashes(&w.cs[0]).unwrap();
    assert_eq!((kept.len(), kept[1]), (MAX_LEAVES, known[0]));
    assert!(w.opens(0, 1) && w.opens(0, 2));
}
