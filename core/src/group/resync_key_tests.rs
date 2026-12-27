//! The re-sync key of each epoch (SPEC §9.6), as a group goes through its
//! epochs: who has which, and that none is left once the instance is out.

use super::leaf_key_tests::World;
use super::*;
use crate::failpoint::Action;
use crate::provider::sealed::Backend as _;
use crate::resync::seal::{Outer, open_request, seal_request};
use crate::resync::tests::setup;

/// No column of any table.
const NOWHERE: [String; 0] = [];

/// Member `i`'s kept keys, by epoch.
fn kept(w: &World, i: usize) -> Vec<(u64, [u8; 32])> {
    let (store, gid) = (w.cs[i].store(), w.gs[i].group_id());
    let epochs = keys::epochs(store, gid).unwrap();
    let key = |e| *keys::get(store, gid, e).unwrap().unwrap().as_bytes();
    epochs.into_iter().map(|e| (e, key(e))).collect()
}

fn epochs(w: &World, i: usize) -> Vec<u64> {
    kept(w, i).into_iter().map(|(e, _)| e).collect()
}

fn first(w: &World, i: usize) -> Option<u64> {
    keys::first(w.cs[i].store(), w.gs[i].group_id()).unwrap()
}

/// As a store of a version that kept none of them.
fn forget(w: &World, i: usize) {
    keys::delete(w.cs[i].store(), w.gs[i].group_id()).unwrap();
}

fn keep(w: &mut World, on: bool) {
    for c in &mut w.cs {
        c.keep_epoch_keys_for_testing(on);
    }
}

/// An epoch without a key can't be named: nothing could be sealed for it.
#[test]
fn only_epochs_whose_key_is_there_are_named() {
    let mut w = World::of(&["a", "b"]);
    keep(&mut w, true);
    for _ in 0..3 {
        let out = w.update(0);
        w.accept(0, &out);
        w.hear(0, 1);
    }
    let named = w.gs[0].resync_epochs(&w.cs[0]).unwrap();
    assert!(named.len() > 2, "{named:?}");
    let gid = w.gs[0].group_id().to_vec();
    let mut key = crate::records::group_key("resync-key", &gid);
    key.extend(named[1].to_be_bytes());
    w.cs[0].store().put_record(&key, None).unwrap();
    let now = w.gs[0].resync_epochs(&w.cs[0]).unwrap();
    assert!(!now.contains(&named[1]));
    assert_eq!(now.len(), named.len() - 1);
}

/// Creating, joining, an own commit and another member's.
#[test]
fn a_client_keeps_none_unless_it_is_told_to() {
    let clock = Arc::new(crate::clock::FakeClock::default());
    let rng = Rng::for_test("resync-key-switch");
    let made = |label| {
        let rng = Rng::for_test(label);
        let identity = crate::identity::Identity::generate(&rng).unwrap();
        let instance = identity.create_instance(&rng, clock.as_ref()).unwrap();
        let store = crate::provider::MemoryStore::default();
        Client::new(store, rng, instance, clock.clone()).unwrap()
    };
    let (a, b) = (made("resync-key-a"), made("resync-key-b"));
    let mut ga = a.create_group("g", "p").unwrap();
    let hour = std::time::Duration::from_hours(1);
    let inv = Invite::create(&rng, clock.as_ref(), "r.example", hour).unwrap();
    let request = b.create_join_request(inv.secret(), "b").unwrap();
    let mailbox = &request.mailbox_id;
    let verified = a.verify_join_request(&request, &inv, mailbox).unwrap();
    let added = ga.add_member(&a, &verified, &inv, true).unwrap();
    ga.confirm_pending_commit(&a, &added.msg_id).unwrap();
    let meta = InviteMeta::expected(inv.secret().id(), "g", "p");
    let mut gb = b
        .join_from_wrapped_welcome(inv.secret(), &meta, &added.welcome.unwrap())
        .unwrap();
    let update = ga.update(&a).unwrap();
    ga.confirm_pending_commit(&a, &update.msg_id).unwrap();
    gb.process(&b, &update.commit).unwrap();
    for (c, g) in [(&a, &ga), (&b, &gb)] {
        assert_eq!(g.epoch(), 2);
        assert!(keys::epochs(c.store(), g.group_id()).unwrap().is_empty());
        assert_eq!(keys::first(c.store(), g.group_id()).unwrap(), None);
    }
}

/// While it is off nothing changes, and the first epoch stays what it was.
#[test]
fn keeping_can_be_switched_off_and_on_again() {
    let mut w = World::of(&["a", "b"]);
    assert_eq!(epochs(&w, 0), [0, 1]);
    keep(&mut w, false);
    for _ in 0..2 {
        let out = w.update(1);
        w.accept(1, &out);
    }
    assert_eq!((first(&w, 0), epochs(&w, 0)), (Some(0), vec![0, 1]));
    keep(&mut w, true);
    let out = w.update(1);
    w.accept(1, &out);
    assert_eq!((first(&w, 0), epochs(&w, 0)), (Some(0), vec![0, 1, 3, 4]));
}

#[test]
fn a_new_group_has_the_key_of_its_first_epoch() {
    let w = World::of(&["a"]);
    assert_eq!((first(&w, 0), epochs(&w, 0)), (Some(0), vec![0]));
}

/// The label and the context are the SPEC's.
#[test]
fn the_key_is_the_exporters() {
    let w = World::of(&["a", "b"]);
    let g = &w.gs[0];
    let secret = g
        .mls
        .export_secret(
            w.cs[0].provider.crypto(),
            "agentconnect/v0/resync",
            g.group_id(),
            32,
        )
        .unwrap();
    assert_eq!(kept(&w, 0)[1].1, secret.as_slice());
}

#[test]
fn members_have_the_same_key_for_each_epoch_they_share() {
    let mut w = World::of(&["a", "b", "c"]);
    for by in [0, 1, 2] {
        let out = w.update(by);
        w.accept(by, &out);
    }
    let all = kept(&w, 0);
    assert_eq!(epochs(&w, 0), [0, 1, 2, 3, 4, 5]);
    for (member, joined) in [(1, 1), (2, 2)] {
        assert_eq!(kept(&w, member), all[joined..], "since it joined");
        assert_eq!(first(&w, member), Some(joined as u64));
    }
    let different: BTreeSet<_> = all.iter().map(|(_, key)| key).collect();
    assert_eq!(different.len(), all.len());
    // The current one comes from the group, whatever is stored.
    forget(&w, 0);
    let now = w.gs[0].resync_key(&w.cs[0], 5).unwrap().unwrap();
    assert_eq!(*now.as_bytes(), all[5].1);
    assert!(w.gs[0].resync_key(&w.cs[0], 4).unwrap().is_none());
    let before = w.gs[1].resync_key(&w.cs[1], 4).unwrap().unwrap();
    assert_eq!(*before.as_bytes(), all[4].1);
}

#[test]
fn a_group_stored_without_keys_begins_where_it_is() {
    let mut w = World::of(&["a", "b", "c"]);
    let all = kept(&w, 0);
    forget(&w, 0);
    forget(&w, 1);
    assert_eq!(w.gs[0].resync_epochs(&w.cs[0]).unwrap(), [2]);
    // By an own commit, and by another member's.
    let out = w.update(0);
    w.accept(0, &out);
    for i in [0, 1] {
        assert_eq!((first(&w, i), epochs(&w, i)), (Some(2), vec![2, 3]));
        assert_eq!(kept(&w, i)[0], all[2]);
    }
    // Nobody else may have seen the epoch that an own commit led to.
    assert_eq!(w.gs[0].resync_epochs(&w.cs[0]).unwrap(), [2]);
    assert_eq!(w.gs[1].resync_epochs(&w.cs[1]).unwrap(), [3, 2]);
}

#[test]
fn a_removed_member_and_a_deleted_group_leave_no_key() {
    for (removed, keeps) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut w = World::of(&["a", "b", "c"]);
        let keys = kept(&w, 1);
        keep(&mut w, keeps);
        assert_eq!(keys.len(), 2);
        let gone = |w: &World| {
            for (_, key) in &keys {
                assert_eq!(w.cs[1].store().holders_for_testing(key), NOWHERE);
            }
        };
        assert_ne!(w.cs[1].store().holders_for_testing(&keys[0].1), NOWHERE);
        if removed {
            let id = w.cs[1].instance().identity().to_owned();
            let out = w.gs[0].remove(&w.cs[0], &id).unwrap();
            w.accept(0, &out);
            assert_eq!((first(&w, 1), epochs(&w, 1)), (None, vec![]));
            assert!(w.gs[1].resync_key(&w.cs[1], w.gs[1].epoch()).is_err());
            gone(&w);
        } else {
            w.gs.remove(1).delete(&w.cs[1]).unwrap();
            gone(&w);
        }
    }
}

/// A key is there if and only if its epoch was entered.
#[test]
fn a_key_is_kept_in_the_merges_own_transaction() {
    let mut w = World::of(&["a", "b", "c"]);
    let out = w.update(0);
    let arm = |w: &World, i: usize, point| {
        w.cs[i].failpoints().arm(point, Action::Error, 1).unwrap();
    };
    forget(&w, 0);
    arm(&w, 0, "confirm.after_merge");
    w.gs[0]
        .confirm_pending_commit(&w.cs[0], &out.msg_id)
        .unwrap_err();
    assert_eq!((first(&w, 0), epochs(&w, 0)), (None, vec![]));
    arm(&w, 1, "process.after_merge");
    w.gs[1].process(&w.cs[1], &out.commit).unwrap_err();
    assert_eq!(epochs(&w, 1), [1, 2]);
    w.accept(0, &out);
    assert_eq!(epochs(&w, 0), [2, 3]);
    assert_eq!(epochs(&w, 1), [1, 2, 3]);
    assert_eq!(kept(&w, 0)[1], kept(&w, 1)[2]);
}

/// What the keys are for: c missed the last commits, and the others open the
/// request it seals. One that joined after it can't.
#[test]
fn the_others_open_a_request_sealed_with_them() {
    let mut w = World::of(&["a", "b", "c"]);
    let (behind, epoch) = (2, w.gs[2].epoch());
    for _ in 0..3 {
        let out = w.update(0);
        w.accept_alone(0, &out);
        w.gs[1].process(&w.cs[1], &out.commit).unwrap();
    }
    let s = setup("group-resync-keys");
    let group_id = w.gs[0].group_id().try_into().unwrap();
    let request = s.with(|f| {
        f.group_id = group_id;
        f.epoch = epoch;
    });
    let sender = w.cs[behind].instance().mailbox_id();
    let outer = Outer {
        group_id: &group_id,
        epoch,
        sender: &sender,
    };
    let named: Vec<_> = w.gs[behind]
        .resync_epochs(&w.cs[behind])
        .unwrap()
        .into_iter()
        .map(|e| {
            (
                e,
                w.gs[behind].resync_key(&w.cs[behind], e).unwrap().unwrap(),
            )
        })
        .collect();
    let ct = seal_request(w.cs[behind].rng(), &outer, &named, &request).unwrap();
    let opened = |i: usize| {
        let key_of = |e| w.gs[i].resync_key(&w.cs[i], e).unwrap();
        open_request(&outer, key_of, &ct).unwrap()
    };
    assert_eq!(opened(0), Some(request.clone()));
    assert_eq!(opened(1), Some(request));
    forget(&w, 1);
    assert_eq!(opened(1), None);
}
