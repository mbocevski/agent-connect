//! Rejoining a group (SPEC §8: an out-of-sync member re-syncs with a new
//! invite; §9.1: an instance whose leaf was removed may be added again),
//! and the Welcomes that must not get in that way: one for a group id the
//! caller already knows when it isn't rejoining that group (another
//! group reusing the id), one for a different group than the rejoin
//! named, or one by a different creator; and, for the replace path, a
//! wrong secret, a tampered Welcome and a replay.

use std::time::Duration;

use super::*;
use crate::clock::FakeClock;
use crate::identity::Identity;
use crate::provider::MemoryStore;

type C = Client<MemoryStore>;

fn client(seed: u64, clock: &Arc<FakeClock>) -> C {
    let rng = Rng::for_test(&format!("rejoin-{seed}"));
    let id = Identity::generate(&rng).unwrap();
    let inst = id.create_instance(&rng, clock.as_ref()).unwrap();
    Client::new(
        MemoryStore::new(),
        Rng::for_test(&format!("rejoin-{}", seed + 7)),
        inst,
        clock.clone(),
    )
    .unwrap()
}

/// What an invite and its approval hand the joiner: the invite, the
/// InviteMeta it was shown, and the wrapped Welcome.
struct Welcomed {
    invite: Invite,
    meta: InviteMeta,
    wrapped: Vec<u8>,
}

fn invite(inviter: &C, group: &mut Group, joiner: &C, name: &str) -> Welcomed {
    let invite = Invite::create(
        inviter.rng(),
        inviter.clock(),
        "r.example",
        Duration::from_secs(60),
    )
    .unwrap();
    let req = joiner.create_join_request(invite.secret(), "j").unwrap();
    let v = inviter
        .verify_join_request(&req, &invite, &req.mailbox_id)
        .unwrap();
    let out = group.add_member(inviter, &v, &invite, true).unwrap();
    group.confirm_pending_commit(inviter, &out.msg_id).unwrap();
    let meta = InviteMeta::expected(invite.secret().id(), name, "p");
    Welcomed {
        invite,
        meta,
        wrapped: out.welcome.unwrap(),
    }
}

fn inner(c: &C) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "v": 0,
        "sender": c.instance().identity(),
        "instance_id": c.instance().cert().instance_id_hex(),
    }))
    .unwrap()
}

struct World {
    clock: Arc<FakeClock>,
    a: C,
    b: C,
    ga: Group,
    /// B's state for the group, at the epoch before its removal.
    gid: Vec<u8>,
    stale: u64,
}

/// A creates group G and adds B; A then removes B, and B never sees the
/// commit: B is out of sync, still holding G at the old epoch.
fn out_of_sync() -> World {
    let clock = Arc::new(FakeClock::default());
    let a = client(10, &clock);
    let b = client(20, &clock);
    let mut ga = a.create_group("g", "p").unwrap();
    let w = invite(&a, &mut ga, &b, "g");
    let gb = b
        .join_from_wrapped_welcome(w.invite.secret(), &w.meta, &w.wrapped)
        .unwrap();
    let out = ga.remove(&a, b.instance().identity()).unwrap();
    ga.confirm_pending_commit(&a, &out.msg_id).unwrap();
    World {
        clock,
        a,
        b,
        ga,
        gid: gb.group_id().to_vec(),
        stale: gb.epoch(),
    }
}

impl World {
    fn rejoin(&self) -> Rejoin {
        Rejoin {
            group_id: self.gid.clone(),
            created_by: self.a.instance().identity().to_owned(),
            // The roster B last knew: A and B.
            roster: vec![
                self.a.instance().identity().to_owned(),
                self.b.instance().identity().to_owned(),
            ],
            joined_at: None,
        }
    }

    fn join(&self, w: &Welcomed, key: &str, rejoin: Option<&Rejoin>) -> Result<Journaled<Group>> {
        self.b.join_journaled_rejoining(
            w.invite.secret(),
            &w.meta,
            &w.wrapped,
            key,
            b"",
            std::slice::from_ref(&self.gid),
            rejoin,
        )
    }

    /// B's state for G is the stale one it held before: nothing replaced it.
    fn untouched(&self) {
        let kept = self.b.load_group(&self.gid).unwrap().unwrap();
        assert_eq!(kept.epoch(), self.stale);
        assert_eq!(kept.group_id(), self.gid.as_slice());
    }
}

#[test]
fn an_out_of_sync_member_rejoins_the_group_it_names() {
    let mut w = out_of_sync();
    let again = invite(&w.a, &mut w.ga, &w.b, "g");
    let joined = w.join(&again, "rejoin", Some(&w.rejoin())).unwrap();
    assert!(!joined.replayed);
    let mut gb = joined.value;
    assert_eq!(gb.group_id(), w.gid.as_slice());
    assert_eq!(gb.epoch(), w.ga.epoch());
    assert!(gb.epoch() > w.stale);
    let ct = w.ga.seal(&w.a, &inner(&w.a)).unwrap();
    assert!(matches!(gb.process(&w.b, &ct), Ok(Event::Application(_))));
    assert_eq!(
        w.b.load_group(&w.gid).unwrap().unwrap().epoch(),
        w.ga.epoch()
    );
    // Who invited it: the Welcome's sender leaf, whatever name it claimed.
    assert_eq!(
        w.b.welcome_sender(&w.gid).unwrap().as_deref(),
        Some(w.a.instance().identity())
    );
    assert_eq!(w.a.welcome_sender(&w.gid).unwrap(), None); // its creator
}

#[test]
fn a_removed_member_whose_state_is_gone_rejoins_the_group_it_names() {
    let mut w = out_of_sync();
    // Removed and told: its state for G is deleted, as SPEC §9.1 requires.
    w.b.load_group(&w.gid)
        .unwrap()
        .unwrap()
        .delete(&w.b)
        .unwrap();
    let again = invite(&w.a, &mut w.ga, &w.b, "g");
    let gb = w.join(&again, "rejoin", Some(&w.rejoin())).unwrap().value;
    assert_eq!(gb.epoch(), w.ga.epoch());
}

#[test]
fn a_group_with_an_expired_leaf_is_rejoined() {
    let mut w = out_of_sync();
    super::leaf_lifetime_tests::add_long_ago(&w.a, &mut w.ga, &client(30, &w.clock));
    let again = invite(&w.a, &mut w.ga, &w.b, "g");
    let mut gb = w.join(&again, "rejoin", Some(&w.rejoin())).unwrap().value;
    assert_eq!(gb.epoch(), w.ga.epoch());
    let ct = w.ga.seal(&w.a, &inner(&w.a)).unwrap();
    assert!(matches!(gb.process(&w.b, &ct), Ok(Event::Application(_))));
}

#[test]
fn a_plain_invite_to_a_group_id_in_use_is_refused() {
    // The right group, the right inviter, but the caller didn't ask to
    // rejoin it: refused, and nothing created or replaced.
    let mut w = out_of_sync();
    let again = invite(&w.a, &mut w.ga, &w.b, "g");
    assert!(matches!(
        w.join(&again, "plain", None),
        Err(Error::GroupIdInUse)
    ));
    w.untouched();
}

#[test]
fn a_plain_invite_to_a_group_id_in_use_is_refused_without_a_journal_too() {
    let mut w = out_of_sync();
    let again = invite(&w.a, &mut w.ga, &w.b, "g");
    assert!(matches!(
        w.b.join_checked(
            again.invite.secret(),
            &again.meta,
            &again.wrapped,
            std::slice::from_ref(&w.gid),
            None
        ),
        Err(Error::GroupIdInUse)
    ));
    w.untouched();
}

#[test]
fn another_group_reusing_the_id_is_refused_whether_rejoining_or_not() {
    // Mallory, who knows G's id, makes her own group with it and invites
    // B. As a plain invite it is a group id in use; as a rejoin of G it is
    // not G: another creator.
    let w = out_of_sync();
    // Two of Mallory's instances, each with a group given G's id.
    for (seed, rejoining) in [(30, false), (40, true)] {
        let mallory = client(seed, &w.clock);
        let mut gm = mallory
            .create_group_with_id_for_testing("g", "p", &w.gid)
            .unwrap();
        assert_eq!(gm.group_id(), w.gid.as_slice());
        let hijack = invite(&mallory, &mut gm, &w.b, "g");
        if rejoining {
            assert!(matches!(
                w.join(&hijack, "rejoin", Some(&w.rejoin())),
                Err(Error::RejoinMismatch("created_by"))
            ));
        } else {
            assert!(matches!(
                w.join(&hijack, "plain", None),
                Err(Error::GroupIdInUse)
            ));
        }
        w.untouched();
    }
}

#[test]
fn a_rejoin_whose_welcome_is_for_another_group_is_refused() {
    // B asked to rejoin G; the Welcome is for another group of A's.
    let w = out_of_sync();
    let mut other = w.a.create_group("other", "p").unwrap();
    let wrong = invite(&w.a, &mut other, &w.b, "other");
    assert!(matches!(
        w.join(&wrong, "rejoin", Some(&w.rejoin())),
        Err(Error::RejoinMismatch("group_id"))
    ));
    w.untouched();
    assert!(w.b.load_group(other.group_id()).unwrap().is_none());
}

#[test]
fn a_rejoin_with_the_wrong_secret_or_a_tampered_welcome_replaces_nothing() {
    let mut w = out_of_sync();
    let again = invite(&w.a, &mut w.ga, &w.b, "g");
    // Another invite's secret: the Welcome doesn't unwrap.
    let other =
        Invite::create(w.a.rng(), w.a.clock(), "r.example", Duration::from_secs(60)).unwrap();
    let wrong_secret = Welcomed {
        meta: InviteMeta::expected(other.secret().id(), "g", "p"),
        invite: other,
        wrapped: again.wrapped.clone(),
    };
    assert!(w.join(&wrong_secret, "a", Some(&w.rejoin())).is_err());
    w.untouched();
    // One byte changed: the AEAD wrapping fails.
    let mut tampered = again.wrapped.clone();
    let at = tampered.len() / 2;
    tampered[at] ^= 0x01;
    let tampered = Welcomed {
        invite: again.invite,
        meta: again.meta,
        wrapped: tampered,
    };
    assert!(w.join(&tampered, "b", Some(&w.rejoin())).is_err());
    w.untouched();
}

#[test]
fn a_replayed_rejoin_returns_the_group_it_joined_and_a_second_use_fails() {
    let mut w = out_of_sync();
    let again = invite(&w.a, &mut w.ga, &w.b, "g");
    let first = w.join(&again, "rejoin", Some(&w.rejoin())).unwrap();
    // The same Welcome under the same key: the journal returns the group.
    let replay = w.join(&again, "rejoin", Some(&w.rejoin())).unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.value.epoch(), first.value.epoch());
    // Under another key it is a second use of a spent KeyPackage, and the
    // group just joined stays as it is.
    assert!(w.join(&again, "again", Some(&w.rejoin())).is_err());
    assert_eq!(
        w.b.load_group(&w.gid).unwrap().unwrap().epoch(),
        w.ga.epoch()
    );
}

#[test]
fn another_group_reusing_the_id_of_a_group_left_behind_is_refused() {
    // B was removed and deleted its state for G: OpenMLS has nothing that
    // would refuse a Welcome for G, so the caller's list of the ids it
    // knows is what stops another group taking G's place.
    let w = out_of_sync();
    w.b.load_group(&w.gid)
        .unwrap()
        .unwrap()
        .delete(&w.b)
        .unwrap();
    let mallory = client(30, &w.clock);
    let mut gm = mallory
        .create_group_with_id_for_testing("g", "p", &w.gid)
        .unwrap();
    let hijack = invite(&mallory, &mut gm, &w.b, "g");
    assert!(matches!(
        w.join(&hijack, "plain", None),
        Err(Error::GroupIdInUse)
    ));
    assert!(w.b.load_group(&w.gid).unwrap().is_none());
}

#[test]
fn a_rejoin_invited_by_someone_outside_the_last_known_roster_is_refused() {
    // The right group, the right creator, but the invite comes from an
    // identity B never saw in G: refused.
    let mut w = out_of_sync();
    let again = invite(&w.a, &mut w.ga, &w.b, "g");
    let mut rejoin = w.rejoin();
    rejoin.roster = vec![w.b.instance().identity().to_owned()];
    assert!(matches!(
        w.join(&again, "rejoin", Some(&rejoin)),
        Err(Error::RejoinMismatch("inviter"))
    ));
    w.untouched();
}

// -- the security review's probes of the first version, as regressions ------------------

/// Mallory: her own identity, but a client RNG seeded like another client's,
/// so her first group gets the same group id as that client's first group:
/// a stand-in for a modified client that picks the id it wants.
fn client_with_rng_of(identity_seed: u64, rng_of: u64, clock: &Arc<FakeClock>) -> C {
    let rng = Rng::for_test(&format!("rejoin-{identity_seed}"));
    let id = Identity::generate(&rng).unwrap();
    let inst = id.create_instance(&rng, clock.as_ref()).unwrap();
    Client::new(
        MemoryStore::new(),
        Rng::for_test(&format!("rejoin-{}", rng_of + 7)),
        inst,
        clock.clone(),
    )
    .unwrap()
}

#[test]
fn a_foreign_group_with_the_same_id_doesnt_replace_an_out_of_sync_members() {
    let w = out_of_sync();
    let m = client_with_rng_of(99, 10, &w.clock);
    let mut gm = m.create_group("g", "p").unwrap();
    assert_eq!(
        gm.group_id(),
        w.gid.as_slice(),
        "Mallory's group reuses G's id"
    );
    let plain = invite(&m, &mut gm, &w.b, "g");
    assert!(matches!(
        w.join(&plain, "plain", None),
        Err(Error::GroupIdInUse)
    ));
    w.untouched();
    // As a rejoin of G: another creator, and an inviter B never saw in G.
    let m3 = client_with_rng_of(97, 10, &w.clock);
    let mut g3 = m3.create_group("g", "p").unwrap();
    let as_rejoin = invite(&m3, &mut g3, &w.b, "g");
    assert!(w.join(&as_rejoin, "rejoin", Some(&w.rejoin())).is_err());
    w.untouched();
    // A's messages in the real G still open for B's held state; nothing of
    // Mallory's does.
    let mut held = w.b.load_group(&w.gid).unwrap().unwrap();
    let from_m = gm.seal(&m, &inner(&m)).unwrap();
    assert!(!matches!(
        held.process(&w.b, &from_m),
        Ok(Event::Application(_))
    ));
}

#[test]
fn after_a_removal_a_foreign_group_with_gs_id_is_refused() {
    let clock = Arc::new(FakeClock::default());
    let a = client(10, &clock);
    let b = client(20, &clock);
    let m = client_with_rng_of(99, 10, &clock);
    let mut ga = a.create_group("g", "p").unwrap();
    let w = invite(&a, &mut ga, &b, "g");
    let mut gb = b
        .join_from_wrapped_welcome(w.invite.secret(), &w.meta, &w.wrapped)
        .unwrap();
    let gid = gb.group_id().to_vec();
    // A removes B, and B processes it: B's MLS state for G is gone.
    let out = ga.remove(&a, b.instance().identity()).unwrap();
    ga.confirm_pending_commit(&a, &out.msg_id).unwrap();
    let _ = gb.process(&b, &out.commit);
    gb.delete(&b).unwrap();
    assert!(b.load_group(&gid).unwrap().is_none());
    let mut gm = m.create_group("g", "p").unwrap();
    assert_eq!(gm.group_id(), gid.as_slice());
    let wm = invite(&m, &mut gm, &b, "g");
    // The daemon's join: with the ids it knows.
    let joined = b.join_journaled_rejoining(
        wm.invite.secret(),
        &wm.meta,
        &wm.wrapped,
        "mallory",
        b"",
        std::slice::from_ref(&gid),
        None,
    );
    assert!(matches!(joined, Err(Error::GroupIdInUse)));
    assert!(b.load_group(&gid).unwrap().is_none());
}

#[test]
fn a_tampered_or_wrong_secret_welcome_keeps_the_held_group() {
    let mut w = out_of_sync();
    let again = invite(&w.a, &mut w.ga, &w.b, "g");
    let mut flipped = again.wrapped.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    let tampered = w.b.join_journaled_rejoining(
        again.invite.secret(),
        &again.meta,
        &flipped,
        "tampered",
        b"",
        std::slice::from_ref(&w.gid),
        Some(&w.rejoin()),
    );
    let other =
        Invite::create(w.b.rng(), w.b.clock(), "r.example", Duration::from_secs(60)).unwrap();
    let wrong = w.b.join_journaled_rejoining(
        other.secret(),
        &InviteMeta::expected(other.secret().id(), "g", "p"),
        &again.wrapped,
        "wrong",
        b"",
        std::slice::from_ref(&w.gid),
        Some(&w.rejoin()),
    );
    assert!(tampered.is_err() && wrong.is_err());
    w.untouched();
}

/// Two Welcomes to rejoin G, B removed before each: the older, the newer, and
/// the epoch of the older one.
fn two_rejoins(w: &mut World) -> (Welcomed, Welcomed, u64) {
    let older = invite(&w.a, &mut w.ga, &w.b, "g");
    let between = w.ga.epoch();
    let me = w.b.instance().identity().to_owned();
    let out = w.ga.remove(&w.a, &me).unwrap();
    w.ga.confirm_pending_commit(&w.a, &out.msg_id).unwrap();
    let newer = invite(&w.a, &mut w.ga, &w.b, "g");
    (older, newer, between)
}

#[test]
fn an_older_welcome_never_undoes_a_join_that_isnt_recorded_yet() {
    // The caller hasn't consumed the entry of the Welcome it joined by, so it
    // can't say at which epoch it joined.
    for older_first in [false, true] {
        let mut w = out_of_sync();
        let (older, newer, _) = two_rejoins(&mut w);
        let (first, second) = if older_first {
            (&older, &newer)
        } else {
            (&newer, &older)
        };
        w.join(first, "first", Some(&w.rejoin())).unwrap();
        let joined = w.join(second, "second", Some(&w.rejoin()));
        if older_first {
            joined.unwrap();
        } else {
            assert_eq!(joined.unwrap_err(), Error::GroupIdInUse);
        }
        let held = w.b.load_group(&w.gid).unwrap().unwrap();
        assert_eq!(held.epoch(), w.ga.epoch());
    }
}

#[test]
fn a_rejoin_is_newer_than_the_join_recorded_since_it_was_asked_for() {
    // B joined at the older one's epoch and lost the group again since: that
    // Welcome is no rejoin any more, the newer one is.
    let mut w = out_of_sync();
    let (older, newer, between) = two_rejoins(&mut w);
    let rejoin = Rejoin {
        joined_at: Some(between),
        ..w.rejoin()
    };
    let refused = w.join(&older, "older", Some(&rejoin));
    assert_eq!(refused.unwrap_err(), Error::RejoinMismatch("epoch"));
    w.untouched();
    let joined = w.join(&newer, "newer", Some(&rejoin)).unwrap();
    assert_eq!(joined.value.epoch(), w.ga.epoch());
}

/// B rejoins G by the newer of two Welcomes and records that; the older one,
/// whose epoch is behind what B holds.
fn rejoined_and_recorded(w: &mut World) -> (Welcomed, Group) {
    let (older, newer, _) = two_rejoins(w);
    let joined = w.join(&newer, "newer", Some(&w.rejoin())).unwrap();
    assert!(w.b.journal_consume(None, "newer").unwrap());
    (older, joined.value)
}

#[test]
fn a_join_of_another_group_that_isnt_recorded_yet_holds_up_no_rejoin() {
    let mut w = out_of_sync();
    let (older, _) = rejoined_and_recorded(&mut w);
    let mut h = w.a.create_group("h", "p").unwrap();
    let other = invite(&w.a, &mut h, &w.b, "h");
    w.join(&other, "other", None).unwrap();
    assert_eq!(w.b.journal_pending().unwrap().len(), 1);
    let joined = w.join(&older, "older", Some(&w.rejoin())).unwrap();
    assert!(joined.value.epoch() < w.ga.epoch());
}

#[test]
fn a_message_of_the_group_that_isnt_recorded_yet_is_no_join() {
    let mut w = out_of_sync();
    let (older, mut gb) = rejoined_and_recorded(&mut w);
    let sealed = w.ga.seal(&w.a, &inner(&w.a)).unwrap();
    let from = w.a.instance().mailbox_id();
    gb.process_journaled(&w.b, "message", &from, b"", &sealed)
        .unwrap();
    assert_eq!(w.b.journal_pending().unwrap().len(), 1);
    let joined = w.join(&older, "older", Some(&w.rejoin())).unwrap();
    assert!(joined.value.epoch() < w.ga.epoch());
}

/// A rejoin starts over: no key of the state it replaced is left, whether or
/// not the keys are still kept. If they are, the first epoch is the one it
/// joined in.
#[test]
fn a_rejoin_leaves_no_resync_key_of_the_state_it_replaced() {
    for keeps in [true, false] {
        let mut w = out_of_sync();
        let first = |w: &World| keys::first(w.b.store(), &w.gid).unwrap();
        let epochs = |w: &World| Vec::from_iter(keys::epochs(w.b.store(), &w.gid).unwrap());
        let old = ResyncKey::new(&w.b.rng().array().unwrap());
        keys::enter(w.b.store(), &w.gid, w.stale, &old, None).unwrap();
        assert_eq!((first(&w), epochs(&w)), (Some(w.stale), vec![w.stale]));
        w.b.keep_epoch_keys_for_testing(keeps);
        let back = invite(&w.a, &mut w.ga, &w.b, "g");
        let joined = w.join(&back, "k", Some(&w.rejoin())).unwrap().value;
        let now = joined.epoch();
        assert!(now > w.stale);
        let kept = keeps.then_some(now);
        assert_eq!((first(&w), epochs(&w)), (kept, Vec::from_iter(kept)));
    }
}
