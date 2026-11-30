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
