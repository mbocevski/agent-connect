//! Rejoining a group this client still holds state for (SPEC §8: an
//! out-of-sync member "re-syncs" by rejoining with a new invite; §9.1: an
//! instance whose leaf was removed may be added again). The old MLS state
//! is replaced only when the caller names the group as replaceable.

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

fn invite(inviter: &C, group: &mut Group, joiner: &C) -> Welcomed {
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
    let meta = InviteMeta::expected(invite.secret().id(), "g", "p");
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

/// A and B in a group; A removes B, and B never sees the commit: B is out
/// of sync, still holding the group at the old epoch. A then invites B
/// again.
fn out_of_sync() -> (C, C, Group, Group, Welcomed) {
    let clock = Arc::new(FakeClock::default());
    let a = client(10, &clock);
    let b = client(20, &clock);
    let mut ga = a.create_group("g", "p").unwrap();
    let w = invite(&a, &mut ga, &b);
    let gb = b
        .join_from_wrapped_welcome(w.invite.secret(), &w.meta, &w.wrapped)
        .unwrap();
    let out = ga.remove(&a, b.instance().identity()).unwrap();
    ga.confirm_pending_commit(&a, &out.msg_id).unwrap();
    let again = invite(&a, &mut ga, &b);
    (a, b, ga, gb, again)
}

#[test]
fn an_out_of_sync_member_rejoins_a_group_it_names_as_replaceable() {
    let (a, b, mut ga, gb, w) = out_of_sync();
    let gid = gb.group_id().to_vec();
    let stale = gb.epoch();
    let joined = b
        .join_journaled_replacing(
            w.invite.secret(),
            &w.meta,
            &w.wrapped,
            "rejoin",
            b"",
            std::slice::from_ref(&gid),
        )
        .unwrap();
    assert!(!joined.replayed);
    let mut gb = joined.value;
    assert_eq!(gb.group_id(), gid.as_slice());
    assert_eq!(gb.epoch(), ga.epoch());
    assert!(gb.epoch() > stale);
    // The new state is the one stored, and it reads the group's traffic.
    let ct = ga.seal(&a, &inner(&a)).unwrap();
    assert!(matches!(gb.process(&b, &ct), Ok(Event::Application(_))));
    let reloaded = b.load_group(&gid).unwrap().unwrap();
    assert_eq!(reloaded.epoch(), ga.epoch());
}

#[test]
fn a_welcome_for_a_group_held_already_is_refused_unless_it_is_replaceable() {
    let (_a, b, _ga, gb, w) = out_of_sync();
    let gid = gb.group_id().to_vec();
    let stale = gb.epoch();
    for replaceable in [vec![], vec![b"another group".to_vec()]] {
        let refused = b.join_journaled_replacing(
            w.invite.secret(),
            &w.meta,
            &w.wrapped,
            "rejoin",
            b"",
            &replaceable,
        );
        assert!(refused.is_err(), "replaced with {replaceable:?}");
        // Rolled back: the group held before is still there, unchanged.
        let kept = b.load_group(&gid).unwrap().unwrap();
        assert_eq!(kept.epoch(), stale);
    }
}

#[test]
fn a_rejoin_replayed_from_its_journal_returns_the_group_it_joined() {
    let (_a, b, ga, gb, w) = out_of_sync();
    let gid = gb.group_id().to_vec();
    let first = b
        .join_journaled_replacing(
            w.invite.secret(),
            &w.meta,
            &w.wrapped,
            "rejoin",
            b"",
            std::slice::from_ref(&gid),
        )
        .unwrap();
    let again = b
        .join_journaled_replacing(
            w.invite.secret(),
            &w.meta,
            &w.wrapped,
            "rejoin",
            b"",
            std::slice::from_ref(&gid),
        )
        .unwrap();
    assert!(again.replayed);
    assert_eq!(again.value.epoch(), first.value.epoch());
    assert_eq!(again.value.epoch(), ga.epoch());
}
