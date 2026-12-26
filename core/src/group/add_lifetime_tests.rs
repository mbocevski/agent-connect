//! The joiner chooses its KeyPackage's lifetime, and a member may handle the
//! Add days later. So the inviter takes only a KeyPackage that lasts until then
//! (SPEC §6.2), and a member that receives the commit doesn't check it (§9.2).

use std::time::{Duration, UNIX_EPOCH};

use openmls::key_packages::Lifetime;
use openmls::prelude::{KeyPackageIn, ProtocolVersion};

use super::*;
use crate::clock::FakeClock;
use crate::identity::Identity;
use crate::knock::{Door, VerifiedKnock};
use crate::provider::MemoryStore;

type C = Client<MemoryStore>;

const SHORT: Error = Error::InvalidKeyPackage("lifetime too short");

fn client(name: &str, clock: &Arc<FakeClock>) -> C {
    let rng = Rng::for_test(&format!("add-lifetime/{name}"));
    let id = Identity::generate(&rng).unwrap();
    let inst = id.create_instance(&rng, clock.as_ref()).unwrap();
    Client::new(MemoryStore::new(), rng, inst, clock.clone()).unwrap()
}

/// When the lifetime of this KeyPackage is over.
fn ends(c: &C, key_package: &[u8]) -> u64 {
    KeyPackageIn::tls_deserialize_exact(key_package)
        .unwrap()
        .validate(c.provider.crypto(), ProtocolVersion::Mls10)
        .unwrap()
        .life_time()
        .not_after()
}

/// Moves the clock to `left` seconds before `end`.
fn at(clock: &FakeClock, end: u64, left: u64) {
    clock.set(UNIX_EPOCH + Duration::from_secs(end - left));
}

fn invite(a: &C) -> Invite {
    Invite::create(a.rng(), a.clock(), "r.example", Duration::from_hours(1)).unwrap()
}

#[test]
fn a_join_request_needs_a_key_package_that_lasts() {
    let clock = Arc::new(FakeClock::default());
    let (a, b) = (client("a", &clock), client("b", &clock));
    let probe = b.create_join_request(invite(&a).secret(), "b").unwrap();
    let end = ends(&a, &probe.key_package);

    at(&clock, end, MIN_KEY_PACKAGE_SECS_LEFT);
    let invite = invite(&a);
    let request = |key_package: &[u8]| {
        let mut req = b.create_join_request(invite.secret(), "b").unwrap();
        key_package.clone_into(&mut req.key_package);
        req.mac = crate::join::join_request_mac(&invite.secret().join_key(), &req.mac_input());
        req.sig = Some(b.instance.sign(&req.signing_input()));
        req
    };
    let req = request(&probe.key_package);
    let verified = a
        .verify_join_request(&req, &invite, &req.mailbox_id)
        .unwrap();

    // A second less is too short, for the request and for the Add of one that
    // was verified in time.
    at(&clock, end, MIN_KEY_PACKAGE_SECS_LEFT - 1);
    let refused = a.verify_join_request(&req, &invite, &req.mailbox_id);
    assert_eq!(refused.unwrap_err(), SHORT);
    let mut ga = a.create_group("g", "p").unwrap();
    let refused = ga.add_member(&a, &verified, &invite, true);
    assert_eq!(refused.unwrap_err(), SHORT);
    assert_eq!(ga.epoch(), 0);

    at(&clock, end, MIN_KEY_PACKAGE_SECS_LEFT);
    ga.add_member(&a, &verified, &invite, true).unwrap();
}

#[test]
fn a_knock_needs_a_key_package_that_lasts() {
    let clock = Arc::new(FakeClock::default());
    let (a, b) = (client("owner", &clock), client("knocker", &clock));
    let expires_at = u64::from(u32::MAX);
    let door = Door::generate(&Rng::for_test("add-lifetime/door"), expires_at).unwrap();
    let knock = || {
        let (sealed, knock) = b
            .create_knock(door.id(), door.public_key(), "b", None)
            .unwrap();
        (door.open_knock(door.id(), &sealed, a.now()).unwrap(), knock)
    };
    // The knock carries its own time, so it is made shortly before the end.
    let end = ends(&a, &knock().1.key_package);
    at(&clock, end, MIN_KEY_PACKAGE_SECS_LEFT);
    let (opened, made) = knock();
    let last = ends(&a, &made.key_package);
    at(&clock, last, MIN_KEY_PACKAGE_SECS_LEFT);
    let verified: VerifiedKnock = a.verify_knock(opened).unwrap();
    let again = made.to_json();
    a.restore_knock(&again).unwrap();

    at(&clock, last, MIN_KEY_PACKAGE_SECS_LEFT - 1);
    assert_eq!(a.restore_knock(&again).unwrap_err(), SHORT);
    let mut ga = a.create_group("g", "p").unwrap();
    assert_eq!(ga.add_knocker(&a, &verified).unwrap_err(), SHORT);
    assert_eq!(ga.epoch(), 0);
}

/// The limit in days (SPEC §6.2): the other tests move the clock by the
/// constant, so they hold whatever it says.
#[test]
fn a_key_package_must_last_fourteen_days_more() {
    const DAY: u64 = 86_400;
    let clock = Arc::new(FakeClock::default());
    let (a, b) = (client("a", &clock), client("b", &clock));
    let probe = b.create_join_request(invite(&a).secret(), "b").unwrap();
    let end = ends(&a, &probe.key_package);
    for (days, lasts) in [(13, false), (14, true)] {
        at(&clock, end, days * DAY);
        let invite = invite(&a);
        let mut req = b.create_join_request(invite.secret(), "b").unwrap();
        req.key_package.clone_from(&probe.key_package);
        req.mac = crate::join::join_request_mac(&invite.secret().join_key(), &req.mac_input());
        req.sig = Some(b.instance.sign(&req.signing_input()));
        let verified = a.verify_join_request(&req, &invite, &req.mailbox_id);
        assert_eq!(
            verified.err(),
            (!lasts).then_some(SHORT),
            "{days} days left"
        );
    }
}

/// A KeyPackage of `c`'s, with its certificate unless `bare`, whose lifetime
/// was over long ago by the system's time, which OpenMLS goes by.
fn expired(c: &C, bare: bool) -> KeyPackage {
    let builder = KeyPackage::builder()
        .leaf_node_capabilities(capabilities())
        .key_package_lifetime(Lifetime::init(1, 2));
    let builder = if bare {
        builder
    } else {
        builder.leaf_node_extensions(leaf_extensions(c.instance.cert()).unwrap())
    };
    builder
        .build(CS, &c.provider, &c.signer(), c.credential())
        .unwrap()
        .key_package()
        .clone()
}

/// A commit of `a`'s that adds `key_package`, made as if its lifetime weren't
/// over yet. `a` merges it if `merge`, and else forgets it.
fn add_unchecked(a: &C, ga: &mut Group, key_package: &KeyPackage, merge: bool) -> Vec<u8> {
    let signer = a.signer();
    let bundle = ga
        .mls
        .commit_builder()
        .propose_adds([key_package.clone()])
        .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::Skip)
        .load_psks(a.provider.storage())
        .unwrap()
        .build(a.provider.rand(), a.provider.crypto(), &signer, |_| true)
        .unwrap()
        .stage_commit(&a.provider)
        .unwrap();
    let commit = wire(bundle.commit()).unwrap();
    if merge {
        ga.mls.merge_pending_commit(&a.provider).unwrap();
    } else {
        ga.mls.clear_pending_commit(a.provider.storage()).unwrap();
    }
    commit
}

/// A and B in one group.
fn pair(clock: &Arc<FakeClock>) -> (C, Group, C, Group) {
    let (a, b) = (client("a", clock), client("b", clock));
    let mut ga = a.create_group("g", "p").unwrap();
    let invite = invite(&a);
    let req = b.create_join_request(invite.secret(), "b").unwrap();
    let v = a
        .verify_join_request(&req, &invite, &req.mailbox_id)
        .unwrap();
    let out = ga.add_member(&a, &v, &invite, true).unwrap();
    ga.confirm_pending_commit(&a, &out.msg_id).unwrap();
    let meta = InviteMeta::expected(invite.secret().id(), "g", "p");
    let gb = b
        .join_from_wrapped_welcome(invite.secret(), &meta, &out.welcome.unwrap())
        .unwrap();
    (a, ga, b, gb)
}

#[test]
fn a_member_follows_an_add_however_late_it_handles_it() {
    // Regression: B refused the commit that everybody else had accepted
    // while the KeyPackage lasted, and was out of sync.
    let clock = Arc::new(FakeClock::default());
    let (a, mut ga, b, mut gb) = pair(&clock);
    let add = add_unchecked(&a, &mut ga, &expired(&client("c", &clock), false), true);
    assert!(matches!(gb.process(&b, &add), Ok(Event::Commit(_))));
    assert_eq!(gb.epoch(), ga.epoch());
    assert_eq!(gb.members().unwrap().len(), 3);
    assert_eq!(gb.state_fingerprint(), ga.state_fingerprint());
}

#[test]
fn an_expired_key_package_is_checked_for_all_else() {
    let clock = Arc::new(FakeClock::default());
    let (a, mut ga, b, mut gb) = pair(&clock);
    let c = client("c", &clock);
    let bare = add_unchecked(&a, &mut ga, &expired(&c, true), false);
    let refused = gb.process(&b, &bare).unwrap_err();
    assert_eq!(refused, Error::InvalidCert("missing"));

    // Signed by a key that isn't the leaf's.
    let forged = KeyPackage::builder()
        .leaf_node_capabilities(capabilities())
        .leaf_node_extensions(leaf_extensions(c.instance.cert()).unwrap())
        .key_package_lifetime(Lifetime::init(1, 2))
        .build(CS, &c.provider, &a.signer(), c.credential())
        .unwrap()
        .key_package()
        .clone();
    let forged = add_unchecked(&a, &mut ga, &forged, false);
    let refused = gb.process(&b, &forged).unwrap_err();
    assert!(matches!(refused, Error::Mls(_)));

    // Used already: added, removed and added again.
    let used = expired(&c, false);
    let add = add_unchecked(&a, &mut ga, &used, true);
    gb.process(&b, &add).unwrap();
    let out = ga.remove(&a, c.instance().identity()).unwrap();
    ga.confirm_pending_commit(&a, &out.msg_id).unwrap();
    gb.process(&b, &out.commit).unwrap();
    let again = add_unchecked(&a, &mut ga, &used, false);
    let refused = gb.process(&b, &again).unwrap_err();
    assert_eq!(refused, Error::Unauthorized("key package already used"));
    assert_eq!(gb.epoch(), ga.epoch());
}
