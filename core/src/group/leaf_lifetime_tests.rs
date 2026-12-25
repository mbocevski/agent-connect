//! A leaf keeps the lifetime of the KeyPackage it was added with until its
//! instance commits, so a member that only reads has an expired one after a
//! while (RFC 9420 §7.3). Others can still join the group then (SPEC §6.3); an
//! inviter never adds a KeyPackage that has expired (§6.2).

use std::time::Duration;

use openmls::group::LeafNodeLifetimePolicy;
use openmls::key_packages::Lifetime;

use super::*;
use crate::clock::FakeClock;
use crate::identity::Identity;
use crate::provider::MemoryStore;

type C = Client<MemoryStore>;

const LIFETIME: Error = Error::InvalidKeyPackage("signature or lifetime");

fn client(name: &str, clock: &Arc<FakeClock>) -> C {
    let rng = Rng::for_test(&format!("leaf-lifetime/{name}"));
    let id = Identity::generate(&rng).unwrap();
    let inst = id.create_instance(&rng, clock.as_ref()).unwrap();
    Client::new(MemoryStore::new(), rng, inst, clock.clone()).unwrap()
}

/// A KeyPackage of `c`'s that is right but for its lifetime, over long ago.
/// OpenMLS checks it against the system's time.
fn expired(c: &C) -> KeyPackage {
    KeyPackage::builder()
        .leaf_node_capabilities(capabilities())
        .leaf_node_extensions(leaf_extensions(c.instance.cert()).unwrap())
        .key_package_lifetime(Lifetime::init(1, 2))
        .build(CS, &c.provider, &c.signer(), c.credential())
        .unwrap()
        .key_package()
        .clone()
}

/// A commit of `a`'s that adds `key_package` as if its lifetime weren't over
/// yet; pending in `ga`.
fn add_unchecked(a: &C, ga: &mut Group, key_package: KeyPackage) -> Vec<u8> {
    let signer = a.signer();
    let bundle = ga
        .mls
        .commit_builder()
        .propose_adds([key_package])
        .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::Skip)
        .load_psks(a.provider.storage())
        .unwrap()
        .build(a.provider.rand(), a.provider.crypto(), &signer, |_| true)
        .unwrap()
        .stage_commit(&a.provider)
        .unwrap();
    wire(bundle.commit()).unwrap()
}

/// A's group, with a member that joined long ago and never committed.
fn with_an_expired_leaf(clock: &Arc<FakeClock>) -> (C, Group) {
    let a = client("a", clock);
    let mut ga = a.create_group("g", "p").unwrap();
    add_unchecked(&a, &mut ga, expired(&client("reader", clock)));
    ga.mls.merge_pending_commit(&a.provider).unwrap();
    (a, ga)
}

fn invite(a: &C) -> Invite {
    Invite::create(a.rng(), a.clock(), "r.example", Duration::from_secs(60)).unwrap()
}

/// A adds B: the invite and the wrapped Welcome.
fn add(a: &C, ga: &mut Group, b: &C) -> (Invite, Vec<u8>) {
    let invite = invite(a);
    let req = b.create_join_request(invite.secret(), "b").unwrap();
    let v = a
        .verify_join_request(&req, &invite, &req.mailbox_id)
        .unwrap();
    let out = ga.add_member(a, &v, &invite, true).unwrap();
    ga.confirm_pending_commit(a, &out.msg_id).unwrap();
    (invite, out.welcome.unwrap())
}

fn in_step(a: &C, ga: &mut Group, b: &C, gb: &mut Group) {
    assert_eq!(gb.epoch(), ga.epoch());
    let inner = serde_json::json!({"v": 0, "sender": a.instance().identity(),
        "instance_id": a.instance().cert().instance_id_hex()});
    let ct = ga.seal(a, inner.to_string().as_bytes()).unwrap();
    assert!(matches!(gb.process(b, &ct), Ok(Event::Application(_))));
}

#[test]
fn a_group_with_an_expired_leaf_is_joined_and_rejoined() {
    // Regression: the Welcome was refused, by when the inviter had added B.
    let clock = Arc::new(FakeClock::default());
    let (a, mut ga) = with_an_expired_leaf(&clock);
    let b = client("b", &clock);
    let (invite, welcome) = add(&a, &mut ga, &b);
    let meta = InviteMeta::expected(invite.secret().id(), "g", "p");
    let mut gb = b
        .join_from_wrapped_welcome(invite.secret(), &meta, &welcome)
        .unwrap();
    in_step(&a, &mut ga, &b, &mut gb);

    // B is removed, doesn't hear of it, and is invited again.
    let me = |c: &C| c.instance().identity().to_owned();
    let out = ga.remove(&a, &me(&b)).unwrap();
    ga.confirm_pending_commit(&a, &out.msg_id).unwrap();
    let (invite, welcome) = add(&a, &mut ga, &b);
    let meta = InviteMeta::expected(invite.secret().id(), "g", "p");
    let gid = gb.group_id().to_vec();
    let rejoin = Rejoin {
        group_id: gid.clone(),
        created_by: me(&a),
        roster: vec![me(&a), me(&b)],
    };
    let mut gb = b
        .join_journaled_rejoining(
            invite.secret(),
            &meta,
            &welcome,
            "rejoin",
            b"",
            &[gid],
            Some(&rejoin),
        )
        .unwrap()
        .value;
    in_step(&a, &mut ga, &b, &mut gb);
}

#[test]
fn an_inviter_never_adds_an_expired_key_package() {
    let clock = Arc::new(FakeClock::default());
    let a = client("a", &clock);
    let mut ga = a.create_group("g", "p").unwrap();
    let b = client("b", &clock);
    let (first, welcome) = add(&a, &mut ga, &b);
    let meta = InviteMeta::expected(first.secret().id(), "g", "p");
    let mut gb = b
        .join_from_wrapped_welcome(first.secret(), &meta, &welcome)
        .unwrap();

    // In a JoinRequest that is right otherwise.
    let c = client("c", &clock);
    let invite = invite(&a);
    let kp = expired(&c);
    let mut req = c.create_join_request(invite.secret(), "c").unwrap();
    let mut verified = a
        .verify_join_request(&req, &invite, &req.mailbox_id)
        .unwrap();
    req.key_package = kp.tls_serialize_detached().unwrap();
    req.mac = crate::join::join_request_mac(&invite.secret().join_key(), &req.mac_input());
    req.sig = Some(c.instance.sign(&req.signing_input()));
    let refused = a.verify_join_request(&req, &invite, &req.mailbox_id);
    assert_eq!(refused.unwrap_err(), LIFETIME);

    // It expired while the request waited for the human's approval.
    verified.key_package = kp.clone();
    let epoch = ga.epoch();
    let refused = ga.add_member(&a, &verified, &invite, true);
    let short = Error::InvalidKeyPackage(KEY_PACKAGE_ENDS_TOO_SOON);
    assert_eq!(refused.unwrap_err(), short);
    assert_eq!(ga.epoch(), epoch);

    // Added by a member that doesn't check: the others follow all the same,
    // and the next one can still join.
    let commit = add_unchecked(&a, &mut ga, kp);
    ga.mls.merge_pending_commit(&a.provider).unwrap();
    assert!(matches!(gb.process(&b, &commit), Ok(Event::Commit(_))));
    in_step(&a, &mut ga, &b, &mut gb);
    let d = client("d", &clock);
    let (last, welcome) = add(&a, &mut ga, &d);
    let meta = InviteMeta::expected(last.secret().id(), "g", "p");
    let mut gd = d
        .join_from_wrapped_welcome(last.secret(), &meta, &welcome)
        .unwrap();
    in_step(&a, &mut ga, &d, &mut gd);
}
