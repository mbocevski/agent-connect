//! The core items of T-60 in `docs/security-review-v0.md`: tests the review
//! found missing. (1) a Welcome under another ciphersuite is refused; (3)
//! forward secrecy that doesn't lean on `is_active`; (4) a message from two
//! epochs back is refused; (6) post-compromise security after an Update.

mod common;

use std::path::Path;
use std::sync::Arc;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::group::Event;
use agentconnect_core::{
    Client, DbKey, Error, Group, Instance, InviteLink, Rng, SqliteStore, Store,
};
use common::*;

/// `joiner` joins `inviter`'s group through the whole SPEC §6 flow, the
/// Welcome passed through `edit` (unwrapped, as the relay can't) first.
fn join_with<S: Store>(
    inviter: &Peer,
    group: &mut Group,
    joiner: &Client<S>,
    edit: impl FnOnce(Vec<u8>) -> Vec<u8>,
) -> (agentconnect_core::Result<Group>, Vec<u8>) {
    let inv = invite(inviter);
    let link = InviteLink::parse(&inv.url()).unwrap();
    let req = joiner.create_join_request(link.secret(), "joiner").unwrap();
    let req = agentconnect_core::JoinRequest::from_json(&req.to_json().unwrap()).unwrap();
    let verified = inviter
        .client
        .verify_join_request(&req, &inv, &req.mailbox_id)
        .unwrap();
    let out = group
        .add_member(&inviter.client, &verified, &inv, true)
        .unwrap();
    group
        .confirm_pending_commit(&inviter.client, &out.msg_id)
        .unwrap();
    let welcome = link
        .secret()
        .unwrap_welcome(out.welcome.as_ref().unwrap())
        .unwrap();
    let wrapped = link
        .secret()
        .wrap_welcome(inviter.client.rng(), &edit(welcome))
        .unwrap();
    let joined = joiner.join_from_wrapped_welcome(link.secret(), &meta_for(&inv), &wrapped);
    (joined, out.commit)
}

/// (1) A Welcome is an MLS message, `version` and `wire_format` (two bytes
/// each), then the Welcome, whose first field is its `cipher_suite`. One
/// that names the classical suite is refused, though everything else in it
/// is the honest group's.
#[test]
fn a_welcome_under_another_ciphersuite_is_refused() {
    let clock = clock();
    let (peers, mut groups) = group_of(1, &clock);
    let joiner = peer(60, &clock);
    let classical = 0x0001_u16.to_be_bytes(); // MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    let (joined, _) = join_with(&peers[0], &mut groups[0], &joiner.client, |mut w| {
        assert_ne!(w[4..6], classical, "the honest suite is another");
        w[4..6].copy_from_slice(&classical);
        w
    });
    assert!(matches!(joined, Err(Error::WrongCiphersuite)), "{joined:?}");
    // The same flow, untouched, joins.
    let honest = peer(61, &clock);
    let (joined, _) = join_with(&peers[0], &mut groups[0], &honest.client, |w| w);
    assert!(joined.is_ok());
}

/// (3) A removed member that never processed its removal still thinks it is
/// in the group (`is_active`), and still can't read the next epoch: the
/// epoch secrets it would need came only in the commit it didn't apply.
#[test]
fn a_removed_member_cannot_read_the_next_epoch_whatever_it_believes() {
    let clock = clock();
    let (peers, mut groups) = group_of(3, &clock);
    let out = groups[0]
        .remove(&peers[0].client, &peers[2].identity.id())
        .unwrap();
    groups[0]
        .confirm_pending_commit(&peers[0].client, &out.msg_id)
        .unwrap();
    expect_commit(groups[1].process(&peers[1].client, &out.commit).unwrap());
    let ct = groups[0]
        .seal(&peers[0].client, &inner(&peers[0], "after the removal"))
        .unwrap();
    groups[1].open(&peers[1].client, &ct).unwrap();
    // The removed member skipped the commit (a relay held it back).
    assert!(groups[2].is_active());
    let read = groups[2].open(&peers[2].client, &ct);
    assert!(matches!(read, Err(Error::WrongEpoch)), "{read:?}");
}

/// (4) `MAX_PAST_EPOCHS` is 1: one ciphertext from epoch e is read by a
/// member one commit on (a late message across one commit) and refused by
/// one two commits on. Two things refuse it there: OpenMLS has dropped the
/// epoch's secrets, and the group keeps the members of one past epoch only
/// (`sender_in_epoch`), so widening either alone still refuses it.
#[test]
fn a_message_from_two_epochs_back_is_refused() {
    let clock = clock();
    let (peers, mut groups) = group_of(4, &clock);
    let old = groups[1]
        .seal(&peers[1].client, &inner(&peers[1], "epoch e"))
        .unwrap();
    for round in 0..2 {
        let out = groups[0].update(&peers[0].client).unwrap();
        groups[0]
            .confirm_pending_commit(&peers[0].client, &out.msg_id)
            .unwrap();
        for i in 1..4 {
            if round == 1 && i == 3 {
                continue; // the member left one commit behind
            }
            expect_commit(groups[i].process(&peers[i].client, &out.commit).unwrap());
        }
    }
    assert_eq!(groups[3].epoch() + 1, groups[2].epoch());
    assert!(
        groups[3].open(&peers[3].client, &old).is_ok(),
        "e-1 is read"
    );
    assert!(groups[2].open(&peers[2].client, &old).is_err(), "e-2 isn't");
}

fn sqlite_client(
    path: &Path,
    key: &DbKey,
    instance: Instance,
    seed: &str,
    clock: &Arc<FakeClock>,
) -> Client<SqliteStore> {
    Client::new(
        SqliteStore::open(path, key).unwrap(),
        Rng::for_test(seed),
        instance,
        clock.clone(),
    )
    .unwrap()
}

/// (6) An attacker that copied a member's whole state (its database and its
/// instance key) reads that epoch, as it should: nothing protects it. After
/// the member's Update it can't read the next epoch, and the member can.
#[test]
fn a_copied_state_cannot_read_after_the_victims_update() {
    let clock = clock();
    let (peers, mut groups) = group_of(2, &clock);
    let dir = tempfile::tempdir().unwrap();
    let key = DbKey::generate(&Rng::for_test("t60-pcs-key")).unwrap();
    let victim_id = peer(62, &clock);
    let instance = || {
        Instance::from_secret_bytes(&victim_id.client.instance().to_secret_bytes().unwrap())
            .unwrap()
    };
    let path = dir.path().join("victim.db");
    let victim = sqlite_client(&path, &key, instance(), "t60-victim", &clock);
    let (joined, commit) = join_with(&peers[0], &mut groups[0], &victim, |w| w);
    let mut mine = joined.unwrap();
    expect_commit(groups[1].process(&peers[1].client, &commit).unwrap());
    let gid = mine.group_id().to_vec();

    // The copy, taken now.
    let stolen = dir.path().join("stolen.db");
    std::fs::copy(&path, &stolen).unwrap();
    let thief = sqlite_client(&stolen, &key, instance(), "t60-thief", &clock);
    let mut theirs = thief.load_group(&gid).unwrap().unwrap();
    let before = groups[0]
        .seal(&peers[0].client, &inner(&peers[0], "before"))
        .unwrap();
    assert!(
        theirs.open(&thief, &before).is_ok(),
        "the copy reads its epoch"
    );
    mine.open(&victim, &before).unwrap();

    // The victim heals: its Update replaces its leaf's secrets.
    let out = mine.update(&victim).unwrap();
    mine.confirm_pending_commit(&victim, &out.msg_id).unwrap();
    for (g, p) in groups.iter_mut().zip(&peers) {
        expect_commit(g.process(&p.client, &out.commit).unwrap());
    }
    let after = groups[0]
        .seal(&peers[0].client, &inner(&peers[0], "after"))
        .unwrap();
    assert!(mine.open(&victim, &after).is_ok());
    // The thief, given the Update too, can't apply it (the path secrets are
    // encrypted to the victim's new keys) and can't read past it.
    let applied = theirs.process(&thief, &out.commit);
    assert!(!matches!(applied, Ok(Event::Commit(_))), "{applied:?}");
    let read = theirs.open(&thief, &after);
    assert!(matches!(read, Err(Error::WrongEpoch)), "{read:?}");
}
