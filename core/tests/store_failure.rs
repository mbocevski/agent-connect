//! A store that fails while incoming data is processed is never taken for a
//! bad message: whatever call of OpenMLS's fails, the core answers with a
//! storage error, keeps nothing of the step, and processes the same bytes
//! once the store works again. A message that is really bad is still refused
//! as one, whatever the store did before.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use agentconnect_core::clock::FakeClock;

use agentconnect_core::group::Event;
use agentconnect_core::provider::StoreFaults;
use agentconnect_core::{
    Client, Error, ErrorKind, Group, Identity, InviteLink, InviteMeta, JoinRequest, Rng,
    SqliteStore,
};
use common::{Peer, clock, expect_commit, inner, invite, join, meta_for, peer};

/// SQLite's codes for a disk I/O error, a full disk and a damaged page.
const IOERR: i32 = 10;
const FULL: i32 = 13;
const CORRUPT: i32 = 11;
/// A statement that is wrong: no outage, and no fault of the message's.
const ERROR: i32 = 1;

/// Every call OpenMLS can make of its store.
const CALLS: &[&str] = &[
    "write_mls_join_config",
    "append_own_leaf_node",
    "queue_proposal",
    "write_tree",
    "write_interim_transcript_hash",
    "write_context",
    "write_confirmation_tag",
    "write_group_state",
    "write_message_secrets",
    "write_resumption_psk_store",
    "write_own_leaf_index",
    "write_group_epoch_secrets",
    "write_signature_key_pair",
    "write_encryption_key_pair",
    "write_encryption_epoch_key_pairs",
    "write_key_package",
    "write_psk",
    "mls_group_join_config",
    "own_leaf_nodes",
    "queued_proposal_refs",
    "queued_proposals",
    "tree",
    "group_context",
    "interim_transcript_hash",
    "confirmation_tag",
    "group_state",
    "message_secrets",
    "resumption_psk_store",
    "own_leaf_index",
    "group_epoch_secrets",
    "signature_key_pair",
    "encryption_key_pair",
    "encryption_epoch_key_pairs",
    "key_package",
    "psk",
    "remove_proposal",
    "delete_own_leaf_nodes",
    "delete_group_config",
    "delete_tree",
    "delete_confirmation_tag",
    "delete_group_state",
    "delete_context",
    "delete_interim_transcript_hash",
    "delete_message_secrets",
    "delete_all_resumption_psk_secrets",
    "delete_own_leaf_index",
    "delete_group_epoch_secrets",
    "clear_proposal_queue",
    "delete_signature_key_pair",
    "delete_encryption_key_pair",
    "delete_encryption_epoch_key_pairs",
    "delete_key_package",
    "delete_psk",
];

/// What `join_journaled` needs of a Welcome made for `b`.
struct Invited {
    link: InviteLink,
    meta: InviteMeta,
    welcome: Vec<u8>,
}

/// `a` owns a group, with `c` in it, and `b`, whose store is SQLite, holds
/// an invite's Welcome to it.
struct Setup {
    a: Peer,
    c: Peer,
    b: Client<SqliteStore>,
    ga: Group,
    gc: Group,
    invited: Invited,
}

fn setup(clock: &Arc<FakeClock>) -> Setup {
    let (a, c) = (peer(1, clock), peer(2, clock));
    let mut ga = a
        .client
        .create_group(common::NAME, common::PURPOSE)
        .unwrap();
    let (mut gc, _) = join(&a, &mut ga, &c);
    let rng = Rng::for_test("store-failure");
    let instance = Identity::generate(&rng)
        .unwrap()
        .create_instance(&rng, clock.as_ref())
        .unwrap();
    let store = SqliteStore::open_in_memory().unwrap();
    let b = Client::new(store, rng, instance, clock.clone()).unwrap();
    let inv = invite(&a);
    let link = InviteLink::parse(&inv.url()).unwrap();
    let req = b.create_join_request(link.secret(), "b").unwrap();
    let req = JoinRequest::from_json(&req.to_json().unwrap()).unwrap();
    let verified = a
        .client
        .verify_join_request(&req, &inv, &req.mailbox_id)
        .unwrap();
    let out = ga.add_member(&a.client, &verified, &inv, true).unwrap();
    ga.confirm_pending_commit(&a.client, &out.msg_id).unwrap();
    expect_commit(gc.process(&c.client, &out.commit).unwrap());
    let invited = Invited {
        meta: meta_for(&inv),
        welcome: out.welcome.unwrap(),
        link,
    };
    Setup {
        a,
        c,
        b,
        ga,
        gc,
        invited,
    }
}

impl Setup {
    fn join(&self) -> agentconnect_core::Result<Group> {
        self.b
            .join_journaled(
                self.invited.link.secret(),
                &self.invited.meta,
                &self.invited.welcome,
                "w",
                b"ctx",
            )
            .map(|j| j.value)
    }
}

/// Runs `step` with each call of OpenMLS's failing in turn. Whenever the
/// call was made, the step must answer with a storage error and nothing
/// else; `kept` then checks that it changed nothing. A step that never made
/// the call would succeed and use the message up, so `step` only runs again
/// after a call that failed, and what is left is run by the caller. The calls
/// made are returned.
fn each_call_fails<T: std::fmt::Debug>(
    faults: &StoreFaults,
    code: i32,
    made: &BTreeSet<&'static str>,
    mut step: impl FnMut() -> agentconnect_core::Result<T>,
) {
    for name in made {
        faults.fail(name, code);
        let got = step();
        faults.heal();
        let e = got.expect_err(name);
        assert!(matches!(e, Error::Storage(_)), "{name}: {e:?}");
        assert_eq!(e.kind(), ErrorKind::Transient, "{name}");
    }
}

/// The calls that `step` makes, each found by failing it: `step` gets fresh
/// input every time.
fn calls_made<T>(
    faults: &StoreFaults,
    mut step: impl FnMut() -> agentconnect_core::Result<T>,
) -> BTreeSet<&'static str> {
    CALLS
        .iter()
        .copied()
        .filter(|name| {
            let before = faults.outages();
            faults.fail(name, IOERR);
            let _ = step();
            faults.heal();
            faults.outages() > before
        })
        .collect()
}

#[test]
fn a_welcome_waits_for_the_store_and_keeps_its_key_package() {
    let clock = clock();
    // Which calls a join makes: each on a Welcome of its own.
    let made: BTreeSet<_> = CALLS
        .iter()
        .copied()
        .filter(|name| {
            let s = setup(&clock);
            let faults = s.b.store_faults();
            faults.fail(name, IOERR);
            let _ = s.join();
            faults.outages() > 0
        })
        .collect();
    assert!(
        made.contains("key_package") && made.contains("write_group_state"),
        "{made:?}"
    );

    let s = setup(&clock);
    for code in [IOERR, FULL, CORRUPT, ERROR] {
        each_call_fails(&s.b.store_faults(), code, &made, || s.join());
        assert!(s.b.journal_pending().unwrap().is_empty());
        assert!(s.b.load_group(s.ga.group_id()).unwrap().is_none());
    }
    // The KeyPackage wasn't spent on a store that failed.
    assert_eq!(s.join().unwrap().epoch(), s.ga.epoch());
}

/// Processes `ct` from `a` as the runtime does: the group read from the
/// store each time.
fn process(s: &Setup, key: &str, sender: &Peer, ct: &[u8]) -> agentconnect_core::Result<Event> {
    let mut group = s.b.load_group(s.ga.group_id())?.expect("joined");
    group
        .process_journaled(
            &s.b,
            key,
            &sender.client.instance().mailbox_id(),
            b"ctx",
            ct,
        )
        .map(|j| j.value)
}

#[test]
fn an_application_message_waits_for_the_store() {
    let clock = clock();
    let mut s = setup(&clock);
    s.join().unwrap();
    let faults = s.b.store_faults();
    let mut n = 0;
    let made = calls_made(&faults, || {
        n += 1;
        let ct = s.ga.seal(&s.a.client, &inner(&s.a, "x")).unwrap();
        process(&s, &format!("a/{n}"), &s.a, &ct)
    });
    assert!(made.contains("write_message_secrets"), "{made:?}");

    let ct = s.ga.seal(&s.a.client, &inner(&s.a, "kept")).unwrap();
    for code in [IOERR, FULL, CORRUPT, ERROR] {
        each_call_fails(&faults, code, &made, || process(&s, "a/kept", &s.a, &ct));
    }
    let Event::Application(m) = process(&s, "a/kept", &s.a, &ct).unwrap() else {
        panic!("not an application message");
    };
    assert_eq!(m.plaintext, inner(&s.a, "kept"));
}

#[test]
fn a_commit_waits_for_the_store() {
    let clock = clock();
    let mut s = setup(&clock);
    s.join().unwrap();
    let faults = s.b.store_faults();
    // A commit that a call failed on is processed after it, so that the next
    // one is of the epoch the group is in.
    let mut n = 0;
    let made = calls_made(&faults, || {
        n += 1;
        let out = s.ga.update(&s.a.client).unwrap();
        s.ga.confirm_pending_commit(&s.a.client, &out.msg_id)
            .unwrap();
        let got = process(&s, &format!("c/{n}"), &s.a, &out.commit);
        if got.is_err() {
            faults.heal();
            process(&s, &format!("c/{n}"), &s.a, &out.commit).unwrap();
        }
        got
    });
    // The keys the UpdatePath is opened with, and what a merge writes.
    for name in ["encryption_epoch_key_pairs", "write_group_state"] {
        assert!(made.contains(name), "{name}: {made:?}");
    }

    let out = s.ga.update(&s.a.client).unwrap();
    s.ga.confirm_pending_commit(&s.a.client, &out.msg_id)
        .unwrap();
    for code in [IOERR, FULL, CORRUPT, ERROR] {
        each_call_fails(&faults, code, &made, || {
            process(&s, "c/kept", &s.a, &out.commit)
        });
        let held = s.b.load_group(s.ga.group_id()).unwrap().unwrap();
        assert_eq!(held.epoch() + 1, s.ga.epoch(), "nothing merged");
    }
    expect_commit(process(&s, "c/kept", &s.a, &out.commit).unwrap());
    let held = s.b.load_group(s.ga.group_id()).unwrap().unwrap();
    assert_eq!(held.epoch(), s.ga.epoch());
}

#[test]
fn a_leave_proposal_waits_for_the_store() {
    let clock = clock();
    let mut s = setup(&clock);
    s.join().unwrap();
    let faults = s.b.store_faults();
    let proposal = s.gc.propose_leave(&s.c.client).unwrap();
    let made: BTreeSet<_> = ["queue_proposal", "write_message_secrets"].into();
    for code in [IOERR, FULL, CORRUPT, ERROR] {
        each_call_fails(&faults, code, &made, || {
            process(&s, "p/kept", &s.c, &proposal)
        });
    }
    let Event::LeaveProposed(who) = process(&s, "p/kept", &s.c, &proposal).unwrap() else {
        panic!("not a leave");
    };
    assert_eq!(who.identity, s.c.identity.id());
}

/// What a peer sends never looks like a failing store: a tampered message, a
/// replayed one and one that isn't MLS are refused at once, also right after
/// the store failed and works again.
#[test]
fn a_bad_message_is_still_refused_as_one() {
    let clock = clock();
    let mut s = setup(&clock);
    s.join().unwrap();
    let faults = s.b.store_faults();
    let good = s.ga.seal(&s.a.client, &inner(&s.a, "good")).unwrap();
    let mut tampered = s.ga.seal(&s.a.client, &inner(&s.a, "bad")).unwrap();
    *tampered.last_mut().unwrap() ^= 1;
    let out = s.ga.update(&s.a.client).unwrap();
    let mut commit = out.commit.clone();
    *commit.last_mut().unwrap() ^= 1;
    process(&s, "a/good", &s.a, &good).unwrap();
    for outage in [false, true] {
        if outage {
            faults.fail("", IOERR);
            let e = process(&s, "a/tampered", &s.a, &tampered).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Transient);
            faults.heal();
        }
        let before = faults.outages();
        for (key, ct) in [
            ("a/tampered", &tampered[..]),
            ("a/replayed", &good[..]),
            ("c/tampered", &commit[..]),
            ("a/garbage", b"garbage"),
        ] {
            let e = process(&s, key, &s.a, ct).unwrap_err();
            assert_ne!(e.kind(), ErrorKind::Transient, "{key}: {e:?}");
        }
        assert_eq!(faults.outages(), before, "nothing a peer sent is one");
    }
}

/// An outage is counted when the store couldn't work, and not for a
/// statement that was wrong.
#[test]
fn only_a_store_that_cant_work_counts_as_an_outage() {
    let clock = clock();
    let s = setup(&clock);
    let faults = s.b.store_faults();
    let id = s.ga.group_id();
    for (code, outage) in [(IOERR, 1), (FULL, 1), (CORRUPT, 1), (ERROR, 0)] {
        let before = faults.outages();
        faults.fail("group_state", code);
        assert!(matches!(s.b.load_group(id), Err(Error::Storage(_))));
        faults.heal();
        assert_eq!(faults.outages() - before, outage, "{code}");
    }
    assert_eq!(s.a.client.store_faults().outages(), 0);
    assert!(format!("{faults:?}").contains("outages: 3"));
}
