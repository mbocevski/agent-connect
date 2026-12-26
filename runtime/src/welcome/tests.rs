//! The joiner's side's own parts: finding a Welcome's pending join, and
//! the frames parked for a group a Welcome may join.

use std::cell::RefCell;

use agentconnect_core::{Invite, InviteSecret};
use serde_json::json;

use super::*;
use agentconnect_core::rng::Rng;

/// Pending joins, each its invite's URL in the keystore (or not, or not a
/// URL), recording what is read.
#[derive(Default)]
struct Keys {
    joins: Vec<(String, Option<Vec<u8>>)>,
    store_fails: bool,
    keystore_fails: bool,
    reads: RefCell<Vec<String>>,
}

impl Keys {
    /// A pending join with a generated invite, its URL kept: its secret.
    fn invite(&mut self, label: &str) -> InviteSecret {
        let secret = InviteSecret::generate(&Rng::for_test(label)).unwrap();
        let url = Invite::from_parts("relay.example.org".into(), secret.clone(), 1 << 40).url();
        self.joins.push((secret.id_b64(), Some(url.into_bytes())));
        secret
    }
}

impl JoinSecrets for Keys {
    fn pending_joins(&self) -> Result<Vec<String>, Unread> {
        if self.store_fails {
            return Err(Unread);
        }
        Ok(self.joins.iter().map(|(id, _)| id.clone()).collect())
    }

    fn join_url(&self, invite_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Unread> {
        self.reads.borrow_mut().push(invite_id.to_owned());
        if self.keystore_fails {
            return Err(Unread);
        }
        Ok(self
            .joins
            .iter()
            .find(|(id, _)| id == invite_id)
            .and_then(|(_, url)| url.clone().map(Zeroizing::new)))
    }
}

fn wrapped(secret: &InviteSecret) -> Vec<u8> {
    secret
        .wrap_welcome(&Rng::for_test("welcome/wrap"), b"a welcome")
        .unwrap()
}

/// A Welcome opens under the pending join whose secret it was wrapped
/// with: each join before it is read once and passed over, none after it
/// is read, and one whose URL isn't kept is passed over too.
#[test]
fn a_welcome_matches_the_join_whose_secret_opens_it() {
    let mut keys = Keys::default();
    keys.invite("welcome/a");
    keys.joins.push(("gone".into(), None));
    let b = keys.invite("welcome/b");
    keys.invite("welcome/c");
    let matched = matching(&keys, &wrapped(&b)).unwrap().unwrap();
    assert_eq!(matched.invite_id, b.id_b64());
    assert_eq!(matched.link.secret().id_b64(), b.id_b64());
    assert_eq!(keys.reads.borrow().len(), 3, "the third join is the match");
    assert!(!format!("{matched:?}").contains("relay.example.org"));

    // A tampered Welcome, or one for an invite with no pending join, opens
    // under none: every pending join is read once.
    let mut tampered = wrapped(&b);
    tampered[20] ^= 1;
    let other = InviteSecret::generate(&Rng::for_test("welcome/other")).unwrap();
    for welcome in [tampered, wrapped(&other), b"no welcome".to_vec()] {
        keys.reads.borrow_mut().clear();
        assert!(matching(&keys, &welcome).unwrap().is_none());
        assert_eq!(keys.reads.borrow().len(), keys.joins.len());
    }
}

/// What the search can't read is told by its kind, and a kept URL that
/// isn't one stops it, as the Python's search raises there.
#[test]
fn what_the_search_cant_read_is_told_by_its_kind() {
    let mut keys = Keys::default();
    let a = keys.invite("welcome/a");
    keys.store_fails = true;
    assert_eq!(
        matching(&keys, &wrapped(&a)).unwrap_err(),
        Unmatched::StoreFailed
    );
    keys.store_fails = false;
    keys.keystore_fails = true;
    assert_eq!(
        matching(&keys, &wrapped(&a)).unwrap_err(),
        Unmatched::KeystoreFailed
    );
    keys.keystore_fails = false;
    for (url, error) in [
        (b"not an invite url".to_vec(), "AgentConnectError"),
        (vec![0xff, 0xfe], "UnicodeDecodeError"),
    ] {
        let mut bad = Keys::default();
        bad.joins.push(("bad".into(), Some(url)));
        let b = bad.invite("welcome/b");
        assert_eq!(
            matching(&bad, &wrapped(&b)).unwrap_err(),
            Unmatched::Unparsable(error)
        );
        assert_eq!(bad.reads.borrow().len(), 1, "the search stops there");
    }
}

/// The search's cost is one read and one open per pending join, whatever
/// the Welcome: the agent's bound of pending joins and a Welcome for none
/// of them read each once, and nothing else.
#[test]
fn a_welcome_for_no_pending_join_reads_each_once() {
    let mut keys = Keys::default();
    let bound = crate::invites::MAX_AGENT_PENDING_JOINS;
    for n in 0..bound {
        keys.invite(&format!("welcome/many/{n}"));
    }
    let other = InviteSecret::generate(&Rng::for_test("welcome/none")).unwrap();
    assert!(matching(&keys, &wrapped(&other)).unwrap().is_none());
    let reads = keys.reads.borrow();
    assert_eq!(reads.len(), bound);
    let mut once = reads.clone();
    once.sort();
    once.dedup();
    assert_eq!(once.len(), bound, "each read once");
}

fn frame(sender: &str, msg_id: &str) -> Value {
    json!({"sender": sender, "msg_id": msg_id, "kind": "app"})
}

/// What a later join loses of what is held: the first application message of
/// the lowest epoch from the given one on, also one that was pushed out.
#[test]
fn the_first_message_held_since_an_epoch_is_found() {
    let sent = |id: &str, kind: &str, epoch: u64| json!({"sender": "a", "msg_id": id, "kind": kind, "epoch": epoch});
    let mut parked = Parked::default();
    assert_eq!(parked.first_since("g", 0), None);
    for (id, kind, epoch) in [
        ("old", "application", 1),
        ("commit", "commit", 2),
        ("later", "application", 4),
        ("first", "application", 3),
        ("second", "application", 3),
    ] {
        assert!(parked.park("g", &sent(id, kind, epoch)));
    }
    assert!(parked.park("other", &sent("other", "application", 2)));
    let found = |parked: &Parked, since| parked.first_since("g", since);
    assert_eq!(found(&parked, 2), Some(("first".to_owned(), 3)));
    assert_eq!(found(&parked, 4), Some(("later".to_owned(), 4)));
    assert_eq!(found(&parked, 5), None);
    let mut full = Parked::default();
    for n in 0..=MAX_PARKED_PER_GROUP {
        full.hold(
            "g",
            &sent(&format!("m{n}"), "application", 2 + u64::from(n > 0)),
        );
    }
    assert_eq!(found(&full, 2), Some(("m0".to_owned(), 2)), "pushed out");
    assert_eq!(found(&full, 3), Some(("m1".to_owned(), 3)));
}

/// Frames are parked group by group and released in the order parked; a
/// second copy of one (the same sender and id) isn't kept twice.
#[test]
fn frames_are_released_in_the_order_parked() {
    let mut parked = Parked::default();
    assert!(parked.is_empty());
    assert!(parked.park("g1", &frame("a", "1")));
    assert!(parked.park("g2", &frame("a", "1")));
    assert!(parked.park("g1", &frame("b", "1")));
    assert!(!parked.park("g1", &frame("a", "1")), "a copy");
    assert_eq!(
        parked.kept(),
        [
            (
                "g1".to_owned(),
                vec![(json!("a"), json!("1")), (json!("b"), json!("1"))]
            ),
            ("g2".to_owned(), vec![(json!("a"), json!("1"))]),
        ]
    );
    assert_eq!(parked.release("g1"), [frame("a", "1"), frame("b", "1")]);
    assert_eq!(parked.release("g1"), Vec::<Value>::new());
    assert!(!parked.is_empty());
    parked.clear();
    assert!(parked.is_empty());
}

/// Past its bounds a frame isn't kept and nothing kept is pushed out for
/// it: a ninth group, a group's frame past its count, a frame past the
/// bytes. A group whose frames were released makes room again.
#[test]
fn past_its_bounds_a_frame_is_refused_never_another_pushed_out() {
    let mut parked = Parked::default();
    for g in 0..MAX_PARKED_GROUPS {
        assert!(parked.park(&format!("g{g}"), &frame("a", "1")));
    }
    assert!(!parked.park("ninth", &frame("a", "1")));
    assert_eq!(parked.kept().len(), MAX_PARKED_GROUPS);
    assert!(parked.kept().iter().all(|(g, _)| g != "ninth"));
    for n in 1..MAX_PARKED_PER_GROUP {
        assert!(parked.park("g0", &frame("a", &format!("m{n}"))));
    }
    assert!(!parked.park("g0", &frame("a", "one more")));
    assert_eq!(parked.kept()[0].1.len(), MAX_PARKED_PER_GROUP);
    assert_eq!(parked.release("g7").len(), 1);
    assert!(parked.park("ninth", &frame("a", "1")), "room again");

    // The bytes: frames up to the bound are kept, the next isn't, and a new
    // group refused for its frame's size holds no place.
    let mut parked = Parked::default();
    let big = |n: usize| json!({"sender": "a", "msg_id": format!("{n}"), "ct": "x".repeat(crate::relay::MAX_FRAME - 64)});
    let mut kept = 0;
    while parked.park(&format!("b{}", kept % 4), &big(kept)) {
        kept += 1;
    }
    assert_eq!(kept, 16, "the bound is 16 frames this size");
    let groups = parked.kept().len();
    assert!(!parked.park("new", &big(99)));
    assert_eq!(parked.kept().len(), groups, "no place taken");
    assert!(
        parked.park("new", &frame("a", "small")),
        "a small one still fits"
    );
    let freed = parked.release("b0").len();
    assert!(freed > 0);
    assert!(
        parked.park("b9", &big(100)),
        "the bytes freed are room again"
    );
}

/// For a group about to be rejoined the oldest frames make room for a new
/// one, by count and by bytes; a copy pushes nothing out, and neither does a
/// frame for a group with no place.
#[test]
fn a_held_frame_pushes_the_oldest_of_its_group_out() {
    let mut parked = Parked::default();
    assert!(parked.park("other", &frame("a", "1")));
    for n in 0..MAX_PARKED_PER_GROUP {
        assert_eq!(
            parked.hold("g", &frame("a", &format!("m{n}"))),
            Vec::<Value>::new()
        );
    }
    assert!(parked.hold("g", &frame("a", "m0")).is_empty(), "a copy");
    assert_eq!(parked.hold("g", &frame("a", "new")), [frame("a", "m0")]);
    let held = parked.release("g");
    assert_eq!(held.len(), MAX_PARKED_PER_GROUP);
    assert_eq!(held.last(), Some(&frame("a", "new")));
    assert_eq!(parked.release("other").len(), 1, "another group's stay");

    let big = |n: usize| json!({"sender": "a", "msg_id": format!("{n}"), "ct": "x".repeat(crate::relay::MAX_FRAME - 64)});
    for n in 0..16 {
        assert_eq!(parked.hold("g", &big(n)), Vec::<Value>::new());
    }
    assert_eq!(parked.hold("g", &big(16)), [big(0)]);

    // What the others hold leaves no room: nothing goes in vain.
    let mut full = Parked::default();
    assert!(full.park("g", &frame("a", "1")));
    for n in 0..15 {
        assert!(full.park("other", &big(n)));
    }
    let half =
        json!({"sender": "a", "msg_id": "half", "ct": "x".repeat(crate::relay::MAX_FRAME / 2)});
    assert!(full.park("other", &half));
    assert_eq!(full.hold("g", &big(99)), Vec::<Value>::new());
    assert_eq!(full.release("g"), [frame("a", "1")]);
    parked.release("g");
    parked.missed("g", 0);
    assert!(parked.is_empty());
    assert!(parked.park("g", &big(0)), "the bytes are free again");
    for n in 1..MAX_PARKED_GROUPS {
        assert!(parked.park(&format!("g{n}"), &frame("a", "1")));
    }
    assert_eq!(parked.hold("ninth", &frame("a", "1")), Vec::<Value>::new());
    assert_eq!(parked.kept().len(), MAX_PARKED_GROUPS);
}

/// What was pushed out is remembered by its last epoch, apart for commits and
/// proposals, and told once to a membership that starts at that epoch or
/// before it.
#[test]
fn what_was_pushed_out_since_the_join_is_missed() {
    let sent = |kind: &str, epoch: u64, msg_id: &str| json!({"sender": "a", "msg_id": msg_id, "kind": kind, "epoch": epoch});
    let filled = || {
        let mut parked = Parked::default();
        for (kind, epoch, msg_id) in [
            ("application", 4, "m1"),
            ("application", 5, "m2"),
            ("application", 5, "m3"),
            ("proposal", 4, "p1"),
            ("application", 4, "m4"),
        ] {
            assert_eq!(
                parked.hold("g", &sent(kind, epoch, msg_id)),
                Vec::<Value>::new()
            );
        }
        for n in 0..MAX_PARKED_PER_GROUP {
            parked.hold("g", &sent("application", 9, &format!("n{n}")));
        }
        parked
    };
    let told = |parked: &mut Parked, joined: u64| {
        parked
            .missed("g", joined)
            .into_iter()
            .map(|m| (m.handshake, m.epoch, m.msg_id))
            .collect::<Vec<_>>()
    };
    let (message, proposal) = ((false, 5, "m2".to_owned()), (true, 4, "p1".to_owned()));
    assert_eq!(told(&mut filled(), 4), [message.clone(), proposal]);
    let mut parked = filled();
    assert_eq!(parked.missed("other", 4), []);
    assert_eq!(told(&mut parked, 5), [message]);
    assert_eq!(told(&mut parked, 5), [], "told once");
    assert_eq!(told(&mut filled(), 6), [], "all from before");
    let mut parked = filled();
    parked.release("g");
    assert!(!parked.is_empty(), "it is still to be told");
    parked.clear();
    assert!(parked.is_empty());
}

/// A stored value as the Python's `str()` spells it, for the inviter's
/// name a join keeps: a string as it is, the constants by their Python
/// names, anything else as JSON.
#[test]
fn a_stored_value_is_spelled_as_the_pythons_str() {
    assert_eq!(py_str(&Json::String("Ann".into())), "Ann");
    assert_eq!(py_str(&Json::Null), "None");
    assert_eq!(py_str(&Json::Bool(true)), "True");
    assert_eq!(py_str(&Json::Bool(false)), "False");
    assert_eq!(py_str(&Json::Number(7.into())), "7");
}

/// The group a pending join rejoins (`_rejoin_target`): none without a
/// target, or with an empty one; a target without a roster has an empty
/// one; a target that doesn't read as the accept wrote it is a corrupt row,
/// never a rejoin of some other group.
#[test]
fn a_rejoin_target_is_read_as_the_accept_wrote_it() {
    let (_dir, node, group) = crate::node::test_support::node();
    let read = |value: Option<&str>| {
        use crate::platform::Storage as _;
        node.databases().unwrap().store().transaction(|tx| {
            if let Some(value) = value {
                kv::set(tx, &format!("{REJOIN_KEY}/inv"), value)?;
            }
            rejoin_target(tx, "inv")
        })
    };
    assert!(read(None).unwrap().is_none());
    assert!(read(Some("")).unwrap().is_none());
    let whole = json!({"group_id": group, "created_by": "ac:v0:c", "roster": ["ac:v0:p"]});
    let target = read(Some(&whole.to_string())).unwrap().unwrap();
    assert_eq!(b64(&target.group_id), group);
    assert_eq!(
        (target.created_by.as_str(), target.roster),
        ("ac:v0:c", vec!["ac:v0:p".to_owned()])
    );
    let rosterless = json!({"group_id": group, "created_by": "ac:v0:c"});
    assert_eq!(
        read(Some(&rosterless.to_string())).unwrap().unwrap().roster,
        Vec::<String>::new()
    );
    for corrupt in [
        "not json".to_owned(),
        json!({"created_by": "ac:v0:c"}).to_string(),
        json!({"group_id": "not base64!", "created_by": "ac:v0:c"}).to_string(),
        json!({"group_id": group, "created_by": "ac:v0:c", "roster": [7]}).to_string(),
        json!({"group_id": group, "created_by": "ac:v0:c", "roster": "ac:v0:p"}).to_string(),
    ] {
        let failed = read(Some(&corrupt)).unwrap_err();
        assert!(
            matches!(failed, StorageError::Corrupt(_)),
            "{corrupt}: {failed:?}"
        );
    }
}

/// An error that can quote what a peer sent, or a mismatch this side has no
/// words for, is told by its kind only.
#[test]
fn a_failed_join_never_tells_an_errors_own_text() {
    for e in [
        CoreError::Mls("a peer's words".into()),
        CoreError::KnockWelcome("name"),
        CoreError::RejoinMismatch("another field"),
        CoreError::MetaMismatch,
    ] {
        let kind = e.kind();
        assert_eq!(failed_reason(&e, kind.as_str()), kind.as_str());
    }
}
