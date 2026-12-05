use std::collections::BTreeMap;

use super::*;
use crate::policy::Succession;
use crate::rng::Rng;

/// The owner, three admins and a plain member, and a policy with
/// succession at `quorum` 2 in round 4, where `admins[1]` withdrew once.
struct Setup {
    owner: Identity,
    admins: Vec<Identity>,
    member: Identity,
    group_id: [u8; 16],
    policy: GroupPolicy,
    now: u64,
}

fn setup(label: &str) -> Setup {
    let id = |who: &str| Identity::generate(&Rng::for_test(&format!("{label}-{who}"))).unwrap();
    let owner = id("owner");
    let admins: Vec<_> = ["a", "b", "c"].iter().map(|w| id(w)).collect();
    let member = id("member");
    let group_id = Rng::for_test(&format!("{label}-group")).array().unwrap();
    let policy = GroupPolicy {
        admins: admins.iter().map(Identity::id).collect(),
        succession: Some(Succession { quorum: 2 }),
        succession_round: 4,
        vote_seq: BTreeMap::from([(admins[1].id(), 1)]),
        ..GroupPolicy::default_for(&owner.id())
    };
    Setup {
        owner,
        admins,
        member,
        group_id,
        policy,
        now: 1_800_000_000,
    }
}

/// `voter`'s vote for `new_owner` under the setup's policy, valid a day.
fn vote(s: &Setup, voter: &Identity, new_owner: &Identity) -> SuccessionVote {
    SuccessionVote::sign(
        voter,
        &s.policy,
        &s.group_id,
        &new_owner.id(),
        s.now,
        86_400,
    )
    .unwrap()
}

/// `vote` with its fields changed by `edit`, signed again by `signer`.
fn resigned(
    vote: &SuccessionVote,
    signer: &Identity,
    edit: impl FnOnce(&mut SuccessionVote),
) -> SuccessionVote {
    let mut v = vote.clone();
    edit(&mut v);
    v.sig = signer.sign(&v.signing_input());
    v
}

#[test]
fn a_vote_round_trips_and_verifies() {
    let s = setup("round");
    let v = vote(&s, &s.admins[0], &s.admins[2]);
    let json = v.to_json();
    assert!(json.starts_with(b"{\"expires_at\":"));
    let back = SuccessionVote::from_json(&json).unwrap();
    assert_eq!(back, v);
    back.check(&s.policy, &s.group_id).unwrap();
    back.check_received(&s.policy, &s.group_id, s.now).unwrap();
    assert!(
        v.signing_input()
            .starts_with(b"agentconnect/v0/succession-vote{")
    );
    let shown = format!("{v:?}");
    assert!(shown.starts_with("SuccessionVote {"), "{shown}");
    assert!(!shown.contains(&b64(&v.sig)), "{shown}");
    // The withdrawn-once admin votes at its counter, 1.
    let b = vote(&s, &s.admins[1], &s.admins[2]);
    assert_eq!(b.seq, 1);
    b.check(&s.policy, &s.group_id).unwrap();
}

#[test]
fn each_clock_free_check_refuses_its_case() {
    let s = setup("checks");
    let v = vote(&s, &s.admins[0], &s.admins[2]);
    let a0 = &s.admins[0];
    let other_group = [7u8; 16];
    let cases: Vec<(&str, SuccessionVote, &str)> = vec![
        (
            "wrong signature",
            SuccessionVote {
                sig: s.admins[1].sign(&v.signing_input()),
                ..v.clone()
            },
            "signature",
        ),
        (
            "wrong group",
            resigned(&v, a0, |v| v.group_id = other_group),
            "group_id",
        ),
        (
            "voter not an admin",
            vote(&s, &s.member, &s.admins[2]),
            "voter",
        ),
        (
            "voter is old_owner",
            resigned(&v, &s.owner, |v| v.voter = s.owner.id()),
            "voter",
        ),
        (
            "old_owner not the owner",
            resigned(&v, a0, |v| v.old_owner = s.admins[1].id()),
            "old_owner",
        ),
        (
            "new_owner not an admin",
            resigned(&v, a0, |v| v.new_owner = s.member.id()),
            "new_owner",
        ),
        (
            "stale round",
            resigned(&v, a0, |v| v.round -= 1),
            "stale round",
        ),
        (
            "stale seq",
            resigned(&v, &s.admins[1], |v| {
                v.voter = s.admins[1].id();
                v.seq = 0;
            }),
            "stale seq",
        ),
    ];
    for (name, bad, why) in cases {
        let err = bad.check(&s.policy, &s.group_id).unwrap_err();
        assert_eq!(err, Error::InvalidSuccessionVote(why), "{name}");
        // Each is a valid object: only the policy or the key refuses it.
        assert_eq!(
            SuccessionVote::from_json(&bad.to_json()).unwrap(),
            bad,
            "{name}"
        );
    }
    let off = GroupPolicy {
        succession: None,
        ..s.policy.clone()
    };
    assert_eq!(
        v.check(&off, &s.group_id),
        Err(Error::InvalidSuccessionVote("succession is off"))
    );
    assert_eq!(
        Error::InvalidSuccessionVote("stale seq").kind(),
        crate::error::ErrorKind::Superseded
    );
}

#[test]
fn the_object_must_be_canonical_and_in_range() {
    let s = setup("form");
    let a0 = &s.admins[0];
    let v = vote(&s, a0, &s.admins[2]);
    let text = String::from_utf8(v.to_json()).unwrap();
    let refused = |t: String| SuccessionVote::from_json(t.as_bytes()).unwrap_err();
    assert_eq!(
        refused(text.replace("\"v\":0", "\"v\":1")),
        Error::UnsupportedVersion
    );
    assert_eq!(
        refused(text.replace("{\"expires_at", "{ \"expires_at")),
        bad("not canonical")
    );
    assert_eq!(
        refused(text.replace(",\"v\":0", ",\"v\":0,\"x\":1")),
        bad("fields")
    );
    assert_eq!(refused(text.replace(&a0.id(), "ac:v0:nope")), bad("voter"));
    let long = resigned(&v, a0, |v| v.expires_at = v.issued_at + MAX_VOTE_SECS + 1);
    assert_eq!(
        SuccessionVote::from_json(&long.to_json()),
        Err(bad("lifetime"))
    );
    let huge = resigned(&v, a0, |v| v.round = MAX_SAFE_INTEGER + 1);
    assert_eq!(
        SuccessionVote::from_json(&huge.to_json()),
        Err(bad("number out of range"))
    );
    // Signing refuses what parsing would.
    let sign = |policy: &GroupPolicy, new: &str, life: u64| {
        SuccessionVote::sign(a0, policy, &s.group_id, new, s.now, life)
    };
    let c = s.admins[2].id();
    assert_eq!(sign(&s.policy, &c, MAX_VOTE_SECS + 1), Err(bad("lifetime")));
    assert_eq!(sign(&s.policy, &c, 0), Err(bad("lifetime")));
    assert_eq!(sign(&s.policy, "nobody", 60), Err(bad("new_owner")));
    let unowned = GroupPolicy {
        owner: "nobody".into(),
        ..s.policy.clone()
    };
    assert_eq!(sign(&unowned, &c, 60), Err(bad("old_owner")));
    let at = sign(&s.policy, &c, MAX_VOTE_SECS).unwrap();
    assert_eq!(at.expires_at, s.now + MAX_VOTE_SECS);
}

#[test]
fn a_received_vote_also_checks_the_clock() {
    let s = setup("clock");
    let v = vote(&s, &s.admins[0], &s.admins[2]);
    let at = |now| v.check_received(&s.policy, &s.group_id, now);
    at(s.now - VOTE_FUTURE_SECS).unwrap();
    assert_eq!(
        at(s.now - VOTE_FUTURE_SECS - 1),
        Err(bad("issued_at is in the future"))
    );
    at(v.expires_at - 1).unwrap();
    assert_eq!(at(v.expires_at), Err(bad("expired")));
    // The commit check has no clock: an expired vote still counts there.
    v.check(&s.policy, &s.group_id).unwrap();
}

#[test]
fn the_commit_check_counts_distinct_voters_for_one_pair() {
    let s = setup("commit");
    let (a, b, c) = (&s.admins[0], &s.admins[1], &s.admins[2]);
    let votes = |list: Vec<SuccessionVote>| SuccessionVotes { votes: list };
    let check = |vs: &SuccessionVotes| {
        let back = SuccessionVotes::from_json(&vs.to_json()).unwrap();
        assert_eq!(&back, vs);
        back.check(&s.policy, &s.group_id)
    };

    // Two admins for c: a quorum, and new_owner needn't vote.
    let ok = votes(vec![vote(&s, a, c), vote(&s, b, c)]);
    assert_eq!(check(&ok), Ok((s.owner.id(), c.id())));
    // new_owner's own vote counts like any other.
    assert!(check(&votes(vec![vote(&s, c, c), vote(&s, a, c)])).is_ok());

    assert_eq!(
        check(&votes(vec![vote(&s, a, c)])),
        Err(bad("below quorum"))
    );
    assert_eq!(check(&votes(vec![])), Err(bad("below quorum")));
    assert_eq!(
        check(&votes(vec![vote(&s, a, c), vote(&s, a, c)])),
        Err(bad("duplicate voter"))
    );
    // A split vote reaches no quorum.
    assert_eq!(
        check(&votes(vec![vote(&s, a, c), vote(&s, c, b)])),
        Err(bad("pair"))
    );
    // One bad vote refuses the whole commit.
    let stale = resigned(&vote(&s, b, c), b, |v| v.round += 1);
    assert_eq!(
        check(&votes(vec![vote(&s, a, c), stale])),
        Err(bad("stale round"))
    );
    // Off, nothing passes.
    let off = GroupPolicy {
        succession: None,
        ..s.policy.clone()
    };
    assert_eq!(ok.check(&off, &s.group_id), Err(bad("succession is off")));
    // A quorum of 3 with three admins voting, one of them new_owner.
    let three = GroupPolicy {
        succession: Some(Succession { quorum: 3 }),
        ..s.policy.clone()
    };
    let all = votes(vec![vote(&s, a, c), vote(&s, b, c), vote(&s, c, c)]);
    assert!(all.check(&three, &s.group_id).is_ok());
    assert_eq!(ok.check(&three, &s.group_id), Err(bad("below quorum")));
}

#[test]
fn the_votes_extension_must_be_canonical() {
    let s = setup("ext");
    let one = SuccessionVotes {
        votes: vec![vote(&s, &s.admins[0], &s.admins[2])],
    };
    let text = String::from_utf8(one.to_json()).unwrap();
    assert!(text.starts_with("{\"votes\":[{\"expires_at\":"), "{text}");
    let refused = |t: String| SuccessionVotes::from_json(t.as_bytes()).unwrap_err();
    assert_eq!(refused(text.replace("[{", "[ {")), bad("not canonical"));
    assert_eq!(
        refused(text.replace("{\"votes\"", "{\"x\":1,\"votes\"")),
        bad("fields")
    );
    assert_eq!(refused("{\"votes\":[1]}".into()), bad("fields"));
    assert_eq!(
        refused(text.replace("\"v\":0", "\"v\":2")),
        Error::UnsupportedVersion
    );
}

#[test]
fn a_vote_for_the_owner_itself_is_refused() {
    let s = setup("self-pair");
    // The owner also listed as an admin: still not its own successor.
    let policy = GroupPolicy {
        admins: std::iter::once(s.owner.id())
            .chain(s.admins.iter().map(Identity::id))
            .collect(),
        ..s.policy.clone()
    };
    let v =
        SuccessionVote::sign(&s.admins[0], &policy, &s.group_id, &s.owner.id(), s.now, 60).unwrap();
    assert_eq!(v.check(&policy, &s.group_id), Err(bad("new_owner")));
}

#[test]
fn more_votes_than_admins_are_refused_before_any_signature() {
    let s = setup("too-many");
    let good = vote(&s, &s.admins[0], &s.admins[2]);
    let mut forged = good.clone();
    forged.sig = [0; 64];
    // Four votes, three admins: refused for the count, though the bad
    // signature comes first in the list.
    let set = SuccessionVotes {
        votes: vec![forged, good.clone(), good.clone(), good],
    };
    assert_eq!(
        set.check(&s.policy, &s.group_id),
        Err(bad("too many votes"))
    );
}

#[test]
fn every_number_of_a_vote_may_reach_the_i_json_bound() {
    let max = MAX_SAFE_INTEGER;
    assert_eq!(check_numbers(max, max, max - 60, max), Ok(()));
    let over = Err(bad("number out of range"));
    assert_eq!(check_numbers(max + 1, 1, 0, 60), over);
    assert_eq!(check_numbers(1, max + 1, 0, 60), over);
    assert_eq!(check_numbers(1, 1, max + 1, max + 61), over);
    assert_eq!(check_numbers(1, 1, max - 59, max + 1), over);
}
