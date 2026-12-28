//! Each rule by itself, in groups of made-up members: `bob-2` is Bob's second
//! device.

use agentconnect_core::group::LastKnown;
use agentconnect_core::policy::{Freshness, GroupPolicy};

use super::*;
use crate::admissions::{Admission, Origin};

fn member(device: &str) -> MemberInfo {
    let (name, n) = device.split_once('-').unwrap_or((device, "1"));
    MemberInfo {
        leaf_index: 0,
        identity: format!("ac:v0:{name}"),
        instance_id: n.parse().unwrap(),
        mailbox_id: format!("mailbox of {device}"),
        signature_key: device.as_bytes().to_vec(),
    }
}

/// The devices, and the ones that were tried to be removed.
struct Case {
    last: LastConfirmed,
    admitted: Admissions,
    members: Vec<MemberInfo>,
    policy: GroupPolicy,
}

/// `me` came back to a group of `before`, let in by Ann, who owns it. Nothing
/// changed.
fn back(before: &[&str]) -> Case {
    let policy = GroupPolicy::default_for("ac:v0:ann");
    let roster: Vec<LastKnown> = before
        .iter()
        .map(|d| LastKnown {
            member: member(d),
            barred: false,
        })
        .collect();
    let admissions = before.iter().zip(1..).map(|(d, id)| Admission {
        id,
        instance: instance(&member(d)),
        confirmed: true,
        origin: Origin::Before,
        in_group: true,
        since: 0,
    });
    Case {
        members: roster.iter().map(|k| k.member.clone()).collect(),
        admitted: Admissions::new(admissions.collect()),
        last: LastConfirmed {
            epoch: 5,
            roster,
            policy: policy.clone(),
            own_policy: policy.clone(),
            request: [0; 32],
            returned_at: 7,
            answered_by: member("ann"),
        },
        policy,
    }
}

/// What is different from [`back`].
type Change = fn(&mut Case);

impl Case {
    fn view(&self) -> Return<'_> {
        Return {
            me: "ac:v0:me",
            last: &self.last,
            admitted: &self.admitted,
            members: &self.members,
            policy: &self.policy,
        }
    }

    fn bars(&mut self, device: &str) {
        let of = member(device);
        let mut roster = self.last.roster.iter_mut();
        roster.find(|k| k.member == of).unwrap().barred = true;
    }

    /// `device` was let in by `by`; nobody knows by whom if that is empty.
    fn let_in(&mut self, device: &str, by: &str) {
        let mut all = self.admitted.all().to_vec();
        let id = |d: &str| {
            let of = instance(&member(d));
            all.iter().find(|a| a.instance == of).unwrap().id
        };
        let origin = if by.is_empty() {
            Origin::Unknown
        } else {
            Origin::By(id(by))
        };
        let of = instance(&member(device));
        all.iter_mut().find(|a| a.instance == of).unwrap().origin = origin;
        self.admitted = Admissions::new(all);
    }

    /// The verdict once `devices` were heard, as far as each counts.
    fn after(&self, devices: &[&str]) -> Verdict {
        let view = self.view();
        let heard = devices.iter().map(|d| member(d));
        let heard = heard.filter(|m| view.counts(m)).map(|m| m.identity);
        view.verdict(&heard.collect(), false)
    }

    fn policies(&mut self, change: impl Fn(&mut GroupPolicy)) {
        change(&mut self.policy);
        change(&mut self.last.policy);
        change(&mut self.last.own_policy);
    }
}

fn beacons(k: u32) -> Freshness {
    Freshness {
        interval: Some(3600),
        anchor: None,
        identities: k,
    }
}

/// Two other people confirm a group, not two devices of one, nor this
/// instance's own person.
#[test]
fn two_other_people_confirm_the_group() {
    let c = back(&["me", "me-2", "ann", "bob", "bob-2"]);
    for (heard, verdict) in [
        (&[][..], Verdict::Open),
        (&["ann"], Verdict::Open),
        (&["bob", "bob-2"], Verdict::Open),
        (&["me-2", "ann"], Verdict::Open),
        (&["ann", "bob-2"], Verdict::Confirmed),
    ] {
        assert_eq!(c.after(heard), verdict, "{heard:?}");
    }
}

/// Nobody counts who wasn't there before: not a new person, not a new device of
/// one who was, nor one that only says it is an old device.
#[test]
fn only_devices_that_were_there_before_count() {
    let c = back(&["me", "ann", "bob", "cat"]);
    let mut posing = member("eve");
    (posing.instance_id, posing.identity) = (1, member("bob").identity);
    let mut stolen = member("bob");
    stolen.identity = member("eve").identity;
    let mut unkept = member("bob");
    unkept.signature_key.clear();
    for (who, counts) in [
        (member("bob"), true),
        (member("bob-2"), false),
        (member("eve"), false),
        (posing, false),
        (stolen, false),
        (unkept, false),
        (member("me"), false),
    ] {
        assert_eq!(c.view().counts(&who), counts, "{who:?}");
    }
}

/// Whom the person tried to remove doesn't count, and no other device of the
/// same identity unless it's known that no barred one let it in. Other people
/// count, also those whom a barred one invited.
#[test]
fn whoever_was_to_be_removed_does_not_count() {
    let mut c = back(&["me", "ann", "bob", "bob-2", "cat"]);
    c.bars("bob");
    c.let_in("cat", "bob");
    for (by, counts) in [
        ("ann", true),
        ("bob", false),
        ("cat", false), // whom Bob's other device let in
        ("", false),
    ] {
        c.let_in("bob-2", by);
        assert!(!c.view().counts(&member("bob")), "by {by}");
        assert_eq!(c.view().counts(&member("bob-2")), counts, "by {by}");
        assert!(c.view().counts(&member("cat")), "by {by}");
    }
    let c = {
        // There before this instance was: nobody can say.
        let mut c = back(&["me", "ann", "bob", "bob-2"]);
        c.bars("bob");
        c
    };
    assert!(!c.view().counts(&member("bob-2")));
}

/// Whoever was heard and doesn't count any more, or is gone, isn't counted.
#[test]
fn who_was_heard_has_to_count_still() {
    let heard = ["ann", "bob"].map(|d| member(d).identity).into();
    let changes: [(&str, Verdict, Change); 3] = [
        ("nothing", Verdict::Confirmed, |_| {}),
        ("barred", Verdict::Open, |c| c.bars("bob")),
        ("gone", Verdict::Open, |c| {
            c.members.retain(|m| *m != member("bob"));
        }),
    ];
    for (what, verdict, change) in changes {
        let mut c = back(&["me", "ann", "bob", "cat"]);
        change(&mut c);
        assert_eq!(c.view().verdict(&heard, false), verdict, "{what}");
    }
}

/// The stricter of the last confirmed policy and the instance's own says how
/// many people it takes, but never fewer than two: one alone may be who let this
/// instance back in. What the group says now lowers nothing.
#[test]
fn the_stricter_policy_says_how_many() {
    for (last, own, needed) in [
        (None, None, 2),
        (Some(beacons(1)), None, 2),
        (None, Some(beacons(1)), 2),
        (Some(beacons(1)), Some(beacons(1)), 2),
        (Some(beacons(3)), Some(beacons(1)), 3),
        (Some(beacons(1)), Some(beacons(3)), 3),
        (Some(beacons(3)), None, 3),
    ] {
        let mut c = back(&["me", "ann", "bob", "cat", "dan"]);
        let what = format!("{last:?} {own:?}");
        c.last.policy.freshness = last;
        c.last.own_policy.freshness = own;
        c.policy.freshness = Some(beacons(1));
        assert_eq!(c.view().needed(), needed, "{what}");
        let people = ["ann", "bob", "cat", "dan"];
        assert_eq!(c.after(&people[..needed - 1]), Verdict::Open, "{what}");
        assert_eq!(c.after(&people[..needed]), Verdict::Confirmed, "{what}");
    }
}

/// Two instances that are alone with each other before and after need nobody
/// else, unless anything else changed or one was to be removed.
#[test]
fn an_unchanged_pair_confirms_itself() {
    assert_eq!(back(&["me", "ann"]).after(&[]), Verdict::Confirmed);
    assert_eq!(back(&["me", "ann", "ann-2"]).after(&[]), Verdict::Open);
    let changes: [(&str, Change); 7] = [
        ("she is barred", |c| c.bars("ann")),
        ("her device is another", |c| c.members[1] = member("ann-2")),
        ("her key is another", |c| {
            c.members[1].signature_key = b"another".to_vec();
        }),
        ("a second device of hers", |c| {
            c.members.push(member("ann-2"));
        }),
        ("another policy", |c| c.policy.max_members += 1),
        ("a change that she never saw", |c| {
            c.last.own_policy.max_members += 1;
        }),
        ("another owner", |c| c.policy.owner = member("me").identity),
    ];
    for (what, change) in changes {
        let mut c = back(&["me", "ann"]);
        change(&mut c);
        assert_eq!(c.after(&[]), Verdict::Open, "{what}");
    }
}

/// The anchor confirms the group alone, if it is the one of all three policies
/// and nobody is there whom the person tried to remove.
#[test]
fn an_anchor_confirms_the_group() {
    let anchored = |of: &str| {
        Some(Freshness {
            interval: None,
            anchor: Some(of.into()),
            identities: 2,
        })
    };
    let case = || {
        let mut c = back(&["me", "ann", "bob", "bob-2"]);
        c.policies(|p| p.freshness = anchored("a"));
        c
    };
    let verdict = |c: &Case, fresh| c.view().verdict(&BTreeSet::new(), fresh);
    assert_eq!(verdict(&case(), true), Verdict::Confirmed);
    assert_eq!(verdict(&case(), false), Verdict::Open);
    assert_eq!(case().after(&["ann", "bob"]), Verdict::Confirmed);
    let changes: [(&str, Change); 5] = [
        ("no anchor before", |c| c.last.policy.freshness = None),
        ("taken away here", |c| c.last.own_policy.freshness = None),
        ("none now", |c| c.policy.freshness = None),
        ("a barred one is there", |c| c.bars("bob")),
        ("so is a device of theirs", |c| {
            c.bars("bob");
            c.members.retain(|m| *m != member("bob"));
        }),
    ];
    for (what, change) in changes {
        let mut c = case();
        change(&mut c);
        assert_eq!(verdict(&c, true), Verdict::Open, "{what}");
    }
    let mut c = case();
    c.last.policy.freshness = anchored("b");
    assert_eq!(verdict(&c, true), Verdict::Open, "another anchor");
    let mut c = case();
    c.policies(|p| p.freshness = None);
    assert_eq!(verdict(&c, true), Verdict::Open, "no anchor at all");
}

/// Some changes the person has to look at, whoever confirmed the group. A
/// member who is gone isn't one of them, nor is a new device.
#[test]
fn the_person_looks_at_what_changed() {
    let changes: [(&str, Verdict, Change); 12] = [
        ("nothing", Verdict::Confirmed, |_| {}),
        ("somebody left", Verdict::Confirmed, |c| {
            c.members.retain(|m| *m != member("cat"));
        }),
        ("a new device", Verdict::Confirmed, |c| {
            c.members.push(member("bob-2"));
        }),
        ("somebody new", Verdict::Human, |c| {
            c.members.push(member("eve"));
        }),
        ("another owner", Verdict::Human, |c| {
            c.policy.owner = member("bob").identity;
        }),
        ("another admin", Verdict::Human, |c| {
            c.policy.admins.push(member("bob").identity);
        }),
        (
            "an admin again whose role she took away",
            Verdict::Human,
            |c| {
                c.policies(|p| p.admins.push(member("bob").identity));
                c.last.own_policy.admins.clear();
            },
        ),
        ("no admin whom she made one", Verdict::Human, |c| {
            c.last.own_policy.admins.push(member("bob").identity);
        }),
        ("an owner again who handed it on", Verdict::Human, |c| {
            c.last.own_policy.owner = member("cat").identity;
        }),
        ("verified members only, now", Verdict::Human, |c| {
            c.policy.require_verified = true;
        }),
        ("verified members only, before", Verdict::Human, |c| {
            c.last.policy.require_verified = true;
        }),
        ("verified members only, here", Verdict::Human, |c| {
            c.last.own_policy.require_verified = true;
        }),
    ];
    for (what, verdict, change) in changes {
        let mut c = back(&["me", "ann", "bob", "cat"]);
        change(&mut c);
        assert_eq!(c.after(&["ann", "bob"]), verdict, "{what}");
        assert_eq!(c.after(&["ann"]), Verdict::Open, "{what}, one heard");
    }
    let mut c = back(&["me", "ann"]);
    c.policies(|p| p.require_verified = true);
    assert_eq!(c.after(&[]), Verdict::Human, "a pair too");
}

/// Whom the person still has to account for, by whom they compared codes with
/// and who told them that they left. Ann is who answered.
#[test]
fn the_person_accounts_for_everybody_who_was_there() {
    let gone = |c: &mut Case, who: &str| {
        let of = member(who).identity;
        c.members.retain(|m| m.identity != of);
    };
    let ids = |of: &[&str]| -> BTreeSet<String> { of.iter().map(|d| member(d).identity).collect() };
    let cases: [[&[&str]; 5]; 11] = [
        // compared, said to be out, barred, not here; whom to account for
        [&[], &[], &[], &[], &["ann", "bob", "cat"]],
        [&["ann"], &[], &[], &[], &["bob", "cat"]],
        [&["bob"], &[], &[], &[], &[]],
        // Ann left Bob and Cat out: her codes match all the same.
        [&["ann"], &[], &[], &["bob", "cat"], &["bob", "cat"]],
        [&["ann"], &["bob"], &[], &["bob", "cat"], &["cat"]],
        [&["ann"], &["bob", "cat"], &[], &["bob", "cat"], &[]],
        [&[], &["bob", "cat"], &[], &["bob", "cat"], &["ann"]],
        // Nobody is out who is here, and nobody new counts.
        [&["ann"], &["bob", "cat"], &[], &["cat"], &["bob"]],
        [&["eve"], &[], &[], &[], &["ann", "bob", "cat"]],
        // Who is to be removed is accounted for.
        [&["ann"], &[], &["cat", "bob", "bob-2"], &[], &[]],
        [&[], &[], &["bob", "bob-2"], &[], &["ann", "cat"]],
    ];
    for [compared, out, barred, absent, open] in cases {
        let mut c = back(&["me", "me-2", "ann", "bob", "bob-2", "cat"]);
        for who in barred {
            c.bars(who);
        }
        for who in absent {
            gone(&mut c, who);
        }
        let got = c.view().unaccounted(&ids(compared), &ids(out));
        let what = format!("{compared:?}, out {out:?}, barred {barred:?}, gone {absent:?}");
        assert_eq!(got, ids(open), "{what}");
    }
    let mut c = back(&["me", "ann", "bob", "bob-2"]);
    c.bars("bob");
    let open = c.view().unaccounted(&ids(&["ann"]), &ids(&[]));
    assert_eq!(open, ids(&["bob"]), "one of Bob's devices stays");
    // In a group of two, the one who answered is enough.
    let c = back(&["me", "ann"]);
    assert!(c.view().unaccounted(&ids(&["ann"]), &ids(&[])).is_empty());
}

/// Codes compared on a device that this instance tried to remove say nothing,
/// nor on one that such a one let in, or may have
/// since the group was last confirmed.
#[test]
fn no_code_of_a_barred_device_counts() {
    let mut c = back(&["me", "me-2", "ann", "bob", "bob-2", "bob-3", "cat"]);
    c.bars("bob");
    c.let_in("bob-2", "ann");
    c.let_in("bob-3", "bob");
    c.members.push(member("bob-4"));
    c.members.push(member("eve"));
    let vouches = |d: &str| c.view().vouches(&member(d));
    assert_eq!(["ann", "bob-2", "cat", "eve"].map(vouches), [true; 4]);
    assert_eq!(
        ["me", "me-2", "bob", "bob-3", "bob-4"].map(vouches),
        [false; 5]
    );
}

/// The human sees what is different from before: who came and went, with which
/// device, what of the policy, and which of this instance's own changes didn't
/// survive.
#[test]
fn the_changes_are_named() {
    let ids = |of: &[&str]| -> BTreeSet<String> { of.iter().map(|d| member(d).identity).collect() };
    let names = |of: &[&str]| -> BTreeSet<String> { of.iter().map(|n| (*n).to_owned()).collect() };
    let mut c = back(&["me", "ann", "bob", "cat"]);
    let same = c.view().changes();
    assert_eq!((same.joined, same.devices), (vec![], vec![]));
    assert_eq!((same.gone, same.policy, same.lost), Default::default());

    c.members.retain(|m| m.identity != member("cat").identity);
    c.members.push(member("eve"));
    c.members.push(member("bob-2"));
    c.policy.owner = member("bob").identity;
    c.policy.vote_seq.insert(member("ann").identity, 1);
    c.last.own_policy.max_members -= 1;
    let got = c.view().changes();
    assert_eq!(
        (got.joined, got.devices),
        (vec![member("eve")], vec![member("bob-2")])
    );
    assert_eq!(got.gone, ids(&["cat"]));
    assert_eq!(got.policy, names(&["owner"]));
    assert_eq!(got.lost, names(&["max_members", "owner"]));
}

/// Whether the members may still confirm the group by themselves, so that it
/// makes sense to wait for them.
#[test]
fn it_is_known_at_once_that_only_the_person_can() {
    type Known = (&'static str, Change, bool);
    let cases: [Known; 5] = [
        ("everybody is there", |_| {}, true),
        ("one of two is to be removed", |c| c.bars("bob"), false),
        (
            "one of two is gone",
            |c| c.members.retain(|m| *m != member("bob")),
            false,
        ),
        (
            "one of two has another device",
            |c| c.members[2] = member("bob-2"),
            false,
        ),
        ("somebody is new", |c| c.members.push(member("eve")), false),
    ];
    for (what, change, can) in cases {
        let mut c = back(&["me", "ann", "bob"]);
        change(&mut c);
        assert_eq!(c.view().others_can(false), can, "{what}");
    }
    let mut c = back(&["me", "ann"]);
    assert!(!c.view().others_can(true), "the policy names no anchor");
    c.policies(|p| {
        p.freshness = Some(Freshness {
            interval: None,
            anchor: Some("a".into()),
            identities: 2,
        });
    });
    assert!(c.view().others_can(true));
    assert!(!c.view().others_can(false));
}

/// Every way that is named ends, also for an owner whose only other member has
/// left, and never by what only who let this instance in says.
#[test]
fn the_ways_fit_the_group() {
    let ids = |of: &[&str]| -> BTreeSet<String> { of.iter().map(|d| member(d).identity).collect() };
    let none = BTreeSet::new();
    let c = back(&["me", "ann", "bob"]);
    let open = c.view().unaccounted(&none, &none);
    let ways = c.view().ways(&open, false);
    assert_eq!(ways.names(), ["wait", "confirm", "ask_again", "leave"]);
    let answered = c.last.answered_by.identity.clone();
    let mut others = ids(&["ann", "bob"]);
    others.remove(&answered);
    assert_eq!(ways.any_of, others);
    assert_eq!(
        (ways.each_of, ways.answered),
        (ids(&["ann", "bob"]), Some(answered))
    );

    let mut c = back(&["me", "ann"]);
    let me = member("me").identity;
    c.policies(|p| p.owner.clone_from(&me));
    c.members.retain(|m| m.identity == me);
    let open = c.view().unaccounted(&none, &none);
    let ways = c.view().ways(&open, false);
    assert_eq!(ways.names(), ["confirm", "ask_again", "new_group"]);
    assert_eq!(
        (ways.any_of, ways.each_of, ways.missing),
        (none.clone(), none.clone(), ids(&["ann"]))
    );
    assert_eq!(c.view().unaccounted(&none, &ids(&["ann"])), none);
    assert_eq!(c.view().ways(&none, false).any_of, none);
}

/// One of Bob's devices was to be removed. His other one, which was there before
/// this instance knew who let it in, can still speak for the group; if it is
/// known that the first let it in, no way through Bob is named.
#[test]
fn the_other_device_of_one_being_removed() {
    let ids = |of: &[&str]| -> BTreeSet<String> { of.iter().map(|d| member(d).identity).collect() };
    for by_the_barred in [false, true] {
        let mut c = back(&["me", "ann", "bob", "bob-2"]);
        c.bars("bob");
        if by_the_barred {
            c.let_in("bob-2", "bob");
        }
        assert_eq!(c.view().vouches(&member("bob-2")), !by_the_barred);
        assert!(!c.view().vouches(&member("bob")));
        // His beacons don't count all the same.
        assert!(!c.view().counts(&member("bob-2")));
        let open = c.view().unaccounted(&ids(&["ann"]), &ids(&["bob"]));
        assert_eq!(open, ids(&["bob"]), "he is here");
        let ways = c.view().ways(&open, false);
        let stuck = if by_the_barred {
            ids(&["bob"])
        } else {
            ids(&[])
        };
        assert_eq!(ways.stuck, stuck);
        assert_eq!(ways.names().contains(&"confirm"), !by_the_barred);
        assert_eq!(ways.by_hand().is_some(), !by_the_barred);
    }
}

/// Nobody is left to account for: the person hears who speaks for the group, if
/// anybody does.
#[test]
fn the_person_hears_that_nobody_is_left_to_ask() {
    let none = BTreeSet::new();
    let alone = |c: &Case| {
        assert!(c.view().unaccounted(&none, &none).is_empty());
        c.view().ways(&none, false).alone
    };
    let mut c = back(&["me", "ann"]);
    c.bars("ann");
    assert_eq!(alone(&c), Some(Alone::Nobody));

    let mut c = back(&["me", "me-2"]);
    c.last.answered_by = member("me-2");
    let device = member("me-2").instance_id_hex();
    c.members.push(member("eve"));
    assert_eq!(alone(&c), Some(Alone::With(device.clone())));
    c.bars("me-2");
    assert_eq!(alone(&c), Some(Alone::Removing(device)));

    // Somebody who can be asked is still there.
    let c = back(&["me", "ann"]);
    let open = c.view().unaccounted(&none, &none);
    assert_eq!(c.view().ways(&open, false).alone, None);
}

/// Everybody came back at once, so nobody sends a beacon: only whose group is
/// confirmed does. Two people confirm by hand, and the rest follow without
/// theirs. In a group of three nobody does before the second person has.
#[test]
fn a_few_people_bring_everybody_back() {
    let names = ["ann", "bob", "cat", "dan", "eve"];
    for (people, by_hand, end) in [(5, 0, 0), (5, 1, 1), (5, 2, 5), (3, 1, 1), (3, 2, 3)] {
        let group = &names[..people];
        let views: Vec<Case> = group
            .iter()
            .map(|own| {
                let mut before = vec!["me"];
                before.extend(group.iter().filter(|other| *other != own));
                back(&before)
            })
            .collect();
        let mut confirmed: BTreeSet<&str> = group[..by_hand].iter().copied().collect();
        loop {
            let sending: Vec<&str> = confirmed.iter().copied().collect();
            let hearing = group.iter().zip(&views);
            let follow = hearing.filter(|(_, view)| view.after(&sending) == Verdict::Confirmed);
            let before = confirmed.len();
            confirmed.extend(follow.map(|(name, _)| *name));
            if confirmed.len() == before {
                break;
            }
        }
        assert_eq!(confirmed.len(), end, "{by_hand} of {people}");
    }
}
