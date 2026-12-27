//! What a sequence of commits leaves confirmed. Instances are named by a
//! letter for the identity and a number: `b1` and `b2` are both B's.

use proptest::prelude::*;

use super::*;

fn i(name: &str) -> Instance {
    Instance {
        identity: name[..1].to_owned(),
        instance_id: name[1..].to_owned(),
        mailbox_id: name.to_owned(),
    }
}

fn all(names: &[&str]) -> Vec<Instance> {
    names.iter().map(|n| i(n)).collect()
}

/// The view of `a1`, who made the group.
struct View(Admissions);

impl View {
    /// With these members, all let in by `a1`.
    fn of(names: &[&str]) -> Self {
        let mut v = Self(Admissions::welcomed(&all(&["a1"]), &i("a1"), 0));
        for name in names {
            v.add("a1", name);
        }
        v
    }

    fn commit(&mut self, by: &str, added: &[&str], removed: &[&str], left: &[&str]) {
        let change = Change {
            epoch: 1,
            committer: &i(by),
            added: &all(added),
            removed: &all(removed),
            left: &all(left),
            returned: &[],
        };
        self.0.settle(&change, &i("a1"));
    }

    fn add(&mut self, by: &str, who: &str) {
        self.commit(by, &[who], &[], &[]);
    }

    fn remove(&mut self, by: &str, who: &str) {
        self.commit(by, &[], &[who], &[]);
    }

    fn leaves(&mut self, who: &str) {
        self.commit("a1", &[], &[who], &[who]);
    }

    /// Somebody answers a request of `who` to come back.
    fn returns(&mut self, by: &str, who: &str) {
        // An ordinary commit that removes and adds it does the same.
        let mut other = self.0.clone();
        let change = Change {
            epoch: 1,
            committer: &i(by),
            added: &all(&[who]),
            removed: &all(&[who]),
            left: &[],
            returned: &[],
        };
        other.settle(&change, &i("a1"));
        let change = Change {
            added: &[],
            removed: &[],
            returned: &all(&[who]),
            ..change
        };
        self.0.settle(&change, &i("a1"));
        assert_eq!(self.0, other);
    }

    fn compare(&mut self, who: &str) {
        assert!(self.0.confirm(&i(who)));
    }

    #[track_caller]
    fn confirmed(&self, expected: &[&str]) {
        let of = |a: &&Admission| a.in_group && a.confirmed;
        let names: Vec<String> = self
            .0
            .all()
            .iter()
            .filter(of)
            .map(|a| a.instance.mailbox_id.clone())
            .collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(sorted, expected);
    }
}

#[test]
fn a_comparison_confirms_one_instance() {
    let mut v = View::of(&["b1", "b2"]);
    v.confirmed(&["a1"]);
    v.compare("b1");
    v.confirmed(&["a1", "b1"]);
    assert!(!v.0.all_confirmed("b"));
    v.compare("b2");
    assert!(v.0.all_confirmed("b"));
    assert!(!v.0.confirm(&i("b3")), "not in the group");
    assert!(!v.0.all_confirmed("c"), "nor is anyone of C's");
}

#[test]
fn only_a_confirmed_instance_of_the_same_identity_vouches() {
    let mut v = View::of(&["b1", "b2", "c1"]);
    v.compare("b1");
    v.compare("c1");
    v.add("b1", "b3");
    v.add("b2", "b4"); // not confirmed itself
    v.add("c1", "b5"); // somebody else's
    v.add("a1", "b6"); // this instance's own, for another identity
    v.add("a1", "a2");
    v.confirmed(&["a1", "a2", "b1", "b3", "c1"]);
}

#[test]
fn it_is_kept_who_added_an_instance() {
    let mut v = View::of(&["b1"]);
    v.add("b1", "b2");
    v.returns("a1", "b2");
    let by = |v: &View, who: &str| v.0.added_by(&i(who)).cloned();
    assert_eq!((by(&v, "b1"), by(&v, "b2")), (Some(i("a1")), Some(i("b1"))));
    assert_eq!((by(&v, "a1"), by(&v, "b3")), (None, None));
}

/// The same `instance_id` with another signing key is another instance.
#[test]
fn an_instance_is_its_signing_key_too() {
    let mut v = View::of(&["b1"]);
    v.compare("b1");
    let copy = Instance {
        mailbox_id: "other".to_owned(),
        ..i("b1")
    };
    assert!(!v.0.confirmed(&copy) && !v.0.confirm(&copy));
    let change = Change {
        epoch: 1,
        committer: &i("a1"),
        added: std::slice::from_ref(&copy),
        removed: &all(&["b1"]),
        left: &[],
        returned: &[],
    };
    v.0.settle(&change, &i("a1"));
    assert!(!v.0.confirmed(&copy) && !v.0.confirmed(&i("b1")));
}

#[test]
fn a_removal_unconfirms_all_it_let_in_and_a_leave_nothing() {
    let start = || {
        let mut v = View::of(&["b1"]);
        v.compare("b1");
        v.add("b1", "b2");
        v.add("b2", "b3");
        v.add("b1", "b4");
        v
    };
    let mut v = start();
    v.remove("a1", "b2");
    v.confirmed(&["a1", "b1", "b4"]);
    let mut v = start();
    v.leaves("b2");
    v.confirmed(&["a1", "b1", "b3", "b4"]);
    v.remove("a1", "b1");
    v.confirmed(&["a1"]); // b3 through b2, which has left
    let mut v = start();
    v.remove("b2", "b1"); // the one that was let in removes the other
    v.confirmed(&["a1"]);
}

/// Both in one commit, and in two.
#[test]
fn whoever_removes_the_one_that_let_it_in_cant_let_it_in_again() {
    for commits in [1, 2] {
        let mut v = View::of(&["b1"]);
        v.compare("b1");
        v.add("b1", "b2");
        if commits == 1 {
            v.commit("b2", &["b1", "b3"], &["b1"], &[]);
        } else {
            v.remove("b2", "b1");
            v.commit("b2", &["b1", "b3"], &[], &[]);
        }
        // Coming back in one commit is a return, which isn't a removal: only
        // the one that came back is in doubt.
        let expected: &[&str] = if commits == 1 { &["a1", "b2"] } else { &["a1"] };
        v.confirmed(expected);
    }
}

#[test]
fn a_return_unconfirms_one_instance_whoever_answered() {
    for by in ["a1", "b2", "c1"] {
        let mut v = View::of(&["b1", "c1"]);
        v.compare("b1");
        v.compare("c1");
        v.add("b1", "b2");
        v.returns(by, "b1");
        v.confirmed(&["a1", "b2", "c1"]);
        v.remove("a1", "b1");
        v.confirmed(&["a1", "c1"]); // it is still known who let b2 in
    }
}

#[test]
fn a_removal_after_two_returns_still_reaches_what_it_let_in() {
    let mut v = View::of(&["b1"]);
    v.compare("b1");
    v.add("b1", "b2");
    v.returns("a1", "b1");
    v.returns("b2", "b1");
    v.confirmed(&["a1", "b2"]);
    v.remove("a1", "b1");
    v.confirmed(&["a1"]);
}

/// One that comes back without a record of its own here gets one: it is there,
/// not verified, and nobody is said to have let it in.
#[test]
fn a_return_of_an_unknown_instance_is_recorded() {
    let mut v = View::of(&["b1"]);
    v.compare("b1");
    v.returns("b1", "b2");
    v.confirmed(&["a1", "b1"]);
    assert!(v.0.in_group(&i("b2")));
    assert_eq!(v.0.added_by(&i("b2")), None);
    // It can be compared with, like any other.
    v.compare("b2");
    v.confirmed(&["a1", "b1", "b2"]);
}

/// A commit that brings an instance back vouches for no other Add either.
#[test]
fn a_returns_commit_vouches_for_nobody() {
    let mut v = View::of(&["b1", "b2"]);
    v.compare("b1");
    v.compare("b2");
    v.commit("b1", &["b2", "b3"], &["b2"], &[]);
    v.confirmed(&["a1", "b1"]);
}

/// W lets in X, and X lets in Y. X leaves and joins again through someone
/// else: W's removal still reaches Y.
#[test]
fn leaving_and_joining_again_doesnt_cut_the_chain() {
    let mut v = View::of(&["b1", "c1"]);
    v.compare("b1");
    v.add("b1", "b2");
    v.add("b2", "b3");
    v.leaves("b2");
    v.add("c1", "b2");
    v.confirmed(&["a1", "b1", "b3"]);
    let mut other = View(v.0.clone());
    v.remove("a1", "b1");
    v.confirmed(&["a1"]);
    // So does a removal of X, by what it let in before it left.
    other.remove("a1", "b2");
    other.confirmed(&["a1", "b1"]);
}

#[test]
fn instances_that_let_each_other_in_are_no_circle() {
    let mut v = View::of(&["b1"]);
    v.compare("b1");
    v.add("b1", "b2");
    v.leaves("b1");
    v.add("b2", "b1");
    v.leaves("b2");
    v.add("b1", "b2");
    v.confirmed(&["a1", "b1", "b2"]);
    v.remove("a1", "b1");
    v.confirmed(&["a1"]);
    v.leaves("b2");
    assert_eq!(v.0.all().len(), 1, "nobody leads to the others any more");
}

/// The answer to a comparison may come after commits that changed whom the
/// `instance_id` names.
#[test]
fn a_comparison_names_an_instance_that_has_been_there_since() {
    let of = |v: &View, epoch| v.0.compared("b", "1", epoch).cloned();
    let commit =
        |v: &mut View, epoch, added: &[Instance], removed: &[Instance], returned: &[Instance]| {
            let change = Change {
                epoch,
                committer: &i("a1"),
                added,
                removed,
                left: &[],
                returned,
            };
            v.0.settle(&change, &i("a1"));
        };
    let b1 = i("b1");
    let one = std::slice::from_ref(&b1);
    let copy = Instance {
        mailbox_id: "other".to_owned(),
        ..b1.clone()
    };
    let mut v = View::of(&[]);
    commit(&mut v, 4, one, &[], &[]);
    assert_eq!((of(&v, 3), of(&v, 4)), (None, Some(b1.clone())));
    assert_eq!(v.0.compared("c", "1", 4), None, "another identity's");
    // Somebody else with the same id: which one was compared isn't known.
    let mut two = View(v.0.clone());
    commit(&mut two, 5, std::slice::from_ref(&copy), &[], &[]);
    assert_eq!(of(&two, 5), None);
    commit(&mut two, 6, &[], one, &[]);
    assert_eq!((of(&two, 4), of(&two, 5)), (None, Some(copy)));
    // It came back, in either form of the commit.
    let mut back = View(v.0.clone());
    commit(&mut back, 5, &[], &[], one);
    assert_eq!((of(&back, 4), of(&back, 5)), (None, Some(b1.clone())));
    commit(&mut v, 5, one, one, &[]);
    assert_eq!((of(&v, 4), of(&v, 5)), (None, Some(b1.clone())));
    commit(&mut v, 6, &[], one, &[]);
    assert_eq!(of(&v, 6), None);
}

/// Nothing that a gone instance had sent is taken as verified.
#[test]
fn whoever_is_gone_isnt_confirmed() {
    for by_itself in [true, false] {
        let mut v = View::of(&["b1"]);
        v.compare("b1");
        v.add("b1", "b2");
        if by_itself {
            v.leaves("b1");
        } else {
            v.remove("a1", "b1");
        }
        assert!(!v.0.confirmed(&i("b1")));
        assert!(!v.0.confirm(&i("b1")), "a late answer");
        assert!(v.0.all().iter().all(|a| a.in_group || !a.confirmed));
    }
}

/// The human takes back a confirmation of an instance that left by itself.
#[test]
fn distrust_reaches_what_a_gone_instance_let_in() {
    let mut v = View::of(&["b1"]);
    v.compare("b1");
    v.add("b1", "b2");
    v.leaves("b1");
    v.confirmed(&["a1", "b2"]);
    v.0.distrust(&i("b1"));
    v.confirmed(&["a1"]);
}

#[test]
fn a_mismatch_unconfirms_the_identitys_instances() {
    let mut v = View::of(&["b1", "b2", "c1"]);
    v.compare("b1");
    v.compare("b2");
    v.compare("c1");
    v.0.mismatch("b");
    v.confirmed(&["a1", "c1"]);
}

/// Who stays and lost it, by a removal or a return: not whoever is gone.
#[test]
fn whoever_stays_and_lost_it_is_named() {
    let mut v = View::of(&["b1", "c1"]);
    v.compare("b1");
    v.add("b1", "b2");
    let lost = |v: &View, before: &Admissions| -> Vec<String> {
        let all = v.0.lost_since(before);
        all.iter().map(|i| i.mailbox_id.clone()).collect()
    };
    let before = v.0.clone();
    v.returns("a1", "b2");
    assert_eq!(lost(&v, &before), ["b2"]);
    let mut v = View(before.clone());
    v.remove("b2", "b1");
    assert_eq!(lost(&v, &before), ["b2"]);
    let after = v.0.clone();
    v.remove("a1", "c1");
    assert_eq!(lost(&v, &after), Vec::<String>::new());
}

/// Whatever others say in their commits.
#[test]
fn this_instance_never_doubts_itself() {
    let mut v = View::of(&["a2"]);
    v.confirmed(&["a1", "a2"]);
    v.returns("a2", "a1");
    v.confirmed(&["a1", "a2"]);
    v.remove("a1", "a2");
    v.confirmed(&["a1"]);
}

#[test]
fn a_welcome_confirms_nobody_else() {
    let v = View(Admissions::welcomed(&all(&["b1", "a2", "a1"]), &i("a1"), 7));
    v.confirmed(&["a1"]);
    assert_eq!(v.0.all().len(), 3);
}

/// `b1` lets in `b2` and `b2` lets in `b1`, each after the other has left,
/// `rounds` times.
fn long_chain(rounds: usize) -> View {
    let mut v = View::of(&["b9"]);
    v.compare("b9");
    v.add("b9", "b1");
    for round in 0..rounds {
        let (one, two) = if round % 2 == 0 {
            ("b1", "b2")
        } else {
            ("b2", "b1")
        };
        v.add(one, two);
        v.leaves(one);
    }
    v
}

#[test]
fn a_chain_beyond_the_limit_ends_unconfirmed() {
    let last = |rounds: usize| if rounds.is_multiple_of(2) { "b1" } else { "b2" };
    let v = long_chain(MAX_GONE);
    v.confirmed(&["a1", last(MAX_GONE), "b9"]);
    let gone = |v: &View| v.0.all().iter().filter(|a| !a.in_group).count();
    assert_eq!(gone(&v), MAX_GONE);
    let v = long_chain(MAX_GONE + 1);
    v.confirmed(&["a1", "b9"]);
    assert_eq!(gone(&v), MAX_GONE);
    let kept = |id: i64| v.0.all().iter().any(|a| a.id == id);
    let by = |a: &Admission| match a.origin {
        Origin::By(id) => Some(id),
        Origin::Before | Origin::Unknown => None,
    };
    assert!(v.0.all().iter().filter_map(by).all(kept));
    let last = last(MAX_GONE + 1);
    let asked = v.0.let_in_by(&i(last), &all(&["c1"]));
    assert_eq!(asked, LetIn::Unknown, "the chain was cut");
}

/// X lets in C, C lets in another of X's identity: that one came from X,
/// also once C is gone. So did C, and nobody else.
#[test]
fn who_let_whom_in_is_known_through_other_identities() {
    let mut v = View::of(&["b1", "d1"]);
    v.add("b1", "c1");
    v.add("c1", "b2");
    v.add("d1", "b3");
    v.leaves("c1");
    let from = |v: &View, who: &str, barred: &[&str]| v.0.let_in_by(&i(who), &all(barred));
    assert_eq!(from(&v, "b2", &["b1"]), LetIn::Yes);
    assert_eq!(from(&v, "b3", &["b1"]), LetIn::No);
    assert_eq!(from(&v, "b3", &["b1", "d1"]), LetIn::Yes);
    assert_eq!(from(&v, "b1", &["b1"]), LetIn::Yes, "itself");
    assert_eq!(from(&v, "c1", &["b1"]), LetIn::Unknown, "not in the group");
    // It changes nothing about who counts as verified: C can't vouch for B.
    v.compare("b2");
    v.remove("a1", "b1");
    v.confirmed(&["a1", "b2"]);
    assert_eq!(from(&v, "b2", &["b1"]), LetIn::Yes, "after its removal too");
    // Another instance with the id of one that is barred isn't that one.
    v.add("d1", "c2");
    v.add("c2", "b4");
    let copy = Instance {
        mailbox_id: "other".to_owned(),
        ..i("c2")
    };
    assert_eq!(v.0.let_in_by(&i("b4"), &[copy]), LetIn::No);
    assert_eq!(from(&v, "b4", &["c2"]), LetIn::Yes);
}

/// Nobody can say who let in an instance that was there before this one
/// joined. If one of its identity is barred it doesn't count, even if that one
/// came later as far as the record goes: it may have been there earlier too.
/// A chain that begins with somebody else ends there. Its latest Add decides
/// about one that came back, and what it let in before stays let in by it.
#[test]
fn what_was_there_before_this_instance_joined_is_unknown() {
    let start = || {
        View(Admissions::welcomed(
            &all(&["a1", "b1", "b2", "c1"]),
            &i("a1"),
            0,
        ))
    };
    let mut v = start();
    let from = |v: &View, who: &str, barred: &str| v.0.let_in_by(&i(who), &all(&[barred]));
    assert_eq!(from(&v, "b2", "b1"), LetIn::Unknown);
    v.add("c1", "b3");
    assert_eq!(from(&v, "b2", "b3"), LetIn::Unknown, "in an earlier stay");
    assert_eq!(
        from(&v, "b3", "b1"),
        LetIn::No,
        "C was there, and let it in"
    );
    assert_eq!(from(&v, "c1", "b1"), LetIn::No, "of another identity");
    v.returns("c1", "b2");
    assert_eq!(from(&v, "b2", "b3"), LetIn::Unknown, "a return is no Add");
    v.add("b1", "b4");
    v.leaves("b1");
    v.add("c1", "b1");
    assert_eq!(from(&v, "b1", "b3"), LetIn::No, "its latest Add");
    assert_eq!(
        from(&v, "b4", "b1"),
        LetIn::Yes,
        "let in during its first stay"
    );
}

/// An Add by somebody who isn't in the record says nothing of who let it in.
#[test]
fn an_add_by_somebody_unknown_is_unknown() {
    let mut v = View::of(&["b1"]);
    v.add("z1", "b2");
    let asked = v.0.let_in_by(&i("b2"), &all(&["b1"]));
    assert_eq!(asked, LetIn::Unknown);
}

/// Members come and go, each let in by the one before. Beyond the limit the
/// record of them is cut, and nobody loses "verified" by that.
#[test]
fn others_that_come_and_go_push_nobodys_vouching_out() {
    let mut v = View::of(&["b1", "d1"]);
    v.compare("b1");
    v.add("b1", "b2");
    v.leaves("b1");
    let who = |n: usize| match n {
        0 => i("d1"),
        n => Instance {
            identity: format!("guest-{n}"),
            ..i("g1")
        },
    };
    let long = MAX_GONE_OTHERS + 20;
    for n in 1..=long {
        for (committer, added, removed) in [
            (who(n - 1), vec![who(n)], vec![]),
            (i("a1"), vec![], vec![who(n - 1)]),
        ] {
            let change = Change {
                epoch: 1,
                committer: &committer,
                added: &added,
                removed: &removed,
                left: &[],
                returned: &[],
            };
            v.0.settle(&change, &i("a1"));
        }
    }
    let gone = v.0.all().iter().filter(|a| !a.in_group).count();
    assert_eq!(gone, MAX_GONE_OTHERS + 1, "and b1, which vouches for b2");
    v.confirmed(&["a1", "b2"]);
    let asked = |who: &Instance, barred: &[&str]| v.0.let_in_by(who, &all(barred));
    assert_eq!(asked(&who(long), &["d1"]), LetIn::Unknown);
    assert_eq!(asked(&i("b2"), &["b1"]), LetIn::Yes);
}

/// The whole history, and the rule read from it word by word.
#[derive(Default)]
struct History {
    now: usize,
    /// Who was let in, by which earlier entry of this list (none for those
    /// that were there before), and whether each is in the group.
    let_in: Vec<(Instance, Option<usize>, bool)>,
    /// When each entry of `let_in` was confirmed.
    confirmed: Vec<(usize, usize)>,
    /// When something put this one instance in doubt.
    doubted: Vec<(usize, Instance)>,
    /// When an instance was removed by somebody else.
    removed: Vec<(usize, Instance)>,
}

impl History {
    fn present(&self, who: &Instance) -> Option<usize> {
        self.let_in
            .iter()
            .position(|(i, _, there)| *there && i == who)
    }

    /// The entry that let this one in, if it is of the same identity.
    fn vouching(&self, entry: usize) -> Option<usize> {
        let (who, by, _) = &self.let_in[entry];
        by.filter(|by| self.let_in[*by].0.identity == who.identity)
    }

    /// Whether `barred` let `who` in, which is in the group.
    fn let_in_by(&self, who: &Instance, barred: &Instance) -> LetIn {
        let mut at = self.present(who).unwrap();
        loop {
            if self.let_in[at].0 == *barred {
                return LetIn::Yes;
            }
            let Some(by) = self.let_in[at].1 else {
                break;
            };
            at = by;
        }
        if self.let_in[at].0.identity == barred.identity {
            LetIn::Unknown
        } else {
            LetIn::No
        }
    }

    /// Confirmed at some time, not in doubt since, and since then neither it
    /// nor any that it was let in by, through others too, was removed.
    fn holds(&self, entry: usize) -> bool {
        let times = self.confirmed.iter().filter(|(_, e)| *e == entry);
        let Some(since) = times.map(|(t, _)| *t).max() else {
            return false;
        };
        let after = |list: &[(usize, Instance)], who: &Instance| {
            list.iter().any(|(t, i)| *t > since && i == who)
        };
        let mut at = Some(entry);
        while let Some(e) = at {
            if after(&self.removed, &self.let_in[e].0) {
                return false;
            }
            at = self.vouching(e);
        }
        !after(&self.doubted, &self.let_in[entry].0)
    }

    fn confirm(&mut self, who: &Instance) {
        self.now += 1;
        if let Some(e) = self.present(who) {
            self.confirmed.push((self.now, e));
        }
    }

    fn commit(&mut self, c: &Change<'_>, me: &Instance) {
        self.now += 1;
        let back =
            |i: &Instance| c.returned.contains(i) || (c.added.contains(i) && c.removed.contains(i));
        for who in c.removed.iter().chain(c.returned) {
            let by_others = !back(who) && !c.left.contains(who);
            let list = if by_others {
                &mut self.removed
            } else {
                &mut self.doubted
            };
            list.push((self.now, who.clone()));
            if !back(who) {
                let e = self.present(who).unwrap();
                self.let_in[e].2 = false;
            }
        }
        self.confirm(me);
        let by = self.present(c.committer).unwrap();
        let vouches = self.holds(by) && !c.added.iter().chain(c.returned).any(back);
        self.now += 1;
        for who in c.added.iter().filter(|i| !back(i)) {
            let same = who.identity == c.committer.identity;
            self.let_in.push((who.clone(), Some(by), true));
            if same && vouches {
                self.confirmed.push((self.now, self.let_in.len() - 1));
            }
        }
        self.confirm(me);
    }
}

const NAMES: [&str; 7] = ["a1", "a2", "b1", "b2", "b3", "b4", "c1"];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// After any sequence of commits, comparisons and mismatches. With a
    /// limit that such a sequence reaches, fewer instances may be confirmed,
    /// but never one that the whole history doesn't confirm.
    #[test]
    fn any_history_leaves_confirmed_what_the_rule_says(
        limit in prop_oneof![Just(MAX_GONE), 0..4_usize],
        others in prop_oneof![Just(MAX_GONE_OTHERS), 0..4_usize],
        there in prop::sample::subsequence(&NAMES[1..], 0..4),
        steps in prop::collection::vec((0..9_u8, any::<[prop::sample::Index; 3]>()), 1..60)
    ) {
        let me = i("a1");
        let there = [vec!["a1"], there].concat();
        let mut state = Admissions::welcomed(&all(&there), &me, 0);
        let mut history = History::default();
        history.let_in.extend(all(&there).into_iter().map(|i| (i, None, true)));
        history.confirm(&me);
        for (kind, pick) in steps {
            let (there, away): (Vec<Instance>, Vec<Instance>) =
                all(&NAMES).into_iter().partition(|n| history.present(n).is_some());
            let by = pick[0].get(&there).clone();
            let other = pick[1].get(&there).clone();
            let gone = away.get(pick[2].index(away.len().max(1))).cloned();
            let none: &[Instance] = &[];
            let one = std::slice::from_ref(&other);
            let new = gone.as_ref().map_or(none, std::slice::from_ref);
            let free = other != me && other != by;
            let (added, removed, left, returned) = match kind {
                0..=2 => (new.to_vec(), none, none, none),
                3 if free => (vec![], one, none, none),
                4 if free => (vec![], one, one, none),
                5 if other != by => ([one, new].concat(), one, none, none),
                8 if other != by => (new.to_vec(), none, none, one),
                6 => {
                    // Whom the limit cut off from the one that let it in is
                    // a beginning once it is compared anew. The history has
                    // no such cut, so only beginnings are compared there.
                    let entry = history.present(&other).unwrap();
                    if limit < MAX_GONE && history.vouching(entry).is_some() {
                        continue;
                    }
                    state.confirm(&other);
                    history.confirm(&other);
                    continue;
                }
                7 if other.identity != me.identity => {
                    state.mismatch(&other.identity);
                    history.now += 1;
                    let now = history.now;
                    let of = |n: &Instance| n.identity == other.identity;
                    history.doubted.extend(all(&NAMES).into_iter().filter(of).map(|n| (now, n)));
                    continue;
                }
                _ => continue,
            };
            let change = Change { epoch: 1, committer: &by, added: &added, removed, left, returned };
            state.settle_within(&change, &me, Limits { gone: limit, others });
            history.commit(&change, &me);
            for name in all(&NAMES) {
                let want = history.present(&name).is_some_and(|e| history.holds(e));
                let got = state.confirmed(&name);
                prop_assert!(want || !got, "{:?} after {:?}", name, change);
                prop_assert!(limit < MAX_GONE || got == want, "{:?} after {:?}", name, change);
            }
            for (name, barred) in all(&NAMES).iter().flat_map(|n| all(&NAMES).into_iter().map(move |b| (n.clone(), b))) {
                if history.present(&name).is_none() {
                    continue;
                }
                let (got, want) = (state.let_in_by(&name, std::slice::from_ref(&barred)), history.let_in_by(&name, &barred));
                let cut = limit < MAX_GONE || others < MAX_GONE_OTHERS;
                prop_assert!(got == want || (cut && got == LetIn::Unknown), "{:?} by {:?}: {:?}", name, barred, got);
            }
            let vouching = state.reached(|a| state.vouching(a));
            let kept = |a: &&Admission| !a.in_group && a.origin != Origin::Before;
            for identity in ["a", "b", "c"] {
                let of = |a: &&Admission| vouching.contains(&a.id) && a.instance.identity == identity;
                prop_assert!(state.all().iter().filter(kept).filter(of).count() <= limit);
            }
            let rest = |a: &&Admission| !vouching.contains(&a.id);
            prop_assert!(state.all().iter().filter(kept).filter(rest).count() <= others);
            for a in state.all() {
                prop_assert!(!matches!(a.origin, Origin::By(by) if by >= a.id || state.get(by).is_none()));
                prop_assert!(a.in_group || !a.confirmed);
            }
        }
    }
}

/// Taking back what is known of an instance says whether there was one: not
/// for a stranger's, another member's with the same id, nor this one.
#[test]
fn taking_back_says_whether_the_record_had_it() {
    let mut known = View::of(&["b1", "c2"]).0;
    known.confirm(&i("b1"));
    let before = known.clone();
    for (identity, id) in [("b", "2"), ("d", "1"), ("a", "1")] {
        assert!(!known.distrust_id(identity, id, &i("a1")), "{identity}{id}");
    }
    assert_eq!(known, before);
    assert!(known.distrust_id("b", "1", &i("a1")));
    assert!(!known.confirmed(&i("b1")));
}

/// An instance that comes back is there since that epoch. The others keep
/// theirs.
#[test]
fn only_the_one_that_comes_back_gets_a_new_epoch() {
    let mut known = View::of(&["b1", "c1"]).0;
    let since = |known: &Admissions, name: &str| {
        let of = known.all().iter().find(|a| a.instance == i(name));
        of.unwrap().since
    };
    let before = since(&known, "c1");
    let change = Change {
        epoch: 7,
        committer: &i("a1"),
        added: &[],
        removed: &[],
        left: &[],
        returned: &all(&["b1"]),
    };
    known.settle(&change, &i("a1"));
    assert_eq!((since(&known, "b1"), since(&known, "c1")), (7, before));
}
