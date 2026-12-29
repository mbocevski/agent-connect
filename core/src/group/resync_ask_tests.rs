//! Asking to come back, coming back by the answer, and what is remembered in
//! between (SPEC §9.6): whom the instance tried to remove, what it last knew
//! for sure, and which requests can still be answered.

use super::super::leaf_key_tests::{self, World};
use super::super::resync_commit_tests::{answer, deliver, forged, mailbox, missed_by, world};
use super::*;
use crate::failpoint::Action;
use crate::policy::{RemovePermission, Succession};
use crate::provider::sealed::Backend as _;
use crate::succession::SuccessionVote;

const DAY: u64 = 24 * 3600;
const NOT_ANSWERED_BY: Error = Error::RejoinMismatch("answered by");

/// A group of `n`, named after `label`, that all take a re-sync.
fn group_of(label: &str, n: usize) -> World {
    let labels: Vec<String> = (0..n).map(|i| format!("{label}-{i}")).collect();
    let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
    let mut w = world(&labels);
    w.all_heard();
    w
}

pub(in crate::group) fn ask(w: &mut World, i: usize) -> ResyncOut {
    w.gs[i].request_resync(&w.cs[i], 7 * DAY).unwrap()
}

/// Member `by` opens what `from` sent.
fn open_ask(w: &World, by: usize, from: usize, asked: &ResyncOut) -> OpenedResync {
    let sender = mailbox(w, from);
    let opened = w.gs[by].open_resync(&w.cs[by], &sender, asked.epoch, &asked.ct);
    opened.unwrap().unwrap()
}

/// Member `by` answers, and everyone but `from` merges that. The Welcome.
pub(in crate::group) fn answered(
    w: &mut World,
    by: usize,
    from: usize,
    asked: &ResyncOut,
) -> Vec<u8> {
    let opened = open_ask(w, by, from, asked);
    let out = answer(w, by, &opened).unwrap();
    w.accept_alone(by, &out);
    deliver(w, &out, &[by, from]);
    out.welcome.unwrap()
}

fn join(w: &World, i: usize, wrapped: &[u8], key: &str) -> Result<Journaled<Resynced>> {
    w.cs[i].join_resynced(w.gs[i].group_id(), wrapped, key, b"ctx")
}

/// `i` joins by `wrapped`, and its old view is gone.
pub(in crate::group) fn back(w: &mut World, i: usize, wrapped: &[u8], key: &str) -> MemberInfo {
    let back = join(w, i, wrapped, key).unwrap();
    assert!(!back.replayed);
    w.gs[i] = back.value.group;
    back.value.answered_by
}

fn standing(w: &World, i: usize) -> Standing {
    let kept = Standing::load(w.cs[i].store(), w.gs[i].group_id());
    kept.unwrap().unwrap()
}

/// All that `i` holds for the group.
fn state(w: &World, i: usize) -> impl PartialEq + std::fmt::Debug + use<> {
    let (c, gid) = (&w.cs[i], w.gs[i].group_id());
    let g = c.load_group(gid).unwrap().unwrap();
    let offered: Vec<_> = c.asked(gid).unwrap();
    let offered: Vec<_> = offered
        .iter()
        .map(|a| {
            (
                a.request.digest(),
                g.made_request(c, Some(&a.request.digest())),
            )
        })
        .collect();
    (
        g.state_fingerprint_for_testing(),
        records::kept_leaf_keys(c.store(), gid).unwrap().to_bytes(),
        keys::epochs(c.store(), gid).unwrap(),
        Standing::load(c.store(), gid).unwrap(),
        offered,
        c.journal_pending().unwrap().len(),
    )
}

fn identity(w: &World, i: usize) -> String {
    w.cs[i].instance().identity().to_owned()
}

/// `i` fell behind while the others went on.
fn fall_behind(w: &mut World, i: usize) {
    let other = (0..w.gs.len()).find(|o| *o != i).unwrap();
    missed_by(w, i, other);
}

/// The group `i` came back to is confirmed.
fn confirm(w: &mut World, i: usize) {
    let request = standing(w, i).returned.unwrap().request;
    w.gs[i].confirm_resync(&w.cs[i], &request).unwrap();
}

/// `i` asks, `by` answers, and `i` joins.
fn let_in(w: &mut World, i: usize, by: usize, key: &str) {
    let asked = ask(w, i);
    let welcome = answered(w, by, i, &asked);
    back(w, i, &welcome, key);
}

#[test]
fn an_owner_an_admin_and_a_member_come_back() {
    for (label, stale, by) in [("back-o", 0, 1), ("back-a", 1, 2), ("back-m", 2, 0)] {
        let mut w = group_of(label, 3);
        let policy = w.gs[0].policy().unwrap();
        let on = GroupPolicy {
            admins: vec![identity(&w, 1)],
            ..policy
        };
        let out = w.gs[0].set_policy(&w.cs[0], &on).unwrap();
        w.accept(0, &out);
        w.all_heard();
        let (shared, first) = (w.gs[stale].epoch(), first(&w, stale));
        fall_behind(&mut w, stale);
        let asked = ask(&mut w, stale);
        assert_eq!(asked.epoch, shared);
        assert_eq!(asked.expires_at, w.cs[stale].now() + 7 * DAY);
        let welcome = answered(&mut w, by, stale, &asked);
        let known = w.gs[stale].members().unwrap();
        let who = back(&mut w, stale, &welcome, "k");
        assert_eq!(who.mailbox_id, mailbox(&w, by));
        assert_eq!(w.gs[stale].epoch(), w.gs[by].epoch());
        assert_eq!(w.gs[stale].members().unwrap(), known);
        // Both ways.
        w.all_heard();

        let last = w.gs[stale].unconfirmed(&w.cs[stale]).unwrap().unwrap();
        assert_eq!((last.epoch, last.returned_at), (shared, w.gs[by].epoch()));
        assert_eq!(last.answered_by, who);
        assert_eq!((&last.policy, &last.own_policy), (&on, &on));
        let roster: Vec<_> = last.roster.iter().map(|k| k.member.clone()).collect();
        assert_eq!(roster, known);
        assert!(last.roster.iter().all(|k| !k.barred));
        // Everyone was heard, and nothing goes all the same.
        assert!(w.kept(stale) > 0);
        assert_eq!(self::first(&w, stale), first);

        confirm(&mut w, stale);
        assert_eq!(w.gs[stale].unconfirmed(&w.cs[stale]).unwrap(), None);
        assert_eq!(w.kept(stale), 0, "all were heard since");
        assert_eq!(self::first(&w, stale), Some(last.returned_at));
        // The others wait for nothing.
        assert_eq!(w.gs[by].unconfirmed(&w.cs[by]).unwrap(), None);
    }
}

/// Who joins before the group is confirmed says nothing about the others
/// once it is.
#[test]
fn whoever_joins_an_unconfirmed_group_says_nothing_about_the_others() {
    let mut w = group_of("joins-first", 3);
    fall_behind(&mut w, 2);
    let_in(&mut w, 2, 0, "k");
    w.add("joins-first-new");
    w.hear(2, 3);
    let kept = w.kept(2);
    assert!(kept > 0);
    confirm(&mut w, 2);
    assert_eq!(w.kept(2), kept, "one of the two wasn't heard");
    w.hear(2, 1);
    assert_eq!(w.kept(2), 0);
}

/// Who comes and goes meanwhile leaves nothing behind in the record of the
/// leaf keys, which each commit writes again.
#[test]
fn a_device_that_came_and_went_is_forgotten_in_an_unconfirmed_group() {
    let mut w = group_of("came-and-went", 3);
    fall_behind(&mut w, 2);
    let_in(&mut w, 2, 0, "k");
    // Who adds and removes them stays, and stays noted.
    w.hear(2, 0);
    let size = |w: &World| {
        let kept = records::kept_leaf_keys(w.cs[2].store(), w.gs[2].group_id());
        kept.unwrap().to_bytes().unwrap().len()
    };
    let before = size(&w);
    for n in 0..2 {
        let out = w.add_unseen(&format!("visitor-{n}"));
        w.gs[2].process(&w.cs[2], &out.commit).unwrap();
        assert!(size(&w) > before, "noted while it is there");
        let members = w.gs[0].members().unwrap();
        let new = members.iter().max_by_key(|m| m.leaf_index).unwrap();
        let out = w.gs[0].remove(&w.cs[0], &new.identity).unwrap();
        w.accept_alone(0, &out);
        w.gs[2].process(&w.cs[2], &out.commit).unwrap();
        assert_eq!(size(&w), before);
    }
}

fn first(w: &World, i: usize) -> Option<u64> {
    keys::first(w.cs[i].store(), w.gs[i].group_id()).unwrap()
}

/// The relay delivers the commit that replaces the leaf before the Welcome.
#[test]
fn an_instance_in_step_joins_by_the_answer_to_its_own_request() {
    let mut w = group_of("in-step", 3);
    let epochs = |w: &World| keys::epochs(w.cs[2].store(), w.gs[2].group_id()).unwrap();
    let out = w.update(0);
    w.accept(0, &out);
    // It asked at an epoch that the group has left since.
    let asked = ask(&mut w, 2);
    let out = w.update(1);
    w.accept(1, &out);
    let opened = open_ask(&w, 1, 2, &asked);
    let out = answer(&mut w, 1, &opened).unwrap();
    w.accept_alone(1, &out);
    deliver(&mut w, &out, &[1, 2]);
    let (shared, kept) = (w.gs[2].epoch(), epochs(&w));
    let key = "commit";
    let sender = mailbox(&w, 1);
    let process = |w: &mut World| {
        let g = &mut w.gs[2];
        let done = g.process_journaled(&w.cs[2], key, &sender, b"", &out.commit);
        let done = done.unwrap();
        let Event::Removed(s) = done.value else {
            panic!("still in");
        };
        assert!(s.resynced.unwrap().own_request);
        done.replayed
    };
    assert!(!process(&mut w));
    assert!(process(&mut w), "the same from the journal");
    assert!(!w.gs[2].is_active());
    assert_eq!(epochs(&w), kept);
    // After a restart.
    w.gs[2] = w.cs[2].load_group(w.gs[1].group_id()).unwrap().unwrap();
    // Before the Welcome comes it can ask again, naming the new leaf.
    let again = ask(&mut w, 2);
    assert_eq!(again.epoch, shared);
    assert!(w.gs[2].confirm_resync(&w.cs[2], &asked.digest).is_err());
    back(&mut w, 2, &out.welcome.clone().unwrap(), "k");
    w.all_heard();
    // The second request can still be committed, and it is no lockout.
    let opened = open_ask(&w, 1, 2, &again);
    let out = answer(&mut w, 1, &opened).unwrap();
    w.accept_alone(1, &out);
    deliver(&mut w, &out, &[1, 2]);
    let done = w.gs[2].process(&w.cs[2], &out.commit).unwrap();
    assert!(matches!(done, Event::Removed(s) if s.resynced.as_ref().unwrap().own_request));
    back(&mut w, 2, &out.welcome.unwrap(), "k2");
    w.all_heard();
}

/// The one that answers was in the epoch it commits in, also if an own commit
/// led there and nobody else was heard since.
#[test]
fn the_answer_shows_that_its_epoch_is_shared() {
    let mut w = group_of("shows", 3);
    let gid = w.gs[2].group_id().to_vec();
    let out = w.update(2);
    w.accept(2, &out);
    let epoch = w.gs[2].epoch();
    let asked = ask(&mut w, 2);
    assert_eq!(asked.epoch, epoch - 1);
    let opened = open_ask(&w, 1, 2, &asked);
    let out = answer(&mut w, 1, &opened).unwrap();
    w.accept_alone(1, &out);
    deliver(&mut w, &out, &[1, 2]);
    w.gs[2].process(&w.cs[2], &out.commit).unwrap();
    assert_eq!(w.cs[2].asked(&gid).unwrap().len(), 1);
    assert_eq!(ask(&mut w, 2).epoch, epoch);
}

/// A commit was still waiting for the relay when the Welcome came: the relay
/// may have delivered it, so its leaf is one the next request has to name.
#[test]
fn a_commit_pending_at_the_return_leaves_its_key() {
    let mut w = group_of("waiting", 3);
    fall_behind(&mut w, 2);
    let asked = ask(&mut w, 2);
    let welcome = answered(&mut w, 1, 2, &asked);
    w.update(2);
    let staged = w.gs[2].mls.pending_commit().unwrap();
    let new = leaf_keys::of_commit(staged).unwrap().unwrap().hash;
    back(&mut w, 2, &welcome, "k");
    let named = w.gs[2].leaf_key_hashes(&w.cs[2]).unwrap();
    assert!(named.contains(&new));
    // That of the leaf it had before, too.
    assert_eq!(named.len(), 3);
}

/// Who is missing from a fork hasn't been seen to go.
#[test]
fn a_removal_stays_noted_until_the_group_is_confirmed() {
    let mut w = group_of("noted", 4);
    let target = w.gs[0].members().unwrap().remove(1);
    let (c, g) = (&w.cs[0], &mut w.gs[0]);
    g.note_removal(c, &target.identity, None).unwrap();
    // It leaves by itself, while the owner is behind.
    let leave = w.gs[1].propose_leave(&w.cs[1]).unwrap();
    for i in [2, 3] {
        w.gs[i].process(&w.cs[i], &leave).unwrap();
    }
    let out = w.gs[2].commit_pending_proposals(&w.cs[2]).unwrap();
    w.accept_alone(2, &out);
    w.gs[3].process(&w.cs[3], &out.commit).unwrap();
    let asked = ask(&mut w, 0);
    let opened = open_ask(&w, 3, 0, &asked);
    let out = answer(&mut w, 3, &opened).unwrap();
    w.accept_alone(3, &out);
    w.gs[2].process(&w.cs[2], &out.commit).unwrap();
    back(&mut w, 0, &out.welcome.unwrap(), "k");
    let out = w.update(2);
    w.accept_alone(2, &out);
    for i in [0, 3] {
        w.gs[i].process(&w.cs[i], &out.commit).unwrap();
    }
    assert!(standing(&w, 0).bars(&target));
    let last = w.gs[0].unconfirmed(&w.cs[0]).unwrap().unwrap();
    assert!(last.roster[1].barred);
    confirm(&mut w, 0);
    assert!(!standing(&w, 0).bars(&target), "it is gone");
}

/// Somebody else has the instance's key, and made the request.
#[test]
fn a_request_this_store_didnt_make_is_an_ordinary_removal() {
    let mut w = group_of("copy", 3);
    let epoch = w.gs[2].epoch();
    let asked = ask(&mut w, 2);
    let out = w.update(0);
    w.accept(0, &out);
    let opened = open_ask(&w, 1, 2, &asked);
    // The store knows nothing of it.
    let gid = w.gs[2].group_id().to_vec();
    for a in w.cs[2].asked(&gid).unwrap() {
        w.cs[2].forget_request(&gid, &a).unwrap();
    }
    let out = answer(&mut w, 1, &opened).unwrap();
    let Event::Removed(s) = w.gs[2].process(&w.cs[2], &out.commit).unwrap() else {
        panic!("still in");
    };
    assert!(!s.resynced.unwrap().own_request);
    assert_eq!(
        w.gs[2].leaf_key_hashes(&w.cs[2]).unwrap(),
        Vec::<[u8; 32]>::new()
    );
    assert_eq!(first(&w, 2), None);
    assert_eq!(Standing::load(w.cs[2].store(), &gid).unwrap(), None);
    assert!(w.gs[2].resync_key(&w.cs[2], epoch).unwrap().is_none());
    let again = w.gs[2].request_resync(&w.cs[2], DAY);
    assert_eq!(again.unwrap_err(), Error::NotMember);
}

/// Members use no clock, so a dishonest one can commit it all the same.
#[test]
fn an_expired_request_that_is_committed_still_lets_the_instance_join() {
    let mut w = group_of("expired", 3);
    let asked = ask(&mut w, 2);
    let out = w.update(0);
    w.accept(0, &out);
    let clock = crate::clock::FakeClock::default();
    let late = std::time::Duration::from_secs(asked.expires_at + 30 * DAY);
    clock.set(std::time::UNIX_EPOCH + late);
    let opened = open_ask(&w, 1, 2, &asked);
    let out = answer(&mut w, 1, &opened).unwrap();
    w.accept_alone(1, &out);
    deliver(&mut w, &out, &[1, 2]);
    w.cs[2].clock = Arc::new(clock);
    let Event::Removed(s) = w.gs[2].process(&w.cs[2], &out.commit).unwrap() else {
        panic!("still in");
    };
    assert!(s.resynced.unwrap().own_request);
    back(&mut w, 2, &out.welcome.unwrap(), "k");
    w.all_heard();
}

/// How the instance tried to remove member 1.
#[derive(Clone, Copy, Debug)]
enum Tried {
    /// The relay refused the commit.
    Refused,
    /// It accepted it and showed it to nobody.
    Alone,
    /// It was never built.
    Never,
    /// It was refused, and then a commit of member 1's own won.
    Lost,
    /// Only that one instance, by its leaf.
    Instance,
}

#[test]
fn a_member_that_was_to_be_removed_cant_let_the_instance_back_in() {
    use Tried::{Alone, Instance, Lost, Never, Refused};
    for (n, tried) in [Refused, Alone, Never, Lost, Instance]
        .into_iter()
        .enumerate()
    {
        let mut w = group_of(&format!("barred-{n}"), 3);
        let (target, leaf) = (identity(&w, 1), w.gs[1].own_leaf_index());
        let (c, g) = (&w.cs[0], &mut w.gs[0]);
        match tried {
            Refused | Lost => {
                g.remove(c, &target).unwrap();
                g.discard_pending_commit(c).unwrap();
            }
            Alone => {
                let out = g.remove(c, &target).unwrap();
                g.confirm_pending_commit(c, &out.msg_id).unwrap();
            }
            Instance => {
                g.remove_instances(c, &[leaf]).unwrap();
                g.discard_pending_commit(c).unwrap();
            }
            Never => {
                g.note_removal(c, &target, None).unwrap();
                g.note_removal(c, &target, None).unwrap();
            }
        }
        if matches!(tried, Lost) {
            // More epochs are shared, with that very member.
            for _ in 0..3 {
                let out = w.update(1);
                w.accept(1, &out);
            }
        }
        missed_by(&mut w, 0, 1);
        let asked = ask(&mut w, 0);
        let welcome = answered(&mut w, 1, 0, &asked);
        let gid = w.gs[0].group_id().to_vec();
        let before = state(&w, 0);
        for key in ["a", "a", "b"] {
            let refused = join(&w, 0, &welcome, key).unwrap_err();
            assert_eq!(refused, NOT_ANSWERED_BY, "{tried:?}");
            assert_eq!(state(&w, 0), before);
        }
        // Also after a restart. The next request names the leaf that the
        // group has now, and member 2 may answer.
        w.gs[0] = w.cs[0].load_group(&gid).unwrap().unwrap();
        fall_behind(&mut w, 0);
        let asked = ask(&mut w, 0);
        let welcome = answered(&mut w, 2, 0, &asked);
        let who = back(&mut w, 0, &welcome, "c");
        assert_eq!(who.mailbox_id, mailbox(&w, 2));
        let last = w.gs[0].unconfirmed(&w.cs[0]).unwrap().unwrap();
        let barred = last.roster.iter().filter(|k| k.barred);
        let barred: Vec<_> = barred.map(|k| &k.member.identity).collect();
        assert_eq!(barred, [&target]);

        // Confirmed, and behind once more: it is still in the group, so it
        // still can't.
        confirm(&mut w, 0);
        fall_behind(&mut w, 0);
        let asked = ask(&mut w, 0);
        let welcome = answered(&mut w, 1, 0, &asked);
        assert_eq!(join(&w, 0, &welcome, "d").unwrap_err(), NOT_ANSWERED_BY);
        // Unless the person changes their mind.
        let one = [mailbox(&w, 1)];
        let named = matches!(tried, Instance).then_some(&one[..]);
        let other = (!matches!(tried, Instance)).then_some(&one[..]);
        let (c, g) = (&w.cs[0], &mut w.gs[0]);
        g.withdraw_removal(c, &target, other).unwrap();
        assert_eq!(join(&w, 0, &welcome, "d").unwrap_err(), NOT_ANSWERED_BY);
        w.gs[0].withdraw_removal(&w.cs[0], &target, named).unwrap();
        back(&mut w, 0, &welcome, "d");
    }
}

/// A group of five: 0 owns it, 1, 2 and 4 are admins, and two of them can
/// replace the owner.
fn with_succession(label: &str) -> World {
    let mut w = group_of(label, 5);
    let policy = GroupPolicy {
        admins: vec![identity(&w, 1), identity(&w, 2), identity(&w, 4)],
        succession: Some(Succession { quorum: 2 }),
        succession_round: 1,
        remove: RemovePermission::Admins,
        ..w.gs[0].policy().unwrap()
    };
    let out = w.gs[0].set_policy(&w.cs[0], &policy).unwrap();
    w.accept(0, &out);
    w.all_heard();
    w
}

/// The votes of 1 and 2 for 4 as the owner of `label`.
fn votes(w: &World, label: &str) -> Vec<SuccessionVote> {
    let (policy, new) = (w.gs[1].policy().unwrap(), identity(w, 4));
    let group = w.gs[1].group_id_16().unwrap();
    let vote = |voter: usize| {
        let ik = leaf_key_tests::identity(&format!("{label}-{voter}"));
        SuccessionVote::sign(&ik, &policy, group, &new, w.cs[1].now(), 3600).unwrap()
    };
    vec![vote(1), vote(2)]
}

#[test]
fn an_owner_voted_out_cant_let_the_committer_back_in() {
    for (n, (voted, landed)) in [(false, false), (false, true), (true, false), (true, true)]
        .into_iter()
        .enumerate()
    {
        let label = format!("voted-{n}");
        let mut w = with_succession(&label);
        let gone = if voted { 0 } else { 3 };
        let target = identity(&w, gone);
        let ballots = votes(&w, &label);
        let (c, g) = (&w.cs[1], &mut w.gs[1]);
        let out = if voted {
            g.succession_commit(c, &ballots).unwrap()
        } else {
            g.remove(c, &target).unwrap()
        };
        if landed {
            // The relay takes it, and shows this instance nothing after it.
            g.confirm_pending_commit(c, &out.msg_id).unwrap();
        } else {
            g.discard_pending_commit(c).unwrap();
        }
        // The removed one stays in the old epoch and goes on there alone.
        let alone = w.update(gone);
        w.accept_alone(gone, &alone);
        let asked = ask(&mut w, 1);
        let opened = open_ask(&w, gone, 1, &asked);
        let fork = answer(&mut w, gone, &opened).unwrap();
        let before = state(&w, 1);
        let refused = join(&w, 1, &fork.welcome.unwrap(), "k").map(|j| j.value.answered_by);
        assert_eq!(
            refused.unwrap_err(),
            NOT_ANSWERED_BY,
            "succession: {voted}, landed: {landed}"
        );
        assert_eq!(state(&w, 1), before);
        // All its instances, like any member that was to go.
        let noted = w.gs[1].noted_removals(&w.cs[1]).unwrap();
        let noted: Vec<_> = noted.iter().map(|r| (&r.identity, &r.mailbox)).collect();
        assert_eq!(noted, [(&target, &None)]);
    }
}

#[test]
fn a_succession_that_cant_be_built_notes_nobody() {
    let mut w = with_succession("unbuilt");
    let ballots = votes(&w, "unbuilt");
    w.update(1);
    let refused = w.gs[1].succession_commit(&w.cs[1], &ballots).unwrap_err();
    assert_eq!(refused, Error::CommitPending);
    w.gs[1].discard_pending_commit(&w.cs[1]).unwrap();
    let one = &ballots[..1];
    assert!(w.gs[1].succession_commit(&w.cs[1], one).is_err());
    let noted = w.gs[1].noted_removals(&w.cs[1]).unwrap();
    assert_eq!(noted.len(), 0, "{noted:?}");
}

#[test]
fn an_owner_voted_out_is_barred_until_another_member_follows() {
    let mut w = with_succession("followed");
    let ballots = votes(&w, "followed");
    let gone = w.gs[1].members().unwrap().remove(0);
    let out = w.gs[1].succession_commit(&w.cs[1], &ballots).unwrap();
    w.accept(1, &out);
    assert!(standing(&w, 1).bars(&gone), "nobody was seen to follow");
    w.hear(1, 2);
    assert!(!standing(&w, 1).bars(&gone));
}

#[test]
fn a_removal_that_landed_bars_nobody() {
    let mut w = group_of("landed", 4);
    let target = identity(&w, 1);
    let out = w.gs[0].remove(&w.cs[0], &target).unwrap();
    let gone = w.gs[1].members().unwrap().remove(1);
    w.accept(0, &out);
    assert!(standing(&w, 0).bars(&gone), "nobody was seen to follow");
    w.hear(0, 2);
    assert!(!standing(&w, 0).bars(&gone));
}

/// Whom a commit of its own removes, for as long as it may still land.
#[test]
fn a_pending_commit_says_whom_it_removes() {
    let mut w = group_of("whom", 4);
    let (one, two) = (identity(&w, 1), identity(&w, 2));
    let removes = |w: &World| -> Vec<String> {
        let removed = w.gs[0].pending_removals().unwrap();
        removed.into_iter().collect()
    };
    assert_eq!(removes(&w), Vec::<String>::new());
    w.gs[0].update(&w.cs[0]).unwrap();
    assert_eq!(removes(&w), Vec::<String>::new(), "it removes nobody");
    w.gs[0].discard_pending_commit(&w.cs[0]).unwrap();

    let leaves: Vec<u32> = w.gs[0].members().unwrap()[1..3]
        .iter()
        .map(|m| m.leaf_index)
        .collect();
    w.gs[0].remove_instances(&w.cs[0], &leaves).unwrap();
    let mut both = vec![one, two];
    both.sort();
    assert_eq!(removes(&w), both);
    w.gs[0].discard_pending_commit(&w.cs[0]).unwrap();
    assert_eq!(removes(&w), Vec::<String>::new(), "it can't land any more");
}

#[test]
fn a_client_says_whether_it_keeps_removals() {
    let mut w = group_of("keeps", 2);
    let target = identity(&w, 1);
    for keeps in [false, true] {
        w.cs[0].keep_epoch_keys_for_testing(keeps);
        assert_eq!(w.cs[0].keeps_removals(), keeps);
        w.gs[0].note_removal(&w.cs[0], &target, None).unwrap();
        let noted = w.gs[0].noted_removals(&w.cs[0]).unwrap();
        assert_eq!(noted.len(), usize::from(keeps));
    }
}

#[test]
fn a_member_added_again_is_not_barred() {
    let mut w = group_of("again", 3);
    let before = w.gs[0].members().unwrap();
    // Added by this instance while the removal of the identity was open.
    let target = &before[1];
    let mut s = Standing::begin(0);
    s.note_removal(&target.identity, None, &[]);
    s.note_removal(
        &target.identity,
        Some(std::slice::from_ref(&target.mailbox_id)),
        &[],
    );
    let mut second = target.clone();
    second.mailbox_id = "another".into();
    assert!(s.bars(target) && s.bars(&second) && !s.bars(&before[2]));
    s.added_again(target);
    assert!(!s.bars(target));
    assert!(s.bars(&second), "only the one that was added");
    // Its own Adds count, others' don't.
    let new = w.add("again-new");
    let target = identity(&w, 3);
    w.gs[0].note_removal(&w.cs[0], &target, None).unwrap();
    assert_eq!(new.routing.add, [mailbox(&w, 3)]);
    let member = w.gs[0].members().unwrap().pop().unwrap();
    assert!(standing(&w, 0).bars(&member));
}

/// The own identity's other instances can be barred, this one never.
#[test]
fn removing_all_own_instances_doesnt_mean_this_one() {
    let mut w = group_of("own", 2);
    let me = w.gs[0].members().unwrap().remove(0);
    w.gs[0].note_removal(&w.cs[0], &me.identity, None).unwrap();
    let s = standing(&w, 0);
    assert!(!s.bars(&me));
    let mut replica = me;
    replica.mailbox_id = "another".into();
    assert!(s.bars(&replica));
}

/// Whoever has an identity's key can certify another signature key under the
/// `instance_id` of one of its instances.
#[test]
fn an_instance_id_alone_makes_nobody_known_or_barred() {
    let mut w = group_of("same-id", 3);
    fall_behind(&mut w, 0);
    let asked = ask(&mut w, 0);
    let welcome = answered(&mut w, 1, 0, &asked);
    let r = w.cs[0].returning(w.gs[0].group_id(), &welcome).unwrap();
    let leaf = w.gs[1].mls.own_leaf_node().unwrap();
    let real = validate_leaf(leaf).unwrap();
    let (by, epoch) = (r.created_by.clone(), w.gs[1].epoch());
    r.check(&by, epoch, &real).unwrap();
    let mut other = real.clone();
    other.sig_key[0] ^= 1;
    assert_eq!(r.check(&by, epoch, &other), Err(NOT_ANSWERED_BY));
    let mut other = real.clone();
    other.identity = identity(&w, 2);
    assert_eq!(r.check(&by, epoch, &other), Err(NOT_ANSWERED_BY));
    // The other checks of a group that isn't the one.
    let old = Err(Error::RejoinMismatch("epoch"));
    assert_eq!(r.check(&by, asked.epoch, &real), old);
    let creator = Err(Error::RejoinMismatch("created_by"));
    assert_eq!(r.check(&identity(&w, 1), epoch, &real), creator);
    let gid = GroupId::from_slice(&[0; 16]);
    assert_eq!(r.is_for(&gid), Err(Error::RejoinMismatch("group_id")));

    // It opens as the answer to one request, and is for another KeyPackage.
    let before = state(&w, 0);
    let mut r = w.cs[0].returning(w.gs[0].group_id(), &welcome).unwrap();
    r.leaf[0] ^= 1;
    let tx = Tx::begin(w.cs[0].store()).unwrap();
    let joined = w.cs[0].join_unsettled(&Joining::Resync(Box::new(r)), &welcome);
    assert_eq!(joined.unwrap_err(), Error::RejoinMismatch("leaf"));
    drop(tx);
    assert_eq!(state(&w, 0), before);

    let member = w.gs[0].members().unwrap().remove(1);
    let mut twin = member.clone();
    twin.mailbox_id = "another".into();
    let mut s = Standing::begin(0);
    s.note_removal(
        &member.identity,
        Some(std::slice::from_ref(&member.mailbox_id)),
        &[],
    );
    assert!(s.bars(&member) && !s.bars(&twin));
}

/// A member that joined after the instance fell behind is a stranger to it.
#[test]
fn a_member_it_didnt_know_cant_let_it_in() {
    let mut w = group_of("stranger", 3);
    // Member 2 misses the Add of member 3, and what follows.
    let away = w.gs.remove(2);
    let its = w.cs.remove(2);
    w.add("stranger-new");
    w.cs[2].list_resync_for_testing();
    let out = w.update(2);
    w.accept(2, &out);
    w.cs.push(its);
    w.gs.push(away);
    let asked = ask(&mut w, 3);
    // It has no key that the request is sealed for: another passes it on.
    let sender = mailbox(&w, 3);
    let none = w.gs[2].open_resync(&w.cs[2], &sender, asked.epoch, &asked.ct);
    assert!(none.unwrap().is_none());
    let opened = open_ask(&w, 0, 3, &asked);
    let out = answer(&mut w, 2, &opened).unwrap();
    w.accept_alone(2, &out);
    deliver(&mut w, &out, &[2, 3]);
    let refused = join(&w, 3, &out.welcome.unwrap(), "k").unwrap_err();
    assert_eq!(refused, NOT_ANSWERED_BY);
}

#[test]
fn a_welcome_that_doesnt_open_changes_nothing() {
    let mut w = group_of("garbled", 3);
    fall_behind(&mut w, 2);
    let asked = ask(&mut w, 2);
    let welcome = answered(&mut w, 1, 2, &asked);
    let before = state(&w, 2);
    let mut flipped = welcome.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert_eq!(join(&w, 2, &flipped, "k").unwrap_err(), Error::WelcomeAuth);
    let short = &welcome[..KEM_CIPHERTEXT_LEN - 1];
    let malformed = Error::Malformed("wrapped welcome");
    assert_eq!(join(&w, 2, short, "k").unwrap_err(), malformed);
    let gone = w.cs[2].join_resynced(&[0; 16], &welcome, "k", b"");
    assert_eq!(gone.unwrap_err(), Error::NotMember);
    // A member that made no request has nothing to open it with.
    assert_eq!(join(&w, 0, &welcome, "k").unwrap_err(), Error::WelcomeAuth);
    assert_eq!(state(&w, 2), before);
    back(&mut w, 2, &welcome, "k");
}

#[test]
fn a_failure_at_any_step_leaves_all_as_it_was() {
    let mut w = group_of("crash", 3);
    fall_behind(&mut w, 2);
    let asked = ask(&mut w, 2);
    let welcome = answered(&mut w, 1, 2, &asked);
    let before = state(&w, 2);
    for point in ["join.after_stage", "join.before_commit"] {
        w.cs[2].failpoints().arm(point, Action::Error, 1).unwrap();
        assert!(join(&w, 2, &welcome, "k").is_err(), "{point}");
        assert_eq!(state(&w, 2), before, "{point}");
    }
    let who = back(&mut w, 2, &welcome, "k");
    let again = join(&w, 2, &welcome, "k").unwrap();
    assert!(again.replayed);
    assert_eq!(again.value.answered_by, who);
    assert_eq!(again.value.group.epoch(), w.gs[1].epoch());
    // Another Welcome under the same key, and the same one under another.
    let other = [&welcome[..], b"x"].concat();
    let conflict = join(&w, 2, &other, "k").unwrap_err();
    assert_eq!(conflict, Error::JournalConflict);
    assert!(join(&w, 2, &welcome, "k2").is_err());
    let gid = w.gs[2].group_id().to_vec();
    let entry = &w.cs[2].journal_pending().unwrap()[0];
    assert_eq!((&entry.group_id, &entry.context[..]), (&gid, &b"ctx"[..]));
}

/// The instance was led into a fork, and its group stays unconfirmed.
#[test]
fn a_further_request_goes_by_what_was_confirmed() {
    let mut w = group_of("further", 4);
    let shared = w.gs[3].epoch();
    let gid = w.gs[3].group_id().to_vec();
    fall_behind(&mut w, 3);
    let_in(&mut w, 3, 1, "k");
    let returned = w.gs[3].epoch();
    let mut old = keys::epochs(w.cs[3].store(), &gid).unwrap();
    old.retain(|e| *e <= shared);
    let kept = w.kept(3);
    // It hears the others there, and one of them commits.
    w.all_heard();
    let own = w.gs[3].policy().unwrap();
    let there = GroupPolicy {
        admins: vec![identity(&w, 1)],
        ..own.clone()
    };
    let out = w.gs[0].set_policy(&w.cs[0], &there).unwrap();
    w.accept(0, &out);
    assert_eq!(w.kept(3), kept, "nothing is erased");
    fall_behind(&mut w, 3);
    let asked = ask(&mut w, 3);
    assert_eq!(asked.epoch, shared);
    let named = w.gs[3].resync_epochs(&w.cs[3]).unwrap();
    assert!(named.iter().all(|e| *e <= shared), "{named:?}");
    let welcome = answered(&mut w, 2, 3, &asked);
    let who = back(&mut w, 3, &welcome, "k2");
    let last = w.gs[3].unconfirmed(&w.cs[3]).unwrap().unwrap();
    assert_eq!((last.epoch, &last.answered_by), (shared, &who));
    assert!(last.returned_at > returned);
    assert_eq!((&last.policy, &last.own_policy), (&own, &own));
    assert!(
        keys::epochs(w.cs[3].store(), &gid)
            .unwrap()
            .is_superset(&old)
    );
    w.all_heard();
    confirm(&mut w, 3);
    confirm(&mut w, 3);
    assert_eq!(first(&w, 3), Some(last.returned_at));
}

/// Own changes that the relay showed to nobody don't survive the return, and
/// both policies are there to tell.
#[test]
fn both_policies_are_known_after_the_return() {
    let mut w = group_of("policies", 3);
    let shared = w.gs[0].policy().unwrap();
    let mut own = shared.clone();
    for i in [1, 2] {
        own.admins.push(identity(&w, i));
        own.admins.sort();
        let out = w.gs[0].set_policy(&w.cs[0], &own).unwrap();
        w.accept_alone(0, &out);
    }
    let epoch = standing(&w, 0).shared;
    missed_by(&mut w, 0, 1);
    missed_by(&mut w, 0, 2);
    let_in(&mut w, 0, 1, "k");
    let last = w.gs[0].unconfirmed(&w.cs[0]).unwrap().unwrap();
    assert_eq!(last.epoch, epoch);
    assert_eq!((last.policy, last.own_policy), (shared.clone(), own));
    assert_eq!(w.gs[0].policy().unwrap(), shared);
}

/// The leaf the group has is the one before a commit that nobody saw, or the
/// one of a commit that was refused and delivered.
#[test]
fn whatever_became_of_an_own_commit_the_request_names_the_leaf() {
    for refused in [false, true] {
        let mut w = group_of(&format!("whatever-{refused}"), 3);
        let out = w.update(2);
        if refused {
            w.discard(2);
            w.deliver(2, &out);
        } else {
            w.accept_alone(2, &out);
        }
        missed_by(&mut w, 2, 0);
        missed_by(&mut w, 2, 0);
        let_in(&mut w, 2, 1, "k");
        w.all_heard();
    }
}

#[test]
fn a_pending_commit_has_to_be_discarded_first() {
    let mut w = group_of("pending", 3);
    w.update(2);
    let refused = w.gs[2].request_resync(&w.cs[2], DAY);
    assert_eq!(refused.unwrap_err(), Error::CommitPending);
    w.discard(2);
    ask(&mut w, 2);
}

#[test]
fn nobody_asks_a_group_that_cant_answer() {
    let mut w = group_of("cant", 3);
    w.cs[1].list_as_now_for_testing();
    let out = w.update(1);
    w.accept(1, &out);
    // An own commit that nobody sees changes nothing about the others.
    let out = w.update(2);
    w.accept_alone(2, &out);
    let refused = w.gs[2].request_resync(&w.cs[2], DAY).unwrap_err();
    assert_eq!(refused, Error::ResyncUnsupported(vec![identity(&w, 1)]));
    assert!(refused.to_string().contains(&identity(&w, 1)));

    let mut w = group_of("cant-keep", 2);
    w.cs[1].keep_leaf_keys_for_testing(false);
    let refused = w.gs[1].request_resync(&w.cs[1], DAY).unwrap_err();
    assert!(matches!(refused, Error::NotPermitted(_)));
    w.cs[1].keep_leaf_keys_for_testing(true);
    for bad in [0, 7 * DAY + 1] {
        let before = state(&w, 1);
        let refused = w.gs[1].request_resync(&w.cs[1], bad).unwrap_err();
        assert_eq!(refused, Error::InvalidResyncRequest("lifetime"));
        assert_eq!(state(&w, 1), before);
    }
}

#[test]
fn a_full_list_of_leaves_makes_no_room_for_itself() {
    let mut w = group_of("full", 2);
    let gid = w.gs[1].group_id().to_vec();
    let mut kept = KeptKeys::default();
    let rng = Rng::for_test("full-kept");
    let epoch = w.gs[1].epoch();
    // The current leaf and that of the first request count as well.
    for _ in 0..MAX_LEAVES - 2 {
        let private = rng.array::<32>().unwrap().to_vec().into();
        let hash = rng.array().unwrap();
        kept.keep(leaf_keys::LeafKey { hash, private }, epoch + 9, Some(7));
    }
    assert_eq!(kept.hashes().count(), MAX_LEAVES - 2);
    records::save_kept_leaf_keys(w.cs[1].store(), &gid, &kept).unwrap();
    ask(&mut w, 1);
    ask(&mut w, 1);
    let before = state(&w, 1);
    let refused = w.gs[1].request_resync(&w.cs[1], DAY).unwrap_err();
    assert_eq!(refused, Error::NotPermitted("too many leaves to name"));
    assert_eq!(state(&w, 1), before);
    // The largest request is one that a member can open.
    let asked = w.cs[1].asked(&gid).unwrap();
    assert_eq!(asked[1].request.leaves.len(), MAX_LEAVES);
}

/// Own commits lead on, and members are heard in epochs before the current one.
#[test]
fn the_last_shared_epoch_is_known_as_it_was() {
    let mut w = group_of("views", 3);
    let begin = w.gs[0].epoch();
    let views = |w: &World| {
        let kept = serde_json::to_value(standing(w, 0)).unwrap();
        kept["views"].as_array().unwrap().len()
    };
    let early = w.sealed(1);
    let mut own = w.gs[0].policy().unwrap();
    own.admins = vec![identity(&w, 1)];
    let out = w.gs[0].set_policy(&w.cs[0], &own).unwrap();
    w.accept(0, &out);
    let late = w.sealed(1);
    for more in 0..3 {
        let out = w.update(0);
        w.accept_alone(0, &out);
        // Only the shared one and the one before the current are needed.
        assert!(views(&w) <= 2);
        if more == 0 {
            assert_eq!(standing(&w, 0).confirmed_epoch(), begin);
            w.gs[0].process(&w.cs[0], &late).unwrap();
            assert_eq!(standing(&w, 0).confirmed_epoch(), begin + 1);
            let _ = w.gs[0].process(&w.cs[0], &early);
            assert_eq!(standing(&w, 0).confirmed_epoch(), begin + 1);
        }
    }
    let known = standing(&w, 0);
    let view = known.confirmed_view_kept().unwrap();
    assert_eq!((view.epoch, &view.policy), (begin + 1, &own));
    assert_eq!(ask(&mut w, 0).epoch, begin + 1);
}

/// The request's KeyPackage is valid from an hour before it, for as long as
/// any other.
#[test]
fn the_key_package_of_a_request_lasts_84_days() {
    let mut w = group_of("lasts", 2);
    let gid = w.gs[1].group_id().to_vec();
    w.cs[1].resync_ends = None;
    ask(&mut w, 1);
    let request = w.cs[1].asked(&gid).unwrap().remove(0).request;
    let kp = validate_key_package_with(
        w.cs[1].provider.crypto(),
        &request.key_package,
        LeafNodeLifetimePolicy::Skip,
    );
    let lifetime = *kp.unwrap().0.life_time();
    assert_eq!(request.issued_at - lifetime.not_before(), 3600);
    assert_eq!(lifetime.not_after() - request.issued_at, 84 * DAY);
}

/// What was kept about epochs of the state that a return replaces is gone.
#[test]
fn a_return_leaves_no_record_of_the_epochs_it_replaces() {
    let mut w = group_of("replaced", 3);
    let gid = w.gs[0].group_id().to_vec();
    let previous = |w: &World| PreviousMembers::load(w.cs[0].store(), &gid).unwrap();
    assert!(previous(&w).is_some());
    fall_behind(&mut w, 0);
    let_in(&mut w, 0, 1, "k");
    assert!(previous(&w).is_none());
}

/// The latest epoch it sealed a message or a commit in, whoever saw it.
#[test]
fn a_request_says_when_the_instance_last_sent() {
    let mut w = group_of("sent", 3);
    let gid = w.gs[2].group_id().to_vec();
    let last = |w: &World| {
        w.cs[2]
            .asked(&gid)
            .unwrap()
            .pop()
            .unwrap()
            .request
            .last_sent
    };
    let epoch = w.gs[2].epoch();
    let out = w.update(0);
    w.accept(0, &out);
    ask(&mut w, 2);
    assert_eq!(last(&w), epoch);
    w.sealed(2);
    ask(&mut w, 2);
    assert_eq!(last(&w), epoch + 1);
    let out = w.update(2);
    w.accept_alone(2, &out);
    ask(&mut w, 2);
    assert_eq!(last(&w), epoch + 1);
    w.sealed(2);
    ask(&mut w, 2);
    assert_eq!(last(&w), epoch + 2);
    let out = w.update(2);
    w.accept_alone(2, &out);
    w.gs[2].propose_leave(&w.cs[2]).unwrap();
    ask(&mut w, 2);
    assert_eq!(last(&w), epoch + 3);
}

/// After its Update that the others followed, no request names a leaf the
/// group can hold.
#[test]
fn requests_go_once_nobody_can_answer_them() {
    let mut w = group_of("void", 4);
    let gid = w.gs[3].group_id().to_vec();
    fall_behind(&mut w, 3);
    let one = ask(&mut w, 3);
    let two = ask(&mut w, 3);
    let open = |w: &World| w.cs[3].asked(&gid).unwrap().len();
    let has = |w: &World, r: &ResyncOut| w.gs[3].made_request(&w.cs[3], Some(&r.digest)).unwrap();
    assert!(has(&w, &one) && has(&w, &two));
    let welcome = answered(&mut w, 1, 3, &one);
    back(&mut w, 3, &welcome, "k");
    // The second names the leaf that the first one led to.
    let opened = open_ask(&w, 2, 3, &two);
    let request = opened.request().clone();
    assert_eq!(open(&w), 2);
    confirm(&mut w, 3);
    assert!(has(&w, &two) && !has(&w, &one));
    let out = w.update(3);
    w.accept(3, &out);
    assert!(has(&w, &two), "the others may not have it");
    w.all_heard();
    assert_eq!((open(&w), has(&w, &two), w.kept(3)), (0, false, 0));
    // And no member accepts it any more.
    let leaf = w.gs[3].own_leaf_index();
    let kp = std::slice::from_ref(&request.key_package);
    let out = forged(&mut w, 1, &request, kp, &[leaf], None);
    for i in [0, 2, 3] {
        assert!(w.gs[i].process(&w.cs[i], &out.commit).is_err());
    }
}

/// The relay holds the second request back, and a dishonest member commits it
/// once the group is confirmed: every member takes that.
#[test]
fn a_request_committed_after_the_confirmation_is_no_lockout() {
    let mut w = group_of("held-back", 4);
    fall_behind(&mut w, 0);
    let one = ask(&mut w, 0);
    let two = ask(&mut w, 0);
    let welcome = answered(&mut w, 1, 0, &one);
    back(&mut w, 0, &welcome, "k");
    w.all_heard();
    confirm(&mut w, 0);
    // The first one's leaf is the current one, whoever was heard.
    let opened = open_ask(&w, 2, 0, &two);
    let out = answer(&mut w, 2, &opened).unwrap();
    w.accept_alone(2, &out);
    deliver(&mut w, &out, &[2, 0]);
    let confirmed = w.gs[0].epoch();
    let Event::Removed(s) = w.gs[0].process(&w.cs[0], &out.commit).unwrap() else {
        panic!("still in");
    };
    assert!(s.resynced.unwrap().own_request);
    back(&mut w, 0, &out.welcome.unwrap(), "k2");
    // It has to be confirmed again, and starts from what was confirmed.
    let last = w.gs[0].unconfirmed(&w.cs[0]).unwrap().unwrap();
    assert_eq!((last.epoch, last.request), (confirmed, two.digest));
    assert_eq!(last.returned_at, confirmed + 1);
    w.all_heard();
}

/// Members in two forks answer a request each, in the same epoch. What is
/// kept by an epoch's number must not pass from one fork to the other.
#[test]
fn each_return_has_to_be_confirmed_for_itself() {
    let mut w = group_of("two-forks", 5);
    let gid = w.gs[0].group_id().to_vec();
    let shared = w.gs[0].epoch();
    fall_behind(&mut w, 0);
    let asked: Vec<_> = (0..3).map(|_| ask(&mut w, 0)).collect();
    let mut welcomes = Vec::new();
    for (by, to) in [(1, &[][..]), (2, &[3][..]), (4, &[][..])] {
        let opened = open_ask(&w, by, 0, &asked[welcomes.len()]);
        let out = answer(&mut w, by, &opened).unwrap();
        w.accept_alone(by, &out);
        for i in to {
            w.gs[*i].process(&w.cs[*i], &out.commit).unwrap();
        }
        welcomes.push(out.welcome.unwrap());
    }
    let last = |w: &World| w.gs[0].unconfirmed(&w.cs[0]).unwrap().unwrap();
    let keys_of = |w: &World| {
        let (store, own) = (w.cs[0].store(), keys::epochs(w.cs[0].store(), &gid));
        let one = |e| (e, *keys::get(store, &gid, e).unwrap().unwrap().as_bytes());
        own.unwrap().into_iter().map(one).collect::<Vec<_>>()
    };
    let before: Vec<_> = keys_of(&w).into_iter().filter(|k| k.0 <= shared).collect();

    back(&mut w, 0, &welcomes[0], "k1");
    let first = last(&w);
    let out = w.update(1);
    w.accept_alone(1, &out);
    w.gs[0].process(&w.cs[0], &out.commit).unwrap();
    w.hear(0, 1);
    let there = keys_of(&w);

    back(&mut w, 0, &welcomes[1], "k2");
    let second = last(&w);
    assert_eq!(first.returned_at, second.returned_at);
    assert_eq!(
        (first.request, second.request),
        (asked[0].digest, asked[1].digest)
    );
    assert_eq!((second.epoch, &second.roster), (shared, &first.roster));
    let now = keys_of(&w);
    assert_eq!(now[..now.len() - 1], before);
    assert_eq!(now.last().unwrap().0, second.returned_at);
    assert!(!there.contains(now.last().unwrap()));
    assert_eq!(standing(&w, 0).shared, second.returned_at);

    // What spoke for the first group doesn't for this one.
    w.hear(0, 2);
    let state = state(&w, 0);
    let refused = w.gs[0].confirm_resync(&w.cs[0], &first.request);
    assert_eq!(refused, Err(Error::RejoinMismatch("request")));
    assert_eq!(self::state(&w, 0), state);
    assert_eq!(last(&w), second);
    let again = ask(&mut w, 0);
    assert_eq!(again.epoch, shared);
    open_ask(&w, 4, 0, &again);

    // One from no later epoch than the confirmed one is too old.
    w.gs[0].confirm_resync(&w.cs[0], &second.request).unwrap();
    let late = join(&w, 0, &welcomes[2], "k3").unwrap_err();
    assert_eq!(late, Error::RejoinMismatch("epoch"));
}

/// An instance that caught up without an answer.
#[test]
fn a_request_nobody_answered_goes_with_the_leaf_it_names() {
    let mut w = group_of("caught-up", 3);
    let gid = w.gs[2].group_id().to_vec();
    ask(&mut w, 2);
    let open = |w: &World| w.cs[2].asked(&gid).unwrap().len();
    let out = w.update(0);
    w.accept(0, &out);
    w.all_heard();
    assert_eq!(open(&w), 1, "the group has the leaf");
    let out = w.update(2);
    w.accept(2, &out);
    w.hear(2, 0);
    assert_eq!(open(&w), 1, "one may not be enough");
    w.hear(2, 1);
    assert_eq!((open(&w), w.kept(2)), (0, 0));
}

#[test]
fn what_is_noted_can_be_read_and_an_empty_list_is_nobody() {
    let mut w = group_of("read", 3);
    let (target, one) = (identity(&w, 1), mailbox(&w, 1));
    let noted = |w: &World| w.gs[0].noted_removals(&w.cs[0]).unwrap();
    let whole = NotedRemoval {
        identity: target.clone(),
        mailbox: None,
    };
    let single = NotedRemoval {
        mailbox: Some(one.clone()),
        ..whole.clone()
    };
    let (c, g) = (&w.cs[0], &mut w.gs[0]);
    g.note_removal(c, &target, Some(&[])).unwrap();
    assert_eq!(g.noted_removals(c).unwrap(), []);
    // Who isn't there is no error, and doesn't stay.
    g.note_removal(c, "nobody", None).unwrap();
    g.note_removal(c, &target, Some(&["gone".into()])).unwrap();
    g.note_removal(c, &target, Some(&[one.clone(), one]))
        .unwrap();
    g.note_removal(c, &target, None).unwrap();
    assert_eq!(g.noted_removals(c).unwrap().len(), 4);
    // Hearing someone in the epoch that is known to be shared is no news.
    w.hear(0, 2);
    assert_eq!(noted(&w).len(), 4);
    let out = w.update(2);
    w.accept(2, &out);
    assert_eq!(noted(&w), [single.clone(), whole]);
    let (c, g) = (&w.cs[0], &mut w.gs[0]);
    g.withdraw_removal(c, &target, Some(&[])).unwrap();
    assert_eq!(g.noted_removals(c).unwrap().len(), 2);
    g.withdraw_removal(c, &target, None).unwrap();
    assert_eq!(noted(&w), [single]);
}

#[test]
fn nothing_is_left_after_a_removal_or_a_deletion() {
    for deleted in [false, true] {
        let mut w = group_of(&format!("left-{deleted}"), 3);
        let gid = w.gs[2].group_id().to_vec();
        let asked = ask(&mut w, 2);
        let kp_ref = w.cs[2].asked(&gid).unwrap().remove(0).kp_ref;
        let key = leaf_keys::of_key_package(&w.cs[2].provider, &kp_ref);
        let key = key.unwrap().unwrap();
        assert_ne!(
            w.cs[2].store().holders_for_testing(&key),
            Vec::<String>::new()
        );
        if deleted {
            w.gs.pop().unwrap().delete(&w.cs[2]).unwrap();
        } else {
            let target = identity(&w, 2);
            let out = w.gs[0].remove(&w.cs[0], &target).unwrap();
            w.accept(0, &out);
        }
        let store = w.cs[2].store();
        assert!(
            w.cs[2]
                .asked(&gid)
                .unwrap()
                .iter()
                .all(|a| a.request.digest() != asked.digest)
        );
        let offered = leaf_keys::of_key_package(&w.cs[2].provider, &kp_ref);
        assert!(offered.unwrap().is_none());
        assert_eq!(Standing::load(store, &gid).unwrap(), None);
        let (from, to) = (request_key(&gid, 0), request_key(&gid, u64::MAX));
        assert_eq!(
            store.record_keys(&from, &to).unwrap(),
            Vec::<Vec<u8>>::new()
        );
    }
}

/// As every client is until re-sync is switched on.
#[test]
fn a_client_that_keeps_no_keys_records_nothing() {
    let mut w = group_of("off", 3);
    let gid = w.gs[0].group_id().to_vec();
    Standing::delete(w.cs[0].store(), &gid).unwrap();
    w.cs[0].keep_epoch_keys_for_testing(false);
    let target = identity(&w, 1);
    w.gs[0].note_removal(&w.cs[0], &target, None).unwrap();
    w.all_heard();
    let out = w.gs[0].remove(&w.cs[0], &target).unwrap();
    w.accept(0, &out);
    assert_eq!(Standing::load(w.cs[0].store(), &gid).unwrap(), None);
    assert_eq!(w.gs[0].unconfirmed(&w.cs[0]).unwrap(), None);
    let refused = w.gs[0].request_resync(&w.cs[0], DAY).unwrap_err();
    assert_eq!(refused, Error::NotMember);
    // Switched on, it begins with the epoch it is in.
    w.cs[0].keep_epoch_keys_for_testing(true);
    let epoch = w.gs[0].epoch();
    let out = w.update(0);
    w.accept_alone(0, &out);
    assert_eq!(standing(&w, 0).shared, epoch);
}

/// Something OpenMLS stores, as the JSON it is kept in.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
struct Stored(serde_json::Value);
impl openmls_traits::storage::Entity<{ openmls_traits::storage::CURRENT_VERSION }> for Stored {}
impl openmls_traits::storage::traits::GroupContext<{ openmls_traits::storage::CURRENT_VERSION }>
    for Stored
{
}
impl openmls_traits::storage::traits::HpkeKeyPair<{ openmls_traits::storage::CURRENT_VERSION }>
    for Stored
{
}

/// Member `i` goes on in a state of its own making, which says `epoch`.
fn pretend_epoch(w: &mut World, i: usize, epoch: u64) {
    use openmls_traits::storage::StorageProvider as _;
    let (c, g) = (&w.cs[i], &w.gs[i]);
    let (id, leaf) = (g.mls.group_id().clone(), g.own_leaf_index());
    let storage = c.provider.storage();
    let mut context: Stored = storage.group_context(&id).unwrap().unwrap();
    context.0["epoch"] = epoch.into();
    storage.write_context(&id, &context).unwrap();
    let old = g.mls.epoch();
    let pairs: Vec<Stored> = storage.encryption_epoch_key_pairs(&id, &old, leaf).unwrap();
    let new = openmls::group::GroupEpoch::from(epoch);
    storage
        .write_encryption_epoch_key_pairs(&id, &new, leaf, &pairs)
        .unwrap();
    w.gs[i] = c.load_group(id.as_slice()).unwrap().unwrap();
    assert_eq!(w.gs[i].epoch(), epoch);
}

/// Instance 0 asks, and member 1 answers with a Welcome of `epoch`, in a fork
/// where only the two of them are.
fn led_to(w: &mut World, epoch: u64) -> Vec<u8> {
    fall_behind(w, 0);
    let asked = ask(w, 0);
    pretend_epoch(w, 1, epoch - 1);
    let opened = open_ask(w, 1, 0, &asked);
    let out = answer(w, 1, &opened).unwrap();
    w.accept_alone(1, &out);
    out.welcome.unwrap()
}

/// Every number in a request is at most 2^53 - 1. A fork can start there and
/// go on, and the instance still has to be able to ask.
#[test]
fn a_fork_with_huge_epochs_doesnt_stop_the_next_request() {
    use crate::encoding::MAX_SAFE_INTEGER as MAX;
    for (epoch, joins) in [(MAX, true), (MAX + 1, false), (u64::MAX, false)] {
        let mut w = group_of(&format!("huge-{epoch}"), 3);
        let shared = w.gs[0].epoch();
        let welcome = led_to(&mut w, epoch);
        if joins {
            back(&mut w, 0, &welcome, "k");
            let out = w.update(1);
            w.accept_alone(1, &out);
            w.gs[0].process(&w.cs[0], &out.commit).unwrap();
            assert_eq!(w.gs[0].epoch(), MAX + 1);
            w.sealed(0);
            assert_eq!(standing(&w, 0).last_sent, MAX + 1);
        } else {
            let before = state(&w, 0);
            let refused = join(&w, 0, &welcome, "k").unwrap_err();
            assert_eq!(refused, Error::RejoinMismatch("epoch"));
            assert_eq!(state(&w, 0), before);
        }
        let asked = ask(&mut w, 0);
        assert_eq!(asked.epoch, shared);
        let opened = open_ask(&w, 2, 0, &asked);
        let out = answer(&mut w, 2, &opened).unwrap();
        w.accept_alone(2, &out);
        back(&mut w, 0, &out.welcome.unwrap(), "k2");
    }
}

/// However far ahead a fork is, the keys up to the last confirmed epoch stay,
/// so that a request can be sealed for the members there.
#[test]
fn keys_of_confirmed_epochs_stay_in_a_fork_far_ahead() {
    let mut w = group_of("far-ahead", 3);
    let gid = w.gs[0].group_id().to_vec();
    let shared = w.gs[0].epoch();
    let up_to_shared = |w: &World| {
        let mut kept = keys::epochs(w.cs[0].store(), &gid).unwrap();
        kept.retain(|e| *e <= shared);
        kept
    };
    let before = up_to_shared(&w);
    assert!(before.len() > 1, "{before:?}");
    let welcome = led_to(&mut w, 1_000_001);
    back(&mut w, 0, &welcome, "k");
    assert_eq!(up_to_shared(&w), before);
    let asked = ask(&mut w, 0);
    open_ask(&w, 2, 0, &asked);
    // Once that is the group, they go by their age.
    confirm(&mut w, 0);
    assert!(up_to_shared(&w).len() < before.len());
}

/// The leaf of a member that joined long ago and never committed is no reason
/// to refuse the Welcome.
#[test]
fn an_instance_comes_back_to_a_group_with_an_expired_leaf() {
    use super::super::leaf_lifetime_tests::{add_long_ago, client};
    let mut w = group_of("reader", 3);
    let mut reader = client("reader", &Arc::new(crate::clock::FakeClock::default()));
    reader.list_resync_for_testing();
    let commit = add_long_ago(&w.cs[0], &mut w.gs[0], &reader);
    for i in [1, 2] {
        w.gs[i].process(&w.cs[i], &commit).unwrap();
    }
    fall_behind(&mut w, 2);
    let_in(&mut w, 2, 1, "k");
    assert_eq!(w.gs[2].members().unwrap().len(), 4);
    w.all_heard();
}

/// Whoever copied the store before the instance's last commit can't come back
/// in its place: the group's leaf isn't the one the copy has the key of.
#[test]
fn an_old_copy_cant_ask_nor_open_the_welcome() {
    use super::super::leaf_key_tests::{World, opened};
    use crate::provider::DbKey;
    let dir = tempfile::tempdir().unwrap();
    let (path, stolen) = (dir.path().join("own.db"), dir.path().join("copy.db"));
    let db = DbKey::generate(&Rng::for_test("old-copy-db")).unwrap();
    let mut w = World::with_file(&["copied-0", "copied-1", "copied-2"], &path, &db);
    for i in 0..3 {
        super::super::resync_commit_tests::list(&mut w, i);
    }
    w.all_heard();
    // It has a request too, that nobody answered yet.
    let earlier = ask(&mut w, 2);
    std::fs::copy(&path, &stolen).unwrap();
    let clock = Arc::new(crate::clock::FakeClock::default());
    let mut copy = opened("copied-2", &stolen, &db, &clock);
    copy.list_resync_for_testing();
    let gid = w.gs[2].group_id().to_vec();
    let mut held = copy.load_group(&gid).unwrap().unwrap();
    assert_eq!(held.epoch(), w.gs[2].epoch());

    let out = w.update(2);
    w.accept(2, &out);
    fall_behind(&mut w, 2);
    let sender = mailbox(&w, 2);
    let theirs = held.request_resync(&copy, 7 * DAY).unwrap();
    for made in [&earlier, &theirs] {
        let refused = w.gs[1].open_resync(&w.cs[1], &sender, made.epoch, &made.ct);
        let not_named = Error::InvalidResyncRequest("leaf not named");
        assert_eq!(refused.map(|_| ()), Err(not_named));
    }
    let asked = ask(&mut w, 2);
    let welcome = answered(&mut w, 1, 2, &asked);
    let refused = copy.join_resynced(&gid, &welcome, "k", b"").unwrap_err();
    assert_eq!(refused, Error::WelcomeAuth);
    // Nor would it if it knew the request: none of its keys opens it.
    let label = &b"agentconnect/v0/resync-welcome"[..];
    let info = [label, &gid, &asked.digest].concat();
    let (enc, ct) = welcome.split_at(KEM_CIPHERTEXT_LEN);
    let none = held.open_sealed_to_leaf(&copy, &info, enc, ct);
    assert_eq!(none, Err(Error::WelcomeAuth));
    let own = w.gs[2].open_sealed_to_leaf(&w.cs[2], &info, enc, ct);
    assert!(own.is_ok());
    back(&mut w, 2, &welcome, "k");
    w.all_heard();
}

/// The next Welcome opens after a refused one and a restart, with the leaf
/// key and the request that the store kept.
#[test]
fn a_refused_welcome_and_a_restart_leave_the_way_back() {
    use super::super::leaf_key_tests::{World, opened};
    use crate::provider::DbKey;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("own.db");
    let db = DbKey::generate(&Rng::for_test("refused-welcome-db")).unwrap();
    let mut w = World::with_file(&["again-0", "again-1", "again-2"], &path, &db);
    for i in 0..3 {
        super::super::resync_commit_tests::list(&mut w, i);
    }
    w.all_heard();
    fall_behind(&mut w, 2);
    let asked = ask(&mut w, 2);
    let welcome = answered(&mut w, 1, 2, &asked);
    let mut flipped = welcome.clone();
    *flipped.last_mut().unwrap() ^= 1;
    let before = state(&w, 2);
    assert_eq!(join(&w, 2, &flipped, "k").unwrap_err(), Error::WelcomeAuth);

    let gid = w.gs[2].group_id().to_vec();
    let clock = Arc::new(crate::clock::FakeClock::default());
    // The file is closed before it is opened again.
    let elsewhere = dir.path().join("elsewhere.db");
    w.cs[2] = opened("again-2", &elsewhere, &db, &clock);
    w.cs[2] = opened("again-2", &path, &db, &clock);
    w.cs[2].list_resync_for_testing();
    w.gs[2] = w.cs[2].load_group(&gid).unwrap().unwrap();
    assert_eq!(state(&w, 2), before);
    back(&mut w, 2, &welcome, "k2");
    w.all_heard();
}

/// Its own return is no commit of the owner's: the round, and with it the
/// votes, stay as they were.
#[test]
fn an_owner_comes_back_while_succession_is_set() {
    let mut w = group_of("succession", 3);
    let policy = w.gs[0].policy().unwrap();
    let on = GroupPolicy {
        succession: Some(crate::policy::Succession { quorum: 1 }),
        succession_round: policy.succession_round + 1,
        admins: vec![identity(&w, 1)],
        ..policy
    };
    let out = w.gs[0].set_policy(&w.cs[0], &on).unwrap();
    w.accept(0, &out);
    w.all_heard();
    // By the admin, and by a plain member.
    for (by, key) in [(1, "k1"), (2, "k2")] {
        fall_behind(&mut w, 0);
        let_in(&mut w, 0, by, key);
        for g in &w.gs {
            assert_eq!(g.policy().unwrap(), on);
        }
        w.all_heard();
        confirm(&mut w, 0);
    }
    // It is the owner still.
    let out = w.update(0);
    w.accept(0, &out);
    assert_eq!(
        w.gs[2].policy().unwrap().succession_round,
        on.succession_round + 1
    );
}
