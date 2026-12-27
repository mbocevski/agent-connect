//! The rules, on a clock that the tests move and with draws from the seed of the
//! run.

use std::collections::HashMap;

use agentconnect_core::Rng;

use super::*;

/// A pass's time, a year after the epoch.
const T0: i64 = 365 * 24 * HOUR;

struct Drawn(Rng);

impl Drawn {
    fn new(label: &str) -> Self {
        Self(Rng::for_test(label))
    }

    fn draw(&mut self, low: i64, high: i64) -> i64 {
        let n = u64::from_be_bytes(self.0.array().unwrap());
        low + i64::try_from(n % u64::try_from(high - low + 1).unwrap()).unwrap()
    }
}

/// An admin's instance that renewed its leaf at [`T0`].
fn admin() -> View {
    View {
        leaf: "a".into(),
        is_current: true,
        in_charge: true,
        presence: None,
        members: 50,
        last_own_commit_at: T0,
        busy: false,
        kept_keys: 0,
        refused: None,
    }
}

fn presence(seals: bool) -> Presence {
    Presence {
        seals,
        round: 1,
        voted: false,
    }
}

/// An owner's instance whose update seals the votes, with a vote if `voted`.
fn owner(voted: bool, label: &str) -> One {
    let mut view = admin();
    view.is_current = false;
    view.presence = Some(Presence {
        voted,
        ..presence(true)
    });
    One::new(view, label)
}

/// One instance: its view, what it stored, and its draws. It runs all the time:
/// what passes from one step to the next is counted, unless the clock was set.
struct One {
    ran: i64,
    last: i64,
    noted: HashMap<(Time, i64), i64>,
    view: View,
    stored: Option<Renewal>,
    drawn: Drawn,
}

impl One {
    fn new(view: View, label: &str) -> Self {
        let drawn = Drawn::new(label);
        Self {
            ran: 0,
            last: i64::MAX,
            noted: HashMap::new(),
            view,
            stored: None,
            drawn,
        }
    }

    fn step(&mut self, now: i64) -> Step {
        self.ran += (now - self.last).max(0);
        self.last = now;
        if let Some(r) = &self.stored {
            let refused = r.refused.as_ref().map(|(_, since)| *since);
            if let Some(at) = r.sealing.as_ref().and_then(|s| s.due_since) {
                self.noted.entry((Time::Votes, at)).or_insert(self.ran);
            }
            let times = [(Time::Key, r.key_from()), (Time::Wait, r.from)];
            for (time, at) in times
                .into_iter()
                .chain(refused.map(|at| (Time::Refused, at)))
            {
                if at > now {
                    self.noted.entry((time, at)).or_insert(self.ran);
                }
            }
        }
        let (noted, ran) = (&self.noted, self.ran);
        let age = |time, at| {
            let counted = noted.get(&(time, at)).map_or(0, |from| ran - from);
            if time == Time::Votes {
                return counted;
            }
            (now - at).max(counted).max(0)
        };
        let drawn = &mut self.drawn;
        // As the store gives it back.
        let stored = self.stored.take().map(|r| {
            let text = serde_json::to_string(&r).unwrap();
            serde_json::from_str(&text).unwrap()
        });
        let step = step(stored, &self.view, now, &age, &mut |l, h| drawn.draw(l, h));
        self.stored = Some(step.renewal.clone());
        step
    }

    fn due(&self) -> i64 {
        self.stored.as_ref().unwrap().due()
    }

    fn lose(&mut self, now: i64) -> bool {
        let drawn = &mut self.drawn;
        let stored = self.stored.as_mut().unwrap();
        stored.lose(now, &mut |l, h| drawn.draw(l, h))
    }

    /// Steps each time it asks to, until it starts one or `end`; when it did.
    fn runs(&mut self, from: i64, end: i64) -> Option<i64> {
        let mut now = from;
        loop {
            let step = self.step(now);
            if step.start {
                return Some(now);
            }
            now = step.next.filter(|at| *at <= end)?;
        }
    }
}

#[test]
fn an_update_is_due_18_to_22_hours_after_the_last_renewal() {
    let mut dues = Vec::new();
    for i in 0..200 {
        let mut one = One::new(admin(), &format!("renewal due {i}"));
        let step = one.step(T0 + 5);
        assert!(!step.start);
        assert_eq!(step.next, Some(one.due()));
        assert!((T0 + 18 * HOUR..=T0 + 22 * HOUR).contains(&one.due()));
        dues.push(one.due());
        // Looked at again and again, also in other epochs, it stays.
        let due = one.due();
        for hour in 1..18 {
            one.step(T0 + hour * HOUR);
            assert_eq!(one.due(), due);
        }
        assert_eq!(one.runs(due, due), Some(due));
    }
    dues.sort_unstable();
    assert!(dues[0] < T0 + 19 * HOUR && dues[199] > T0 + 21 * HOUR);
    dues.dedup();
    assert!(dues.len() > 190, "drawn for each");
}

/// Any own commit that renews the leaf counts, and one that doesn't is none.
#[test]
fn only_a_new_key_counts_as_a_renewal() {
    let mut one = One::new(admin(), "renewal counts");
    one.step(T0);
    let due = one.due();
    one.view.last_own_commit_at = T0 + HOUR;
    one.step(T0 + HOUR);
    assert_eq!(one.due(), due, "an Add that left the key as it was");
    one.view.leaf = "b".into();
    one.view.last_own_commit_at = T0 + 2 * HOUR;
    one.step(T0 + 2 * HOUR + 3);
    let stored = one.stored.clone().unwrap();
    assert_eq!(stored.renewed_at, Some(T0 + 2 * HOUR));
    assert!((T0 + 20 * HOUR..=T0 + 24 * HOUR).contains(&stored.due()));
    // Seen before what follows the commit is recorded.
    one.view.leaf = "c".into();
    one.step(T0 + 3 * HOUR);
    assert_eq!(one.stored.unwrap().renewed_at, Some(T0 + 3 * HOUR));
}

#[test]
fn who_renews_its_key_by_itself() {
    type Case = (&'static str, fn(&mut View), bool, Option<&'static str>);
    let cases: [Case; 11] = [
        ("admin", |_| {}, true, None),
        ("plain member", |v| v.in_charge = false, false, None),
        ("alone", |v| v.members = 1, false, None),
        (
            "owner with succession",
            |v| v.presence = Some(presence(false)),
            false,
            Some("succession"),
        ),
        ("62 old keys", |v| v.kept_keys = 62, true, None),
        ("63 old keys", |v| v.kept_keys = 63, false, None),
        (
            "255 old keys",
            |v| v.kept_keys = 255,
            false,
            Some("kept_keys"),
        ),
        (
            "plain member after an upgrade",
            |v| (v.in_charge, v.is_current) = (false, false),
            true,
            None,
        ),
        (
            "owner whose update seals the votes",
            |v| (v.presence, v.is_current) = (Some(presence(true)), false),
            true,
            None,
        ),
        (
            "owner whose update would seal the votes, alone",
            |v| (v.presence, v.members) = (Some(presence(true)), 1),
            false,
            None,
        ),
        (
            "owner with succession after an upgrade",
            |v| (v.presence, v.is_current) = (Some(presence(false)), false),
            false,
            Some("succession"),
        ),
    ];
    for (name, change, renews, paused) in cases {
        let mut one = One::new(admin(), name);
        change(&mut one.view);
        assert_eq!(one.view.paused().map(Paused::name), paused, "{name}");
        let ran = one.runs(T0, T0 + 24 * HOUR);
        assert_eq!(ran.is_some(), renews, "{name}");
    }
}

/// A member that becomes an admin long after its last commit doesn't start at
/// once: every admin named in one commit would.
#[test]
fn a_new_admin_waits_for_a_drawn_time() {
    let mut one = One::new(admin(), "renewal new admin");
    one.view.in_charge = false;
    assert_eq!(one.step(T0).next, None);
    let later = T0 + 100 * HOUR;
    one.view.in_charge = true;
    let step = one.step(later);
    assert!(!step.start);
    assert!((later..=later + SPREAD_SECS).contains(&one.due()));
}

/// 49 of them are due while the relay is away. When it comes back they are
/// spread over an hour, and the times are kept.
#[test]
fn after_an_outage_they_dont_come_at_once() {
    let back = T0 + 30 * HOUR;
    let mut started: Vec<i64> = (0..49)
        .map(|i| {
            let mut one = One::new(admin(), &format!("renewal outage {i}"));
            one.view.busy = true;
            for at in (T0..back).step_by(600) {
                assert!(!one.step(at).start);
            }
            one.view.busy = false;
            let step = one.step(back);
            assert!(!step.start);
            let due = one.due();
            if due > back {
                one.step(due - 1);
                assert_eq!(one.due(), due);
            }
            one.runs(due, due).unwrap()
        })
        .collect();
    started.sort_unstable();
    for from in (back..back + SPREAD_SECS).step_by(60) {
        let minute = from..from + 60;
        let n = started.iter().filter(|s| minute.contains(s)).count();
        assert!(n <= 8, "{n} in one minute");
    }
    assert!(started[48] - started[0] > SPREAD_SECS / 2);
}

/// The time drawn after a reconnect stays when the connection drops again,
/// however often.
#[test]
fn a_connection_that_keeps_dropping_doesnt_put_it_off_for_good() {
    let mut one = One::new(admin(), "renewal dropping");
    let up = |at: i64| (at / 120) % 2 == 0;
    let mut started = None;
    for at in (T0..T0 + 48 * HOUR).step_by(10) {
        one.view.busy = !up(at);
        if one.step(at).start {
            started = Some(at);
            break;
        }
    }
    let started = started.unwrap();
    assert!(started <= T0 + 23 * HOUR + 120);
}

/// One that lost its epoch waits for a new time; the third in a row, and each
/// after it, is built again at once. A renewal starts the count again.
#[test]
fn after_three_lost_ones_it_is_built_at_once() {
    let mut one = One::new(admin(), "renewal lost");
    let mut now = T0;
    for lost in 1..=4 {
        now = one.runs(now, now + 24 * HOUR).unwrap();
        assert_eq!(one.lose(now + 2), lost >= 3, "{lost}");
        assert!((now + 2..=now + 2 + SPREAD_SECS).contains(&one.due()));
    }
    one.view.leaf = "b".into();
    one.step(now + 5);
    assert_eq!(one.stored.as_ref().unwrap().lost, 0);
}

/// Whatever becomes of one that was started, the next isn't at once.
#[test]
fn a_started_one_moves_the_time_on() {
    let mut one = One::new(admin(), "renewal started");
    let now = one.runs(T0, T0 + 24 * HOUR).unwrap();
    let due = one.due();
    assert!((now..=now + SPREAD_SECS).contains(&due));
    assert_eq!(one.step(now).start, due == now);
}

/// A refused commit holds it back for a day from the refusal, and for as long
/// as it is pending where its key wouldn't be kept.
#[test]
fn a_refused_commit_holds_it_back() {
    for key_kept in [true, false] {
        let mut one = One::new(admin(), "renewal refused");
        let refused = |commit: &str| {
            let commit = commit.to_owned();
            Some(Refused { commit, key_kept })
        };
        let at = T0 + 17 * HOUR;
        one.step(T0);
        one.view.refused = refused("x");
        one.step(at);
        let held = at + REFUSED_HOLDS_SECS;
        let started = one.runs(at, T0 + 400 * HOUR);
        assert_eq!(started.is_some(), key_kept);
        if key_kept {
            let started = started.unwrap();
            assert!((held..=held + SPREAD_SECS).contains(&started));
            // Another one holds it for a day of its own.
            one.view.refused = refused("y");
            one.step(started + 1);
            let next = one.runs(started + 1, T0 + 400 * HOUR).unwrap();
            assert!(next > started + REFUSED_HOLDS_SECS);
        }
        // It is gone.
        one.view.refused = None;
        let from = T0 + 500 * HOUR;
        assert!(one.runs(from, from + SPREAD_SECS).is_some());
        assert_eq!(one.stored.unwrap().refused, None);
    }
}

/// Instances with a leaf from before an upgrade: a whole group may have been
/// upgraded at once. Its size says how far they are spread.
#[test]
fn an_upgraded_instance_waits_for_a_drawn_time() {
    for (members, within) in [
        (2, HOUR),
        (6, HOUR),
        (7, 70 * 60),
        (50, 500 * 60),
        (132, 22 * HOUR),
        (133, 22 * HOUR),
        (usize::MAX, 22 * HOUR),
    ] {
        spread_after_an_upgrade(members, within);
    }
}

fn spread_after_an_upgrade(members: usize, within: i64) {
    let mut dues: Vec<i64> = (0..49)
        .map(|i| {
            let mut one = One::new(admin(), &format!("renewal upgrade {i}"));
            one.view.is_current = false;
            one.view.members = members;
            let step = one.step(T0 + 90 * HOUR);
            assert!(!step.overdue, "its age isn't known");
            assert_eq!(one.stored.as_ref().unwrap().renewed_at, None);
            if step.start {
                return 0; // drawn at once
            }
            one.due() - (T0 + 90 * HOUR)
        })
        .collect();
    dues.sort_unstable();
    assert!(dues[0] >= 0 && dues[48] <= within);
    assert!(dues[48] - dues[0] > within / 2);
}

/// One that lost its epoch, or was started, waits as long again as the others
/// of an upgraded group may take. The time drawn stays at each look.
#[test]
fn an_upgraded_instance_that_lost_waits_as_long_again() {
    let within = 500 * 60;
    let mut longest = (0, 0);
    for i in 0..49 {
        let mut one = One::new(admin(), &format!("renewal upgrade lost {i}"));
        one.view.is_current = false;
        // The group has grown since the first look: its size now counts.
        one.view.members = 2;
        one.step(T0);
        one.view.members = 50;
        let now = one.runs(T0, T0 + within + 60).unwrap();
        longest.0 = longest.0.max(one.due() - now);
        one.lose(now);
        longest.1 = longest.1.max(one.due() - now);
        assert!((now..=now + within).contains(&one.due()));
        let due = one.due();
        // Once it is due the look starts it, which draws the next time.
        if due > now + 1 {
            one.step(now + 1);
            assert_eq!(one.due(), due);
        }
    }
    assert!(longest.0 > within / 2 && longest.1 > within / 2);
}

/// After 72 hours without a renewal the log says so, once for each key.
#[test]
fn a_key_that_is_never_renewed_is_told_once() {
    let mut one = One::new(admin(), "renewal overdue");
    one.view.busy = true;
    let mut told = Vec::new();
    for at in (T0..T0 + 100 * HOUR).step_by(1800) {
        if one.step(at).overdue {
            told.push(at);
        }
    }
    assert_eq!(told, [T0 + OVERDUE_SECS]);
    one.view.leaf = "b".into();
    assert!(!one.step(T0 + 100 * HOUR).overdue);
    assert!(!one.stored.unwrap().told);

    // With no other reason to look again, the time itself is one.
    let mut one = One::new(admin(), "renewal overdue alone");
    one.view.presence = Some(presence(false));
    let next = one.step(T0 + 23 * HOUR).next;
    assert_eq!(next, Some(T0 + OVERDUE_SECS));
    assert!(one.step(T0 + OVERDUE_SECS).overdue);
}

/// The clock was a year ahead when the key came. Once it is right, nothing that
/// was stored is changed; the next Update comes as long after that as it would
/// have, and an old key is told.
#[test]
fn a_clock_that_was_ahead_doesnt_stop_the_renewals() {
    let ahead = T0 + 365 * 24 * HOUR;
    for is_current in [true, false] {
        let mut one = One::new(admin(), "renewal clock ahead");
        // Without the capability it is one from before an upgrade, whose key has no
        // known age.
        one.view.is_current = is_current;
        one.view.last_own_commit_at = ahead;
        one.step(ahead);
        // One that is due within the looks below would rightly start.
        let stored = one.stored.as_mut().unwrap();
        stored.after = stored.after.max(61);
        let before = one.stored.clone();
        let step = one.step(T0);
        assert!(!step.start && !step.overdue);
        assert!(step.next.unwrap() >= T0 + HOUR, "not at once again");
        one.step(T0 + 60);
        assert_eq!(one.stored, before, "nothing is changed");
        let (least, most) = if is_current {
            RENEW_AFTER_SECS
        } else {
            (0, 500 * 60)
        };
        let started = one.runs(T0 + 60, T0 + 30 * HOUR).unwrap();
        // The look after the hour's count.
        assert!((T0 + least..=T0 + most + HOUR).contains(&started));

        let mut one = One::new(admin(), "renewal overdue ahead");
        one.view.is_current = is_current;
        one.view.last_own_commit_at = ahead;
        one.view.busy = true;
        one.step(ahead);
        one.step(T0);
        assert!(!one.step(T0 + OVERDUE_SECS - 1).overdue);
        assert!(one.step(T0 + OVERDUE_SECS).overdue);
    }

    // Little is left, but it is counted once an hour only.
    let mut one = One::new(admin(), "renewal little left");
    one.step(T0);
    let r = one.stored.as_mut().unwrap();
    (r.from, r.after) = (ahead, 60);
    assert_eq!(one.step(T0).next, Some(T0 + HOUR));

    let mut one = One::new(admin(), "renewal refused ahead");
    one.view.refused = Some(Refused {
        commit: "x".into(),
        key_kept: true,
    });
    one.step(ahead);
    let refused = one.stored.clone().unwrap().refused;
    one.step(T0);
    assert_eq!(one.stored.clone().unwrap().refused, refused);
    let end = T0 + REFUSED_HOLDS_SECS + 2 * SPREAD_SECS;
    let started = one.runs(T0, end).unwrap();
    assert!(started >= T0 + REFUSED_HOLDS_SECS);
}

/// The owner's instance goes last: its update is due within the hour once the
/// others' leaves are ready, and once in all.
#[test]
fn the_owner_seals_the_votes_once_the_others_are_ready() {
    let ready = T0 + 30 * HOUR;
    let mut latest = ready;
    for i in 0..3 {
        let mut one = owner(false, &format!("last {i}"));
        one.view.presence = Some(presence(false));
        assert_eq!(one.runs(T0, T0 + 30 * HOUR), None);
        one.view.presence = Some(presence(true));
        let ran = one.runs(ready, ready + HOUR).expect("within the hour");
        latest = latest.max(ran);
        // It landed.
        one.view.leaf = "b".into();
        one.view.is_current = true;
        one.view.presence = Some(Presence {
            round: 2,
            ..presence(false)
        });
        assert_eq!(one.runs(ran, ran + 1000 * HOUR), None);
        assert_eq!(one.view.paused(), Some(Paused::Succession));
    }
    // A delay of none is drawn as well, but not each time.
    assert!(latest > ready, "after a delay of its own");
}

/// A vote holds it back for seven days that the instance runs. Those don't
/// start again for other votes, nor for another round.
#[test]
fn votes_hold_the_owners_update_back_for_a_limited_time() {
    for round in [1, 2] {
        let mut one = owner(true, "votes");
        let due = {
            one.step(T0);
            one.due()
        };
        assert_eq!(one.runs(T0, due + 3 * 24 * HOUR), None);
        one.view.presence = Some(Presence {
            seals: true,
            round,
            voted: true,
        });
        let ran = one.runs(due + 3 * 24 * HOUR, due + 9 * 24 * HOUR).unwrap();
        let held = ran - due;
        assert!((VOTES_HOLD_SECS..=VOTES_HOLD_SECS + 2 * HOUR).contains(&held));
        // One that lost its epoch voided nothing: it comes again, soon.
        one.lose(ran);
        assert!(one.runs(ran, ran + HOUR).is_some());
    }
}

/// Neither a clock that jumps nor weeks offline end the wait for a vote.
#[test]
fn only_the_time_it_runs_counts_for_a_vote() {
    let mut one = owner(true, "clock");
    one.step(T0);
    let due = one.due();
    one.step(due);
    let later = due + 21 * 24 * HOUR;
    // The clock went on, and the instance didn't run.
    one.last = later;
    assert_eq!(one.runs(later, later + 6 * 24 * HOUR), None);
    assert!(one.runs(later, later + 8 * 24 * HOUR).is_some());
}

/// Once a commit of the owner's has ended the round, an instance that is still
/// to renew comes soon, unless there is a vote in the new round.
#[test]
fn it_follows_another_of_the_owners_instances() {
    for voted in [false, true] {
        let mut one = owner(true, "follows");
        one.step(T0);
        let at = one.due() + HOUR;
        assert_eq!(one.runs(T0, at), None);
        one.view.presence = Some(Presence {
            seals: true,
            round: 2,
            voted,
        });
        let ran = one.runs(at, at + FOLLOW_SECS);
        assert_eq!(ran.is_some(), !voted, "{voted}");
    }
    // It never puts one off.
    let mut one = owner(false, "sooner");
    one.step(T0);
    let due = one.due();
    one.view.presence = Some(Presence {
        round: 2,
        ..presence(true)
    });
    // Not to be started: that would draw the next time.
    one.view.busy = true;
    one.step(due - 1);
    assert!(one.due() <= due);
}

/// What was queued isn't built once a vote came, once the others' leaves
/// aren't ready any more, or once `succession` was set.
#[test]
fn a_queued_update_is_held_back_by_what_came_since() {
    let mut one = owner(false, "queued");
    one.step(T0);
    let due = one.due();
    assert!(one.step(due).start);
    let stored = one.stored.clone().unwrap();
    let age = |_: Time, _: i64| 0;
    assert!(!stored.holds(&one.view, &age));
    for (seals, voted, holds) in [
        (true, true, true),
        (false, false, true),
        (true, false, false),
    ] {
        one.view.presence = Some(Presence {
            seals,
            round: 1,
            voted,
        });
        assert_eq!(stored.holds(&one.view, &age), holds);
    }
    assert!(!stored.holds(&one.view, &|_, _| VOTES_HOLD_SECS));
    one.view.presence = Some(Presence {
        voted: true,
        ..presence(true)
    });
    assert!(!stored.holds(&one.view, &|_, _| VOTES_HOLD_SECS));
    assert!(!stored.holds(&admin(), &age));
}

const DAY: i64 = 24 * HOUR;

/// Runs `one`, whose Updates all land and each add a key, from `from` to `end`;
/// when they started. No leaf is told to be overdue while there are to be more.
fn renewals(one: &mut One, from: i64, end: i64) -> Vec<i64> {
    let mut started = Vec::new();
    let mut now = from;
    loop {
        let step = one.step(now);
        assert!(!step.overdue || one.view.paused().is_some(), "{now}");
        if step.start {
            started.push(now);
            one.view.leaf = format!("{now}");
            one.view.last_own_commit_at = now;
            one.view.kept_keys += 1;
        } else if let Some(at) = step.next.filter(|at| *at <= end) {
            now = at;
        } else {
            return started;
        }
    }
}

/// The group has a member that is never heard, so that each Update adds a key:
/// they are daily up to 64 keys, weekly up to 256, and then there is none. Once
/// the member is heard they are daily again, the first within the hour.
#[test]
fn with_a_silent_member_the_updates_are_daily_then_weekly_and_then_none() {
    let mut one = One::new(admin(), "renewal silent member");
    let started = renewals(&mut one, T0, T0 + 2000 * DAY);
    assert_eq!(one.view.kept_keys, 255);
    assert_eq!(started.len(), 255);
    let mut last = T0;
    for (i, at) in started.iter().enumerate() {
        let (low, high) = if i < 63 {
            RENEW_AFTER_SECS
        } else {
            RENEW_WEEKLY_SECS
        };
        assert!((low..=high).contains(&(at - last)), "{i}: {}", at - last);
        last = *at;
    }
    let mut gaps: Vec<i64> = started[63..].windows(2).map(|w| w[1] - w[0]).collect();
    gaps.sort_unstable();
    assert!(gaps[0] < 156 * HOUR && gaps[gaps.len() - 1] > 180 * HOUR);

    let heard = last + 5 * DAY;
    one.view.kept_keys = 0;
    let step = one.step(heard);
    assert!(!step.start && !step.overdue, "late, but not overdue");
    let first = one.runs(heard, heard + SPREAD_SECS).unwrap();
    one.view.leaf = "next".into();
    one.view.last_own_commit_at = first;
    one.step(first);
    let next = one.due() - first;
    assert!((RENEW_AFTER_SECS.0..=RENEW_AFTER_SECS.1).contains(&next));
}

/// The number of keys passes a limit while the leaf stays: the time is drawn
/// once, from the renewal, and stays then.
#[test]
fn another_pace_draws_another_time_once() {
    let mut one = One::new(admin(), "renewal pace");
    one.step(T0);
    for (kept, (low, high)) in [
        (63, RENEW_WEEKLY_SECS),
        (62, RENEW_AFTER_SECS),
        (254, RENEW_WEEKLY_SECS),
    ] {
        one.view.kept_keys = kept;
        one.step(T0 + HOUR);
        let due = one.due();
        assert!((T0 + low..=T0 + high).contains(&due), "{kept}");
        one.step(T0 + 2 * HOUR);
        assert_eq!(one.due(), due, "{kept}");
    }
    // Between the two kinds of a weekly time none is drawn.
    let due = one.due();
    for kept in [255, 63] {
        one.view.kept_keys = kept;
        one.step(T0 + 3 * HOUR);
        assert_eq!(one.due(), due, "{kept}");
    }
}

/// A message of another member's can end the wait, and wakes nobody.
#[test]
fn a_group_whose_updates_arent_daily_is_looked_at_every_hour() {
    for kept in [63, 255] {
        let mut one = One::new(admin(), "renewal look");
        one.view.kept_keys = kept;
        let mut now = T0;
        for _ in 0..30 {
            assert_eq!(one.step(now).next, Some(now + HOUR), "{kept}");
            now += HOUR;
        }
        one.view.kept_keys = 0;
        assert!(one.runs(now, now + HOUR).is_some(), "{kept}");
    }
}

/// A weekly one that doesn't succeed is told 72 hours after it was due at the
/// latest. So is a leaf whose Updates would be daily again.
#[test]
fn a_weekly_update_that_never_succeeds_is_told_after_11_days() {
    for back in [false, true] {
        let mut one = One::new(admin(), "renewal weekly overdue");
        one.view.kept_keys = 63;
        one.view.busy = true;
        let mut told = Vec::new();
        for at in (T0..T0 + 14 * DAY).step_by(1800) {
            if back && at >= T0 + 5 * DAY {
                one.view.kept_keys = 0;
            }
            if one.step(at).overdue {
                told.push(at);
            }
        }
        assert_eq!(told, [T0 + 11 * DAY], "{back}");
        one.view.leaf = "b".into();
        one.step(T0 + 14 * DAY);
        let after = one.stored.unwrap().overdue_after;
        assert_eq!(
            after,
            if back {
                OVERDUE_SECS
            } else {
                OVERDUE_WEEKLY_SECS
            }
        );
    }
}

/// What is said of it in the group's details.
#[test]
fn who_renews_its_key_once_a_week() {
    type Case = (&'static str, fn(&mut View), bool);
    let cases: [Case; 6] = [
        ("62 old keys", |v| v.kept_keys = 62, false),
        ("63 old keys", |_| {}, true),
        ("254 old keys", |v| v.kept_keys = 254, true),
        ("255 old keys", |v| v.kept_keys = 255, false),
        ("plain member", |v| v.in_charge = false, false),
        (
            "owner with succession",
            |v| v.presence = Some(presence(false)),
            false,
        ),
    ];
    for (name, change, weekly) in cases {
        let mut view = admin();
        view.kept_keys = 63;
        change(&mut view);
        assert_eq!(view.weekly(), weekly, "{name}");
    }
    let mut alone = admin();
    (alone.kept_keys, alone.members) = (63, 1);
    assert!(!alone.weekly());
}

/// What an earlier version stored is a daily time.
#[test]
fn a_stored_time_without_a_pace_is_a_daily_one() {
    let mut one = One::new(admin(), "renewal stored before");
    one.step(T0);
    let mut old = serde_json::to_value(one.stored.as_ref().unwrap()).unwrap();
    for field in ["weekly", "overdue_after"] {
        old.as_object_mut().unwrap().remove(field).unwrap();
    }
    let read: Renewal = serde_json::from_value(old).unwrap();
    assert_eq!(Some(read), one.stored);
}

/// The clock was ahead when the key came, and the time that has been counted
/// since stays when another one is drawn.
#[test]
fn another_pace_keeps_the_running_time_of_a_clock_that_was_ahead() {
    let ahead = T0 + 365 * DAY;
    let mut one = One::new(admin(), "renewal pace ahead");
    one.view.last_own_commit_at = ahead;
    one.step(ahead);
    one.view.busy = true;
    for hour in 0..5 * 24 {
        one.step(T0 + hour * HOUR);
    }
    one.view.busy = false;
    one.view.kept_keys = 63;
    let from = T0 + 5 * DAY;
    let started = one.runs(from, T0 + 30 * DAY).unwrap() - T0;
    assert!((RENEW_WEEKLY_SECS.0..=RENEW_WEEKLY_SECS.1 + 2 * HOUR).contains(&started));
}
