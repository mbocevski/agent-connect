//! When this instance renews its leaf's key by itself, with nothing to send
//! (SPEC 3.1, ADR-014): how long after the last renewal, and what it does
//! so that the instances of a group don't all do it at once.
//!
//! Only the rules are here. [`step`] gets what is stored for the group and
//! how the group is now, and says what to store, whether to start an Update,
//! and when to look again. The node's group timer asks.

use serde::{Deserialize, Serialize};

use super::cadence::Pace;

const HOUR: i64 = 3600;

/// The due time is drawn from this range, in seconds after the last own
/// commit that renewed the leaf.
pub const RENEW_AFTER_SECS: (i64, i64) = (18 * HOUR, 22 * HOUR);

/// [`RENEW_AFTER_SECS`] at [`Pace::Weekly`].
pub const RENEW_WEEKLY_SECS: (i64, i64) = (6 * 24 * HOUR, 8 * 24 * HOUR);

/// An Update that couldn't start when it was due, or lost its epoch, waits up
/// to this long: many instances may be in the same position.
pub const SPREAD_SECS: i64 = HOUR;

/// In a group that was upgraded each member has an Update to make: there is
/// this much time for each of them, so that they don't take the epochs from the
/// changes that people make.
pub const UPGRADE_SECS_EACH: i64 = 600;

/// An Update that starts later than this after its due time couldn't start
/// then.
const LATE_SECS: i64 = 60;

/// While something holds a due Update back it is looked at this often.
const AGAIN_SECS: i64 = 60;

/// After this many Updates in a row that lost their epoch the next is built at
/// once, as for any other commit.
pub const LOST_IN_A_ROW: u32 = 3;

/// How long a commit that the relay refused holds an Update back, if its key
/// is kept.
pub const REFUSED_HOLDS_SECS: i64 = 24 * HOUR;

/// A leaf this old is overdue: the group's details and the log say so.
pub const OVERDUE_SECS: i64 = 72 * HOUR;

/// [`OVERDUE_SECS`] at [`Pace::Weekly`]: as long after the Update was due.
pub const OVERDUE_WEEKLY_SECS: i64 = RENEW_WEEKLY_SECS.1 + 72 * HOUR;

const fn overdue_secs() -> i64 {
    OVERDUE_SECS
}

/// How long an open vote holds back the Update that seals the votes, by the
/// running time. It is as long as a daemon keeps a vote, so that each one
/// that was open when the Update became due has expired by then.
pub const VOTES_HOLD_SECS: i64 = crate::succession::LIFETIME_SECS;

/// Once another instance of the owner's has ended the round, one that is to
/// renew as well follows within this long: fewer votes come between the two.
pub const FOLLOW_SECS: i64 = 300;

/// Where a group's [`Renewal`] is kept (`key-renewal/{group}`).
#[must_use]
pub fn key(group_id: &str) -> String {
    format!("key-renewal/{group_id}")
}

/// What is stored of the last renewal and the next.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Renewal {
    /// The hash of the leaf's key, by which a renewal is known, whichever
    /// commit made it.
    pub leaf: String,
    /// When that key came, in unix seconds; `None` if it was there before
    /// anything was stored.
    pub renewed_at: Option<i64>,
    /// When this was first stored for the key.
    pub seen_at: i64,
    /// The next Update is due [`Renewal::after`] seconds after this.
    pub from: i64,
    /// How long that is.
    pub after: i64,
    /// Whether it has been put off by a delay of up to
    /// [`Renewal::within`]. It isn't moved again for being late, or an instance
    /// whose connection keeps dropping would never get to it.
    pub spread: bool,
    /// How long such a delay can be at most now, by how many may be waiting.
    pub within: i64,
    /// How many Updates in a row lost their epoch.
    pub lost: u32,
    /// The refused commit that holds the Update back, and since when.
    pub refused: Option<(String, i64)>,
    /// Whether the log has said that the leaf is overdue.
    pub told: bool,
    /// What is known of the Update that seals the votes ([`Presence::seals`]).
    pub sealing: Option<Sealing>,
    /// Whether [`Renewal::after`] is that of a weekly Update.
    #[serde(default)]
    pub weekly: bool,
    /// The age at which this leaf is overdue. Once it is the weekly one it stays
    /// so: when the daily Updates go on, the leaf may be older than
    /// [`OVERDUE_SECS`] although nothing went wrong.
    #[serde(default = "overdue_secs")]
    pub overdue_after: i64,
}

/// The one Update of an owner's instance while `succession` is set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealing {
    /// The round of votes at the last look.
    pub round: i64,
    /// When it was first due, whatever held it back since. It stays until the
    /// leaf is new, so votes that keep coming don't hold it back for good.
    pub due_since: Option<i64>,
}

/// A refused commit that is still pending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// Its message id.
    pub commit: String,
    /// Whether its key is kept once another commit takes its place.
    pub key_kept: bool,
}

/// What an instance of the owner's sees while `succession` is set: each of its
/// commits voids the votes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Presence {
    /// Whether its Update is what is missing for the votes to be sealed: its
    /// leaf doesn't list `ac_sealed_votes`, and every leaf but the owner's does.
    pub seals: bool,
    /// The round of votes.
    pub round: i64,
    /// Whether a vote of this round has come here. One that was withdrawn, or
    /// that expired by the clock, still counts: the clock may be ahead.
    pub voted: bool,
}

/// How the group is now.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // each is one condition of its own
pub struct View {
    /// The hash of this instance's leaf key.
    pub leaf: String,
    /// Whether the leaf lists all that this version does; one from before an
    /// upgrade may not.
    pub is_current: bool,
    /// Whether this instance is one of the owner's or of an admin's.
    pub in_charge: bool,
    /// If it is the owner's and `succession` is set.
    pub presence: Option<Presence>,
    /// How many instances are in the group, with this one.
    pub members: usize,
    /// When this instance last merged a commit of its own.
    pub last_own_commit_at: i64,
    /// Whether another change, a leave, a short-code run, or the relay's queue
    /// that isn't read yet is in the way.
    pub busy: bool,
    /// How many old keys of its leaf it keeps.
    pub kept_keys: usize,
    /// Its commit that the relay refused, if one is pending.
    pub refused: Option<Refused>,
}

/// Why no Update is planned although the instance is one that renews its key
/// by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Paused {
    /// `succession` is set.
    Succession,
    /// As many old keys are kept as can be ([`Pace::Never`]).
    KeptKeys,
}

impl Paused {
    /// Its name in the group's details.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Succession => "succession",
            Self::KeptKeys => "kept_keys",
        }
    }
}

impl View {
    /// Whether this instance is to renew its key by itself.
    fn renews(&self) -> bool {
        let wanted = self.in_charge || !self.is_current;
        !self.alone() && self.presence.map_or(wanted, |p| p.seals)
    }

    /// If its Update is the one that seals the votes.
    fn sealing(&self) -> Option<Presence> {
        self.presence.filter(|p| p.seals && !self.alone())
    }

    /// Whether there is no other member.
    const fn alone(&self) -> bool {
        self.members < 2
    }

    /// The range of a delay that keeps the instances from renewing at once: how
    /// many may be waiting depends on why.
    fn within(&self) -> i64 {
        if self.is_current || self.sealing().is_some() {
            return SPREAD_SECS;
        }
        let each =
            i64::try_from(self.members).map_or(i64::MAX, |n| n.saturating_mul(UPGRADE_SECS_EACH));
        // No longer than a daily one can take.
        each.clamp(SPREAD_SECS, RENEW_AFTER_SECS.1)
    }

    /// Whether the age of its leaf matters.
    fn watched(&self) -> bool {
        self.renews() || self.paused().is_some()
    }

    /// Why it doesn't, if there is a reason to name.
    #[must_use]
    pub fn paused(&self) -> Option<Paused> {
        if self.alone() || !self.in_charge {
            None
        } else if self.presence.is_some_and(|p| !p.seals) {
            Some(Paused::Succession)
        } else {
            (self.pace() == Pace::Never).then_some(Paused::KeptKeys)
        }
    }

    const fn pace(&self) -> Pace {
        Pace::of(self.kept_keys)
    }

    /// Whether it renews its key only about once a week.
    #[must_use]
    pub fn weekly(&self) -> bool {
        let renews = self.in_charge && !self.alone() && self.paused().is_none();
        renews && self.pace() == Pace::Weekly
    }
}

/// A stored time that a delay or an age runs from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Time {
    /// When the key came, or was first seen.
    Key,
    /// [`Renewal::from`].
    Wait,
    /// When the relay refused the commit that is pending.
    Refused,
    /// [`Sealing::due_since`]. Its age is the running time alone: an owner that
    /// was away for weeks doesn't know of the votes meanwhile.
    Votes,
}

impl Time {
    /// The running time's name for it ([`crate::store::running::renewal`]).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Wait => "wait",
            Self::Refused => "refused",
            Self::Votes => "votes",
        }
    }
}

/// How long ago a stored time is. One in the future was stored while the clock
/// was ahead, or the clock is behind now: it stays as it is, and what has been
/// counted of the running time is its age ([`crate::store::running`]).
pub type Age<'a> = &'a dyn Fn(Time, i64) -> i64;

/// When to look again at what `left` seconds are left of. The running time is
/// counted once an hour, so for a time in the future no look before that helps.
fn look(at: i64, left: i64, now: i64) -> i64 {
    now + if at > now { left.max(HOUR) } else { left }
}

/// What a pass comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// What to store.
    pub renewal: Renewal,
    /// Whether to start an Update now.
    pub start: bool,
    /// When to look again, in unix seconds.
    pub next: Option<i64>,
    /// Whether the leaf is overdue and the log hasn't said so yet.
    pub overdue: bool,
}

/// Whether a refused commit holds an Update back.
enum Hold {
    /// It doesn't.
    Free,
    /// Until this time.
    Until(i64),
    /// Until the group's messages settle it.
    Settled,
}

/// A number drawn from `low..=high`, by the caller.
pub type Draw<'a> = &'a mut dyn FnMut(i64, i64) -> i64;

impl Renewal {
    /// The leaf `view` has is new, or nothing is stored yet.
    fn new(before: Option<&Self>, view: &View, now: i64, draw: Draw<'_>) -> Self {
        let own = view.last_own_commit_at;
        let renewed_at = match before {
            // A pass between the merge and what follows it comes too early for
            // the time of the commit.
            Some(old) => Some(if own > old.seen_at { own } else { now }),
            // The commits of an older version may have left the key as it was.
            None => view.is_current.then_some(own),
        };
        let (from, after, spread) = match renewed_at {
            Some(at) => (at, draw(RENEW_AFTER_SECS.0, RENEW_AFTER_SECS.1), false),
            // A whole group may have been upgraded at once.
            None => (now, draw(0, view.within()), true),
        };
        Self {
            leaf: view.leaf.clone(),
            renewed_at,
            seen_at: now,
            from,
            after,
            spread,
            within: view.within(),
            lost: 0,
            refused: None,
            told: false,
            sealing: None,
            weekly: false,
            overdue_after: OVERDUE_SECS,
        }
    }

    /// Goes by the pace that the kept keys ask for: if it isn't the one that the
    /// time was drawn for, a new one is drawn. That runs from the renewal too, so
    /// a daily Update may be late then, and waits like any other that is.
    fn keep_pace(&mut self, view: &View, draw: Draw<'_>) {
        let weekly = view.pace() != Pace::Daily;
        if weekly == self.weekly {
            return;
        }
        self.weekly = weekly;
        let (low, high) = if weekly {
            self.overdue_after = OVERDUE_WEEKLY_SECS;
            RENEW_WEEKLY_SECS
        } else {
            RENEW_AFTER_SECS
        };
        (self.from, self.after) = (self.key_from(), draw(low, high));
        self.spread = false;
    }

    /// Notes what `view` says of the Update that seals the votes. It is due
    /// after a delay from when the others' leaves were first seen to be ready,
    /// or sooner once another instance of the owner's ended the round.
    fn seal(&mut self, view: &View, now: i64, draw: Draw<'_>) {
        let Some(seen) = view.sealing() else {
            return;
        };
        let Some(known) = &mut self.sealing else {
            self.sealing = Some(Sealing {
                round: seen.round,
                due_since: None,
            });
            return self.delay(now, draw);
        };
        if known.round != seen.round {
            known.round = seen.round;
            let after = draw(0, FOLLOW_SECS);
            if !seen.voted && now + after < self.due() {
                (self.from, self.after, self.spread) = (now, after, true);
            }
        }
    }

    /// For how long yet an open vote holds the Update back that seals the votes.
    fn votes_hold(&self, view: &View, age: Age<'_>) -> Option<i64> {
        view.sealing().filter(|p| p.voted)?;
        let since = self.sealing.as_ref().and_then(|s| s.due_since);
        let waited = since.map_or(0, |at| age(Time::Votes, at));
        Some(VOTES_HOLD_SECS - waited).filter(|left| *left > 0)
    }

    /// Whether an Update that is queued isn't to be built after all: since it
    /// was, a vote came, or `succession` was set.
    #[must_use]
    pub fn holds(&self, view: &View, age: Age<'_>) -> bool {
        view.presence.is_some_and(|p| !p.seals) || self.votes_hold(view, age).is_some()
    }

    /// The Update that was started lost its epoch to another commit: the next is
    /// due after a new delay. Whether it is to be built again at once instead.
    pub fn lose(&mut self, now: i64, draw: Draw<'_>) -> bool {
        self.lost = self.lost.saturating_add(1);
        self.delay(now, draw);
        self.lost >= LOST_IN_A_ROW
    }

    fn delay(&mut self, now: i64, draw: Draw<'_>) {
        (self.from, self.after) = (now, draw(0, self.within));
        self.spread = true;
    }

    /// When the next Update is due by the clock.
    #[must_use]
    pub const fn due(&self) -> i64 {
        self.from + self.after
    }

    /// Since when it has been due, in seconds, or in how many it will be, as a
    /// number below 0.
    #[must_use]
    pub fn waited(&self, age: Age<'_>) -> i64 {
        // The key's time may have been counted for longer.
        let time = if self.from == self.key_from() {
            Time::Key
        } else {
            Time::Wait
        };
        age(time, self.from) - self.after
    }

    /// The time that the key's age runs from.
    fn key_from(&self) -> i64 {
        self.renewed_at.unwrap_or(self.seen_at)
    }

    /// Whether the leaf of an instance that is to renew it, or would if it
    /// weren't paused, has been the same for too long.
    #[must_use]
    pub fn overdue(&self, view: &View, age: Age<'_>) -> bool {
        view.watched() && age(Time::Key, self.key_from()) >= self.overdue_after
    }

    /// Notes the refused commit that is pending now; until when it holds an
    /// Update back, if it does.
    fn hold(&mut self, refused: Option<&Refused>, now: i64, age: Age<'_>) -> Hold {
        let Some(refused) = refused else {
            self.refused = None;
            return Hold::Free;
        };
        let since = match &self.refused {
            Some((commit, since)) if *commit == refused.commit => *since,
            _ => now,
        };
        self.refused = Some((refused.commit.clone(), since));
        if !refused.key_kept {
            return Hold::Settled;
        }
        match REFUSED_HOLDS_SECS - age(Time::Refused, since) {
            left @ 1.. => Hold::Until(look(since, left, now)),
            _ => Hold::Free,
        }
    }
}

/// One look at the group.
pub fn step(stored: Option<Renewal>, view: &View, now: i64, age: Age<'_>, draw: Draw<'_>) -> Step {
    let mut r = match stored {
        Some(r) if r.leaf == view.leaf => r,
        before => Renewal::new(before.as_ref(), view, now, draw),
    };
    r.within = view.within();
    r.keep_pace(view, draw);
    r.seal(view, now, draw);
    // Whatever else is in the way: its time runs from the refusal.
    let hold = r.hold(view.refused.as_ref(), now, age);
    if !view.watched() {
        return Step {
            renewal: r,
            start: false,
            next: None,
            overdue: false,
        };
    }
    let is_overdue = r.overdue(view, age);
    let overdue = is_overdue && !r.told;
    r.told = is_overdue;
    let tell = (!r.told).then(|| {
        let from = r.key_from();
        look(from, r.overdue_after - age(Time::Key, from), now)
    });
    // Another member's message can bring the daily pace back. It wakes the timer,
    // but only once the store has it, and a crash may come first.
    let again = r.weekly.then_some(now + HOUR);
    let waited = r.waited(age);
    if waited >= 0
        && view.sealing().is_some()
        && let Some(sealing) = &mut r.sealing
    {
        sealing.due_since.get_or_insert(now);
    }
    let (start, next) = if waited < 0 {
        (false, Some(look(r.from, -waited, now)))
    } else if view.paused().is_some() || view.pace() == Pace::Never || matches!(hold, Hold::Settled)
    {
        (false, None)
    } else if let Hold::Until(until) = hold {
        (false, Some(until))
    } else if let Some(left) = r.votes_hold(view, age) {
        // The running time is counted once an hour.
        (false, Some(now + left.clamp(AGAIN_SECS, HOUR)))
    } else if view.busy {
        (false, Some(now + AGAIN_SECS))
    } else if !r.spread && waited > LATE_SECS {
        r.delay(now, draw);
        (false, Some(r.due()))
    } else {
        // Whatever becomes of it, the next isn't at once.
        r.delay(now, draw);
        (true, Some(r.due()))
    };
    Step {
        renewal: r,
        start,
        next: next.into_iter().chain(tell).chain(again).min(),
        overdue,
    }
}

#[cfg(test)]
mod tests;
