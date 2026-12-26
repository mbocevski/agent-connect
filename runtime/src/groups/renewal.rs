//! When this instance renews its leaf's key by itself, with nothing to send
//! (SPEC 3.1, ADR-014): how long after the last renewal, and what it does
//! so that the instances of a group don't all do it at once.
//!
//! Only the rules are here. [`step`] gets what is stored for the group and
//! how the group is now, and says what to store, whether to start an Update,
//! and when to look again. The node's group timer asks.

use serde::{Deserialize, Serialize};

const HOUR: i64 = 3600;

/// The due time is drawn from this range, in seconds after the last own
/// commit that renewed the leaf.
pub const RENEW_AFTER_SECS: (i64, i64) = (18 * HOUR, 22 * HOUR);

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

/// Old leaf keys beside which no Update is made.
pub const KEPT_KEYS: usize = 64;

/// A leaf this old is overdue: the group's details and the log say so.
pub const OVERDUE_SECS: i64 = 72 * HOUR;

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
    /// When the next Update is due.
    pub due: i64,
    /// Whether [`Renewal::due`] has been moved by a delay of up to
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
}

/// A refused commit that is still pending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// Its message id.
    pub commit: String,
    /// Whether its key is kept once another commit takes its place.
    pub key_kept: bool,
}

/// How the group is now.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // each is one condition of its own
pub struct View {
    /// The hash of this instance's leaf key.
    pub leaf: String,
    /// Whether the leaf lists `ac_resync`; one from before an upgrade doesn't.
    pub lists_resync: bool,
    /// Whether this instance is one of the owner's or of an admin's.
    pub in_charge: bool,
    /// Whether it is the owner's and `succession` is set: each of its commits
    /// voids the votes.
    pub presence: bool,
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
/// daily.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Paused {
    /// `succession` is set.
    Succession,
    /// [`KEPT_KEYS`] old keys are kept.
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
        !self.alone() && !self.presence && (self.in_charge || !self.lists_resync)
    }

    /// Whether there is no other member.
    const fn alone(&self) -> bool {
        self.members < 2
    }

    /// The range of a delay that keeps the instances from renewing at once: how
    /// many may be waiting depends on why.
    fn within(&self) -> i64 {
        if self.lists_resync {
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
        } else if self.presence {
            Some(Paused::Succession)
        } else {
            (self.kept_keys >= KEPT_KEYS).then_some(Paused::KeptKeys)
        }
    }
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
            // The commits of a version that doesn't list it may have left the
            // key as it was.
            None => view.lists_resync.then_some(own),
        };
        let (due, spread) = match renewed_at {
            Some(at) => (at + draw(RENEW_AFTER_SECS.0, RENEW_AFTER_SECS.1), false),
            // A whole group may have been upgraded at once.
            None => (now + draw(0, view.within()), true),
        };
        Self {
            leaf: view.leaf.clone(),
            renewed_at,
            seen_at: now,
            due,
            spread,
            within: view.within(),
            lost: 0,
            refused: None,
            told: false,
        }
    }

    /// The Update that was started lost its epoch to another commit: the next is
    /// due after a new delay. Whether it is to be built again at once instead.
    pub fn lose(&mut self, now: i64, draw: Draw<'_>) -> bool {
        self.lost = self.lost.saturating_add(1);
        self.delay(now, draw);
        self.lost >= LOST_IN_A_ROW
    }

    fn delay(&mut self, now: i64, draw: Draw<'_>) {
        self.due = now + draw(0, self.within);
        self.spread = true;
    }

    /// The clock was ahead when this was stored, and is right now: its times
    /// would hold the Update back, and the word that it is overdue, for as
    /// long as it was ahead.
    fn clock_was_ahead(&mut self, now: i64, draw: Draw<'_>) {
        self.renewed_at = self.renewed_at.map(|at| at.min(now));
        self.seen_at = self.seen_at.min(now);
        self.delay(now, draw);
    }

    /// Whether the leaf of an instance that is to renew it, or would if it
    /// weren't paused, has been the same for too long.
    #[must_use]
    pub fn overdue(&self, view: &View, now: i64) -> bool {
        view.watched() && now - self.renewed_at.unwrap_or(self.seen_at) >= OVERDUE_SECS
    }

    /// Notes the refused commit that is pending now; until when it holds an
    /// Update back, if it does.
    fn hold(&mut self, refused: Option<&Refused>, now: i64) -> Hold {
        let Some(refused) = refused else {
            self.refused = None;
            return Hold::Free;
        };
        let since = match &self.refused {
            // Not in the future: the clock may have been ahead.
            Some((commit, since)) if *commit == refused.commit => (*since).min(now),
            _ => now,
        };
        self.refused = Some((refused.commit.clone(), since));
        if !refused.key_kept {
            return Hold::Settled;
        }
        let until = since + REFUSED_HOLDS_SECS;
        if now < until {
            Hold::Until(until)
        } else {
            Hold::Free
        }
    }
}

/// One look at the group.
pub fn step(stored: Option<Renewal>, view: &View, now: i64, draw: Draw<'_>) -> Step {
    let mut r = match stored {
        Some(r) if r.leaf == view.leaf => r,
        before => Renewal::new(before.as_ref(), view, now, draw),
    };
    r.within = view.within();
    if r.due - now > RENEW_AFTER_SECS.1 {
        r.clock_was_ahead(now, draw);
    }
    // Whatever else is in the way: its time runs from the refusal.
    let hold = r.hold(view.refused.as_ref(), now);
    if !view.watched() {
        return Step {
            renewal: r,
            start: false,
            next: None,
            overdue: false,
        };
    }
    let is_overdue = r.overdue(view, now);
    let overdue = is_overdue && !r.told;
    r.told = is_overdue;
    let tell = (!r.told).then(|| r.renewed_at.unwrap_or(r.seen_at) + OVERDUE_SECS);
    let (start, next) = if now < r.due {
        (false, Some(r.due))
    } else if view.paused().is_some()
        || view.kept_keys >= KEPT_KEYS
        || matches!(hold, Hold::Settled)
    {
        (false, None)
    } else if let Hold::Until(until) = hold {
        (false, Some(until))
    } else if view.busy {
        (false, Some(now + AGAIN_SECS))
    } else if !r.spread && now - r.due > LATE_SECS {
        r.delay(now, draw);
        (false, Some(r.due))
    } else {
        // Whatever becomes of it, the next isn't at once.
        r.delay(now, draw);
        (true, Some(r.due))
    };
    Step {
        renewal: r,
        start,
        next: next.into_iter().chain(tell).min(),
        overdue,
    }
}

#[cfg(test)]
mod tests;
