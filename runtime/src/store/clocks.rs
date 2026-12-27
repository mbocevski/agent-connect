//! Whether this computer's clock and the relay's differ, for the human alone.
//!
//! Either of the two may be wrong, and a relay can say what it likes. So this is
//! a notice and nothing else: no rule, expiry, limit, permission or retention
//! reads it, and it holds neither the relay's time nor how far the two are apart.
//! ([`trusted`](super::trusted) has a rule of its own for the relay's clock.)
//!
//! One odd answer means nothing. An episode begins with the second answer in a
//! row that says the same, [`AGAIN_SECS`] or more after the first, and ends in
//! the same way.

use serde::{Deserialize, Serialize};

use super::kv;
use crate::platform::{StorageError, Tx};

/// How far the two clocks may be apart: from there on, the relay refuses signed
/// requests (SPEC 8.1.1).
pub const FITS_SECS: i64 = 300;
/// How long an answer may take and still count.
pub const SLOW_SECS: i64 = 30;
/// How long the runtime has to run between the two answers that begin or end an
/// episode.
pub const AGAIN_SECS: i64 = 600;
/// How long the runtime has to run from one event to the next.
const QUIET_SECS: i64 = 86_400;

/// What the human is told.
pub const WARNING: &str = "this computer's clock and the relay's differ by more than 5 \
minutes. Either of the two may be wrong: compare this computer's clock with another one \
before you change it. AgentConnect corrects nothing by itself. Until the clock is right, \
making or revoking invites can fail, and invites and connections can end too early or too \
late";

/// The `kv` key it is kept under; there is none before the first episode.
const CLOCKS: &str = "clocks-differ";

/// What one answer of the relay says of this computer's clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Says {
    /// It fits.
    Fits,
    /// It is ahead of the relay's.
    Ahead,
    /// It is behind the relay's.
    Behind,
}

impl Says {
    /// What the relay's time `relay` says, with this computer's clock at `before`
    /// when it was asked and at `after` when it had answered: only what lies
    /// outside the two counts. `None` if they are too far apart, as after a sleep
    /// or a jump.
    #[must_use]
    pub fn of(relay: i64, before: i64, after: i64) -> Option<Self> {
        if after.abs_diff(before) > SLOW_SECS.unsigned_abs() {
            return None;
        }
        let (first, last) = (before.min(after), before.max(after));
        Some(if relay < first.saturating_sub(FITS_SECS) {
            Self::Ahead
        } else if relay > last.saturating_add(FITS_SECS) {
            Self::Behind
        } else {
            Self::Fits
        })
    }
}

/// An answer that says something else than the state, and when it came, by the
/// timer's running time. It isn't stored: the second has to come in the same run.
pub type Other = (Says, i64);

/// The state that is stored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Clocks {
    /// Whether an episode lasts.
    pub differ: bool,
    /// Whether its event is still to come.
    untold: bool,
    /// What has yet to run until there may be an event again.
    quiet: i64,
}

impl Clocks {
    /// With an answer at `at` (running time) that says `says`, after `other`: the
    /// state, the answer to remember, and whether the human is told now.
    #[must_use]
    pub fn heard(self, says: Says, at: i64, other: Option<Other>) -> (Self, Option<Other>, bool) {
        let mut next = self;
        let mut kept = None;
        if (says != Says::Fits) != self.differ {
            match other {
                Some((said, since)) if said == says => {
                    if at.saturating_sub(since) >= AGAIN_SECS {
                        next.differ = !self.differ;
                        next.untold = next.differ;
                    } else {
                        kept = other;
                    }
                }
                _ => kept = Some((says, at)),
            }
        }
        // Only on an answer that differs: one that fits may be about to end it.
        let tell = next.untold && says != Says::Fits && next.quiet == 0;
        if tell {
            next.untold = false;
            next.quiet = QUIET_SECS;
        }
        (next, kept, tell)
    }
}

/// What is stored; one that can't be read begins again.
///
/// # Errors
///
/// The store's.
pub fn load(tx: &dyn Tx) -> Result<Clocks, StorageError> {
    let kept = match kv::get(tx, CLOCKS) {
        Err(StorageError::Corrupt(_)) => None,
        kept => kept?,
    };
    Ok(kept.map_or_else(Clocks::default, |s| {
        serde_json::from_str(&s).unwrap_or_else(|_| {
            tracing::warn!("clocks_state_unreadable");
            Clocks::default()
        })
    }))
}

/// Store `clocks`.
///
/// # Errors
///
/// The store's.
pub fn save(tx: &mut dyn Tx, clocks: Clocks) -> Result<(), StorageError> {
    let s = serde_json::to_string(&clocks).map_err(|_| StorageError::Backend(CLOCKS.into()))?;
    kv::set(tx, CLOCKS, &s)
}

/// Count the `ran` seconds that the runtime has been running since the last pass
/// for the time until the next event.
///
/// # Errors
///
/// The store's.
pub fn pass(tx: &mut dyn Tx, ran: i64) -> Result<(), StorageError> {
    let clocks = load(tx)?;
    if clocks.quiet == 0 || ran <= 0 {
        return Ok(());
    }
    let quiet = clocks.quiet.saturating_sub(ran).max(0);
    save(tx, Clocks { quiet, ..clocks })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    #[test]
    fn five_minutes_fit_and_a_second_more_does_not() {
        let now = 1_000_000;
        for (relay, says) in [
            (now, Says::Fits),
            (now - 300, Says::Fits),
            (now + 300, Says::Fits),
            (now - 301, Says::Ahead),
            (now + 301, Says::Behind),
            (i64::MIN, Says::Ahead),
            (i64::MAX, Says::Behind),
        ] {
            assert_eq!(Says::of(relay, now, now), Some(says), "{relay}");
        }
    }

    /// The time an answer took is no difference, and one that took too long, or
    /// during which the clock was set, says nothing.
    #[test]
    fn a_slow_answer_is_no_difference() {
        let now = 1_000_000;
        assert_eq!(Says::of(now - 300, now, now + 30), Some(Says::Fits));
        assert_eq!(Says::of(now + 330, now, now + 30), Some(Says::Fits));
        assert_eq!(Says::of(now - 301, now, now + 30), Some(Says::Ahead));
        assert_eq!(Says::of(now + 331, now, now + 30), Some(Says::Behind));
        for after in [now + 31, now - 31, now + 9_000, now - 9_000] {
            assert_eq!(Says::of(now + 5_000, now, after), None, "{after}");
        }
    }

    /// Answers at the given running times: after each, whether an episode lasts
    /// and whether the human is told.
    fn run(answers: &[(i64, Says)]) -> Vec<(bool, bool)> {
        let (mut clocks, mut other, mut last) = (Clocks::default(), None, 0);
        let mut out = Vec::new();
        for (at, says) in answers {
            clocks.quiet = (clocks.quiet - (at - last)).max(0);
            last = *at;
            let tell;
            (clocks, other, tell) = clocks.heard(*says, *at, other);
            out.push((clocks.differ, tell));
        }
        out
    }

    #[test]
    fn an_episode_begins_and_ends_with_two_answers_in_a_row() {
        use Says::{Ahead, Behind, Fits};
        let (no, yes, told) = ((false, false), (true, false), (true, true));
        // One alone, one too soon after it, and two that contradict each other.
        assert_eq!(run(&[(0, Ahead), (600, Fits), (1200, Ahead)]), [no; 3]);
        assert_eq!(
            run(&[(0, Ahead), (599, Ahead), (600, Ahead)]),
            [no, no, told]
        );
        assert_eq!(
            run(&[(0, Ahead), (600, Behind), (1200, Ahead), (1800, Ahead)]),
            [no, no, no, told]
        );
        // One that fits ends nothing, and neither does a change of direction.
        assert_eq!(
            run(&[
                (0, Behind),
                (600, Behind),
                (1200, Fits),
                (1800, Behind),
                (2400, Ahead),
                (3000, Fits),
                (3599, Fits),
                (3600, Fits),
            ]),
            [no, told, yes, yes, yes, yes, yes, no]
        );
    }

    /// At most one event for each day of running time; one that is held back comes
    /// once the day is over, if the clocks still differ, and else never.
    #[test]
    fn an_event_comes_once_a_day_and_rather_late_than_never() {
        use Says::{Ahead, Fits};
        let (no, yes, told) = ((false, false), (true, false), (true, true));
        let begin = [(0, Ahead), (600, Ahead), (1200, Fits), (1800, Fits)];
        let again = [(2400, Ahead), (3000, Ahead)];
        let with =
            |rest: &[(i64, Says)]| run(&[&begin[..], &again[..], rest].concat())[4..].to_vec();
        assert_eq!(
            with(&[(599 + DAY, Ahead), (600 + DAY, Ahead), (700 + DAY, Ahead)]),
            [no, yes, yes, told, yes]
        );
        // It was about to end when the day was over.
        assert_eq!(
            with(&[(600 + DAY, Fits), (1200 + DAY, Fits), (1800 + DAY, Ahead)]),
            [no, yes, yes, no, no]
        );
        // One long episode is told once.
        let long: Vec<_> = (0..200).map(|h| (h * 3600, Ahead)).collect();
        assert_eq!(run(&long).iter().filter(|(_, told)| *told).count(), 1);
    }
}
