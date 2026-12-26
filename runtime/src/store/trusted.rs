//! The time that retention deletes by.
//!
//! What a wrong clock deletes doesn't come back once it is right. So a clock
//! that has gone ahead by more than the runtime has been running isn't
//! believed at once: until the runtime has run for [`WAIT_SECS`] since, the
//! time is the one from before, plus what has run. A long time switched off
//! looks the same, and so does the first start; then what is old is only deleted
//! that much later. The limits by number and size need no time and go on.
//!
//! The relay can shorten the wait: if its clock agrees with ours
//! ([`AGREES_SECS`]) twice, with [`AGREES_FOR_SECS`] of running between the two
//! and neither a jump nor an answer that disagrees, ours is believed. It never
//! sets the time. It isn't independent, though: it may run on this computer,
//! or repeat the time that we sign our requests with. So one answer isn't
//! enough: until the second, time synchronisation has normally put right a
//! clock that was wrong at the start.
//!
//! Steps of less than [`STEP_SECS`] are believed one by one. Their sum isn't
//! limited: a computer that is off every night takes such a step every day.

use serde::{Deserialize, Serialize};

use super::kv;
use crate::platform::{StorageError, Tx};

/// How far ahead the clock may go by itself and still be believed: as much as
/// a machine is off or asleep from one day to the next.
pub const STEP_SECS: i64 = 86_400;
/// How long the runtime has to run before it believes one that went further.
pub const WAIT_SECS: i64 = 86_400;
/// How far the relay's clock may be from ours and still confirm it.
pub const AGREES_SECS: u64 = 3600;
/// How long the runtime has to run from one answer that agrees to the one that
/// ends the wait.
pub const AGREES_FOR_SECS: i64 = 3600;
/// How far a clock is corrected in passing: no time that was off or asleep.
pub const ADJUST_SECS: i64 = 60;
/// How old what is stored gets, at most, while the clock is believed.
const SAVE_EVERY_SECS: i64 = 3600;

/// The `kv` key it is kept under.
const TRUSTED: &str = "trusted-time";

/// The time retention goes by, and the clock's when it was last looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trusted {
    /// The time that retention goes by.
    pub at: i64,
    clock: i64,
    /// What has yet to run until the clock is believed again.
    wait: i64,
    /// What `wait` was when the relay's clock first agreed.
    agreed: Option<i64>,
}

impl Trusted {
    /// The clock, believed as it is.
    #[must_use]
    pub const fn clock(now: i64) -> Self {
        Self {
            at: now,
            clock: now,
            wait: 0,
            agreed: None,
        }
    }

    /// Before anything is known to compare the clock with: it waits, and by age
    /// nothing is deleted.
    #[must_use]
    pub const fn unknown(now: i64) -> Self {
        Self {
            at: 0,
            clock: now,
            wait: WAIT_SECS,
            agreed: None,
        }
    }

    /// Whether the clock isn't believed yet.
    #[must_use]
    pub const fn waits(self) -> bool {
        self.wait > 0
    }

    /// With the clock at `now`, after the runtime has been running for `ran`
    /// more seconds.
    #[must_use]
    pub fn step(self, now: i64, ran: i64) -> Self {
        let ahead = now.saturating_sub(self.clock).saturating_sub(ran);
        let wait = if ahead > STEP_SECS {
            WAIT_SECS
        } else {
            self.wait.saturating_sub(ran).max(0)
        };
        let at = if wait == 0 {
            now
        } else {
            self.at.saturating_add(ran).min(now)
        };
        Self {
            at,
            clock: now,
            wait,
            // It says nothing of a clock that has been set since.
            agreed: self.agreed.filter(|_| wait > 0 && ahead.abs() <= STEP_SECS),
        }
    }

    /// What has passed from this to `next`, its [`Self::step`] after `ran` more
    /// seconds: those, and the time off or asleep if the clock is believed at both.
    #[must_use]
    pub fn passed(self, next: Self, ran: i64) -> i64 {
        let more = next.clock.saturating_sub(self.clock).saturating_sub(ran);
        if self.waits() || next.waits() || more <= ADJUST_SECS {
            return ran;
        }
        ran.saturating_add(more)
    }

    /// At most what has passed from this to `next`: every step forward of the
    /// clock counts as time off, believed or not.
    #[must_use]
    pub fn passed_at_most(self, next: Self, ran: i64) -> i64 {
        let more = next.clock.saturating_sub(self.clock).saturating_sub(ran);
        if more <= ADJUST_SECS {
            return ran;
        }
        ran.saturating_add(more)
    }

    /// Whether the clock is before `clock`, where it was, by more than it is
    /// corrected in passing.
    #[must_use]
    pub const fn was_put_back(self, clock: i64) -> bool {
        self.clock < clock.saturating_sub(ADJUST_SECS)
    }

    /// This, last looked at with the clock at `clock`.
    #[must_use]
    pub const fn at_clock(self, clock: i64) -> Self {
        Self { clock, ..self }
    }

    /// With the relay's clock at `relay`, the clock being where the last
    /// [`Self::step`] had it.
    #[must_use]
    pub fn heard(self, relay: i64) -> Self {
        if relay.abs_diff(self.clock) > AGREES_SECS {
            return Self {
                agreed: None,
                ..self
            };
        }
        match self.agreed {
            Some(first) if first - self.wait >= AGREES_FOR_SECS => Self::clock(self.clock),
            Some(_) => self,
            None => Self {
                agreed: Some(self.wait),
                ..self
            },
        }
    }

    /// How long the runtime has yet to run until an answer that agrees can end
    /// the wait; `None` if none has agreed, or if it can already.
    #[must_use]
    pub fn confirms_in(self) -> Option<i64> {
        let left = AGREES_FOR_SECS - (self.agreed? - self.wait);
        (left > 0).then_some(left)
    }

    /// Whether this is to be stored, where `saved` is: whatever changes during a
    /// wait, so that a run of less than an hour counts too, and else every hour.
    #[must_use]
    pub fn differs(self, saved: Self) -> bool {
        self.wait != saved.wait
            || self.agreed != saved.agreed
            || self.clock.abs_diff(saved.clock) >= SAVE_EVERY_SECS.unsigned_abs()
    }
}

/// What is stored; `None` before the first [`save`], and for one that can't be
/// read, which then counts as nothing known and is replaced.
///
/// # Errors
///
/// The store's.
pub fn load(tx: &dyn Tx) -> Result<Option<Trusted>, StorageError> {
    let read = |s: String| {
        serde_json::from_str(&s)
            .map_err(|_| tracing::warn!("trusted_time_unreadable"))
            .ok()
    };
    match kv::get(tx, TRUSTED) {
        Ok(kept) => Ok(kept.and_then(read)),
        // Not even text.
        Err(StorageError::Corrupt(_)) => Ok(None),
        Err(failure) => Err(failure),
    }
}

/// Store it.
///
/// # Errors
///
/// The store's.
pub fn save(tx: &mut dyn Tx, trusted: Trusted) -> Result<(), StorageError> {
    let s = serde_json::to_string(&trusted).map_err(|_| StorageError::Backend(TRUSTED.into()))?;
    kv::set(tx, TRUSTED, &s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const YEARS: i64 = 400 * 86_400;

    /// Up to a day off, or behind, the clock is believed at once.
    #[test]
    fn a_small_step_or_one_back_is_believed() {
        let t = Trusted::clock(NOW);
        for now in [NOW, NOW + 60, NOW + STEP_SECS + 60, NOW - YEARS] {
            assert_eq!(t.step(now, 60).at, now);
        }
        assert_eq!(t.step(NOW + STEP_SECS + 61, 60).at, NOW + 60);
    }

    /// A jump isn't believed until a day has run, all told; then it is. A second
    /// jump in between begins the wait again.
    #[test]
    fn a_jump_is_believed_after_a_day_of_running() {
        let t = Trusted::clock(NOW).step(NOW + YEARS, 0);
        assert_eq!((t.at, t.wait), (NOW, WAIT_SECS));
        let t = t.step(NOW + YEARS + 100, 100);
        assert_eq!(t.at, NOW + 100);
        // Off for the night: that isn't counted, nor is it a jump.
        let t = t.step(NOW + YEARS + 50_000, 0);
        assert_eq!((t.at, t.wait), (NOW + 100, WAIT_SECS - 100));
        let again = t.step(NOW + 2 * YEARS, 0);
        assert_eq!((again.at, again.wait), (NOW + 100, WAIT_SECS));
        let ran = WAIT_SECS - 101;
        let t = t.step(NOW + YEARS + 50_000 + ran, ran);
        assert_eq!(t.at, NOW + WAIT_SECS - 1);
        let now = NOW + YEARS + 50_001 + ran;
        assert_eq!(t.step(now, 1), Trusted::clock(now));
    }

    /// Put right during the wait, the clock is never later than it says.
    #[test]
    fn a_clock_put_back_is_not_passed() {
        let t = Trusted::clock(NOW).step(NOW + YEARS, 500);
        assert_eq!(t.at, NOW + 500);
        assert_eq!(t.step(NOW + 20, 0).at, NOW + 20);
        assert_eq!(t.step(NOW + 900, 0).at, NOW + 500);
    }

    /// Two answers that agree end the wait, if the runtime has run long enough
    /// between them, a restart or a night off notwithstanding.
    #[test]
    fn the_relay_confirms_with_two_answers() {
        let t = Trusted::clock(NOW).step(NOW + YEARS, 0);
        let once = t.heard(NOW + YEARS + 3600);
        assert_eq!((once.at, once.wait), (NOW, WAIT_SECS));
        assert_eq!(once.heard(NOW + YEARS), once);
        let ran = |t: Trusted, secs| t.step(t.clock + secs, secs);
        assert_eq!(t.confirms_in(), None);
        assert_eq!(once.confirms_in(), Some(AGREES_FOR_SECS));
        let short = ran(once, AGREES_FOR_SECS - 1);
        assert_eq!(short.confirms_in(), Some(1));
        assert!(short.heard(short.clock).waits());
        let night = short.step(short.clock + 40_000, 0);
        let long = ran(night, 1);
        assert!(long.waits(), "not by itself");
        assert_eq!(long.confirms_in(), None);
        assert_eq!(long.heard(long.clock - 3600), Trusted::clock(long.clock));
        // One that disagrees, or a clock that has been set, begins again.
        for off in [-3601, 3601, -YEARS] {
            let no = long.heard(long.clock + off);
            assert!(no.waits() && no.agreed.is_none(), "{off}");
            assert!(no.heard(no.clock).waits(), "{off}");
        }
        for set in [YEARS, STEP_SECS + 1, -STEP_SECS - 1, -YEARS] {
            let t = long.step(long.clock + set, 0);
            assert!(t.heard(t.clock).waits(), "{set}");
        }
    }

    #[test]
    fn it_is_stored_every_hour_and_at_each_change_of_a_wait() {
        let t = Trusted::clock(NOW);
        assert!(!t.step(NOW + 3599, 3599).differs(t));
        assert!(t.step(NOW + 3600, 3600).differs(t));
        assert!(t.step(NOW - 3600, 0).differs(t));
        let jumped = t.step(NOW + YEARS, 0);
        assert!(jumped.differs(t));
        assert!(!jumped.step(NOW + YEARS + 60, 0).differs(jumped));
        assert!(jumped.step(NOW + YEARS + 60, 60).differs(jumped));
        assert!(jumped.heard(jumped.clock).differs(jumped));
        let last = Trusted { wait: 5, ..jumped };
        assert!(last.step(jumped.clock + 5, 5).differs(last));
        let again = Trusted {
            clock: jumped.clock,
            ..jumped
        };
        assert!(again.differs(last), "a longer wait");
    }
}
