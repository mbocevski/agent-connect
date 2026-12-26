//! The time that retention deletes by.
//!
//! What a wrong clock deletes doesn't come back once it is right. So a clock
//! that has gone ahead by more than the runtime has been running isn't
//! believed at once: until the runtime has run for [`WAIT_SECS`] since, the
//! time is the one from before, plus what has run. A long time switched off
//! looks the same, and so does the first start; then what is old is only deleted
//! that much later. The limits by number and size need no time and go on.
//!
//! The relay can end the wait, as a second witness: if its clock agrees with
//! ours ([`AGREES_SECS`]), ours is believed. It can do no more than that. It
//! never sets the time, so a relay that lies can only confirm a clock that is
//! wrong already, or leave the wait as it is.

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
/// How old what is stored gets, at most, while the runtime runs.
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
}

impl Trusted {
    /// The clock, believed as it is.
    #[must_use]
    pub const fn clock(now: i64) -> Self {
        Self {
            at: now,
            clock: now,
            wait: 0,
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
        }
    }

    /// Whether this is to be stored, where `saved` is: at a jump, at the end of
    /// a wait, and every hour.
    #[must_use]
    pub fn differs(self, saved: Self) -> bool {
        (self.wait == 0) != (saved.wait == 0)
            || self.wait > saved.wait
            || self.clock.abs_diff(saved.clock) >= SAVE_EVERY_SECS.unsigned_abs()
    }
}

/// What is stored; `None` before the first [`save`].
///
/// # Errors
///
/// The store's, also for one that can't be read.
pub fn load(tx: &dyn Tx) -> Result<Option<Trusted>, StorageError> {
    let read = |s: String| {
        serde_json::from_str(&s).map_err(|_| StorageError::Corrupt(format!("kv.{TRUSTED}")))
    };
    kv::get(tx, TRUSTED)?.map(read).transpose()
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

    #[test]
    fn it_is_stored_at_a_change_and_every_hour() {
        let t = Trusted::clock(NOW);
        assert!(!t.step(NOW + 3599, 3599).differs(t));
        assert!(t.step(NOW + 3600, 3600).differs(t));
        assert!(t.step(NOW - 3600, 0).differs(t));
        let jumped = t.step(NOW + YEARS, 0);
        assert!(jumped.differs(t));
        assert!(!jumped.step(NOW + YEARS + 60, 60).differs(jumped));
        let last = Trusted { wait: 5, ..jumped };
        assert!(last.step(jumped.clock + 5, 5).differs(last));
        let again = Trusted {
            clock: jumped.clock,
            ..jumped
        };
        assert!(again.differs(last), "a longer wait");
    }
}
