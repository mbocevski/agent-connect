//! The cadence Update (SPEC 3.1, `GroupService.update_due`): when this
//! instance renews its leaf before its next send.

use agentconnect_core::group::QUIET_AT_KEYS;
use agentconnect_core::resync::MAX_LEAVES;

use crate::pyjson::Json;

/// How often this instance renews its leaf by itself, by how many leaf keys it
/// has: each renewal adds one until the others are seen to have followed, and a
/// request to come back names at most [`MAX_LEAVES`] (ADR-014).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pace {
    /// About once a day, or after about 1000 messages.
    Daily,
    /// About once a week, from [`QUIET_AT_KEYS`] on.
    Weekly,
    /// Never: each further one would push out a kept key.
    Never,
}

impl Pace {
    /// With `kept_keys` old keys beside the current one.
    #[must_use]
    pub const fn of(kept_keys: usize) -> Self {
        match kept_keys + 1 {
            ..QUIET_AT_KEYS => Self::Daily,
            QUIET_AT_KEYS..MAX_LEAVES => Self::Weekly,
            _ => Self::Never,
        }
    }
}

/// How many places an instance with [`QUIET_AT_KEYS`] leaf keys or more goes
/// after its own, at most, when it commits what any member may: each such commit
/// adds a key. Not more, since no instance knows how many the others have, and
/// all may wait like that.
const LAST_PLACES: usize = 30;

/// Whose turn it is, from 0: that of the instance at `place` among `all` that
/// could commit what any member may, with `kept_keys` old keys beside its
/// current one. With [`QUIET_AT_KEYS`] or more it goes after everyone's turn.
#[must_use]
pub fn turn(kept_keys: usize, all: usize, place: usize) -> usize {
    match Pace::of(kept_keys) {
        Pace::Daily => place,
        Pace::Weekly | Pace::Never => place + all.min(LAST_PLACES),
    }
}

/// [`UPDATE_AFTER_SECS`] at [`Pace::Weekly`]. The messages don't count then: a
/// busy group would use up the keys' places quickly.
pub const WEEKLY_UPDATE_AFTER_SECS: i64 = 7 * 24 * 3600;

/// Seconds after this instance's last own commit with a new leaf key that it
/// renews the key again (`UPDATE_AFTER_SECS`).
pub const UPDATE_AFTER_SECS: i64 = 24 * 3600;

/// Messages after this instance's last own commit with a new leaf key that it
/// renews the key again, at most (`UPDATE_AFTER_MESSAGES`).
pub const UPDATE_AFTER_MESSAGES: i64 = 1000;

/// How far below [`UPDATE_AFTER_MESSAGES`] the threshold is drawn
/// (`UPDATE_JITTER_MESSAGES`).
const UPDATE_JITTER_MESSAGES: u64 = 100;

/// The label the threshold's draw hashes (`UPDATE_THRESHOLD_INFO`).
const UPDATE_THRESHOLD_INFO: &str = "agentconnect/update-threshold";

/// Messages after which this instance renews its leaf in this epoch
/// (`update_threshold`): drawn per instance and epoch in
/// `[UPDATE_AFTER_MESSAGES - 100, UPDATE_AFTER_MESSAGES]`, so the members
/// of a busy group don't reach it together; derived, so a restart keeps it.
#[must_use]
pub fn update_threshold(group_id: &str, epoch: i64, instance_id: &str) -> i64 {
    use sha2::{Digest, Sha256};
    let drawn = Json::Array(vec![
        Json::String(UPDATE_THRESHOLD_INFO.into()),
        Json::String(group_id.into()),
        Json::Number(epoch.into()),
        Json::String(instance_id.into()),
    ]);
    let digest = Sha256::digest(crate::send::canonical(&drawn));
    let mut first = [0_u8; 8];
    first.copy_from_slice(&digest[..8]);
    let spread = u64::from_be_bytes(first) % (UPDATE_JITTER_MESSAGES + 1);
    // At most 100: it fits.
    UPDATE_AFTER_MESSAGES - i64::try_from(UPDATE_JITTER_MESSAGES).unwrap_or(0)
        + i64::try_from(spread).unwrap_or(0)
}

/// Whether `secs` have passed at `now` since a time that was stored from this
/// computer's clock. One that lies in the future doesn't count: the clock was
/// ahead then, and what is due would wait until it has caught up. Only for what
/// may come too early, never for a limit that protects something.
#[must_use]
pub fn has_passed(since: i64, secs: i64, now: i64) -> bool {
    since > now || now - since >= secs
}

/// Whether this instance renews its leaf before its next send
/// (`GroupService.update_due`, SPEC 3.1): a day, or its drawn number of
/// messages, after its last own commit that renewed it.
#[must_use]
pub fn update_due(group: &crate::store::GroupRow, instance_id: &str, now: i64) -> bool {
    has_passed(group.last_own_commit_at, UPDATE_AFTER_SECS, now)
        || group.msgs_since_commit >= update_threshold(&group.group_id, group.epoch, instance_id)
}

/// [`update_due`] at [`Pace::Weekly`].
#[must_use]
pub fn weekly_update_due(group: &crate::store::GroupRow, now: i64) -> bool {
    has_passed(group.last_own_commit_at, WEEKLY_UPDATE_AFTER_SECS, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pace_goes_by_the_number_of_keys() {
        for (kept, pace) in [
            (0, Pace::Daily),
            (62, Pace::Daily),
            (63, Pace::Weekly),
            (254, Pace::Weekly),
            (255, Pace::Never),
            (256, Pace::Never),
        ] {
            assert_eq!(Pace::of(kept), pace, "{kept}");
        }
    }

    #[test]
    fn with_64_keys_the_turn_comes_after_everyones() {
        for (kept, all, place, turn) in [
            (0, 3, 0, 0),
            (62, 3, 2, 2),
            (63, 3, 0, 3),
            (63, 3, 2, 5),
            (255, 3, 0, 3),
            (63, 1, 0, 1),
            // At most 30 places later.
            (62, 100, 40, 40),
            (63, 30, 0, 30),
            (63, 31, 0, 30),
            (63, 100, 40, 70),
        ] {
            assert_eq!(super::turn(kept, all, place), turn, "{kept} {all} {place}");
        }
    }

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn a_time_counts_from_its_limit_on_and_when_it_lies_in_the_future() {
        for (since, passed) in [
            (NOW - 101, true),
            (NOW - 100, true),
            (NOW - 99, false),
            (NOW, false),
            (NOW + 1, true),
            (NOW + 365 * 86_400, true),
            (i64::MAX, true),
        ] {
            assert_eq!(has_passed(since, 100, NOW), passed, "{since}");
        }
    }
}
