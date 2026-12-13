//! The cadence Update (SPEC 3.1, `GroupService.update_due`): when this
//! instance renews its leaf before its next send.

use crate::pyjson::Json;

/// Seconds after this instance's last own commit that its leaf is renewed
/// (`UPDATE_AFTER_SECS`).
pub const UPDATE_AFTER_SECS: i64 = 24 * 3600;

/// Messages after this instance's last own commit that its leaf is renewed,
/// at most (`UPDATE_AFTER_MESSAGES`).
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

/// Whether this instance renews its leaf before its next send
/// (`GroupService.update_due`, SPEC 3.1): a day, or its drawn number of
/// messages, after its last own commit.
#[must_use]
pub fn update_due(group: &crate::store::GroupRow, instance_id: &str, now: i64) -> bool {
    now - group.last_own_commit_at >= UPDATE_AFTER_SECS
        || group.msgs_since_commit >= update_threshold(&group.group_id, group.epoch, instance_id)
}
