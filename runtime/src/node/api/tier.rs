//! A restricted tier's group's profile, as `Engine.tier_limits` reads it
//! (ADR-007 Decision 6): the values of the rule that connected its stranger,
//! else the defaults, which are also what a stored value that isn't valid
//! gives.

use crate::platform::{StorageError, Tx};
use crate::pyjson::Json;
use crate::store::{groups, trust};
use crate::tier::restricted_limits;

/// The connection lifetime of `group_id`'s restricted tier
/// (`tier_limits(...)["lifetime_secs"]`); `None` for a group that isn't one.
pub(super) fn lifetime(tx: &dyn Tx, group_id: &str) -> Result<Option<i64>, StorageError> {
    if !groups::get(tx, group_id)?.is_some_and(|g| g.tier) {
        return Ok(None);
    }
    // The first connection's rule decides (the Python's loop returns or
    // breaks on its first pass).
    if let Some(c) = trust::autos(tx, group_id)?.into_values().next() {
        let caps = trust::rule(tx, &c.rule)?.map(|r| r.caps);
        let raw = match caps.as_ref().and_then(|c| c.get("restricted")) {
            Some(r @ Json::Object(_)) => Some(r),
            _ => None,
        };
        if let Ok(limits) = restricted_limits(raw) {
            return Ok(limits.get("lifetime_secs").copied());
        }
        tracing::warn!("tier_limits_invalid");
    }
    Ok(restricted_limits(None)
        .ok()
        .and_then(|l| l.get("lifetime_secs").copied()))
}
