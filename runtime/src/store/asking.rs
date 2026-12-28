//! For how long this instance has been asking a group for a way back
//! (ADR-014), and what the human was told of it.
//!
//! Asking ends for good after a while, so that time isn't taken from the clock,
//! which can jump: it is counted from one that no one sets
//! ([`Timer::running`](crate::platform::Timer::running)), and stands still while
//! the runtime is off. It goes with the fall it is of: the next begins anew.
//! Nothing that the relay says changes it.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::kv;
use crate::platform::{StorageError, Tx};

/// The `kv` key, with the group.
pub(super) const ASKING: &str = "asking";

/// What is kept of one group.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asking {
    /// When it began, in unix seconds.
    pub since: i64,
    /// The seconds that the runtime has been running since.
    pub ran: i64,
    /// Whether it has ended, without an answer.
    pub over: bool,
    /// What the human was told, once each.
    pub told: BTreeSet<String>,
    /// Why nobody will answer, as far as the last try showed, and which members
    /// have to update first.
    #[serde(default)]
    pub unable: Option<(String, Vec<String>)>,
    /// Who had let this instance into the group that the human wanted another
    /// answer for.
    #[serde(default)]
    pub answered: Option<String>,
}

/// What is kept of `group_id`, if it is asked. One that can't be read begins
/// again.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn get(tx: &dyn Tx, group_id: &str) -> Result<Option<Asking>, StorageError> {
    let kept = match kv::get(tx, &format!("{ASKING}/{group_id}")) {
        Err(StorageError::Corrupt(_)) => Some(String::new()),
        kept => kept?,
    };
    Ok(kept.and_then(|text| {
        let read = serde_json::from_str(&text);
        read.inspect_err(|_| tracing::warn!("asking_unreadable"))
            .ok()
    }))
}

/// Keep `asking` of `group_id`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn put(tx: &mut dyn Tx, group_id: &str, asking: &Asking) -> Result<(), StorageError> {
    let text = serde_json::json!(asking).to_string();
    kv::set(tx, &format!("{ASKING}/{group_id}"), &text)
}

/// The group is asked from `now` on, unless it is already.
///
/// # Errors
///
/// [`get`]'s.
pub fn begin(tx: &mut dyn Tx, group_id: &str, now: i64) -> Result<Asking, StorageError> {
    if let Some(asking) = get(tx, group_id)? {
        return Ok(asking);
    }
    let asking = Asking {
        since: now,
        ..Asking::default()
    };
    put(tx, group_id, &asking)?;
    Ok(asking)
}

/// It begins anew: the human wants the group to be asked again.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    kv::delete(tx, &format!("{ASKING}/{group_id}"))
}

/// Count the `ran` seconds that the runtime has been running since the last
/// pass, for each group that is asked.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn pass(tx: &mut dyn Tx, ran: i64) -> Result<(), StorageError> {
    if ran <= 0 {
        return Ok(());
    }
    for group in super::groups::all(tx)? {
        let asking = get(tx, &group.group_id)?;
        if let Some(mut asking) = asking.filter(|a| !a.over) {
            asking.ran = asking.ran.saturating_add(ran);
            put(tx, &group.group_id, &asking)?;
        }
    }
    Ok(())
}
