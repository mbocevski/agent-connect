//! How long the runtime has been running since each leave of its own began.
//!
//! A leave that nobody commits deletes the group's state after a while, for
//! good. So that time isn't taken from the clock, which can jump: it is counted
//! from one that no one sets ([`Timer::running`](crate::platform::Timer::running))
//! and stands still while the runtime is off.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{kv, text};
use crate::platform::{StorageError, Tx};

/// The `kv` key of what is counted; there is none while no group is left.
const COUNTED: &str = "leaves-ran";

/// What is counted for the leave of one group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Leave {
    /// Its `leaving_since`: a leave that begins again has another.
    since: String,
    /// The seconds since the first [`pass`] that saw it.
    ran: i64,
}

type Counted = BTreeMap<String, Leave>;

/// What is stored; one that can't be read begins again.
fn load(tx: &dyn Tx) -> Result<Counted, StorageError> {
    let kept = match kv::get(tx, COUNTED) {
        Err(StorageError::Corrupt(_)) => None,
        kept => kept?,
    };
    Ok(kept.map_or_else(Counted::new, |s| {
        serde_json::from_str(&s).unwrap_or_else(|_| {
            tracing::warn!("leaves_ran_unreadable");
            Counted::new()
        })
    }))
}

fn save(tx: &mut dyn Tx, counted: &Counted) -> Result<(), StorageError> {
    if counted.is_empty() {
        return kv::delete(tx, COUNTED);
    }
    let s = serde_json::to_string(counted).map_err(|_| StorageError::Backend(COUNTED.into()))?;
    kv::set(tx, COUNTED, &s)
}

/// Count the `ran` seconds that the runtime has been running since the last
/// pass for each leave under way. What was counted goes with its leave. One whose
/// beginning isn't text (a damaged database) is left out, so that it holds up no
/// other count.
///
/// # Errors
///
/// The store's.
pub fn pass(tx: &mut dyn Tx, ran: i64) -> Result<(), StorageError> {
    let before = load(tx)?;
    let mut counted = Counted::new();
    for r in tx.query(
        "SELECT substr(l.key, 9), s.value FROM kv l \
         JOIN kv s ON s.key = 'leaving_since/' || substr(l.key, 9) \
         WHERE l.key LIKE 'leaving/%' AND l.value = '1' AND s.value <> '' \
         AND typeof(l.key) = 'text' AND typeof(s.value) = 'text'",
        &[],
    )? {
        let (group_id, since) = (text(&r[0], "kv.leaving")?, text(&r[1], "kv.leaving_since")?);
        let so_far = before.get(&group_id).filter(|l| l.since == since);
        let ran = so_far.map_or(0, |l| l.ran.saturating_add(ran.max(0)));
        counted.insert(group_id, Leave { since, ran });
    }
    if counted == before {
        return Ok(());
    }
    save(tx, &counted)
}

/// How many seconds are counted for the leave of `group_id` that began at
/// `since`, as it is stored.
///
/// # Errors
///
/// The store's.
pub fn ran(tx: &dyn Tx, group_id: &str, since: &str) -> Result<i64, StorageError> {
    let counted = load(tx)?;
    let leave = counted.get(group_id).filter(|l| l.since == since);
    Ok(leave.map_or(0, |l| l.ran))
}

/// The reason and the code of what a leave keeps from the agent and refuses.
pub const LEAVING: &str = "leaving";

/// Whether the agent has nothing more to do with `group_id`, as this instance
/// is leaving it. While the leave is blocked, since the group would be left
/// without its owner, the agent goes on.
///
/// # Errors
///
/// The store's.
pub fn agent_is_out(tx: &dyn Tx, group_id: &str) -> Result<bool, StorageError> {
    let is = |key: &str| kv::get(tx, &format!("{key}/{group_id}"));
    Ok(is("leaving")?.as_deref() == Some("1")
        && is("leave_blocked")?.is_none_or(|blocked| blocked.is_empty()))
}

/// As if `ran` seconds had been counted.
#[cfg(test)]
pub(crate) fn set_for_test(tx: &mut dyn Tx, group_id: &str, since: &str, ran: i64) {
    let mut counted = load(tx).unwrap();
    let since = since.to_owned();
    counted.insert(group_id.to_owned(), Leave { since, ran });
    save(tx, &counted).unwrap();
}
