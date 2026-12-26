//! How long a held message has waited, whatever the clock did meanwhile.
//!
//! A held message is stored with the clock's time and the end of its window. If
//! the clock is wrong at either, the window ends too early, and the content is
//! gone, or too late. So the seconds that the runtime has been running are
//! counted ([`Timer::running`](crate::platform::Timer::running)), and each held
//! message notes where the count was when it was held. Its age is that
//! count's, or what [`trusted`](super::trusted) says if that is more
//! ([`end`]).
//!
//! While the clock isn't believed, the count stands still when the runtime is
//! off, and neither is more than the true age. So a message is kept until then,
//! but it can't be approved once its window has passed by the clock ([`unsure`]):
//! nobody knows which of the two is right. While it is believed, the time off or
//! asleep is in the count.
//!
//! A note or a count that is lost or can't be read starts again from zero. That
//! keeps a message longer; what can be approved is still bounded by the clock.

use std::collections::{BTreeMap, BTreeSet};

use super::held::HeldRow;
use super::trusted::{ADJUST_SECS, Trusted};
use super::{kv, t, text};
use crate::platform::{SqlValue, StorageError, Tx};

/// The `kv` key of the count.
const RAN: &str = "held-ran";
/// The `kv` keys of the notes: this, and the hold's id.
const FROM: &str = "held-from:";
/// The first text after every key that begins with [`FROM`].
const PAST: &str = "held-from;";

/// What the age of a held message goes by.
#[derive(Clone, Copy, Debug)]
pub struct Times {
    /// The clock.
    pub now: i64,
    /// How far it is believed, at `now`.
    pub trusted: Trusted,
    /// The seconds counted until `now`.
    pub ran: i64,
}

fn number(v: &SqlValue) -> Option<i64> {
    text(v, "kv.value").ok()?.parse().ok()
}

/// The count as it was last stored, and the clock then; 0 for none, and for one
/// that can't be read.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn stored(tx: &dyn Tx) -> Result<(i64, Option<i64>), StorageError> {
    let rows = tx.query("SELECT value FROM kv WHERE key = ?", &[t(RAN)])?;
    let read = |v: &SqlValue| {
        let kept = text(v, "kv.value").ok()?;
        let (ran, clock) = kept.split_once('@')?;
        Some((ran.parse().ok()?, Some(clock.parse().ok()?)))
    };
    Ok(rows.first().and_then(|r| read(&r[0])).unwrap_or((0, None)))
}

fn store(tx: &mut dyn Tx, ran: i64, now: i64) -> Result<(), StorageError> {
    kv::set(tx, RAN, &format!("{ran}@{now}"))
}

fn notes(tx: &dyn Tx) -> Result<BTreeMap<String, Option<i64>>, StorageError> {
    let rows = tx.query(
        "SELECT key, value FROM kv WHERE key >= ? AND key < ?",
        &[t(FROM), t(PAST)],
    )?;
    rows.iter()
        .map(|r| {
            let key = text(&r[0], "kv.key")?;
            Ok((key[FROM.len()..].to_owned(), number(&r[1])))
        })
        .collect()
}

fn set(tx: &mut dyn Tx, hold_id: &str, from: i64) -> Result<(), StorageError> {
    kv::set(tx, &format!("{FROM}{hold_id}"), &from.to_string())
}

/// Note that `hold_id` is held at `now`, `ran` being the count. Holding the same
/// message again changes nothing.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn note(tx: &mut dyn Tx, hold_id: &str, ran: i64, now: i64) -> Result<(), StorageError> {
    let key = format!("{FROM}{hold_id}");
    let kept = tx.query("SELECT 1 FROM kv WHERE key = ?", &[t(&key)])?;
    if !kept.is_empty() {
        return Ok(());
    }
    store(tx, ran, now)?;
    set(tx, hold_id, ran)
}

/// Note `hold_id` anew, as held now, if its note is lost or can't be right.
/// Whoever approves a message does this first, so that a window can't start
/// again at every look: if the note can't be stored, neither can the approval.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn renote(tx: &mut dyn Tx, hold_id: &str, ran: i64) -> Result<(), StorageError> {
    let rows = tx.query(
        "SELECT value FROM kv WHERE key = ?",
        &[t(&format!("{FROM}{hold_id}"))],
    )?;
    if rows
        .first()
        .and_then(|r| number(&r[0]))
        .is_some_and(|from| from <= ran)
    {
        return Ok(());
    }
    set(tx, hold_id, ran)
}

/// Store the count, `ran` at `now`, while a message is held. A note goes with its
/// message; a message without one, or with one that can't be right, gets it now.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn count(tx: &mut dyn Tx, ran: i64, now: i64) -> Result<(), StorageError> {
    let mut held = BTreeSet::new();
    for r in tx.query("SELECT hold_id FROM held WHERE status = 'pending'", &[])? {
        // One whose id can't be read can't be decided either.
        held.extend(text(&r[0], "held.hold_id").ok());
    }
    let notes = notes(&*tx)?;
    for gone in notes.keys().filter(|id| !held.contains(*id)) {
        kv::delete(tx, &format!("{FROM}{gone}"))?;
    }
    for hold_id in &held {
        if !matches!(notes.get(hold_id), Some(Some(from)) if *from <= ran) {
            set(tx, hold_id, ran)?;
        }
    }
    if !held.is_empty() && stored(&*tx)?.0 != ran {
        store(tx, ran, now)?;
    }
    Ok(())
}

/// When the window of `item`, a pending one, ends by the clock as it is now:
/// once the message has waited for as long as its window is. The one rule for
/// what is shown and dropped, and nothing past it is approved.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn end(tx: &dyn Tx, item: &HeldRow, times: &Times) -> Result<i64, StorageError> {
    let Times { now, trusted, ran } = *times;
    let window = item.expires_at.saturating_sub(item.created_at).max(0);
    let rows = tx.query(
        "SELECT value FROM kv WHERE key = ?",
        &[t(&format!("{FROM}{}", item.hold_id))],
    )?;
    let from = rows.first().and_then(|r| number(&r[0])).unwrap_or(ran);
    let counted = ran.saturating_sub(from).max(0);
    let told = trusted.at.saturating_sub(item.created_at);
    if !trusted.waits() && told >= 0 && counted <= told.saturating_add(ADJUST_SECS) {
        return Ok(item.expires_at);
    }
    let left = window.saturating_sub(counted.max(told));
    Ok(now.saturating_add(left))
}

/// Whether nobody knows if the window of `item` has passed: it has by the clock,
/// which isn't believed. `item` is as it is stored. Such a message is kept, and
/// not approved.
#[must_use]
pub const fn unsure(item: &HeldRow, times: &Times) -> bool {
    times.trusted.waits() && times.now >= item.expires_at
}
