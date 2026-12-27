//! How long the runtime has been running since each open permission began: a
//! connection that a rule made, and a join request that waits for the human.
//!
//! Both end by the clock. One that is put back while they are open would make
//! them last longer, as nothing in the stored times tells of it. So the seconds
//! that the runtime runs are counted
//! ([`Timer::running`](crate::platform::Timer::running)), each of them notes once
//! where the count was, and it ends when either says so. The count is never more
//! than the true age, so with a clock that is right nothing ends earlier. It
//! stands still while the runtime is off.
//!
//! There is a pass for each message, so the count is stored at every one only once
//! it says more than the clock, and else every [`SAVE_EVERY_SECS`] and at a stop.
//! That much is lost if the runtime is killed.
//!
//! [`running`](super::running) counts from a time that lies in the future, which
//! this can't: it was stored before the note.

use std::collections::BTreeMap;

use super::running::connection;
use super::trusted::ADJUST_SECS;
use super::{kv, t, text};
use crate::platform::{SqlValue, StorageError, Tx};

/// How far what is stored may be behind, while the clock says as much.
pub const SAVE_EVERY_SECS: i64 = 300;

/// The `kv` key of the count; there is none while nothing is open.
const RAN: &str = "open-ran";
/// The `kv` keys of the notes: this, and the name.
const FROM: &str = "open-from:";
/// What a note is until the next [`pass`] once its lifetime started again: this,
/// and the clock then.
const RESTARTED: &str = "at ";
/// The first text after every key that begins with [`FROM`].
const PAST: &str = "open-from;";

/// The name of a join request.
#[must_use]
pub fn join_request(request_id: &str) -> String {
    serde_json::json!(["join", request_id]).to_string()
}

/// Where the count was when a permission that began at `at` was noticed.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Note {
    at: i64,
    from: i64,
}

impl Note {
    fn read(v: &SqlValue) -> Option<Self> {
        let kept = text(v, "kv.value").ok()?;
        let (at, from) = kept.split_once('/')?;
        Some(Self {
            at: at.parse().ok()?,
            from: from.parse().ok()?,
        })
    }
}

fn restarted_at(v: &SqlValue) -> Option<i64> {
    let kept = text(v, "kv.value").ok()?;
    kept.strip_prefix(RESTARTED)?.parse().ok()
}

/// What is stored under `key`, if `read` can; else it begins again.
fn stored<R>(
    tx: &dyn Tx,
    key: &str,
    read: impl FnOnce(&SqlValue) -> Option<R>,
) -> Result<Option<R>, StorageError> {
    let rows = tx.query("SELECT value FROM kv WHERE key = ?", &[t(key)])?;
    Ok(rows.first().and_then(|r| read(&r[0])))
}

fn ran(tx: &dyn Tx) -> Result<Option<i64>, StorageError> {
    stored(tx, RAN, |v| text(v, "kv.value").ok()?.parse().ok())
}

/// What is open, and since when. One that can't be read is left out, so that it
/// holds up no other count.
fn open(tx: &dyn Tx) -> Result<BTreeMap<String, i64>, StorageError> {
    let mut open = BTreeMap::new();
    for r in tx.query(
        "SELECT group_id, identity, approved_at FROM auto_connections WHERE ended_at IS NULL",
        &[],
    )? {
        let part = |i: usize| text(&r[i], "auto_connections").ok();
        if let (Some(group), Some(identity), SqlValue::Integer(at)) = (part(0), part(1), &r[2]) {
            open.insert(connection(&group, &identity), *at);
        }
    }
    for r in tx.query(
        "SELECT request_id, received_at FROM approvals \
         WHERE status IN ('pending', 'approving')",
        &[],
    )? {
        if let (Ok(id), SqlValue::Integer(at)) = (text(&r[0], "approvals"), &r[1]) {
            open.insert(join_request(&id), *at);
        }
    }
    Ok(open)
}

/// With the clock at `now`, count the `secs` that the runtime has been running and that aren't stored
/// yet, and note what has been opened since. A note goes with what it is for.
/// Whether they are stored now: if not, the next pass is given them again.
/// `last`: there is no next.
///
/// # Errors
///
/// The store's.
pub fn pass(tx: &mut dyn Tx, now: i64, secs: i64, last: bool) -> Result<bool, StorageError> {
    let open = open(&*tx)?;
    let mut notes = BTreeMap::new();
    let mut restarted = BTreeMap::new();
    for r in tx.query(
        "SELECT key, value FROM kv WHERE key >= ? AND key < ?",
        &[t(FROM), t(PAST)],
    )? {
        let key = text(&r[0], "kv.key")?;
        let name = key[FROM.len()..].to_owned();
        if let Some(at) = restarted_at(&r[1]) {
            restarted.insert(name.clone(), at);
        }
        notes.insert(name, Note::read(&r[1]));
    }
    for gone in notes.keys().filter(|name| !open.contains_key(*name)) {
        kv::delete(tx, &format!("{FROM}{gone}"))?;
    }
    let before = ran(&*tx)?;
    if open.is_empty() {
        if before.is_some() {
            kv::delete(tx, RAN)?;
        }
        return Ok(true);
    }
    let ran = before.unwrap_or(0).saturating_add(secs.max(0));
    // One that is ahead of the count is from a count that was lost.
    let fits = |name: &str, at: i64| {
        let note = notes.get(name).copied().flatten();
        note.is_some_and(|n| n.at == at && n.from <= ran.saturating_add(1))
    };
    let new: Vec<_> = open.iter().filter(|(n, at)| !fits(n, **at)).collect();
    // The clock was put back since, by more than it is corrected in passing.
    let put_back = open.iter().any(|(name, at)| {
        let note = notes.get(name).copied().flatten();
        note.is_some_and(|n| {
            ran.saturating_sub(n.from) > now.saturating_sub(*at).saturating_add(ADJUST_SECS)
        })
    });
    let due = last || put_back || !new.is_empty() || secs >= SAVE_EVERY_SECS;
    if !due && before.is_some() {
        return Ok(false);
    }
    for (name, at) in new {
        // Whole seconds are counted: the one under way may have begun before.
        let lasted = restarted
            .get(name)
            .map_or(0, |r| r.saturating_sub(*at).max(0));
        let from = ran.saturating_add(1).saturating_sub(lasted);
        kv::set(tx, &format!("{FROM}{name}"), &format!("{at}/{from}"))?;
    }
    if before != Some(ran) {
        kv::set(tx, RAN, &ran.to_string())?;
    }
    Ok(true)
}

/// The lifetime of the permission `name` starts again at `now`, and its beginning
/// stays as it is stored: from the next [`pass`] on it has lasted for as long as
/// the clock says now, and what runs is added to that.
///
/// # Errors
///
/// The store's.
pub fn restart(tx: &mut dyn Tx, name: &str, now: i64) -> Result<(), StorageError> {
    kv::set(tx, &format!("{FROM}{name}"), &format!("{RESTARTED}{now}"))
}

/// How long the runtime has been running, as far as it is stored, since it
/// noticed the permission `name`, which began at `at`. Never below 0.
///
/// # Errors
///
/// The store's.
pub fn counted(tx: &dyn Tx, name: &str, at: i64) -> Result<i64, StorageError> {
    let note = stored(tx, &format!("{FROM}{name}"), Note::read)?;
    let Some(note) = note.filter(|n| n.at == at) else {
        return Ok(0);
    };
    Ok(ran(tx)?.unwrap_or(0).saturating_sub(note.from).max(0))
}
