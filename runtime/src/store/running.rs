//! How long the runtime has been running since it noticed a time in the
//! future, for the times that a permission runs from.
//!
//! A stored time that is later than now was stored while the clock was ahead,
//! or was stored rightly and the clock is behind now: nothing tells the two
//! apart. So it is never rewritten. What has really passed since it was
//! noticed is counted instead, from a clock that no one sets
//! ([`Timer::running`](crate::platform::Timer::running)), and that counts as
//! its age until the clock says more ([`age`]). The count is never more than
//! the true age, so nothing ends too early by it, and a clock put right heals
//! everything. It stands still while the runtime is off.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::owner_domains::Key;
use super::{int, kv, text};
use crate::groups::renewal::Time;
use crate::platform::{SqlValue, StorageError, Tx};

/// The `kv` key of what is noted; there is none while no time is.
const NOTED: &str = "future-times";

/// A time that was in the future.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Note {
    /// The stored time.
    at: i64,
    /// What had been counted at the first [`pass`] after the one that noticed
    /// it: the time between the two may have begun before.
    from: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Noted {
    /// The seconds counted.
    ran: i64,
    /// By [`connection`] or [`vouch`].
    times: BTreeMap<String, Note>,
}

/// The name of the approval of a rule's connection.
#[must_use]
pub fn connection(group_id: &str, identity: &str) -> String {
    serde_json::json!(["connection", group_id, identity]).to_string()
}

/// The name of an owner domain's last vouch for a listing.
#[must_use]
pub fn vouch(key: Key<'_>) -> String {
    serde_json::json!(["vouch", key.0, key.1, key.2, key.3]).to_string()
}

/// The name of the time `what` of a group's own key
/// ([`crate::groups::renewal::Time`]).
#[must_use]
pub fn renewal(group_id: &str, what: &str) -> String {
    serde_json::json!(["renewal", group_id, what]).to_string()
}

fn load(tx: &dyn Tx) -> Result<Noted, StorageError> {
    kv::get(tx, NOTED)?.map_or_else(
        || Ok(Noted::default()),
        |s| serde_json::from_str(&s).map_err(|_| StorageError::Corrupt(format!("kv.{NOTED}"))),
    )
}

fn save(tx: &mut dyn Tx, noted: &Noted) -> Result<(), StorageError> {
    if noted.times.is_empty() {
        return kv::delete(tx, NOTED);
    }
    let s = serde_json::to_string(noted).map_err(|_| StorageError::Backend(NOTED.into()))?;
    kv::set(tx, NOTED, &s)
}

/// The times that open connections run from: their approvals, and the last
/// vouch of the domain each rests on. And those of the groups' own keys, by
/// which these are renewed; those that the running time alone counts for,
/// wherever they lie, go to `always` too.
fn times(
    tx: &dyn Tx,
    always: &mut BTreeSet<String>,
) -> Result<BTreeMap<String, i64>, StorageError> {
    let mut found = BTreeMap::new();
    for r in tx.query(
        "SELECT group_id, identity, approved_at FROM auto_connections WHERE ended_at IS NULL",
        &[],
    )? {
        let w = "auto_connections";
        let name = connection(&text(&r[0], w)?, &text(&r[1], w)?);
        found.insert(name, int(&r[2], w)?);
    }
    for r in tx.query(
        "SELECT h.domain, h.identity, h.directory, h.name, h.last_vouched_at \
         FROM owner_domain_history h WHERE h.last_vouched_at IS NOT NULL \
         AND EXISTS (SELECT 1 FROM auto_connections c WHERE c.ended_at IS NULL \
         AND c.owner_domain = h.domain AND c.identity = h.identity \
         AND c.directory = h.directory AND c.name = h.name)",
        &[],
    )? {
        let w = "owner_domain_history";
        let part = |i: usize| text(&r[i], w);
        let (domain, identity, directory, name) = (part(0)?, part(1)?, part(2)?, part(3)?);
        found.insert(
            vouch((&domain, &identity, &directory, &name)),
            int(&r[4], w)?,
        );
    }
    for r in tx.query(
        "SELECT substr(key, 13), \
         COALESCE(json_extract(value, '$.renewed_at'), json_extract(value, '$.seen_at')), \
         json_extract(value, '$.from'), json_extract(value, '$.refused[1]'), \
         json_extract(value, '$.sealing.due_since') \
         FROM kv WHERE key LIKE 'key-renewal/%' AND json_valid(value)",
        &[],
    )? {
        let group_id = text(&r[0], "kv")?;
        for (time, at) in [Time::Key, Time::Wait, Time::Refused, Time::Votes]
            .into_iter()
            .zip(&r[1..])
        {
            if let SqlValue::Integer(at) = at {
                let name = renewal(&group_id, time.name());
                if time == Time::Votes {
                    always.insert(name.clone());
                }
                found.insert(name, *at);
            }
        }
    }
    Ok(found)
}

/// Count the `ran` seconds that the runtime has been running since the last
/// pass, and note what lies in the future at `now`. A note goes with its time.
///
/// # Errors
///
/// The store's, also for notes that can't be read.
pub fn pass(tx: &mut dyn Tx, now: i64, ran: i64) -> Result<(), StorageError> {
    let before = load(tx)?;
    let mut noted = before.clone();
    noted.ran = noted.ran.saturating_add(ran.max(0));
    for note in noted.times.values_mut() {
        note.from.get_or_insert(noted.ran);
    }
    let mut always = BTreeSet::new();
    let times = times(tx, &mut always)?;
    noted.times.retain(|k, n| times.get(k) == Some(&n.at));
    for (name, at) in times {
        if at > now || always.contains(&name) {
            noted.times.entry(name).or_insert(Note { at, from: None });
        }
    }
    if noted.times.is_empty() {
        noted.ran = 0;
    }
    if noted == before {
        return Ok(());
    }
    save(tx, &noted)
}

/// How long ago `at` is, the time noted as `name`: by the clock, or what was
/// counted since it was noticed if that is more. Never below 0.
///
/// # Errors
///
/// As [`pass`].
pub fn age(tx: &dyn Tx, name: &str, at: i64, now: i64) -> Result<i64, StorageError> {
    Ok(now.saturating_sub(at).max(counted(tx, name, at)?).max(0))
}

/// What was counted since `at` was noticed, the time noted as `name`.
///
/// # Errors
///
/// As [`pass`].
pub fn counted(tx: &dyn Tx, name: &str, at: i64) -> Result<i64, StorageError> {
    let noted = load(tx)?;
    let note = noted.times.get(name).filter(|n| n.at == at);
    Ok(note.and_then(|n| n.from).map_or(0, |from| noted.ran - from))
}

/// Count `name` from the start again: a person gave what it stands for anew.
///
/// # Errors
///
/// As [`pass`].
pub fn restart(tx: &mut dyn Tx, name: &str) -> Result<(), StorageError> {
    let mut noted = load(tx)?;
    if noted.times.remove(name).is_none() {
        return Ok(());
    }
    save(tx, &noted)
}
