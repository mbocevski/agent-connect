//! Telling the human of an instance they added that has sent nothing since.
//!
//! A joiner that can't take its group up (its node refused the Welcome, or
//! lost it) is listed as a member all the same, and nobody hears of it. A
//! node announces itself right after it joins, without its agent's doing
//! (SPEC §8.3), so an instance from which *nothing* came can be told apart
//! from one whose agent has nothing to say.
//!
//! - Each instance an own commit added is watched, from the commit's merge.
//! - The first message, proposal or commit the core authenticated as its own
//!   ends the watch, whatever the policy does with it. So does its removal,
//!   and the end of this instance's membership
//!   ([`crate::store::membership::GROUP_KEYS`]).
//! - After [`AFTER_SECS`] without any, `member_silent` ([`EVENT`]) names it to
//!   the human, and the watch ends: once for each Add, across restarts too.
//!
//! The caller decides only while it is connected, has handled what waited at
//! the relay and is in sync: otherwise it can't know that nothing came.
//!
//! It proves nothing about the member: it may be offline, and a relay can
//! hold back what it sent.
//!
//! The state is one `kv` row per group, written in the transaction of the
//! commit or message that changes it. A row that doesn't read is dropped,
//! with a log line: it must not hold up the group's messages for a notice.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::platform::{StorageError, Tx};
use crate::pyjson::Json;
use crate::store::kv;

/// How long an added instance may send nothing before the human hears of it.
/// A day: its machine may be off when the Add is approved.
pub const AFTER_SECS: i64 = 86_400;
/// The human's event.
pub const EVENT: &str = "member_silent";

/// An instance that was added and hasn't been heard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Added {
    identity: String,
    instance_id: String,
    /// The epoch its Add made: with the mailbox, which Add it was.
    epoch: u64,
    /// When the commit was merged here.
    since: i64,
}

/// By mailbox id.
type Watch = BTreeMap<String, Added>;

fn key(group_id: &str) -> String {
    format!("silent-joiner/{group_id}")
}

fn load(tx: &dyn Tx, group_id: &str) -> Result<Watch, StorageError> {
    let Some(text) = kv::get(tx, &key(group_id))? else {
        return Ok(Watch::new());
    };
    Ok(serde_json::from_str(&text).unwrap_or_else(|_| {
        tracing::warn!("silent_joiner_watch_unreadable");
        Watch::new()
    }))
}

fn save(tx: &mut dyn Tx, group_id: &str, watch: &Watch) -> Result<(), StorageError> {
    if watch.is_empty() {
        return kv::delete(tx, &key(group_id));
    }
    let text = serde_json::to_string(watch).map_err(|e| StorageError::Backend(e.to_string()))?;
    kv::set(tx, &key(group_id), &text)
}

fn text<'a>(member: &'a Value, field: &str) -> &'a str {
    member
        .get(field)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// A commit was merged: its committer has been heard, the instances it
/// removed are watched no more, and those an `own` one added are from `now`.
/// Whether any was added.
///
/// # Errors
///
/// The store's failure.
pub fn after_commit(
    tx: &mut dyn Tx,
    group_id: &str,
    summary: &Value,
    own: bool,
    now: i64,
) -> Result<bool, StorageError> {
    let list = |field: &str| summary.get(field).and_then(Value::as_array);
    let before = load(tx, group_id)?;
    let mut watch = before.clone();
    let committer = summary.get("committer").unwrap_or(&Value::Null);
    watch.remove(text(committer, "mailbox_id"));
    for gone in list("removed").into_iter().flatten() {
        watch.remove(text(gone, "mailbox_id"));
    }
    let mut added = false;
    for new in list("added").into_iter().flatten().filter(|_| own) {
        let mailbox = text(new, "mailbox_id");
        if mailbox.is_empty() {
            continue; // it could never be heard
        }
        let entry = Added {
            identity: text(new, "identity").to_owned(),
            instance_id: text(new, "instance_id_hex").to_owned(),
            epoch: summary
                .get("epoch")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            since: now,
        };
        watch.insert(mailbox.to_owned(), entry);
        added = true;
    }
    if watch != before {
        save(tx, group_id, &watch)?;
    }
    Ok(added)
}

/// Something the core authenticated as sent by the instance at `mailbox`.
///
/// # Errors
///
/// The store's failure.
pub fn heard(tx: &mut dyn Tx, group_id: &str, mailbox: &str) -> Result<(), StorageError> {
    let mut watch = load(tx, group_id)?;
    if watch.remove(mailbox).is_some() {
        save(tx, group_id, &watch)?;
    }
    Ok(())
}

/// A `member_silent` to record, in the transaction that ended its watch.
#[derive(Clone, PartialEq)]
pub struct Notice {
    /// The event's cause: the instance and its Add.
    pub cause: String,
    /// The event's data.
    pub data: Json,
}

crate::redact::redacting_debug!(Notice {
    shown: [cause],
    hidden: [data],
});

fn at(added: &Added) -> i64 {
    added.since.saturating_add(AFTER_SECS)
}

/// When the first of the watched instances' time is up.
///
/// # Errors
///
/// The store's failure.
pub fn next(tx: &dyn Tx, group_id: &str) -> Result<Option<i64>, StorageError> {
    Ok(load(tx, group_id)?.values().map(at).min())
}

/// The instances whose time is up, each watched no more, and when the next
/// one's is. Only for a node that is connected, caught up and in sync.
///
/// # Errors
///
/// The store's failure.
pub fn due(
    tx: &mut dyn Tx,
    group_id: &str,
    now: i64,
) -> Result<(Vec<Notice>, Option<i64>), StorageError> {
    let watch = load(tx, group_id)?;
    let (up, left): (Watch, Watch) = watch.into_iter().partition(|(_, a)| at(a) <= now);
    if !up.is_empty() {
        save(tx, group_id, &left)?;
    }
    let notices = up
        .into_iter()
        .map(|(mailbox, a)| Notice {
            cause: format!("{mailbox}/{}", a.epoch),
            data: Json::Object(vec![
                ("identity".into(), Json::String(a.identity)),
                ("instance_id".into(), Json::String(a.instance_id)),
                ("mailbox_id".into(), Json::String(mailbox)),
                ("added_at".into(), Json::Number(a.since.into())),
            ]),
        })
        .collect();
    Ok((notices, left.values().map(at).min()))
}

#[cfg(test)]
mod tests;
