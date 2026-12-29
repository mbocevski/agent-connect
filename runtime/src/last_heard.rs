//! In which epoch each instance of a group was last heard (ADR-014, "What
//! only the committer checks").
//!
//! An instance that lost track of a group names, in its request to come back,
//! the last epoch in which it sent something. Somebody with an old copy of it
//! names an older one than the group heard it in. So whoever answers has to
//! know when it was last heard, and also when it can't know that:
//!
//! - Whatever the core authenticated as sent by the instance counts, whatever
//!   the policy does with it: a message or a leave for the epoch it was sealed
//!   in, a commit for the epoch that it ends.
//! - The record of a group begins with the first version that keeps one, or
//!   when this instance joins ([`begin`]). Whether an instance sent something
//!   before that isn't known, unless its Add came later.
//! - An instance that itself came back to the group missed some epochs
//!   ([`returned`]). What it heard up to the last one that it shared with
//!   another member stays. What came after that may be from a fork, whose
//!   numbers can be higher than any of the real group, and goes.
//!
//! It holds only what reached this instance. A message that the relay withholds,
//! or that is given up before the core has opened it, isn't known here.
//!
//! The state is one `kv` row per group, written in the transaction of the
//! message or commit that changes it: at most once for each instance and
//! epoch. A row that doesn't read is dropped, with a log line, and the record
//! begins anew.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::platform::{StorageError, Tx};
use crate::store::{groups, kv, members};

/// What is known of one instance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Heard {
    /// The last epoch in which it sent something.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    at: Option<u64>,
    /// The epoch that its Add made, if this instance saw that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    added: Option<u64>,
}

/// What is known of a group. Everything sent in an epoch after `since` and
/// after `missed_to` is in it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    /// The group's epoch when the record began.
    since: u64,
    /// The last epoch that this instance missed, as it was out of sync.
    #[serde(default)]
    missed_to: u64,
    /// By mailbox id.
    heard: BTreeMap<String, Heard>,
    /// What a return began with. It can lead into a group that is never
    /// confirmed, and then the next return begins with this again, whatever
    /// was heard and who was removed there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    before: Option<Shared>,
}

/// What was heard up to an epoch that this instance shared with others.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Shared {
    epoch: u64,
    heard: BTreeMap<String, Heard>,
}

/// Whether this instance may let another one back in, by what it heard of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// It may, in its turn.
    InTurn,
    /// It may if nobody else does: the instance may have sent something later
    /// than it says, while this one was out of sync itself.
    Last,
    /// It may not: the instance is in step, or sent something later than it
    /// says, or that isn't known.
    Never,
}

fn key(group_id: &str) -> String {
    format!("last-heard/{group_id}")
}

fn load(tx: &dyn Tx, group_id: &str) -> Result<Option<Record>, StorageError> {
    let text = kv::get(tx, &key(group_id))?;
    Ok(text.and_then(|text| {
        let read = serde_json::from_str(&text);
        read.inspect_err(|_| tracing::warn!("last_heard_unreadable"))
            .ok()
    }))
}

fn save(tx: &mut dyn Tx, group_id: &str, record: &Record) -> Result<(), StorageError> {
    let text = serde_json::to_string(record).map_err(|e| StorageError::Backend(e.to_string()))?;
    kv::set(tx, &key(group_id), &text)
}

/// The group's epoch, as the store has it.
fn epoch_of(tx: &dyn Tx, group_id: &str) -> Result<u64, StorageError> {
    let epoch = groups::get(tx, group_id)?.map_or(0, |g| g.epoch);
    Ok(u64::try_from(epoch).unwrap_or(0))
}

/// This instance joined the group in `epoch`: what an earlier membership knew
/// is over.
///
/// # Errors
///
/// The store's failure.
pub fn begin(tx: &mut dyn Tx, group_id: &str, epoch: i64) -> Result<(), StorageError> {
    let since = u64::try_from(epoch).unwrap_or(0);
    let record = Record {
        since,
        ..Record::default()
    };
    save(tx, group_id, &record)
}

/// Begin the record of each active group that has none, as after an upgrade.
/// Not of one that is out of sync: its epoch may not be the group's, and the
/// record begins with the return.
///
/// # Errors
///
/// The store's failure.
pub fn begin_missing(tx: &mut dyn Tx) -> Result<(), StorageError> {
    for group in groups::all(tx)? {
        let in_step = group.status == "active" && !group.out_of_sync;
        if in_step && load(tx, &group.group_id)?.is_none() {
            begin(tx, &group.group_id, group.epoch)?;
        }
    }
    Ok(())
}

/// This instance came back to the group in `epoch`, after `shared`, the last
/// epoch that it is known to have shared with another member. Call it once the group's members were read again: some may
/// have left meanwhile.
///
/// # Errors
///
/// The store's failure.
pub fn returned(
    tx: &mut dyn Tx,
    group_id: &str,
    shared: Option<u64>,
    epoch: u64,
) -> Result<(), StorageError> {
    let missed_to = epoch.saturating_sub(1);
    let mut record = load(tx, group_id)?.unwrap_or(Record {
        since: missed_to,
        ..Record::default()
    });
    // Nothing is shared for sure if it isn't known up to where.
    let known = match record.before.take() {
        Some(before) if shared == Some(before.epoch) => before.heard,
        _ => {
            let real = |e: &u64| shared.is_some_and(|shared| *e <= shared);
            let mut heard = std::mem::take(&mut record.heard);
            heard.retain(|_, heard| {
                heard.at = heard.at.filter(real);
                heard.added = heard.added.filter(real);
                heard.at.is_some() || heard.added.is_some()
            });
            heard
        }
    };
    record.heard.clone_from(&known);
    let there = mailboxes(tx, group_id)?;
    record.heard.retain(|mailbox, _| there.contains(mailbox));
    record.before = shared.map(|epoch| Shared {
        epoch,
        heard: known,
    });
    record.missed_to = missed_to;
    record.since = record.since.min(shared.unwrap_or(missed_to));
    save(tx, group_id, &record)
}

/// Nothing is known of the group any more, not even its epoch: nobody is
/// answered until the record begins again.
///
/// # Errors
///
/// The store's failure.
pub fn forget(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    kv::delete(tx, &key(group_id))
}

fn text<'a>(member: &'a Value, field: &str) -> &'a str {
    member
        .get(field)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// A commit was merged: its committer sent something in the epoch that it
/// ended. Those it removed are forgotten, and those it added are known from
/// the start.
///
/// # Errors
///
/// The store's failure.
pub fn after_commit(tx: &mut dyn Tx, group_id: &str, summary: &Value) -> Result<(), StorageError> {
    let list = |field: &str| summary.get(field).and_then(Value::as_array);
    let epoch = summary.get("epoch").and_then(Value::as_u64);
    let epoch = epoch.unwrap_or_default();
    let ended = epoch.saturating_sub(1);
    let before = load(tx, group_id)?;
    let mut record = before.clone().unwrap_or(Record {
        since: ended,
        ..Record::default()
    });
    let committer = summary.get("committer").unwrap_or(&Value::Null);
    record.note(text(committer, "mailbox_id"), ended);
    for gone in list("removed").into_iter().flatten() {
        record.heard.remove(text(gone, "mailbox_id"));
    }
    for new in list("added").into_iter().flatten() {
        let mailbox = text(new, "mailbox_id").to_owned();
        let known = Heard {
            at: None,
            added: Some(epoch),
        };
        record.heard.insert(mailbox, known);
    }
    if before.as_ref() == Some(&record) {
        return Ok(());
    }
    save(tx, group_id, &record)
}

/// Something of `epoch` that the core authenticated as sent by the instance at
/// `mailbox`.
///
/// # Errors
///
/// The store's failure.
pub fn heard(
    tx: &mut dyn Tx,
    group_id: &str,
    mailbox: &str,
    epoch: u64,
) -> Result<(), StorageError> {
    let mut record = match load(tx, group_id)? {
        Some(record) => record,
        None => Record {
            since: epoch_of(tx, group_id)?,
            ..Record::default()
        },
    };
    // A message can come after the commit that removed its sender.
    if !record.heard.contains_key(mailbox) && !mailboxes(tx, group_id)?.contains(mailbox) {
        return Ok(());
    }
    if record.note(mailbox, epoch) {
        save(tx, group_id, &record)?;
    }
    Ok(())
}

/// The instance at `mailbox` proposed its own removal. The core takes a
/// proposal only in the group's current epoch (SPEC §7.1).
///
/// # Errors
///
/// The store's failure.
pub fn proposed(tx: &mut dyn Tx, group_id: &str, mailbox: &str) -> Result<(), StorageError> {
    let epoch = epoch_of(tx, group_id)?;
    heard(tx, group_id, mailbox, epoch)
}

/// The message that the core made `event` of failed for good, and what followed
/// from it was rolled back. That it was sent still counts. Without the event
/// nobody knows by whom or when, so the record begins again.
///
/// # Errors
///
/// The store's failure.
pub fn failed(tx: &mut dyn Tx, group_id: &str, event: Option<&Value>) -> Result<(), StorageError> {
    let Some(event) = event else {
        return forget(tx, group_id);
    };
    let who = |field: &str| event.get(field).map_or("", |m| text(m, "mailbox_id"));
    match (
        text(event, "type"),
        event.get("epoch").and_then(Value::as_u64),
    ) {
        ("application", Some(epoch)) => heard(tx, group_id, who("sender"), epoch),
        ("leave_proposed", _) => proposed(tx, group_id, who("member")),
        ("commit", Some(_)) => after_commit(tx, group_id, event),
        ("application" | "commit", None) => forget(tx, group_id),
        _ => Ok(()),
    }
}

/// The mailboxes of the group's members.
fn mailboxes(tx: &dyn Tx, group_id: &str) -> Result<BTreeSet<String>, StorageError> {
    let all = members::of(tx, group_id)?;
    let instances = all.iter().flat_map(|m| &m.instances);
    Ok(instances
        .map(|i| text(i, "mailbox_id").to_owned())
        .collect())
}

/// Whether this instance may let the one at `mailbox` back into the group,
/// which is in `epoch`, if that says it last sent something in `last_sent`.
///
/// # Errors
///
/// The store's failure.
pub fn answer(
    tx: &dyn Tx,
    group_id: &str,
    mailbox: &str,
    (last_sent, epoch): (u64, u64),
) -> Result<Answer, StorageError> {
    let record = load(tx, group_id)?;
    Ok(record.map_or(Answer::Never, |r| r.answer(mailbox, last_sent, epoch)))
}

impl Record {
    /// The instance at `mailbox` sent something in `epoch`; whether that is
    /// new.
    fn note(&mut self, mailbox: &str, epoch: u64) -> bool {
        let known = self.heard.entry(mailbox.to_owned()).or_default();
        let new = known.at.is_none_or(|at| at < epoch);
        if new {
            known.at = Some(epoch);
        }
        new
    }

    fn answer(&self, mailbox: &str, last_sent: u64, epoch: u64) -> Answer {
        let known = self.heard.get(mailbox).copied().unwrap_or_default();
        if known.at.is_some_and(|at| at > last_sent || at >= epoch) {
            return Answer::Never;
        }
        if known.added.is_none() && last_sent < self.since {
            return Answer::Never;
        }
        if last_sent < self.missed_to {
            return Answer::Last;
        }
        Answer::InTurn
    }
}

#[cfg(test)]
mod tests;
