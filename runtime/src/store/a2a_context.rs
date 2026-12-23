//! The A2A adapter's context on the node (ADR-011, its 2026-12-21
//! amendment): the messages the adapter keeps to show its local agent
//! alongside the next one addressed to it, which the Python adapter keeps in
//! memory, per group (`A2AAdapter._context`). Here they are rows of
//! `a2a_context`, so the step that ends a sender's connection withdraws them
//! in its own transaction.
//!
//! What is kept, and its text, is the adapter's: each entry is the JSON its
//! `_remember` makes (`json.dumps(entry)`), kept as given. A group keeps at
//! most its newest `cap` entries, as the adapter's `deque(maxlen=cap)` does.
//!
//! The main agent's adapter and the restricted tier's each keep their own, as
//! two Python adapters do: a group can leave the tier while the node runs, and
//! what the one agent's adapter kept is never shown to the other agent. A
//! withdrawal, and the end of a group, take both adapters' entries.

use std::collections::BTreeSet;

use super::{int, t, text};
use crate::platform::{SqlValue, StorageError, Tx};

/// One entry withdrawn, for the audit log (`A2AAdapter.withdraw`'s answer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withdrawn {
    /// Its message's id.
    pub msg_id: String,
    /// Its kind, always `a2a.message`.
    pub kind: &'static str,
    /// The length of its entry's JSON text (`len(json.dumps(entry))`).
    pub size: i64,
}

/// Keep `entry` (`adapter`'s JSON text) for `group_id`, sent by `sender`'s
/// instance `instance` as message `msg_id`, and leave the adapter its newest
/// `cap` entries of the group. A `cap` of 0 keeps nothing.
///
/// # Errors
///
/// [`StorageError::Backend`].
#[allow(clippy::too_many_arguments)]
pub fn keep(
    tx: &mut dyn Tx,
    adapter: &str,
    group_id: &str,
    sender: &str,
    instance: &str,
    msg_id: &str,
    entry: &str,
    cap: usize,
) -> Result<(), StorageError> {
    if cap == 0 {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO a2a_context (adapter, group_id, sender, instance, msg_id, entry) \
         VALUES (?, ?, ?, ?, ?, ?)",
        &[
            t(adapter),
            t(group_id),
            t(sender),
            t(instance),
            t(msg_id),
            t(entry),
        ],
    )?;
    let cap = i64::try_from(cap).unwrap_or(i64::MAX);
    tx.execute(
        "DELETE FROM a2a_context WHERE group_id = ? AND adapter = ? AND seq NOT IN \
         (SELECT seq FROM a2a_context WHERE group_id = ? AND adapter = ? \
         ORDER BY seq DESC LIMIT ?)",
        &[
            t(group_id),
            t(adapter),
            t(group_id),
            t(adapter),
            SqlValue::Integer(cap),
        ],
    )?;
    Ok(())
}

/// What `adapter` keeps of `group_id`, oldest first.
///
/// # Errors
///
/// [`StorageError::Backend`], or [`StorageError::Corrupt`] for a row that
/// isn't text.
pub fn entries(tx: &dyn Tx, adapter: &str, group_id: &str) -> Result<Vec<String>, StorageError> {
    tx.query(
        "SELECT entry FROM a2a_context WHERE group_id = ? AND adapter = ? ORDER BY seq",
        &[t(group_id), t(adapter)],
    )?
    .iter()
    .map(|row| text(&row[0], "a2a_context.entry"))
    .collect()
}

/// Forget what `identity` (only its `instances`, when given) sent in
/// `group_id`, oldest first, each for the audit log.
///
/// # Errors
///
/// [`StorageError::Backend`], or [`StorageError::Corrupt`] for a row that
/// isn't what this module writes.
pub fn withdraw(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    instances: Option<&BTreeSet<String>>,
) -> Result<Vec<Withdrawn>, StorageError> {
    let rows = tx.query(
        "SELECT seq, instance, msg_id, length(entry) FROM a2a_context \
         WHERE group_id = ? AND sender = ? ORDER BY seq",
        &[t(group_id), t(identity)],
    )?;
    let mut gone = Vec::new();
    for row in rows {
        let instance = text(&row[1], "a2a_context.instance")?;
        if instances.is_some_and(|only| !only.contains(&instance)) {
            continue;
        }
        tx.execute(
            "DELETE FROM a2a_context WHERE seq = ?",
            &[SqlValue::Integer(int(&row[0], "a2a_context.seq")?)],
        )?;
        gone.push(Withdrawn {
            msg_id: text(&row[2], "a2a_context.msg_id")?,
            kind: "a2a.message",
            size: int(&row[3], "a2a_context.entry")?,
        });
    }
    Ok(gone)
}

/// Forget what `adapter` keeps of `group_id`: its local agent has it.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget(tx: &mut dyn Tx, adapter: &str, group_id: &str) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM a2a_context WHERE group_id = ? AND adapter = ?",
        &[t(group_id), t(adapter)],
    )?;
    Ok(())
}

/// Forget every group's context: at the node's start, as the adapter's
/// in-memory context doesn't outlive a restart.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn clear(tx: &mut dyn Tx) -> Result<(), StorageError> {
    tx.execute("DELETE FROM a2a_context", &[])?;
    Ok(())
}
