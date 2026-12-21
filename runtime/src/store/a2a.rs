//! The A2A adapter's task map and seen set, as the Python store keeps them
//! (`a2a_task`, `a2a_task_put`, `a2a_seen_*` in `agentconnect.store`): the
//! node keeps them for the adapter on its behalf (ADR-011, its 2026-12-21
//! amendment). The adapter still decides what goes in them: its keys, its
//! hashes and their numbering are its own.

use super::{int, t, text};
use crate::platform::{SqlValue, StorageError, Tx};

/// One of the local agent's tasks: its group, the member that asked, that
/// member's instance and the message that started it.
pub type Task = (String, String, String, String);

/// Keep `task_id` (`a2a_task_put`), started by `requester`'s instance
/// `instance` with `msg_id` in `group_id` at `now`; that instance keeps its
/// newest `keep` tasks, so no peer can push another's out.
///
/// # Errors
///
/// [`StorageError::Backend`].
#[allow(clippy::too_many_arguments)]
pub fn task_put(
    tx: &mut dyn Tx,
    task_id: &str,
    group_id: &str,
    requester: &str,
    instance: &str,
    msg_id: &str,
    now: i64,
    keep: i64,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR REPLACE INTO a2a_agent_tasks \
         (task_id, group_id, requester, instance, msg_id, at) VALUES (?, ?, ?, ?, ?, ?)",
        &[
            t(task_id),
            t(group_id),
            t(requester),
            t(instance),
            t(msg_id),
            SqlValue::Integer(now),
        ],
    )?;
    tx.execute(
        "DELETE FROM a2a_agent_tasks WHERE group_id = ? AND requester = ? AND instance = ? \
         AND task_id NOT IN (SELECT task_id FROM a2a_agent_tasks WHERE group_id = ? \
         AND requester = ? AND instance = ? ORDER BY at DESC, rowid DESC LIMIT ?)",
        &[
            t(group_id),
            t(requester),
            t(instance),
            t(group_id),
            t(requester),
            t(instance),
            SqlValue::Integer(keep),
        ],
    )?;
    Ok(())
}

/// The task `task_id` (`a2a_task`), if it is kept.
///
/// # Errors
///
/// [`StorageError::Backend`], or [`StorageError::Corrupt`] for a row that
/// isn't text.
pub fn task(tx: &dyn Tx, task_id: &str) -> Result<Option<Task>, StorageError> {
    let rows = tx.query(
        "SELECT group_id, requester, instance, msg_id FROM a2a_agent_tasks WHERE task_id = ?",
        &[t(task_id)],
    )?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    Ok(Some((
        text(&row[0], "a2a_agent_tasks.group_id")?,
        text(&row[1], "a2a_agent_tasks.requester")?,
        text(&row[2], "a2a_agent_tasks.instance")?,
        text(&row[3], "a2a_agent_tasks.msg_id")?,
    )))
}

/// Whether the key hashed to `h` was handled already (`a2a_seen_has`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn seen_has(tx: &dyn Tx, h: &str) -> Result<bool, StorageError> {
    Ok(!tx
        .query("SELECT 1 FROM a2a_seen WHERE h = ?", &[t(h)])?
        .is_empty())
}

/// The newest seen entry's number, 0 when there is none (`a2a_seen_last`).
///
/// # Errors
///
/// [`StorageError::Backend`], or [`StorageError::Corrupt`] for a number
/// that isn't one.
pub fn seen_last(tx: &dyn Tx) -> Result<i64, StorageError> {
    let rows = tx.query("SELECT COALESCE(MAX(n), 0) FROM a2a_seen", &[])?;
    match rows.first() {
        Some(row) => int(&row[0], "a2a_seen.n"),
        None => Ok(0),
    }
}

/// Keep `h` as seen, numbered `n`, unless it is kept already
/// (`a2a_seen_add`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn seen_add(tx: &mut dyn Tx, h: &str, n: i64) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR IGNORE INTO a2a_seen (h, n) VALUES (?, ?)",
        &[t(h), SqlValue::Integer(n)],
    )?;
    Ok(())
}

/// Forget the seen entries numbered `upto` or lower (`a2a_seen_prune`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn seen_prune(tx: &mut dyn Tx, upto: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM a2a_seen WHERE n <= ?",
        &[SqlValue::Integer(upto)],
    )?;
    Ok(())
}
