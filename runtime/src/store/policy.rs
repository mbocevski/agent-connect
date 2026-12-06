//! The safety policy's tables and their retention, as the Python store
//! keeps them (`agentconnect.store`): a group's overrides, decided tasks,
//! the audit log and the transcripts (SPEC §10).

use serde_json::{Map, Value};

use super::{bad, int, t, text};
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::{self, Json};

/// A group's safety overrides (`safety_overrides`); empty when it has
/// none.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a stored value that isn't a JSON
/// object.
pub fn safety_overrides(tx: &dyn Tx, group_id: &str) -> Result<Map<String, Value>, StorageError> {
    let rows = tx.query(
        "SELECT settings FROM group_safety WHERE group_id = ?",
        &[t(group_id)],
    )?;
    let Some(row) = rows.first() else {
        return Ok(Map::new());
    };
    match serde_json::from_str(&text(&row[0], "group_safety.settings")?) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(bad("group_safety.settings")),
    }
}

/// Keep a group's safety overrides (`set_safety_overrides`), as sorted
/// JSON; none deletes its row.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_safety_overrides(
    tx: &mut dyn Tx,
    group_id: &str,
    overrides: &Map<String, Value>,
) -> Result<(), StorageError> {
    if overrides.is_empty() {
        return tx
            .execute(
                "DELETE FROM group_safety WHERE group_id = ?",
                &[t(group_id)],
            )
            .map(drop);
    }
    let text = pyjson::dumps_sorted(&Json::from(&Value::Object(overrides.clone())));
    tx.execute(
        "INSERT INTO group_safety (group_id, settings) VALUES (?, ?) \
         ON CONFLICT(group_id) DO UPDATE SET settings = excluded.settings",
        &[t(group_id), SqlValue::Text(text)],
    )
    .map(drop)
}

/// Forget the decided tasks not touched since `before`
/// (`task_states_purge`); pending ones stay.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn task_states_purge(tx: &mut dyn Tx, before: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM task_decisions WHERE at < ? AND state != 'pending'",
        &[SqlValue::Integer(before)],
    )
    .map(drop)
}

/// Delete the audit rows matching `class = ?` beyond the newest `keep`
/// (`_trim_audit`: an indexed walk, not a table scan).
fn trim_audit(tx: &mut dyn Tx, class: &str, keep: i64) -> Result<(), StorageError> {
    let edge = tx.query(
        "SELECT seq FROM audit WHERE class = ? ORDER BY seq DESC LIMIT 1 OFFSET ?",
        &[t(class), SqlValue::Integer(keep)],
    )?;
    if let Some(row) = edge.first() {
        let seq = int(&row[0], "audit.seq")?;
        tx.execute(
            "DELETE FROM audit WHERE class = ? AND seq <= ?",
            &[t(class), SqlValue::Integer(seq)],
        )?;
    }
    Ok(())
}

/// Delete the audit rows and suppressed counts older than `before` and, in
/// each class but `security`, all but the newest `keep` (`audit_purge`):
/// one class never pushes out another, and volume never trims security
/// rows.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn audit_purge(tx: &mut dyn Tx, before: i64, keep: i64) -> Result<(), StorageError> {
    let before = [SqlValue::Integer(before)];
    tx.execute("DELETE FROM audit WHERE at < ?", &before)?;
    tx.execute("DELETE FROM audit_suppressed WHERE last_at < ?", &before)?;
    let classes = tx.query("SELECT DISTINCT class FROM audit", &[])?;
    for row in classes {
        let class = text(&row[0], "audit.class")?;
        if class != "security" {
            trim_audit(tx, &class, keep)?;
        }
    }
    Ok(())
}

/// The groups with transcript entries (`transcript_groups`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn transcript_groups(tx: &dyn Tx) -> Result<Vec<String>, StorageError> {
    tx.query("SELECT DISTINCT group_id FROM transcript", &[])?
        .iter()
        .map(|r| text(&r[0], "transcript.group_id"))
        .collect()
}

/// Delete the group's transcript entries older than `before`, and take
/// their bytes off its total (`transcript_purge`); a total that reaches
/// zero goes.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn transcript_purge(tx: &mut dyn Tx, group_id: &str, before: i64) -> Result<(), StorageError> {
    let args = [t(group_id), SqlValue::Integer(before)];
    let gone = tx.query(
        "SELECT COALESCE(SUM(size), 0) FROM transcript WHERE group_id = ? AND at < ?",
        &args,
    )?;
    let gone = match gone.first() {
        Some(row) => int(&row[0], "transcript.size")?,
        None => 0,
    };
    tx.execute(
        "DELETE FROM transcript WHERE group_id = ? AND at < ?",
        &args,
    )?;
    tx.execute(
        "INSERT INTO transcript_bytes (group_id, bytes) VALUES (?, ?) \
         ON CONFLICT(group_id) DO UPDATE SET bytes = bytes + excluded.bytes",
        &[t(group_id), SqlValue::Integer(-gone)],
    )?;
    tx.execute("DELETE FROM transcript_bytes WHERE bytes <= 0", &[])
        .map(drop)
}
