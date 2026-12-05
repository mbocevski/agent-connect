//! How many times each message's handling was started (ADR-004): the
//! `attempts` table, as the Python store (`agentconnect.store`) keeps it.
//! A handling is counted before it starts, in a write of its own, so one
//! that crashes the process is counted too; the count goes once the message
//! is handled, or fails alone.

use super::{int, t};
use crate::platform::{SqlValue, StorageError, Tx};

/// Count one more handling of the message `key`; the count, which
/// survives restarts.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn attempt(tx: &mut dyn Tx, key: &str, now: i64) -> Result<i64, StorageError> {
    tx.execute(
        "INSERT INTO attempts (key, n, at) VALUES (?, 1, ?) \
         ON CONFLICT(key) DO UPDATE SET n = n + 1, at = excluded.at",
        &[t(key), SqlValue::Integer(now)],
    )?;
    count(tx, key)
}

/// The handlings counted for the message `key` (0: none).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn count(tx: &dyn Tx, key: &str) -> Result<i64, StorageError> {
    let rows = tx.query("SELECT n FROM attempts WHERE key = ?", &[t(key)])?;
    Ok(rows
        .first()
        .map(|r| int(&r[0], "attempts.n"))
        .transpose()?
        .unwrap_or(0))
}

/// The message `key` is handled: its count goes.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn clear(tx: &mut dyn Tx, key: &str) -> Result<(), StorageError> {
    tx.execute("DELETE FROM attempts WHERE key = ?", &[t(key)])
        .map(drop)
}

/// Forget the counts last bumped before `before`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purge(tx: &mut dyn Tx, before: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM attempts WHERE at < ?",
        &[SqlValue::Integer(before)],
    )
    .map(drop)
}
