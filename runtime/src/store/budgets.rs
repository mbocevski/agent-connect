//! The restricted tier's daily budgets (ADR-007 Decision 6, `tier_budgets`),
//! as the Python store keeps them (`agentconnect.store`): kept in the store,
//! so a restart doesn't reset one.

use super::int;
use crate::platform::{SqlValue, StorageError, Tx};

/// One budget a message takes from: its key, how much, and the day's limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// The budget's key, such as `sends/{group}`.
    pub key: String,
    /// How much the message takes.
    pub amount: i64,
    /// The most the day allows.
    pub limit: i64,
}

/// Take each item's amount on `day` (days since the epoch, UTC)
/// (`tier_budget_take`): all of them, or none when one would go past its
/// limit. A budget last used on another day starts again.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn take(tx: &mut dyn Tx, items: &[Item], day: i64) -> Result<bool, StorageError> {
    let mut used: Vec<(&str, i64)> = Vec::new();
    for item in items {
        let rows = tx.query(
            "SELECT day, used FROM tier_budgets WHERE key = ?",
            &[SqlValue::Text(item.key.clone())],
        )?;
        let now = match rows.first() {
            Some(r) if int(&r[0], "day")? == day => int(&r[1], "used")?,
            _ => 0,
        };
        // A total past i64 (a corrupt stored `used`) is over any limit: it
        // fails closed, never wraps below the limit.
        let Some(total) = now.checked_add(item.amount).filter(|t| *t <= item.limit) else {
            return Ok(false);
        };
        // A message's items have distinct keys (`budget::items`).
        used.push((&item.key, total));
    }
    for (key, value) in used {
        tx.execute(
            "INSERT INTO tier_budgets (key, day, used) VALUES (?, ?, ?) \
             ON CONFLICT(key) DO UPDATE SET day = excluded.day, used = excluded.used",
            &[
                SqlValue::Text(key.to_owned()),
                SqlValue::Integer(day),
                SqlValue::Integer(value),
            ],
        )?;
    }
    Ok(true)
}

/// Forget the budgets last used before `before_day` (`tier_budget_purge`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purge(tx: &mut dyn Tx, before_day: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM tier_budgets WHERE day < ?",
        &[SqlValue::Integer(before_day)],
    )
    .map(drop)
}
