//! The replay ledger of knocks (`knock_ledger`, SPEC §6.6.3 step 6), as the
//! Python store (`agentconnect.store`, `ledger_add`, `ledger_rows`,
//! `ledger_purge` with `ledger="knock"`) reads and writes it: every knock
//! that passed the owner's checks, by its `knock_id` and key package ref, until
//! no copy of it can pass them again. The join requests' ledger is in
//! [`super::invites`].

use super::{SqlValue, StorageError, Tx, int, t, text};

/// Remember a knock that passed the owner's checks until `forget_after`, in
/// the transaction that records what happened to it. A row for the same id
/// can only be one the ledger already forgot (a live one makes the knock a
/// replay), so it is replaced whole.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn ledger_add(
    tx: &mut dyn Tx,
    knock_id: &str,
    kp_ref: &str,
    forget_after: i64,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO knock_ledger (knock_id, kp_ref, forget_after) VALUES (?, ?, ?) \
         ON CONFLICT(knock_id) DO UPDATE SET \
         kp_ref = excluded.kp_ref, forget_after = excluded.forget_after",
        &[t(knock_id), t(kp_ref), SqlValue::Integer(forget_after)],
    )
    .map(drop)
}

/// `(knock_id, kp_ref, forget_after)` of every knock still remembered at
/// `now`, in `forget_after` then id order.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn ledger_rows(tx: &dyn Tx, now: i64) -> Result<Vec<(String, String, i64)>, StorageError> {
    tx.query(
        "SELECT knock_id, kp_ref, forget_after FROM knock_ledger WHERE forget_after >= ? \
         ORDER BY forget_after, knock_id",
        &[SqlValue::Integer(now)],
    )?
    .iter()
    .map(|r| {
        Ok((
            text(&r[0], "knock_ledger.knock_id")?,
            text(&r[1], "knock_ledger.kp_ref")?,
            int(&r[2], "knock_ledger.forget_after")?,
        ))
    })
    .collect()
}

/// Forget knocks whose `forget_after` is before `now`; how many.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn ledger_purge(tx: &mut dyn Tx, now: i64) -> Result<u64, StorageError> {
    Ok(tx
        .execute(
            "DELETE FROM knock_ledger WHERE forget_after < ?",
            &[SqlValue::Integer(now)],
        )?
        .changes)
}
