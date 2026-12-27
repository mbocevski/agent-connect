//! Retiring rows that are settled, once the relay could no longer
//! redeliver what they answer (`Store.purge_settled`): held messages,
//! join approvals and the outbox.

use crate::platform::{SqlValue, StorageError, Tx};

/// Retire the rows settled before `before`:
///
/// - held messages decided or expired (the audit log keeps the record);
/// - join approvals in a final state whose invite is no longer open (an
///   open invite counts its approved ones as uses, and remembers their
///   request ids against replays) and that no connection a rule made names
///   (it reads the approved instance for as long as it lives);
/// - outbox rows sent or failed, except a floor grant still waiting to be
///   confirmed (the floor's reconcile reads its row), and the proposals of a
///   leave that isn't over (whether the relay took one is read from its row).
///
/// Pending held messages and approvals, and queued sends, are never retired
/// here.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purge(tx: &mut dyn Tx, before: i64) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        let before = [SqlValue::Integer(before)];
        tx.execute(
            "DELETE FROM held WHERE status != 'pending' AND created_at < ?",
            &before,
        )?;
        tx.execute(
            "DELETE FROM approvals WHERE status IN ('approved', 'rejected', 'expired', \
         'failed') AND received_at < ? \
         AND invite_id NOT IN (SELECT invite_id FROM invites WHERE status = 'open') \
         AND request_id NOT IN (SELECT request_id FROM auto_connections)",
            &before,
        )?;
        tx.execute(
            "DELETE FROM outbox WHERE state != 'queued' AND created_at < ? \
         AND NOT (kind = 'proposal' AND EXISTS (SELECT 1 FROM kv \
         WHERE key = 'leaving/' || outbox.group_id AND value = '1')) \
         AND COALESCE(json_extract(payload, '$.msg_id'), '') NOT IN \
         (SELECT j.key FROM floor_state f, json_each(f.state, '$.pending') j)",
            &before,
        )?;
        Ok(())
    })
}
