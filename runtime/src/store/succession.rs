//! The `succession_votes` table (ADR-008, SPEC §7.3), as the Python store
//! (`agentconnect.store`) reads and writes it: each checked succession vote
//! this daemon keeps, one per group, voter and owner voted out, until it
//! expires, its round ends or its voter withdraws.

use super::{bad, int, t, text};
use crate::platform::{SqlValue, StorageError, Tx};

const COLUMNS: &str =
    "group_id, voter, old_owner, new_owner, round, seq, expires_at, vote, received_at";

/// A succession vote as the store keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteRow {
    /// The group.
    pub group_id: String,
    /// The admin who voted.
    pub voter: String,
    /// The owner it votes out.
    pub old_owner: String,
    /// The owner it votes in.
    pub new_owner: String,
    /// The policy's succession round it was cast in.
    pub round: i64,
    /// The voter's counter, which a withdrawal raises.
    pub seq: i64,
    /// When this daemon stops keeping it.
    pub expires_at: i64,
    /// The signed vote, as it was checked.
    pub vote: Vec<u8>,
    /// This daemon's clock when it was kept.
    pub received_at: i64,
}

fn row(r: &[SqlValue]) -> Result<VoteRow, StorageError> {
    let what = "succession_votes";
    Ok(VoteRow {
        group_id: text(&r[0], what)?,
        voter: text(&r[1], what)?,
        old_owner: text(&r[2], what)?,
        new_owner: text(&r[3], what)?,
        round: int(&r[4], what)?,
        seq: int(&r[5], what)?,
        expires_at: int(&r[6], what)?,
        vote: match &r[7] {
            SqlValue::Blob(b) => b.clone(),
            _ => return Err(bad(what)),
        },
        received_at: int(&r[8], what)?,
    })
}

/// Keep a checked vote: it replaces the voter's earlier vote about the same
/// owner in the group (`put_succession_vote`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn put(tx: &mut dyn Tx, v: &VoteRow) -> Result<(), StorageError> {
    tx.execute(
        &format!(
            "INSERT OR REPLACE INTO succession_votes ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ),
        &[
            t(&v.group_id),
            t(&v.voter),
            t(&v.old_owner),
            t(&v.new_owner),
            SqlValue::Integer(v.round),
            SqlValue::Integer(v.seq),
            SqlValue::Integer(v.expires_at),
            SqlValue::Blob(v.vote.clone()),
            SqlValue::Integer(v.received_at),
        ],
    )
    .map(drop)
}

/// The votes kept for `group_id`, oldest first (`succession_votes`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn votes(tx: &dyn Tx, group_id: &str) -> Result<Vec<VoteRow>, StorageError> {
    tx.query(
        &format!(
            "SELECT {COLUMNS} FROM succession_votes WHERE group_id = ? ORDER BY received_at, voter"
        ),
        &[t(group_id)],
    )?
    .iter()
    .map(|r| row(r))
    .collect()
}

/// The vote `voter` has kept in `group_id` about `old_owner`, if any
/// (`succession_vote`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn get(
    tx: &dyn Tx,
    group_id: &str,
    voter: &str,
    old_owner: &str,
) -> Result<Option<VoteRow>, StorageError> {
    tx.query(
        &format!(
            "SELECT {COLUMNS} FROM succession_votes \
             WHERE group_id = ? AND voter = ? AND old_owner = ?"
        ),
        &[t(group_id), t(voter), t(old_owner)],
    )?
    .first()
    .map(|r| row(r))
    .transpose()
}

/// Forget `voter`'s vote about `old_owner` in `group_id`
/// (`delete_succession_vote`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn delete(
    tx: &mut dyn Tx,
    group_id: &str,
    voter: &str,
    old_owner: &str,
) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM succession_votes WHERE group_id = ? AND voter = ? AND old_owner = ?",
        &[t(group_id), t(voter), t(old_owner)],
    )
    .map(drop)
}

/// Forget the votes that expired by `now`, and how many
/// (`purge_succession_votes`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purge(tx: &mut dyn Tx, now: i64) -> Result<i64, StorageError> {
    let done = tx.execute(
        "DELETE FROM succession_votes WHERE expires_at <= ?",
        &[SqlValue::Integer(now)],
    )?;
    Ok(i64::try_from(done.changes).unwrap_or(i64::MAX))
}

/// Forget each round marked as having its succession commit queued, with
/// none in the outbox (`forget_unqueued_successions`). A row whose payload
/// doesn't read might hold one, so its group's mark stays.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_unqueued(tx: &mut dyn Tx) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM kv WHERE key GLOB 'succession/queued/*' AND NOT EXISTS (\
         SELECT 1 FROM outbox WHERE state = 'queued' AND kind = 'commit' \
         AND group_id = substr(kv.key, length('succession/queued/') + 1) \
         AND CASE WHEN json_valid(payload) \
         THEN json_extract(payload, '$.intent.type') = 'succession' ELSE 1 END)",
        &[],
    )
    .map(drop)
}

/// The last round of the votes kept for each group.
///
/// # Errors
///
/// [`StorageError`].
pub fn rounds(tx: &dyn Tx) -> Result<Vec<(String, i64)>, StorageError> {
    let what = "succession_votes";
    let sql = "SELECT group_id, MAX(round) FROM succession_votes GROUP BY group_id";
    let rows = tx.query(sql, &[])?;
    rows.iter()
        .map(|r| Ok((text(&r[0], what)?, int(&r[1], what)?)))
        .collect()
}

/// When the next kept vote expires (`next_succession_expiry`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn next_expiry(tx: &dyn Tx) -> Result<Option<i64>, StorageError> {
    let rows = tx.query("SELECT MIN(expires_at) FROM succession_votes", &[])?;
    match rows.first().map(|r| &r[0]) {
        None | Some(SqlValue::Null) => Ok(None),
        Some(v) => int(v, "succession_votes").map(Some),
    }
}
