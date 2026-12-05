//! What SAS runs keep in the store (SPEC §11.3, [`crate::sas`]): the
//! `sas_answered`, `sas_sent` and `sas_warnings` tables as the Python store
//! (`agentconnect.store`) reads and writes them.
//!
//! - `sas_answered`: the peers' commitments this instance answered with
//!   its reveal, kept for the rest of their epoch, so none is answered
//!   twice.
//! - `sas_sent`: this instance's own commitments not yet revealed, so a
//!   restart cancels them.
//! - `sas_warnings`: the warning count per peer, and the members whose
//!   commits ended those runs (the last 16, as JSON).

use super::{bad, int, t, text};
use crate::platform::{SqlValue, StorageError, Tx};

/// How many committers a warning row keeps, the latest.
pub const KEEP_COMMITTERS: usize = 16;

fn epoch_value(epoch: u64) -> Result<SqlValue, StorageError> {
    i64::try_from(epoch)
        .map(SqlValue::Integer)
        .map_err(|_| bad("sas epoch"))
}

fn blob(v: &SqlValue, what: &str) -> Result<Vec<u8>, StorageError> {
    match v {
        SqlValue::Blob(b) => Ok(b.clone()),
        _ => Err(bad(what)),
    }
}

/// Whether this instance answered `commitment` in `epoch`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn answered(
    tx: &dyn Tx,
    group_id: &str,
    epoch: u64,
    commitment: &[u8],
) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT 1 FROM sas_answered WHERE group_id = ? AND epoch = ? AND commitment = ?",
        &[
            t(group_id),
            epoch_value(epoch)?,
            SqlValue::Blob(commitment.to_vec()),
        ],
    )?;
    Ok(!rows.is_empty())
}

/// Keep that this instance answered `commitment` in `epoch`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn add_answered(
    tx: &mut dyn Tx,
    group_id: &str,
    epoch: u64,
    commitment: &[u8],
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR IGNORE INTO sas_answered (group_id, epoch, commitment) VALUES (?, ?, ?)",
        &[
            t(group_id),
            epoch_value(epoch)?,
            SqlValue::Blob(commitment.to_vec()),
        ],
    )
    .map(drop)
}

/// Forget the commitments answered before `epoch`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_answered(tx: &mut dyn Tx, group_id: &str, epoch: u64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM sas_answered WHERE group_id = ? AND epoch < ?",
        &[t(group_id), epoch_value(epoch)?],
    )
    .map(drop)
}

/// A commitment this instance sent and hasn't revealed: a `sas_sent` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    /// The group.
    pub group_id: String,
    /// The epoch it was sent in.
    pub epoch: u64,
    /// The peer it commits to.
    pub peer: String,
    /// The commitment.
    pub commitment: Vec<u8>,
    /// When it was sent (unix seconds).
    pub at: i64,
}

/// Keep this instance's commitment, replacing one with the same bytes.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn add_sent(tx: &mut dyn Tx, sent: &Sent) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR REPLACE INTO sas_sent (group_id, epoch, peer, commitment, at) \
         VALUES (?, ?, ?, ?, ?)",
        &[
            t(&sent.group_id),
            epoch_value(sent.epoch)?,
            t(&sent.peer),
            SqlValue::Blob(sent.commitment.clone()),
            SqlValue::Integer(sent.at),
        ],
    )
    .map(drop)
}

/// Forget one sent commitment (revealed, or its run ended).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_sent(tx: &mut dyn Tx, group_id: &str, commitment: &[u8]) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM sas_sent WHERE group_id = ? AND commitment = ?",
        &[t(group_id), SqlValue::Blob(commitment.to_vec())],
    )
    .map(drop)
}

/// Forget the commitments sent before `epoch`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_sent_before(tx: &mut dyn Tx, group_id: &str, epoch: u64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM sas_sent WHERE group_id = ? AND epoch < ?",
        &[t(group_id), epoch_value(epoch)?],
    )
    .map(drop)
}

/// Forget every sent commitment (at start, once they are cancelled).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_all_sent(tx: &mut dyn Tx) -> Result<(), StorageError> {
    tx.execute("DELETE FROM sas_sent", &[]).map(drop)
}

/// Every sent commitment, in the table's order.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn sent(tx: &dyn Tx) -> Result<Vec<Sent>, StorageError> {
    let rows = tx.query(
        "SELECT group_id, epoch, peer, commitment, at FROM sas_sent",
        &[],
    )?;
    rows.iter()
        .map(|r| {
            Ok(Sent {
                group_id: text(&r[0], "sas_sent.group_id")?,
                epoch: u64::try_from(int(&r[1], "sas_sent.epoch")?)
                    .map_err(|_| bad("sas_sent.epoch"))?,
                peer: text(&r[2], "sas_sent.peer")?,
                commitment: blob(&r[3], "sas_sent.commitment")?,
                at: int(&r[4], "sas_sent.at")?,
            })
        })
        .collect()
}

/// The warning count with `peer` and the members whose commits ended
/// those runs; `(0, [])` when none is kept.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn warnings(
    tx: &dyn Tx,
    group_id: &str,
    peer: &str,
) -> Result<(i64, Vec<String>), StorageError> {
    let rows = tx.query(
        "SELECT count, committers FROM sas_warnings WHERE group_id = ? AND peer = ?",
        &[t(group_id), t(peer)],
    )?;
    let Some(r) = rows.first() else {
        return Ok((0, Vec::new()));
    };
    let committers: Vec<serde_json::Value> =
        serde_json::from_str(&text(&r[1], "sas_warnings.committers")?)
            .map_err(|_| bad("sas_warnings.committers"))?;
    let committers = committers
        .iter()
        .map(|c| {
            c.as_str()
                .map(str::to_owned)
                .ok_or_else(|| bad("sas_warnings.committers"))
        })
        .collect::<Result<_, _>>()?;
    Ok((int(&r[0], "sas_warnings.count")?, committers))
}

/// Keep the warning count with `peer` and the latest
/// [`KEEP_COMMITTERS`] committers; a count of 0 or less forgets it.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_warnings(
    tx: &mut dyn Tx,
    group_id: &str,
    peer: &str,
    count: i64,
    committers: &[String],
) -> Result<(), StorageError> {
    if count <= 0 {
        return tx
            .execute(
                "DELETE FROM sas_warnings WHERE group_id = ? AND peer = ?",
                &[t(group_id), t(peer)],
            )
            .map(drop);
    }
    let kept = &committers[committers.len().saturating_sub(KEEP_COMMITTERS)..];
    let list = crate::pyjson::dumps(&crate::pyjson::Json::Array(
        kept.iter()
            .map(|c| crate::pyjson::Json::String(c.clone()))
            .collect(),
    ));
    tx.execute(
        "INSERT INTO sas_warnings (group_id, peer, count, committers) VALUES (?, ?, ?, ?) \
         ON CONFLICT(group_id, peer) DO UPDATE SET count = excluded.count, \
         committers = excluded.committers",
        &[
            t(group_id),
            t(peer),
            SqlValue::Integer(count),
            SqlValue::Text(list),
        ],
    )
    .map(drop)
}
