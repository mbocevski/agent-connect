//! What SAS runs keep in the store (SPEC §11.3, [`crate::sas`]): the
//! `sas_answered`, `sas_sent`, `sas_held` and `sas_warnings` tables.
//!
//! - `sas_answered`: the peers' commitments this instance answered with
//!   its reveal, kept for the rest of their epoch, so none is answered
//!   twice.
//! - `sas_sent`: this instance's own commitments not yet revealed, so a
//!   restart cancels them.
//! - `sas_held`: the peers' commitments received and not answered yet, one
//!   per sending instance, so a restart doesn't forget them.
//! - `sas_warnings`: the warning count per peer, and the members whose
//!   commits ended those runs (the last 16, as JSON).

use agentconnect_core::policy::MAX_GROUP_SIZE;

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

/// Forget the commitments of a group: held, answered and sent.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_group(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    for table in ["sas_held", "sas_answered", "sas_sent"] {
        let sql = format!("DELETE FROM {table} WHERE group_id = ?");
        tx.execute(&sql, &[t(group_id)])?;
    }
    Ok(())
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

/// How many commitments a group's rows hold: one of each other instance a
/// group can have. Members and instances change with the epoch, which clears
/// the rows, so the limit is only met if that failed.
pub const MAX_HELD: usize = MAX_GROUP_SIZE as usize - 1;

/// A peer's commitment, received and not answered yet: a `sas_held` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    /// The group.
    pub group_id: String,
    /// The peer's identity.
    pub peer: String,
    /// The instance that sent it: unique only within its identity.
    pub instance: String,
    /// The epoch it was sent in.
    pub epoch: u64,
    /// The commitment.
    pub commitment: Vec<u8>,
    /// When it was received (unix seconds).
    pub at: i64,
    /// Whether it said which commitment it answers, if any: its sender names
    /// the commitment it pairs with. A peer up to 0.2.1 doesn't.
    pub names: bool,
}

/// What [`hold`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holding {
    /// The instance had none held.
    New,
    /// It takes the place of the instance's older one.
    Replaced,
    /// Not held: the group's rows are at [`MAX_HELD`].
    Full,
}

/// Hold a peer's commitment, in place of an older one of the same instance.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn hold(tx: &mut dyn Tx, held: &Held) -> Result<Holding, StorageError> {
    let row = [
        epoch_value(held.epoch)?,
        SqlValue::Blob(held.commitment.clone()),
        SqlValue::Integer(held.at),
        SqlValue::Integer(held.names.into()),
        t(&held.group_id),
        t(&held.peer),
        t(&held.instance),
    ];
    // Updated in place: the row keeps its rowid, by which rows of one second
    // are ordered.
    let replaced = tx.execute(
        "UPDATE sas_held SET epoch = ?, commitment = ?, at = ?, names = ? \
         WHERE group_id = ? AND peer = ? AND instance = ?",
        &row,
    )?;
    if replaced.changes > 0 {
        return Ok(Holding::Replaced);
    }
    let rows = tx.query(
        "SELECT COUNT(*) FROM sas_held WHERE group_id = ?",
        &[t(&held.group_id)],
    )?;
    let count = rows.first().and_then(|r| r.first());
    let count = int(count.unwrap_or(&SqlValue::Null), "sas_held")?;
    if usize::try_from(count).map_err(|_| bad("sas_held"))? >= MAX_HELD {
        return Ok(Holding::Full);
    }
    tx.execute(
        "INSERT INTO sas_held (epoch, commitment, at, names, group_id, peer, instance) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        &row,
    )?;
    Ok(Holding::New)
}

/// The commitments of `peer` held in `epoch`, oldest first.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row this store wouldn't write.
pub fn held(
    tx: &dyn Tx,
    group_id: &str,
    peer: &str,
    epoch: u64,
) -> Result<Vec<Held>, StorageError> {
    let rows = tx.query(
        "SELECT instance, commitment, at, names FROM sas_held \
         WHERE group_id = ? AND peer = ? AND epoch = ? ORDER BY at, rowid",
        &[t(group_id), t(peer), epoch_value(epoch)?],
    )?;
    rows.iter()
        .map(|r| {
            Ok(Held {
                group_id: group_id.to_owned(),
                peer: peer.to_owned(),
                instance: text(&r[0], "sas_held.instance")?,
                epoch,
                commitment: blob(&r[1], "sas_held.commitment")?,
                at: int(&r[2], "sas_held.at")?,
                names: int(&r[3], "sas_held.names")? != 0,
            })
        })
        .collect()
}

/// The members of active groups with a commitment held that came after
/// `since`: the group, the identity and when the first of its instances
/// asked. Oldest first, at most `limit`.
///
/// # Errors
///
/// [`StorageError::Backend`].
#[cfg(all(feature = "sqlite", any(test, not(feature = "native"))))]
pub(crate) fn asking(
    tx: &dyn Tx,
    since: i64,
    limit: i64,
) -> Result<Vec<(String, String, i64)>, StorageError> {
    let rows = tx.query(
        "SELECT h.group_id, h.peer, MIN(h.at) FROM sas_held h \
         JOIN groups g ON g.group_id = h.group_id AND g.status = 'active' WHERE h.at > ? \
         GROUP BY h.group_id, h.peer ORDER BY MIN(h.at), h.group_id, h.peer LIMIT ?",
        &[SqlValue::Integer(since), SqlValue::Integer(limit)],
    )?;
    rows.iter()
        .map(|r| {
            let group = text(&r[0], "sas_held.group_id")?;
            let peer = text(&r[1], "sas_held.peer")?;
            Ok((group, peer, int(&r[2], "sas_held.at")?))
        })
        .collect()
}

/// Forget the commitment held of `peer`'s `instance`, if it is `commitment`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_held(
    tx: &mut dyn Tx,
    group_id: &str,
    (peer, instance): (&str, &str),
    commitment: &[u8],
) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM sas_held \
         WHERE group_id = ? AND peer = ? AND instance = ? AND commitment = ?",
        &[
            t(group_id),
            t(peer),
            t(instance),
            SqlValue::Blob(commitment.to_vec()),
        ],
    )
    .map(drop)
}

/// Whether a commitment of `peer`'s `instance` is held.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn holds(
    tx: &dyn Tx,
    group_id: &str,
    (peer, instance): (&str, &str),
) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT 1 FROM sas_held WHERE group_id = ? AND peer = ? AND instance = ?",
        &[t(group_id), t(peer), t(instance)],
    )?;
    Ok(!rows.is_empty())
}

/// Forget what is held of `peer`'s `instance`: it committed again, or
/// revealed.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_held_of(
    tx: &mut dyn Tx,
    group_id: &str,
    (peer, instance): (&str, &str),
) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM sas_held WHERE group_id = ? AND peer = ? AND instance = ?",
        &[t(group_id), t(peer), t(instance)],
    )
    .map(drop)
}

/// Forget the commitments held in another epoch than `epoch`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_held_outside(
    tx: &mut dyn Tx,
    group_id: &str,
    epoch: u64,
) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM sas_held WHERE group_id = ? AND epoch <> ?",
        &[t(group_id), epoch_value(epoch)?],
    )
    .map(drop)
}

/// Forget the commitments held for `ttl` seconds or more at `now`. One from
/// after `now` (the clock was set back) counts from now. Returns when the
/// next one is due.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn expire_held(tx: &mut dyn Tx, now: i64, ttl: i64) -> Result<Option<i64>, StorageError> {
    let now = SqlValue::Integer(now);
    tx.execute(
        "UPDATE sas_held SET at = ? WHERE at > ?",
        &[now.clone(), now.clone()],
    )?;
    tx.execute(
        "DELETE FROM sas_held WHERE at <= ? - ?",
        &[now, SqlValue::Integer(ttl)],
    )?;
    let rows = tx.query("SELECT MIN(at) FROM sas_held", &[])?;
    match rows.first().and_then(|r| r.first()) {
        None | Some(SqlValue::Null) => Ok(None),
        Some(at) => Ok(Some(int(at, "sas_held.at")? + ttl)),
    }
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
