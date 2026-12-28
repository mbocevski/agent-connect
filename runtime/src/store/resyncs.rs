//! The `resyncs` table: what this instance asked of a group that it fell out
//! of, and when ([`crate::resync`]). A row stays after the live request went,
//! so that a restart doesn't begin the times again.

use super::{bad, int, opt_int, t, text};
use crate::platform::{SqlValue, StorageError, Tx};
use crate::resync::Asked;

/// A request that can still be answered, as it goes out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Live {
    /// The envelope's `epoch`.
    pub epoch: i64,
    /// The envelope's `ct`: sealed, and the same each time it is sent.
    pub ct: Vec<u8>,
    /// The SHA-256 of the request, which every member knows it by.
    pub digest: [u8; 32],
    /// When it expires, in unix seconds.
    pub expires_at: i64,
}

/// What was asked of a group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resync {
    /// The live request, if there is one.
    pub live: Option<Live>,
    /// The times.
    pub asked: Asked,
}

const COLUMNS: &str = "epoch, ct, digest, expires_at, made, made_at, sent_at, replaced_at, early";

/// What was asked of `group_id`, if anything was.
///
/// # Errors
///
/// [`StorageError::Backend`], and [`StorageError::Corrupt`] for a row this
/// can't read.
pub fn get(tx: &dyn Tx, group_id: &str) -> Result<Option<Resync>, StorageError> {
    let sql = format!("SELECT {COLUMNS} FROM resyncs WHERE group_id = ?");
    let rows = tx.query(&sql, &[t(group_id)])?;
    rows.first().map(|r| read(r)).transpose()
}

/// The groups with a live request that hasn't expired at `now`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn live_groups(tx: &dyn Tx, now: i64) -> Result<Vec<String>, StorageError> {
    let sql = "SELECT group_id FROM resyncs WHERE expires_at > ? ORDER BY group_id";
    let rows = tx.query(sql, &[SqlValue::Integer(now)])?;
    rows.iter()
        .map(|r| text(&r[0], "resyncs.group_id"))
        .collect()
}

/// Keep `resync` as what was asked of `group_id`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn put(tx: &mut dyn Tx, group_id: &str, resync: &Resync) -> Result<(), StorageError> {
    let some = |n: Option<i64>| n.map_or(SqlValue::Null, SqlValue::Integer);
    let live = resync.live.as_ref();
    let bytes = |b: Option<Vec<u8>>| b.map_or(SqlValue::Null, SqlValue::Blob);
    let asked = &resync.asked;
    let sql = format!(
        "INSERT OR REPLACE INTO resyncs (group_id, {COLUMNS}) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    );
    let early = serde_json::Value::from(asked.early.clone()).to_string();
    tx.execute(
        &sql,
        &[
            t(group_id),
            some(live.map(|l| l.epoch)),
            bytes(live.map(|l| l.ct.clone())),
            bytes(live.map(|l| l.digest.to_vec())),
            some(live.map(|l| l.expires_at)),
            SqlValue::Integer(i64::from(asked.made)),
            some(asked.made_at),
            some(asked.sent_at),
            some(asked.replaced_at),
            t(&early),
        ],
    )
    .map(drop)
}

/// The group is back in step, or gone: nothing is asked of it any more.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn delete(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    tx.execute("DELETE FROM resyncs WHERE group_id = ?", &[t(group_id)])
        .map(drop)
}

fn read(r: &[SqlValue]) -> Result<Resync, StorageError> {
    let live = match (&r[0], &r[1], &r[2], &r[3]) {
        (SqlValue::Null, SqlValue::Null, SqlValue::Null, SqlValue::Null) => None,
        (epoch, SqlValue::Blob(ct), SqlValue::Blob(digest), expires_at) => Some(Live {
            epoch: int(epoch, "resyncs.epoch")?,
            ct: ct.clone(),
            digest: (digest.as_slice().try_into()).map_err(|_| bad("resyncs.digest"))?,
            expires_at: int(expires_at, "resyncs.expires_at")?,
        }),
        _ => return Err(bad("resyncs.ct")),
    };
    let early = text(&r[8], "resyncs.early")?;
    Ok(Resync {
        live,
        asked: Asked {
            made: u32::try_from(int(&r[4], "resyncs.made")?).map_err(|_| bad("resyncs.made"))?,
            made_at: opt_int(&r[5], "resyncs.made_at")?,
            sent_at: opt_int(&r[6], "resyncs.sent_at")?,
            replaced_at: opt_int(&r[7], "resyncs.replaced_at")?,
            early: serde_json::from_str(&early).map_err(|_| bad("resyncs.early"))?,
        },
    })
}
