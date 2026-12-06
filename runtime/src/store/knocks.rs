//! The knock tables, as the Python store (`agentconnect.store`) reads and
//! writes them.
//!
//! `listings_seen`: the listings this runtime inspected or knocked on, with
//! the highest `issued_at` seen for each name (the rollback mark, SPEC
//! 13.2.2) and what its owner file said (SPEC 13.2.4).

use super::{bad, int, opt_int, opt_text, t, text};
use crate::platform::{SqlValue, StorageError, Tx};

/// The most listings kept that no knock or group pins.
pub const MAX_LISTINGS_SEEN: i64 = 1024;

/// A listing this runtime saw.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeenRow {
    /// Its directory.
    pub directory: String,
    /// Its name.
    pub name: String,
    /// The rollback mark: the highest `issued_at` seen for the name.
    pub hw_issued_at: Option<i64>,
    /// See `hw_issued_at`: the identity that signed it.
    pub hw_identity: Option<String>,
    /// The listing's last bytes seen.
    pub last: Option<Vec<u8>>,
    /// The last owner-file fetch that vouched.
    pub last_vouched_at: Option<i64>,
    /// The last negative fetch: when.
    pub last_negative_at: Option<i64>,
    /// See `last_negative_at`: `does_not_vouch` or `revoked`.
    pub last_negative: Option<String>,
    /// The latest fetch: when.
    pub latest_at: Option<i64>,
    /// See `latest_at`: what it said.
    pub latest: Option<String>,
    /// When it was last seen.
    pub seen_at: i64,
}

const COLUMNS: &str = "directory, name, hw_issued_at, hw_identity, last, last_vouched_at, \
                       last_negative_at, last_negative, latest_at, latest, seen_at";

/// A listing is kept whatever its age while a knock on it is kept, or it is
/// in a group with this runtime.
const UNPINNED: &str = "NOT EXISTS (SELECT 1 FROM knocks k WHERE k.directory = \
                        listings_seen.directory AND k.name = listings_seen.name) AND NOT EXISTS \
                        (SELECT 1 FROM listed_peers p WHERE p.directory = listings_seen.directory \
                        AND p.name = listings_seen.name)";

fn opt_i(v: Option<i64>) -> SqlValue {
    v.map_or(SqlValue::Null, SqlValue::Integer)
}

fn opt_t(v: Option<&str>) -> SqlValue {
    v.map_or(SqlValue::Null, t)
}

/// The listing `name` on `directory`, if this runtime saw it.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn seen(tx: &dyn Tx, directory: &str, name: &str) -> Result<Option<SeenRow>, StorageError> {
    let rows = tx.query(
        &format!("SELECT {COLUMNS} FROM listings_seen WHERE directory = ? AND name = ?"),
        &[t(directory), t(name)],
    )?;
    rows.first()
        .map(|r| {
            let w = "listings_seen";
            Ok(SeenRow {
                directory: text(&r[0], w)?,
                name: text(&r[1], w)?,
                hw_issued_at: opt_int(&r[2], w)?,
                hw_identity: opt_text(&r[3], w)?,
                last: match &r[4] {
                    SqlValue::Null => None,
                    SqlValue::Blob(b) => Some(b.clone()),
                    _ => return Err(bad(w)),
                },
                last_vouched_at: opt_int(&r[5], w)?,
                last_negative_at: opt_int(&r[6], w)?,
                last_negative: opt_text(&r[7], w)?,
                latest_at: opt_int(&r[8], w)?,
                latest: opt_text(&r[9], w)?,
                seen_at: int(&r[10], w)?,
            })
        })
        .transpose()
}

/// Record a listing this runtime saw (`put_listing_seen`). The listings it
/// knocked on (a knock row is kept a week after it ends) or is in a group
/// with are kept; of the others (inspected only), the
/// [`MAX_LISTINGS_SEEN`] most recent, none seen before `keep_since`. So
/// inspecting many listings can't push out the rollback mark of one that
/// matters.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn put_seen(tx: &mut dyn Tx, row: &SeenRow, keep_since: i64) -> Result<(), StorageError> {
    tx.execute(
        &format!(
            "INSERT OR REPLACE INTO listings_seen ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ),
        &[
            t(&row.directory),
            t(&row.name),
            opt_i(row.hw_issued_at),
            opt_t(row.hw_identity.as_deref()),
            row.last.clone().map_or(SqlValue::Null, SqlValue::Blob),
            opt_i(row.last_vouched_at),
            opt_i(row.last_negative_at),
            opt_t(row.last_negative.as_deref()),
            opt_i(row.latest_at),
            opt_t(row.latest.as_deref()),
            SqlValue::Integer(row.seen_at),
        ],
    )?;
    tx.execute(
        &format!("DELETE FROM listings_seen WHERE seen_at < ? AND {UNPINNED}"),
        &[SqlValue::Integer(keep_since)],
    )?;
    tx.execute(
        &format!(
            "DELETE FROM listings_seen WHERE {UNPINNED} AND rowid NOT IN (SELECT rowid FROM \
             listings_seen WHERE {UNPINNED} ORDER BY seen_at DESC, rowid DESC LIMIT ?)"
        ),
        &[SqlValue::Integer(MAX_LISTINGS_SEEN)],
    )
    .map(drop)
}
