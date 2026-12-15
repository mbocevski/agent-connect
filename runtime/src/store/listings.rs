//! The owner's listings (SPEC §13.2, `docs/discovery.md`): the `listings`
//! table as the Python store (`agentconnect.store`) reads and writes it.
//!
//! One row per `(directory, name)`: the text the human approved and its
//! token, what was last published, what is waiting to be, and the renewal
//! and retry state. Rows are never deleted: `max_signed_seq` must outlive a
//! withdrawal, so a later listing is never signed with a `seq` the
//! directory has seen.

use super::{int, opt_int, opt_text, t, text};
use crate::platform::{SqlValue, StorageError, Tx};

/// A row of `listings`, every column (`agentconnect.store.LISTING_COLUMNS`).
#[derive(Clone, PartialEq, Eq)]
pub struct ListingRow {
    /// The directory's canonical host.
    pub directory: String,
    /// The listing's name there.
    pub name: String,
    /// `publishing`, `published`, `refused`, `withdrawing`, `withdrawn` or
    /// another step.
    pub state: String,
    /// The text the human approved, as JSON text.
    pub content: String,
    /// The directory's token for the name.
    pub token: String,
    /// When the token expires (unix seconds).
    pub token_expires_at: i64,
    /// The owner domain the listing claims, if any.
    pub owner_domain: Option<String>,
    /// The `seq` of the listing last signed.
    pub seq: i64,
    /// The highest `seq` ever signed for this name.
    pub max_signed_seq: i64,
    /// The signed listing the directory took.
    pub published: Option<Vec<u8>>,
    /// Its SHA-256, hex.
    pub published_sha256: Option<String>,
    /// When it was taken (unix seconds).
    pub published_at: Option<i64>,
    /// A signed listing not yet taken.
    pub pending: Option<Vec<u8>>,
    /// The door that listing names.
    pub pending_door: Option<String>,
    /// The owner state the directory last reported (information only).
    pub owner_state: Option<String>,
    /// When to renew (unix seconds).
    pub next_renewal_at: Option<i64>,
    /// When to try again after a failure (unix seconds).
    pub retry_at: Option<i64>,
    /// Failed attempts in a row.
    pub attempts: i64,
    /// Since when attempts have failed (unix seconds).
    pub failing_since: Option<i64>,
    /// Since when the published listing is stale (unix seconds).
    pub stale_since: Option<i64>,
    /// The last failure's code and when.
    pub last_error: Option<String>,
    /// Whether the human was told the token expires soon: 0 or 1.
    pub token_warned: i64,
    /// The state to go back to if a publish fails.
    pub restore_state: Option<String>,
    /// The renewal time to go back to with it.
    pub restore_renewal_at: Option<i64>,
    /// When the row was made (unix seconds).
    pub created_at: i64,
    /// When it last changed (unix seconds).
    pub updated_at: i64,
}

crate::redact::redacting_debug!(ListingRow {
    shown: [
        directory,
        name,
        state,
        content,
        token_expires_at,
        owner_domain,
        seq,
        max_signed_seq,
        published,
        published_sha256,
        published_at,
        pending,
        pending_door,
        owner_state,
        next_renewal_at,
        retry_at,
        attempts,
        failing_since,
        stale_since,
        last_error,
        token_warned,
        restore_state,
        restore_renewal_at,
        created_at,
        updated_at
    ],
    hidden: [token],
});

/// The columns, in the order [`ListingRow`] reads them.
pub const COLUMNS: [&str; 26] = [
    "directory",
    "name",
    "state",
    "content",
    "token",
    "token_expires_at",
    "owner_domain",
    "seq",
    "max_signed_seq",
    "published",
    "published_sha256",
    "published_at",
    "pending",
    "pending_door",
    "owner_state",
    "next_renewal_at",
    "retry_at",
    "attempts",
    "failing_since",
    "stale_since",
    "last_error",
    "token_warned",
    "restore_state",
    "restore_renewal_at",
    "created_at",
    "updated_at",
];

fn opt_blob(v: &SqlValue, what: &str) -> Result<Option<Vec<u8>>, StorageError> {
    match v {
        SqlValue::Null => Ok(None),
        SqlValue::Blob(b) => Ok(Some(b.clone())),
        _ => Err(super::bad(what)),
    }
}

fn row(r: &[SqlValue]) -> Result<ListingRow, StorageError> {
    Ok(ListingRow {
        directory: text(&r[0], "listings.directory")?,
        name: text(&r[1], "listings.name")?,
        state: text(&r[2], "listings.state")?,
        content: text(&r[3], "listings.content")?,
        token: text(&r[4], "listings.token")?,
        token_expires_at: int(&r[5], "listings.token_expires_at")?,
        owner_domain: opt_text(&r[6], "listings.owner_domain")?,
        seq: int(&r[7], "listings.seq")?,
        max_signed_seq: int(&r[8], "listings.max_signed_seq")?,
        published: opt_blob(&r[9], "listings.published")?,
        published_sha256: opt_text(&r[10], "listings.published_sha256")?,
        published_at: opt_int(&r[11], "listings.published_at")?,
        pending: opt_blob(&r[12], "listings.pending")?,
        pending_door: opt_text(&r[13], "listings.pending_door")?,
        owner_state: opt_text(&r[14], "listings.owner_state")?,
        next_renewal_at: opt_int(&r[15], "listings.next_renewal_at")?,
        retry_at: opt_int(&r[16], "listings.retry_at")?,
        attempts: int(&r[17], "listings.attempts")?,
        failing_since: opt_int(&r[18], "listings.failing_since")?,
        stale_since: opt_int(&r[19], "listings.stale_since")?,
        last_error: opt_text(&r[20], "listings.last_error")?,
        token_warned: int(&r[21], "listings.token_warned")?,
        restore_state: opt_text(&r[22], "listings.restore_state")?,
        restore_renewal_at: opt_int(&r[23], "listings.restore_renewal_at")?,
        created_at: int(&r[24], "listings.created_at")?,
        updated_at: int(&r[25], "listings.updated_at")?,
    })
}

fn opt_t(v: Option<&str>) -> SqlValue {
    v.map_or(SqlValue::Null, t)
}

fn opt_i(v: Option<i64>) -> SqlValue {
    v.map_or(SqlValue::Null, SqlValue::Integer)
}

fn opt_b(v: Option<&[u8]>) -> SqlValue {
    v.map_or(SqlValue::Null, |b| SqlValue::Blob(b.to_vec()))
}

fn values(r: &ListingRow) -> [SqlValue; 26] {
    [
        t(&r.directory),
        t(&r.name),
        t(&r.state),
        t(&r.content),
        t(&r.token),
        SqlValue::Integer(r.token_expires_at),
        opt_t(r.owner_domain.as_deref()),
        SqlValue::Integer(r.seq),
        SqlValue::Integer(r.max_signed_seq),
        opt_b(r.published.as_deref()),
        opt_t(r.published_sha256.as_deref()),
        opt_i(r.published_at),
        opt_b(r.pending.as_deref()),
        opt_t(r.pending_door.as_deref()),
        opt_t(r.owner_state.as_deref()),
        opt_i(r.next_renewal_at),
        opt_i(r.retry_at),
        SqlValue::Integer(r.attempts),
        opt_i(r.failing_since),
        opt_i(r.stale_since),
        opt_t(r.last_error.as_deref()),
        SqlValue::Integer(r.token_warned),
        opt_t(r.restore_state.as_deref()),
        opt_i(r.restore_renewal_at),
        SqlValue::Integer(r.created_at),
        SqlValue::Integer(r.updated_at),
    ]
}

fn select(filter: &str) -> String {
    format!("SELECT {} FROM listings {filter}", COLUMNS.join(", "))
}

/// The listing `name` at `directory`, if any.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn get(tx: &dyn Tx, directory: &str, name: &str) -> Result<Option<ListingRow>, StorageError> {
    let rows = tx.query(
        &select("WHERE directory = ? AND name = ?"),
        &[t(directory), t(name)],
    )?;
    rows.first().map(|r| row(r)).transpose()
}

/// The listing at `directory` under `name`, which must exist: a row the
/// caller just read or wrote (listings are never deleted).
///
/// # Errors
///
/// [`StorageError::Backend`], also when there is no such row.
pub fn get_existing(tx: &dyn Tx, directory: &str, name: &str) -> Result<ListingRow, StorageError> {
    get(tx, directory, name)?.ok_or_else(|| StorageError::Backend("no such listing".into()))
}

/// Every listing, the most recently changed first (as `Store.listings`).
///
/// # Errors
///
/// As [`get`].
pub fn all(tx: &dyn Tx) -> Result<Vec<ListingRow>, StorageError> {
    tx.query(&select("ORDER BY updated_at DESC, created_at DESC"), &[])?
        .iter()
        .map(|r| row(r))
        .collect()
}

/// Insert `row`, or replace the row of its `(directory, name)` whole.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn put(tx: &mut dyn Tx, row: &ListingRow) -> Result<(), StorageError> {
    let sql = format!(
        "INSERT OR REPLACE INTO listings ({}) VALUES ({})",
        COLUMNS.join(", "),
        ["?"; 26].join(", ")
    );
    tx.execute(&sql, &values(row)).map(drop)
}

/// Set `fields` (column, value) of the listing `name` at `directory`; no
/// row is no change. The key columns can't be set.
///
/// # Errors
///
/// [`StorageError::Backend`] for a column that isn't one of [`COLUMNS`] or
/// is a key, for no fields at all, and from the database.
pub fn update(
    tx: &mut dyn Tx,
    directory: &str,
    name: &str,
    fields: &[(&str, SqlValue)],
) -> Result<(), StorageError> {
    let sets = super::assignments(fields, &COLUMNS, &["directory", "name"], "listing")?;
    let mut params: Vec<SqlValue> = fields.iter().map(|(_, v)| v.clone()).collect();
    params.extend([t(directory), t(name)]);
    tx.execute(
        &format!("UPDATE listings SET {sets} WHERE directory = ? AND name = ?"),
        &params,
    )
    .map(drop)
}
