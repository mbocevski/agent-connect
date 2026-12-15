//! The door owner's checks of owner-domain claims (SPEC §6.6.4, §13.2.4):
//! the `owner_domain_fetches` and `owner_domain_history` tables as the
//! Python store (`agentconnect.store`) reads and writes them.
//!
//! A fetch row is the latest fetch of a domain's owner file: its bytes, or
//! why there are none. A history row is what those fetches said about one
//! identity in one listing (a file vouches per listing), folded as the
//! core's `OwnerChecks` folds them, and when the human was told it stopped
//! vouching.

use super::{int, opt_int, opt_text, t};
use crate::platform::{SqlValue, StorageError, Tx};

/// The latest fetch of a domain's owner file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerDomainFetch {
    /// The domain.
    pub domain: String,
    /// When it was fetched (unix seconds).
    pub fetched_at: i64,
    /// The file, if one was read.
    pub data: Option<Vec<u8>>,
    /// Why there is none.
    pub failure: Option<String>,
    /// When the human was last told a fetch failed.
    pub failure_told_at: Option<i64>,
}

/// What the fetches said about one identity in one listing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnerDomainHistory {
    /// The last fetch that vouched (unix seconds).
    pub last_vouched_at: Option<i64>,
    /// The last negative fetch: when, and `does_not_vouch` or `revoked`.
    pub last_negative_at: Option<i64>,
    /// See `last_negative_at`.
    pub last_negative: Option<String>,
    /// The latest fetch: when, and what it said.
    pub latest_at: Option<i64>,
    /// See `latest_at`.
    pub latest: Option<String>,
    /// When the human heard the file stopped vouching.
    pub revoked_told_at: Option<i64>,
}

/// `(domain, identity, directory, name)`: a file vouches for an identity per
/// listing, so every verdict is kept per listing.
pub type Key<'a> = (&'a str, &'a str, &'a str, &'a str);

fn opt_blob(v: &SqlValue, what: &str) -> Result<Option<Vec<u8>>, StorageError> {
    match v {
        SqlValue::Null => Ok(None),
        SqlValue::Blob(b) => Ok(Some(b.clone())),
        _ => Err(super::bad(what)),
    }
}

fn opt_i(v: Option<i64>) -> SqlValue {
    v.map_or(SqlValue::Null, SqlValue::Integer)
}

fn opt_t(v: Option<&str>) -> SqlValue {
    v.map_or(SqlValue::Null, t)
}

/// The latest fetch of `domain`'s owner file, if any.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn fetch(tx: &dyn Tx, domain: &str) -> Result<Option<OwnerDomainFetch>, StorageError> {
    let rows = tx.query(
        "SELECT fetched_at, data, failure, failure_told_at FROM owner_domain_fetches \
         WHERE domain = ?",
        &[t(domain)],
    )?;
    rows.first()
        .map(|r| {
            Ok(OwnerDomainFetch {
                domain: domain.to_owned(),
                fetched_at: int(&r[0], "owner_domain_fetches.fetched_at")?,
                data: opt_blob(&r[1], "owner_domain_fetches.data")?,
                failure: opt_text(&r[2], "owner_domain_fetches.failure")?,
                failure_told_at: opt_int(&r[3], "owner_domain_fetches.failure_told_at")?,
            })
        })
        .transpose()
}

/// Record a fetch of `domain`'s file, replacing the one before (when the
/// human was told of a failure is kept).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn put_fetch(
    tx: &mut dyn Tx,
    domain: &str,
    fetched_at: i64,
    data: Option<&[u8]>,
    failure: Option<&str>,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO owner_domain_fetches (domain, fetched_at, data, failure) \
         VALUES (?, ?, ?, ?) ON CONFLICT (domain) DO UPDATE SET \
         fetched_at = excluded.fetched_at, data = excluded.data, failure = excluded.failure",
        &[
            t(domain),
            SqlValue::Integer(fetched_at),
            data.map_or(SqlValue::Null, |d| SqlValue::Blob(d.to_vec())),
            opt_t(failure),
        ],
    )
    .map(drop)
}

/// The human was told at `at` that `domain`'s fetch failed.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn told_failure(tx: &mut dyn Tx, domain: &str, at: i64) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE owner_domain_fetches SET failure_told_at = ? WHERE domain = ?",
        &[SqlValue::Integer(at), t(domain)],
    )
    .map(drop)
}

/// The history of `key`, if there is one.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn history(tx: &dyn Tx, key: Key<'_>) -> Result<Option<OwnerDomainHistory>, StorageError> {
    let (domain, identity, directory, name) = key;
    let rows = tx.query(
        "SELECT last_vouched_at, last_negative_at, last_negative, latest_at, latest, \
         revoked_told_at FROM owner_domain_history \
         WHERE domain = ? AND identity = ? AND directory = ? AND name = ?",
        &[t(domain), t(identity), t(directory), t(name)],
    )?;
    rows.first()
        .map(|r| {
            let w = "owner_domain_history";
            Ok(OwnerDomainHistory {
                last_vouched_at: opt_int(&r[0], w)?,
                last_negative_at: opt_int(&r[1], w)?,
                last_negative: opt_text(&r[2], w)?,
                latest_at: opt_int(&r[3], w)?,
                latest: opt_text(&r[4], w)?,
                revoked_told_at: opt_int(&r[5], w)?,
            })
        })
        .transpose()
}

/// Forget history rows whose last activity is older than `before`,
/// except those an open connection or a knock still being decided rests on
/// (`purge_owner_domain_history`). A knock evaluates its identity whether
/// or not the domain vouches for it, and identities are free to make, so
/// rows would otherwise only grow.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purge_history(tx: &mut dyn Tx, before: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM owner_domain_history WHERE \
         MAX(COALESCE(last_vouched_at, 0), COALESCE(last_negative_at, 0), \
         COALESCE(latest_at, 0), COALESCE(revoked_told_at, 0)) < ? \
         AND NOT EXISTS (SELECT 1 FROM auto_connections c WHERE c.ended_at IS NULL \
         AND c.owner_domain = owner_domain_history.domain \
         AND c.identity = owner_domain_history.identity \
         AND c.directory = owner_domain_history.directory \
         AND c.name = owner_domain_history.name) \
         AND NOT EXISTS (SELECT 1 FROM knock_requests r \
         WHERE r.status IN ('pending', 'auto', 'approving', 'checking') \
         AND r.owner_domain = owner_domain_history.domain \
         AND r.identity = owner_domain_history.identity \
         AND r.directory = owner_domain_history.directory \
         AND r.name = owner_domain_history.name)",
        &[SqlValue::Integer(before)],
    )
    .map(drop)
}

/// Insert or replace the history of `key`, every column.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn put_history(
    tx: &mut dyn Tx,
    key: Key<'_>,
    history: &OwnerDomainHistory,
) -> Result<(), StorageError> {
    let (domain, identity, directory, name) = key;
    tx.execute(
        "INSERT INTO owner_domain_history (domain, identity, directory, name, \
         last_vouched_at, last_negative_at, last_negative, latest_at, latest, revoked_told_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (domain, identity, directory, name) DO UPDATE SET \
         last_vouched_at = excluded.last_vouched_at, \
         last_negative_at = excluded.last_negative_at, \
         last_negative = excluded.last_negative, latest_at = excluded.latest_at, \
         latest = excluded.latest, revoked_told_at = excluded.revoked_told_at",
        &[
            t(domain),
            t(identity),
            t(directory),
            t(name),
            opt_i(history.last_vouched_at),
            opt_i(history.last_negative_at),
            opt_t(history.last_negative.as_deref()),
            opt_i(history.latest_at),
            opt_t(history.latest.as_deref()),
            opt_i(history.revoked_told_at),
        ],
    )
    .map(drop)
}
