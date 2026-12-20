//! The introductions table (ADR-007 Decision 5, SPEC §7.3), as the Python
//! store (`agentconnect.store`) reads and writes it: each checked
//! introduction this daemon received, `unused` until a decision uses it or
//! something voids it. A row is also the ledger entry for its `intro_id`,
//! kept until 300 seconds past its expiry so that a replay is refused.

use super::{bad, int, opt_text, t, text};
use crate::platform::{SqlValue, StorageError, Tx};

const COLUMNS: &str = "intro_id, group_id, introducer, instance_id, introduced, issued_at, \
     expires_at, origin, object, sig_key, received_at, status, request_id";

/// An introduction as the store keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntroductionRow {
    /// Its id, base64url: the ledger's key.
    pub intro_id: String,
    /// The group of two it came in.
    pub group_id: String,
    /// Who introduced.
    pub introducer: String,
    /// The introducer's instance that signed it, 16 lowercase hex.
    pub instance_id: String,
    /// The identity introduced.
    pub introduced: String,
    /// The introducer's clock when it was made.
    pub issued_at: i64,
    /// When it lapses.
    pub expires_at: i64,
    /// `human` or `agent`: who asked for it on the introducer's side.
    pub origin: String,
    /// The signed object, as it was verified.
    pub object: Vec<u8>,
    /// The key it verified under.
    pub sig_key: Vec<u8>,
    /// This daemon's clock when it was kept.
    pub received_at: i64,
    /// `unused`, `used` or `void`.
    pub status: String,
    /// The request that used it.
    pub request_id: Option<String>,
}

fn blob(v: &SqlValue, what: &str) -> Result<Vec<u8>, StorageError> {
    match v {
        SqlValue::Blob(b) => Ok(b.clone()),
        _ => Err(bad(what)),
    }
}

fn row(r: &[SqlValue]) -> Result<IntroductionRow, StorageError> {
    let what = "introductions";
    Ok(IntroductionRow {
        intro_id: text(&r[0], what)?,
        group_id: text(&r[1], what)?,
        introducer: text(&r[2], what)?,
        instance_id: text(&r[3], what)?,
        introduced: text(&r[4], what)?,
        issued_at: int(&r[5], what)?,
        expires_at: int(&r[6], what)?,
        origin: text(&r[7], what)?,
        object: blob(&r[8], what)?,
        sig_key: blob(&r[9], what)?,
        received_at: int(&r[10], what)?,
        status: text(&r[11], what)?,
        request_id: opt_text(&r[12], what)?,
    })
}

fn rows(
    tx: &dyn Tx,
    filter: &str,
    params: &[SqlValue],
) -> Result<Vec<IntroductionRow>, StorageError> {
    tx.query(
        &format!(
            "SELECT {COLUMNS} FROM introductions WHERE {filter} ORDER BY received_at, intro_id"
        ),
        params,
    )?
    .iter()
    .map(|r| row(r))
    .collect()
}

fn count(tx: &dyn Tx, sql: &str, params: &[SqlValue]) -> Result<i64, StorageError> {
    tx.query(sql, params)?
        .first()
        .map_or(Ok(0), |r| int(&r[0], "introductions"))
}

fn changed(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Keep a checked introduction (`add_introduction`). Its row is also the
/// ledger entry for its `intro_id`.
///
/// # Errors
///
/// [`StorageError::Backend`], also for an `intro_id` already kept.
pub fn add(tx: &mut dyn Tx, r: &IntroductionRow) -> Result<(), StorageError> {
    tx.execute(
        &format!(
            "INSERT INTO introductions ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ),
        &[
            t(&r.intro_id),
            t(&r.group_id),
            t(&r.introducer),
            t(&r.instance_id),
            t(&r.introduced),
            SqlValue::Integer(r.issued_at),
            SqlValue::Integer(r.expires_at),
            t(&r.origin),
            SqlValue::Blob(r.object.clone()),
            SqlValue::Blob(r.sig_key.clone()),
            SqlValue::Integer(r.received_at),
            t(&r.status),
            r.request_id.as_deref().map_or(SqlValue::Null, t),
        ],
    )
    .map(drop)
}

/// The introduction `intro_id`, if kept (`introduction`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn get(tx: &dyn Tx, intro_id: &str) -> Result<Option<IntroductionRow>, StorageError> {
    Ok(rows(tx, "intro_id = ?", &[t(intro_id)])?.into_iter().next())
}

/// Ledger entries still kept at `now`: until `expires_at + 300`
/// (`introductions_count`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn count_kept(tx: &dyn Tx, now: i64) -> Result<i64, StorageError> {
    count(
        tx,
        "SELECT COUNT(*) FROM introductions WHERE expires_at + 300 > ?",
        &[SqlValue::Integer(now)],
    )
}

/// When the next ledger entry may go: its `expires_at + 300`
/// (`next_introduction_purge`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn next_purge(tx: &dyn Tx) -> Result<Option<i64>, StorageError> {
    let rows = tx.query("SELECT MIN(expires_at) + 300 FROM introductions", &[])?;
    match rows.first().map(|r| &r[0]) {
        None | Some(SqlValue::Null) => Ok(None),
        Some(v) => int(v, "introductions").map(Some),
    }
}

/// The unused, unexpired introductions of `introduced`
/// (`unused_introductions`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn unused_of(
    tx: &dyn Tx,
    introduced: &str,
    now: i64,
) -> Result<Vec<IntroductionRow>, StorageError> {
    rows(
        tx,
        "introduced = ? AND status = 'unused' AND expires_at > ?",
        &[t(introduced), SqlValue::Integer(now)],
    )
}

/// Ledger entries `introducer` holds at `now`, whatever their status
/// (`introductions_from`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn count_from(tx: &dyn Tx, introducer: &str, now: i64) -> Result<i64, StorageError> {
    count(
        tx,
        "SELECT COUNT(*) FROM introductions WHERE introducer = ? AND expires_at + 300 > ?",
        &[t(introducer), SqlValue::Integer(now)],
    )
}

/// How many unused, unexpired introductions `introducer` has waiting
/// (`unused_from`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn unused_from(tx: &dyn Tx, introducer: &str, now: i64) -> Result<i64, StorageError> {
    count(
        tx,
        "SELECT COUNT(*) FROM introductions \
         WHERE introducer = ? AND status = 'unused' AND expires_at > ?",
        &[t(introducer), SqlValue::Integer(now)],
    )
}

/// Move an introduction from `expect` to `status` (`used`, with the request
/// that used it, or `void`): `false` if it had moved on
/// (`set_introduction_status`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_status(
    tx: &mut dyn Tx,
    intro_id: &str,
    status: &str,
    request_id: Option<&str>,
    expect: &str,
) -> Result<bool, StorageError> {
    let done = tx.execute(
        "UPDATE introductions SET status = ?, request_id = COALESCE(?, request_id) \
         WHERE intro_id = ? AND status = ?",
        &[
            t(status),
            request_id.map_or(SqlValue::Null, t),
            t(intro_id),
            t(expect),
        ],
    )?;
    Ok(done.changes == 1)
}

/// Which unused introductions [`void`] voids: those that match every field
/// given.
#[derive(Clone, Copy, Debug, Default)]
pub struct Void<'a> {
    /// The group they came in.
    pub group_id: Option<&'a str>,
    /// Who introduced.
    pub introducer: Option<&'a str>,
    /// Whom they introduced.
    pub introduced: Option<&'a str>,
    /// The introducer's instance that signed them.
    pub instance_id: Option<&'a str>,
}

/// Void the unused introductions that match `which`, and how many
/// (`void_introductions`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn void(tx: &mut dyn Tx, which: Void<'_>) -> Result<i64, StorageError> {
    let mut clauses = vec!["status = 'unused'".to_owned()];
    let mut params = Vec::new();
    for (column, value) in [
        ("group_id", which.group_id),
        ("introducer", which.introducer),
        ("introduced", which.introduced),
        ("instance_id", which.instance_id),
    ] {
        if let Some(v) = value {
            clauses.push(format!("{column} = ?"));
            params.push(t(v));
        }
    }
    let sql = format!(
        "UPDATE introductions SET status = 'void' WHERE {}",
        clauses.join(" AND ")
    );
    Ok(changed(tx.execute(&sql, &params)?.changes))
}

/// Forget the introductions received in `group_id`, and how many
/// (`forget_group_introductions`): a rejoin keeps none of the old
/// membership's trust.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_group(tx: &mut dyn Tx, group_id: &str) -> Result<i64, StorageError> {
    let done = tx.execute(
        "DELETE FROM introductions WHERE group_id = ?",
        &[SqlValue::Text(group_id.to_owned())],
    )?;
    Ok(changed(done.changes))
}

/// Forget the introductions that expired before `expired_before`, and how
/// many (`purge_introductions`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purge(tx: &mut dyn Tx, expired_before: i64) -> Result<i64, StorageError> {
    let done = tx.execute(
        "DELETE FROM introductions WHERE expires_at < ?",
        &[SqlValue::Integer(expired_before)],
    )?;
    Ok(changed(done.changes))
}
