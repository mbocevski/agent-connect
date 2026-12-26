//! The knocks this runtime sent (`knocks`, SPEC 6.6.2), as the Python store
//! (`agentconnect.store`) reads and writes them: queued, then sent, until a
//! Welcome is joined, the knock lapses or it fails. Its secret (the welcome
//! secret and the KeyPackage's private keys) is kept only while it waits.

use zeroize::{Zeroize, Zeroizing};

use super::{bad, int, opt_int, opt_text, t, text};
use crate::platform::{SqlValue, StorageError, Tx};

/// The owner state of a knock or a listed peer stored before an owner check
/// counted only for the domain and key it was made for: it said that the domain
/// had vouched, which may not have been this one or for this key. It stays until
/// the domain answers a check of the same claim ([`checked_again`]). This
/// runtime's own state, none of SPEC 13.2.4's: a directory can't report it.
pub const UNCHECKED_SINCE_UPDATE: &str = "unchecked_since_update";

/// The table's columns, in the Python's order (`KNOCK_COLUMNS`).
pub const COLUMNS: [&str; 19] = [
    "knock_id",
    "directory",
    "name",
    "identity",
    "door_id",
    "listing",
    "listing_sha256",
    "owner_domain",
    "owner_state",
    "display_name",
    "msg_id",
    "ts",
    "gives_up_at",
    "created_at",
    "sent_once",
    "status",
    "reason",
    "group_id",
    "ended_at",
];

/// One knock this runtime sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SentKnock {
    /// Its id, base64.
    pub knock_id: String,
    /// The listing knocked on: its directory.
    pub directory: String,
    /// And its name.
    pub name: String,
    /// The listing's identity.
    pub identity: String,
    /// The door, base64.
    pub door_id: String,
    /// The signed listing, as verified.
    pub listing: Vec<u8>,
    /// Its SHA-256, hex.
    pub listing_sha256: String,
    /// The owner domain the listing named, if any.
    pub owner_domain: Option<String>,
    /// What its owner file said when knocked.
    pub owner_state: String,
    /// The name it was sent under.
    pub display_name: String,
    /// The relay message's id.
    pub msg_id: String,
    /// The knock's `ts`.
    pub ts: i64,
    /// When it stops waiting for a Welcome.
    pub gives_up_at: i64,
    /// When it was made.
    pub created_at: i64,
    /// Whether its frame reached the socket once.
    pub sent_once: bool,
    /// `queued`, `sent`, `joined`, `lapsed` or `failed`.
    pub status: String,
    /// Why it failed.
    pub reason: Option<String>,
    /// The group its Welcome joined.
    pub group_id: Option<String>,
    /// When it ended.
    pub ended_at: Option<i64>,
}

fn row(r: &[SqlValue]) -> Result<SentKnock, StorageError> {
    let blob = |v: &SqlValue| match v {
        SqlValue::Blob(b) => Ok(b.clone()),
        _ => Err(bad("knocks.listing")),
    };
    Ok(SentKnock {
        knock_id: text(&r[0], "knocks.knock_id")?,
        directory: text(&r[1], "knocks.directory")?,
        name: text(&r[2], "knocks.name")?,
        identity: text(&r[3], "knocks.identity")?,
        door_id: text(&r[4], "knocks.door_id")?,
        listing: blob(&r[5])?,
        listing_sha256: text(&r[6], "knocks.listing_sha256")?,
        owner_domain: opt_text(&r[7], "knocks.owner_domain")?,
        owner_state: text(&r[8], "knocks.owner_state")?,
        display_name: text(&r[9], "knocks.display_name")?,
        msg_id: text(&r[10], "knocks.msg_id")?,
        ts: int(&r[11], "knocks.ts")?,
        gives_up_at: int(&r[12], "knocks.gives_up_at")?,
        created_at: int(&r[13], "knocks.created_at")?,
        sent_once: int(&r[14], "knocks.sent_once")? != 0,
        status: text(&r[15], "knocks.status")?,
        reason: opt_text(&r[16], "knocks.reason")?,
        group_id: opt_text(&r[17], "knocks.group_id")?,
        ended_at: opt_int(&r[18], "knocks.ended_at")?,
    })
}

fn opt(v: Option<&str>) -> SqlValue {
    v.map_or(SqlValue::Null, t)
}

/// A knock this runtime sent (`queued`), with its secret (`add_knock`).
///
/// # Errors
///
/// [`StorageError::Backend`], also for a `knock_id` that is taken.
pub fn add(tx: &mut dyn Tx, k: &SentKnock, secret: &[u8]) -> Result<(), StorageError> {
    let mut params = vec![
        t(&k.knock_id),
        t(&k.directory),
        t(&k.name),
        t(&k.identity),
        t(&k.door_id),
        SqlValue::Blob(k.listing.clone()),
        t(&k.listing_sha256),
        opt(k.owner_domain.as_deref()),
        t(&k.owner_state),
        t(&k.display_name),
        t(&k.msg_id),
        SqlValue::Integer(k.ts),
        SqlValue::Integer(k.gives_up_at),
        SqlValue::Integer(k.created_at),
        t(&k.status),
        SqlValue::Blob(secret.to_vec()),
    ];
    let added = tx.execute(
        "INSERT INTO knocks (knock_id, directory, name, identity, door_id, listing, \
         listing_sha256, owner_domain, owner_state, display_name, msg_id, ts, gives_up_at, \
         created_at, status, secret) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &params,
    );
    // The copy of the secret made for the statement is wiped, not just freed.
    if let Some(SqlValue::Blob(copy)) = params.last_mut() {
        copy.zeroize();
    }
    added.map(drop)
}

/// The knock `knock_id`, if any (`knock`).
///
/// # Errors
///
/// [`StorageError::Backend`]; [`StorageError::Corrupt`] for a row that
/// can't be read.
pub fn get(tx: &dyn Tx, knock_id: &str) -> Result<Option<SentKnock>, StorageError> {
    tx.query(
        &format!(
            "SELECT {} FROM knocks WHERE knock_id = ?",
            COLUMNS.join(", ")
        ),
        &[t(knock_id)],
    )?
    .first()
    .map(|r| row(r))
    .transpose()
}

/// This runtime's knocks in these states (all, without any), oldest first
/// (`knocks`).
///
/// # Errors
///
/// [`StorageError::Backend`]; [`StorageError::Corrupt`] for a row that
/// can't be read.
pub fn in_states(tx: &dyn Tx, statuses: &[&str]) -> Result<Vec<SentKnock>, StorageError> {
    let list = serde_json::Value::from(statuses.to_vec()).to_string();
    tx.query(
        &format!(
            "SELECT {} FROM knocks WHERE ? = '[]' OR status IN \
             (SELECT value FROM json_each(?)) ORDER BY created_at, knock_id",
            COLUMNS.join(", ")
        ),
        &[t(&list), t(&list)],
    )?
    .iter()
    .map(|r| row(r))
    .collect()
}

/// Knocks made at or after `since`, on `door_id` or any (`knocks_since`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn since(tx: &dyn Tx, since: i64, door_id: Option<&str>) -> Result<i64, StorageError> {
    let rows = tx.query(
        "SELECT COUNT(*) FROM knocks WHERE created_at >= ? AND (? IS NULL OR door_id = ?)",
        &[SqlValue::Integer(since), opt(door_id), opt(door_id)],
    )?;
    rows.first().map_or(Ok(0), |r| int(&r[0], "COUNT(*)"))
}

/// The knock's frame reached the socket once (`update_knock(sent_once=1)`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_sent_once(tx: &mut dyn Tx, knock_id: &str) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE knocks SET sent_once = ? WHERE knock_id = ?",
        &[SqlValue::Integer(1), t(knock_id)],
    )
    .map(drop)
}

/// The knock's status (`update_knock(status=...)`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_status(tx: &mut dyn Tx, knock_id: &str, status: &str) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE knocks SET status = ? WHERE knock_id = ?",
        &[t(status), t(knock_id)],
    )
    .map(drop)
}

/// A sent knock's secret (welcome secret and KeyPackage), while kept
/// (`knock_secret`).
///
/// # Errors
///
/// [`StorageError::Backend`]; [`StorageError::Corrupt`] for one that isn't
/// a blob.
pub fn secret(tx: &dyn Tx, knock_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StorageError> {
    let mut rows = tx.query(
        "SELECT secret FROM knocks WHERE knock_id = ?",
        &[t(knock_id)],
    )?;
    let Some(r) = rows.first_mut() else {
        return Ok(None);
    };
    match std::mem::replace(&mut r[0], SqlValue::Null) {
        SqlValue::Null => Ok(None),
        SqlValue::Blob(b) => Ok(Some(Zeroizing::new(b))),
        _ => Err(bad("knocks.secret")),
    }
}

/// A knock is over: joined, lapsed or failed, its secret gone (`end_knock`).
/// `false` if it had ended already.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn end(
    tx: &mut dyn Tx,
    knock_id: &str,
    status: &str,
    now: i64,
    reason: Option<&str>,
    group_id: Option<&str>,
) -> Result<bool, StorageError> {
    let done = tx.execute(
        "UPDATE knocks SET status = ?, secret = NULL, reason = ?, ended_at = ?, \
         group_id = COALESCE(?, group_id) \
         WHERE knock_id = ? AND status IN ('queued', 'sent')",
        &[
            t(status),
            opt(reason),
            SqlValue::Integer(now),
            opt(group_id),
            t(knock_id),
        ],
    )?;
    Ok(done.changes == 1)
}

/// The knock's Welcome was joined (`knock_joined`): its secret goes.
/// Recorded whatever the knock's state was: a journalled join is finished
/// even if a lapse was recorded meanwhile.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn joined(
    tx: &mut dyn Tx,
    knock_id: &str,
    group_id: &str,
    now: i64,
) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE knocks SET status = 'joined', secret = NULL, reason = NULL, group_id = ?, \
         ended_at = ? WHERE knock_id = ?",
        &[t(group_id), SqlValue::Integer(now), t(knock_id)],
    )
    .map(drop)
}

/// A group joined through a listing, and what that listing was
/// (`add_listed_peer`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedPeer {
    /// The group.
    pub group_id: String,
    /// The listing's identity.
    pub identity: String,
    /// Its directory.
    pub directory: String,
    /// Its name.
    pub name: String,
    /// The owner domain it named.
    pub owner_domain: Option<String>,
    /// What its owner file said.
    pub owner_state: String,
    /// The listing's SHA-256, hex.
    pub listing_sha256: String,
    /// When.
    pub recorded_at: i64,
}

/// The owner domain answered a check of the listing `name` of `directory`,
/// which `identity` signs: the knocks and listed peers of the same claim that
/// were [`UNCHECKED_SINCE_UPDATE`] have `state` now.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn checked_again(
    tx: &mut dyn Tx,
    (directory, name): (&str, &str),
    identity: &str,
    domain: &str,
    state: &str,
) -> Result<(), StorageError> {
    for table in ["knocks", "listed_peers"] {
        tx.execute(
            &format!(
                "UPDATE {table} SET owner_state = ? WHERE owner_state = ? AND directory = ? \
                 AND name = ? AND identity = ? AND owner_domain = ?"
            ),
            &[
                t(state),
                t(UNCHECKED_SINCE_UPDATE),
                t(directory),
                t(name),
                t(identity),
                t(domain),
            ],
        )?;
    }
    Ok(())
}

/// Record (or replace) a listed peer (`add_listed_peer`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn add_listed_peer(tx: &mut dyn Tx, p: &ListedPeer) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR REPLACE INTO listed_peers (group_id, identity, directory, name, \
         owner_domain, owner_state, listing_sha256, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            t(&p.group_id),
            t(&p.identity),
            t(&p.directory),
            t(&p.name),
            opt(p.owner_domain.as_deref()),
            t(&p.owner_state),
            t(&p.listing_sha256),
            SqlValue::Integer(p.recorded_at),
        ],
    )
    .map(drop)
}
