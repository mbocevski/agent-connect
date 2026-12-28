//! The knock tables, as the Python store (`agentconnect.store`) reads and
//! writes them.
//!
//! `listings_seen`: the listings this runtime inspected or knocked on, with
//! the highest `issued_at` seen for each name (the rollback mark, SPEC
//! 13.2.2) and what its owner file said (SPEC 13.2.4).
//!
//! `knock_requests`: the knocks this runtime's doors received (SPEC 6.6.3),
//! from their arrival to the decision on them: the human's (`pending`), a
//! standing rule's (`auto`, then `approving` while its Add is carried out),
//! or one waiting for its owner-domain check (`checking`). The verified
//! knock (its welcome secret and KeyPackage) is kept only until a decision
//! that doesn't need it.

use super::{bad, int, opt_int, opt_text, t, text};
use agentconnect_core::listing::MAX_TOKEN_LIFETIME_SECS;

use crate::platform::{SqlValue, StorageError, Tx};

/// The most listings kept that no knock or group pins.
pub const MAX_LISTINGS_SEEN: i64 = 1024;
/// The live rollback marks (a token that could still be checked against
/// them) one directory may make this runtime keep: past it, a new listing from
/// that directory is refused, never evicting a live mark (that would let the
/// directory replay an older version of its own listing).
pub const MAX_LIVE_MARKS: i64 = 4096;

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

const SEEN_COLUMNS: &str = "directory, name, hw_issued_at, hw_identity, last, last_vouched_at, \
                       last_negative_at, last_negative, latest_at, latest, seen_at";

/// A listing is kept whatever its age while a knock on it is kept, or it is
/// in a group with this runtime.
const UNPINNED: &str = "NOT EXISTS (SELECT 1 FROM knocks k WHERE k.directory = \
                        listings_seen.directory AND k.name = listings_seen.name) AND NOT EXISTS \
                        (SELECT 1 FROM listed_peers p WHERE p.directory = listings_seen.directory \
                        AND p.name = listings_seen.name)";

/// The listing `name` on `directory`, if this runtime saw it.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn seen(tx: &dyn Tx, directory: &str, name: &str) -> Result<Option<SeenRow>, StorageError> {
    let rows = tx.query(
        &format!("SELECT {SEEN_COLUMNS} FROM listings_seen WHERE directory = ? AND name = ?"),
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

/// Record a listing this runtime saw (`put_listing_seen`); `false`, and
/// nothing written, when it is a new listing whose live rollback mark would be
/// one more than [`MAX_LIVE_MARKS`] of its directory's (marks that nothing
/// pins: a listing knocked on or in a group with is never refused). A listing
/// already recorded is updated at the limit. The listings it
/// knocked on (a knock row is kept a week after it ends) or is in a group
/// with are kept, and so is every listing whose rollback mark could still
/// be checked against a live token (SPEC 13.2.2: issued less than the
/// longest token lifetime before `now`). Of the others (inspected only),
/// each directory keeps its [`MAX_LISTINGS_SEEN`] most recent, none seen
/// before `keep_since`. So inspecting many listings can't push out the mark
/// of one that matters, nor one directory's listings another's.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn put_seen(
    tx: &mut dyn Tx,
    row: &SeenRow,
    keep_since: i64,
    now: i64,
) -> Result<bool, StorageError> {
    put_seen_within(tx, row, keep_since, now, MAX_LIVE_MARKS)
}

/// [`put_seen`] with the directory's limit of live marks as `live_limit`:
/// public for tests only, so no caller can set a limit that lifts the cap.
///
/// # Errors
///
/// [`StorageError::Backend`].
#[cfg(any(test, feature = "testing"))]
pub fn put_seen_limited(
    tx: &mut dyn Tx,
    row: &SeenRow,
    keep_since: i64,
    now: i64,
    live_limit: i64,
) -> Result<bool, StorageError> {
    put_seen_within(tx, row, keep_since, now, live_limit)
}

/// [`put_seen`] with the directory's limit of live marks as `live_limit`.
/// The check of the limit, the row and the pruning are one step in the
/// caller's transaction: if a write fails, none of them is kept.
pub(crate) fn put_seen_within(
    tx: &mut dyn Tx,
    row: &SeenRow,
    keep_since: i64,
    now: i64,
    live_limit: i64,
) -> Result<bool, StorageError> {
    super::savepoint(tx, |tx| put_and_prune(tx, row, keep_since, now, live_limit))
}

/// [`put_seen_within`]'s check and writes, in its savepoint.
fn put_and_prune(
    tx: &mut dyn Tx,
    row: &SeenRow,
    keep_since: i64,
    now: i64,
    live_limit: i64,
) -> Result<bool, StorageError> {
    let spent_at = now.saturating_sub(MAX_TOKEN_LIFETIME);
    if row.hw_issued_at.is_some_and(|mark| mark > spent_at)
        && seen(tx, &row.directory, &row.name)?.is_none()
        && !pinned(tx, &row.directory, &row.name)?
    {
        let counted = tx.query(
            &format!(
                "SELECT COUNT(*) FROM listings_seen WHERE directory = ? AND hw_issued_at > ? \
                 AND {UNPINNED}"
            ),
            &[t(&row.directory), SqlValue::Integer(spent_at)],
        )?;
        let count = counted
            .first()
            .map_or(Ok(0), |r| int(&r[0], "count(listings_seen)"))?;
        if count >= live_limit {
            return Ok(false);
        }
    }
    tx.execute(
        &format!(
            "INSERT OR REPLACE INTO listings_seen ({SEEN_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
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
        &format!("DELETE FROM listings_seen WHERE seen_at < ? AND {UNPINNED} AND {SPENT}"),
        &[SqlValue::Integer(keep_since), SqlValue::Integer(spent_at)],
    )?;
    tx.execute(
        &format!(
            "DELETE FROM listings_seen WHERE rowid IN (SELECT rowid FROM (SELECT rowid, \
             ROW_NUMBER() OVER (PARTITION BY directory ORDER BY seen_at DESC, rowid DESC) AS n \
             FROM listings_seen WHERE {UNPINNED} AND {SPENT}) WHERE n > ?)"
        ),
        &[
            SqlValue::Integer(spent_at),
            SqlValue::Integer(MAX_LISTINGS_SEEN),
        ],
    )?;
    Ok(true)
}

/// Whether a knock or a group's peer names this listing.
fn pinned(tx: &dyn Tx, directory: &str, name: &str) -> Result<bool, StorageError> {
    Ok(!tx
        .query(
            "SELECT 1 FROM knocks WHERE directory = ? AND name = ? UNION ALL \
             SELECT 1 FROM listed_peers WHERE directory = ? AND name = ?",
            &[t(directory), t(name), t(directory), t(name)],
        )?
        .is_empty())
}

/// A knock approval's `rule_hash` once its rule withdrew it (removed, or
/// disabled with `--withdraw`) while its Add was already built: no rule's
/// hash is ever this, so no rule made again can revive it.
pub const KNOCK_WITHDRAWN: &str = "withdrawn:";

/// A knock request, every column but the knock itself.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct KnockRequestRow {
    /// Its id (`knock_request_id`).
    pub request_id: String,
    /// The knock's id.
    pub knock_id: String,
    /// The door it came to.
    pub door_id: String,
    /// The listing's directory.
    pub directory: String,
    /// The listing's name.
    pub name: String,
    /// The knocker's identity.
    pub identity: String,
    /// The knocker's mailbox.
    pub mailbox_id: String,
    /// The KeyPackage's reference.
    pub kp_ref: String,
    /// The knocker's name for itself, while kept.
    pub display_name: Option<String>,
    /// The knocker's note, until a decision.
    pub note: Option<String>,
    /// The knock's time.
    pub ts: i64,
    /// When it lapses.
    pub lapses_at: i64,
    /// When it arrived.
    pub received_at: i64,
    /// `pending`, `auto`, `approving`, `checking`, or a decision.
    pub status: String,
    /// The group made for it.
    pub group_id: Option<String>,
    /// The group's purpose.
    pub purpose: Option<String>,
    /// When it was decided.
    pub decided_at: Option<i64>,
    /// The standing rule that decided it.
    pub rule: Option<String>,
    /// What the rule's decision rests on.
    pub anchor: Option<String>,
    /// The rule's hash when it decided, or [`KNOCK_WITHDRAWN`] and a reason.
    pub rule_hash: Option<String>,
    /// The owner domain it claims.
    pub owner_domain: Option<String>,
    /// What the owner-domain check found.
    pub owner_check: Option<String>,
    /// The introduction a rule's decision used.
    pub intro_id: Option<String>,
}

crate::redact::redacting_debug!(KnockRequestRow {
    shown: [
        request_id,
        knock_id,
        door_id,
        directory,
        name,
        identity,
        mailbox_id,
        kp_ref,
        display_name,
        ts,
        lapses_at,
        received_at,
        status,
        group_id,
        purpose,
        decided_at,
        rule,
        anchor,
        rule_hash,
        owner_domain,
        owner_check,
        intro_id
    ],
    hidden: [note],
});

/// The columns [`KnockRequestRow`] holds, in order.
pub const COLUMNS: &str = "request_id, knock_id, door_id, directory, name, identity, \
                           mailbox_id, kp_ref, display_name, note, ts, lapses_at, received_at, \
                           status, group_id, purpose, decided_at, rule, anchor, rule_hash, \
                           owner_domain, owner_check, intro_id";

fn opt_t(v: Option<&str>) -> SqlValue {
    v.map_or(SqlValue::Null, t)
}

/// A row's rollback mark no token can still be checked against: none, or
/// one issued at or before `?` (the longest token lifetime before now).
const SPENT: &str = "(hw_issued_at IS NULL OR hw_issued_at <= ?)";

/// The longest a listing token is valid (`MAX_TOKEN_LIFETIME_SECS`).
#[allow(clippy::cast_possible_wrap)] // 90 days
const MAX_TOKEN_LIFETIME: i64 = MAX_TOKEN_LIFETIME_SECS as i64;

fn opt_i(v: Option<i64>) -> SqlValue {
    v.map_or(SqlValue::Null, SqlValue::Integer)
}

fn row_of(r: &[SqlValue]) -> Result<KnockRequestRow, StorageError> {
    let w = "knock_requests";
    Ok(KnockRequestRow {
        request_id: text(&r[0], w)?,
        knock_id: text(&r[1], w)?,
        door_id: text(&r[2], w)?,
        directory: text(&r[3], w)?,
        name: text(&r[4], w)?,
        identity: text(&r[5], w)?,
        mailbox_id: text(&r[6], w)?,
        kp_ref: text(&r[7], w)?,
        display_name: opt_text(&r[8], w)?,
        note: opt_text(&r[9], w)?,
        ts: int(&r[10], w)?,
        lapses_at: int(&r[11], w)?,
        received_at: int(&r[12], w)?,
        status: text(&r[13], w)?,
        group_id: opt_text(&r[14], w)?,
        purpose: opt_text(&r[15], w)?,
        decided_at: opt_int(&r[16], w)?,
        rule: opt_text(&r[17], w)?,
        anchor: opt_text(&r[18], w)?,
        rule_hash: opt_text(&r[19], w)?,
        owner_domain: opt_text(&r[20], w)?,
        owner_check: opt_text(&r[21], w)?,
        intro_id: opt_text(&r[22], w)?,
    })
}

/// A knock waiting for the human, a rule or its check, with its verified
/// knock (`add_knock_request`).
///
/// # Errors
///
/// [`StorageError::Backend`], also for a request id or knock id already
/// recorded.
pub fn add(tx: &mut dyn Tx, row: &KnockRequestRow, knock: &[u8]) -> Result<(), StorageError> {
    tx.execute(
        &format!(
            "INSERT INTO knock_requests ({COLUMNS}, knock) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ),
        &[
            t(&row.request_id),
            t(&row.knock_id),
            t(&row.door_id),
            t(&row.directory),
            t(&row.name),
            t(&row.identity),
            t(&row.mailbox_id),
            t(&row.kp_ref),
            opt_t(row.display_name.as_deref()),
            opt_t(row.note.as_deref()),
            SqlValue::Integer(row.ts),
            SqlValue::Integer(row.lapses_at),
            SqlValue::Integer(row.received_at),
            t(&row.status),
            opt_t(row.group_id.as_deref()),
            opt_t(row.purpose.as_deref()),
            opt_i(row.decided_at),
            opt_t(row.rule.as_deref()),
            opt_t(row.anchor.as_deref()),
            opt_t(row.rule_hash.as_deref()),
            opt_t(row.owner_domain.as_deref()),
            opt_t(row.owner_check.as_deref()),
            opt_t(row.intro_id.as_deref()),
            SqlValue::Blob(knock.to_vec()),
        ],
    )
    .map(drop)
}

/// The request `request_id`, if it is kept (`knock_request`).
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn get(tx: &dyn Tx, request_id: &str) -> Result<Option<KnockRequestRow>, StorageError> {
    let rows = tx.query(
        &format!("SELECT {COLUMNS} FROM knock_requests WHERE request_id = ?"),
        &[t(request_id)],
    )?;
    rows.first().map(|r| row_of(r)).transpose()
}

/// The requests in these states, every one with none given, oldest first
/// (`knock_requests`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn in_states(tx: &dyn Tx, statuses: &[&str]) -> Result<Vec<KnockRequestRow>, StorageError> {
    let wanted = serde_json::to_string(statuses).unwrap_or_default();
    let rows = tx.query(
        &format!(
            "SELECT {COLUMNS} FROM knock_requests WHERE ? = '[]' OR status IN \
             (SELECT value FROM json_each(?)) ORDER BY received_at, request_id"
        ),
        &[t(&wanted), t(&wanted)],
    )?;
    rows.iter().map(|r| row_of(r)).collect()
}

/// The ids of the requests in these states, oldest first: also of one whose
/// row [`get`] can't read.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn ids_in_states(tx: &dyn Tx, statuses: &[&str]) -> Result<Vec<String>, StorageError> {
    let wanted = serde_json::to_string(statuses).unwrap_or_default();
    let rows = tx.query(
        "SELECT request_id FROM knock_requests WHERE status IN \
         (SELECT value FROM json_each(?)) ORDER BY received_at, request_id",
        &[t(&wanted)],
    )?;
    let ids = rows
        .iter()
        .map(|r| text(&r[0], "knock_requests.request_id"));
    // One without an id can't be decided on.
    Ok(ids.filter_map(Result::ok).collect())
}

/// One column of a request, also if [`get`] can't read its row; `None` if the
/// column itself doesn't read.
fn column(
    tx: &dyn Tx,
    request_id: &str,
    column: &'static str,
) -> Result<Option<String>, StorageError> {
    let rows = tx.query(
        &format!("SELECT {column} FROM knock_requests WHERE request_id = ?"),
        &[t(request_id)],
    )?;
    Ok(rows.first().and_then(|r| text(&r[0], column).ok()))
}

/// The knocker of a request whose row [`get`] can't read, if it can be told.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn knocker_of(tx: &dyn Tx, request_id: &str) -> Result<Option<String>, StorageError> {
    column(tx, request_id, "identity")
}

/// The status of a request, read alone: its other columns may be unreadable.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn status_of(tx: &dyn Tx, request_id: &str) -> Result<Option<String>, StorageError> {
    column(tx, request_id, "status")
}

/// Whether the approval of a request failed, also if [`get`] can't read its row.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn failed(tx: &dyn Tx, request_id: &str) -> Result<bool, StorageError> {
    Ok(column(tx, request_id, "status")?.as_deref() == Some("failed"))
}

/// The group of a request whose row [`get`] can't read, if it can be told: also
/// by the Add that is queued for it.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn group_of(tx: &dyn Tx, request_id: &str) -> Result<Option<String>, StorageError> {
    if let Some(group_id) = column(tx, request_id, "group_id")? {
        return Ok(Some(group_id));
    }
    let adds = tx.query(
        "SELECT group_id FROM outbox WHERE kind = 'commit' AND \
         CASE WHEN json_valid(payload) THEN \
         json_extract(payload, '$.intent.type') = 'knock_add' AND \
         json_extract(payload, '$.intent.request_id') = ? END",
        &[t(request_id)],
    )?;
    Ok(adds
        .first()
        .and_then(|r| text(&r[0], "outbox.group_id").ok()))
}

/// How many requests are in `status` (`len(knock_requests(status))`), no
/// row read.
///
/// # Errors
///
/// [`StorageError::Backend`], or a count that isn't an integer.
pub fn count_in_state(tx: &dyn Tx, status: &str) -> Result<usize, StorageError> {
    let rows = tx.query(
        "SELECT COUNT(*) FROM knock_requests WHERE status = ?",
        &[t(status)],
    )?;
    let n = int(&rows[0][0], "knock_requests count")?;
    Ok(usize::try_from(n).unwrap_or(0))
}

/// The verified knock of a request (its welcome secret and KeyPackage),
/// while kept (`knock_request_secret`).
///
/// # Errors
///
/// [`StorageError::Backend`], also for a knock stored as anything but
/// bytes.
pub fn secret(tx: &dyn Tx, request_id: &str) -> Result<Option<Vec<u8>>, StorageError> {
    let rows = tx.query(
        "SELECT knock FROM knock_requests WHERE request_id = ?",
        &[t(request_id)],
    )?;
    match rows.first().map(|r| &r[0]) {
        None | Some(SqlValue::Null) => Ok(None),
        Some(SqlValue::Blob(b)) => Ok(Some(b.clone())),
        Some(_) => Err(bad("knock_requests.knock")),
    }
}

/// The request whose group is `group_id` (`knock_request_for_group`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn for_group(tx: &dyn Tx, group_id: &str) -> Result<Option<KnockRequestRow>, StorageError> {
    let rows = tx.query(
        &format!("SELECT {COLUMNS} FROM knock_requests WHERE group_id = ?"),
        &[t(group_id)],
    )?;
    rows.first().map(|r| row_of(r)).transpose()
}

/// Knocks waiting for a decision on `door_id` (the human's, or a rule's
/// being carried out), and the open knocks of `identity` on any door of the
/// listing, including one being approved (`open_knock_counts`): SPEC 6.6.3
/// allows one per identity, whoever decides it.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn open_counts(
    tx: &dyn Tx,
    door_id: &str,
    directory: &str,
    name: &str,
    identity: &str,
) -> Result<(i64, i64), StorageError> {
    let rows = tx.query(
        "SELECT COALESCE(SUM(door_id = ? AND status IN ('pending', 'auto', 'checking')), 0), \
         COALESCE(SUM(identity = ? AND directory = ? AND name = ?), 0) \
         FROM knock_requests WHERE status IN ('pending', 'auto', 'approving', 'checking')",
        &[t(door_id), t(identity), t(directory), t(name)],
    )?;
    let w = "knock_requests";
    Ok((int(&rows[0][0], w)?, int(&rows[0][1], w)?))
}

/// What a decision on a request changes (`decide_knock_request`'s keywords).
#[derive(Clone, Copy)]
pub struct Decision<'a> {
    /// The states it may move from.
    pub expect: &'a [&'a str],
    /// Keep the verified knock.
    pub keep_secret: bool,
    /// Keep the knocker's name.
    pub keep_name: bool,
    /// The group made for it.
    pub group_id: Option<&'a str>,
    /// The group's purpose.
    pub purpose: Option<&'a str>,
}

// The group's purpose is the human's own words.
crate::redact::redacting_debug!(Decision<'a> {
    shown: [expect, keep_secret, keep_name, group_id],
    hidden: [purpose],
});

impl Default for Decision<'_> {
    fn default() -> Self {
        Self {
            expect: &["pending"],
            keep_secret: false,
            keep_name: false,
            group_id: None,
            purpose: None,
        }
    }
}

/// Move a request from one of `decision.expect` to `status`
/// (`decide_knock_request`). Unless kept, the knock's secret goes, and so
/// do the knocker's name and note (the note always goes once a decision is
/// made). `false` if it was in another state: a concurrent decision won.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn decide(
    tx: &mut dyn Tx,
    request_id: &str,
    status: &str,
    now: i64,
    decision: &Decision<'_>,
) -> Result<bool, StorageError> {
    let expect = serde_json::to_string(decision.expect).unwrap_or_default();
    let done = tx.execute(
        "UPDATE knock_requests SET status = ?, decided_at = ?, \
         knock = CASE WHEN ? THEN knock ELSE NULL END, \
         display_name = CASE WHEN ? THEN display_name ELSE NULL END, note = NULL, \
         group_id = COALESCE(?, group_id), purpose = COALESCE(?, purpose) \
         WHERE request_id = ? AND status IN (SELECT value FROM json_each(?))",
        &[
            t(status),
            SqlValue::Integer(now),
            SqlValue::Integer(i64::from(decision.keep_secret)),
            SqlValue::Integer(i64::from(decision.keep_name)),
            opt_t(decision.group_id),
            opt_t(decision.purpose),
            t(request_id),
            t(&expect),
        ],
    )?;
    Ok(done.changes == 1)
}

/// A knock that waited for its owner-domain check (`checking`): the
/// human's (`pending`), or a rule's (`auto`), with what the check found
/// (`settle_checked_knock`). `false` if it had moved on (lapsed).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn settle_checked(
    tx: &mut dyn Tx,
    request_id: &str,
    status: &str,
    owner_check: &str,
    rule: Option<&str>,
    anchor: Option<&str>,
    rule_hash: Option<&str>,
) -> Result<bool, StorageError> {
    let done = tx.execute(
        "UPDATE knock_requests SET status = ?, owner_check = ?, rule = ?, anchor = ?, \
         rule_hash = ? WHERE request_id = ? AND status = 'checking'",
        &[
            t(status),
            t(owner_check),
            opt_t(rule),
            opt_t(anchor),
            opt_t(rule_hash),
            t(request_id),
        ],
    )?;
    Ok(done.changes == 1)
}

/// The introduction a rule's decision on this knock used
/// (`set_knock_intro`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_intro(tx: &mut dyn Tx, request_id: &str, intro_id: &str) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE knock_requests SET intro_id = ? WHERE request_id = ?",
        &[t(intro_id), t(request_id)],
    )
    .map(drop)
}

/// A knock a standing rule decided waits for the human instead
/// (`knock_to_human`). `false` if it wasn't a rule's.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn to_human(tx: &mut dyn Tx, request_id: &str) -> Result<bool, StorageError> {
    let done = tx.execute(
        "UPDATE knock_requests SET status = 'pending', rule = NULL, anchor = NULL, \
         rule_hash = NULL WHERE request_id = ? AND status = 'auto'",
        &[t(request_id)],
    )?;
    Ok(done.changes == 1)
}

/// Forget this runtime's own knocks that ended before `before`
/// (`purge_knocks`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purge_sent(tx: &mut dyn Tx, before: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM knocks WHERE ended_at < ?",
        &[SqlValue::Integer(before)],
    )
    .map(drop)
}

/// Forget requests decided before `before` (`purge_knock_requests`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purge(tx: &mut dyn Tx, before: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM knock_requests WHERE status NOT IN ('pending', 'auto', 'approving') \
         AND decided_at < ?",
        &[SqlValue::Integer(before)],
    )
    .map(drop)
}

/// Mark a knock's approval withdrawn (`reason`), for the check once the
/// relay takes its Add (`withdraw_knock_approval`). Only a request a rule
/// is approving (`auto`, `approving`) is marked.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn withdraw_knock_approval(
    tx: &mut dyn Tx,
    request_id: &str,
    reason: &str,
) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE knock_requests SET rule_hash = ? WHERE request_id = ? \
         AND status IN ('auto', 'approving')",
        &[t(&format!("{KNOCK_WITHDRAWN}{reason}")), t(request_id)],
    )
    .map(drop)
}

/// Why a knock's approval was withdrawn, if it was (`knock_withdrawn`).
#[must_use]
pub fn knock_withdrawn(row: &KnockRequestRow) -> Option<&str> {
    row.rule_hash.as_deref()?.strip_prefix(KNOCK_WITHDRAWN)
}
