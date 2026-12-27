//! Joining a group (SPEC §6.2): the inviter's `invites`, the join requests
//! that wait for the human or are being added (`approvals`), the replay
//! ledger of join requests (`join_ledger`), and the joiner's own `joins`,
//! as the Python store (`agentconnect.store`) reads and writes them.
//!
//! An approval is decided once: [`set_approval_status`] keeps the request's
//! body (its KeyPackage, its name) only while it is `pending` or
//! `approving`. A join request the ledger remembers is a replay until the
//! ledger forgets it; one being added or added doesn't count against the
//! invite's share ([`join_ledger_count`]).

use super::{SqlValue, StorageError, Tx, bad, flag, int, opt_text, t, text};
use crate::limits;
use crate::pyjson::{self, Json};

fn opt(v: Option<&str>) -> SqlValue {
    v.map_or(SqlValue::Null, t)
}

fn count(tx: &dyn Tx, sql: &str, params: &[SqlValue]) -> Result<i64, StorageError> {
    let rows = tx.query(sql, params)?;
    rows.first().map_or(Ok(0), |r| int(&r[0], "count"))
}

// -- invites -------------------------------------------------------------------

/// A row of `invites`, as `Store.invite` reads it.
#[allow(clippy::struct_excessive_bools)] // the table's columns
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteRow {
    /// The invite's id.
    pub invite_id: String,
    /// The group it joins.
    pub group_id: String,
    /// When it expires (unix seconds).
    pub expires_at: i64,
    /// How many joins it allows.
    pub max_uses: i64,
    /// `open`, `exhausted`, `revoked`, `expired` or another state.
    pub status: String,
    /// A replica invite: it adds an instance of this identity.
    pub replica: bool,
    /// The device key of the instance a replica invite is for, if named; an
    /// instance id if 0.2.1 or earlier made the invite.
    pub instance: Option<String>,
    /// Only the `pinned` rule approves a join on it (ADR-007 Decision 4).
    pub pinned_only: bool,
    /// A request no rule approves is dropped, not handed to the human.
    pub no_fallback: bool,
    /// The `introductions` rule may approve a join on it (Decision 5).
    pub or_introduced: bool,
}

impl InviteRow {
    /// Whether it was revoked, from the moment that is stored: the relay
    /// may not have confirmed it yet (SPEC 4.3).
    #[must_use]
    pub fn revoked(&self) -> bool {
        matches!(self.status.as_str(), "revoking" | "revoked")
    }
}

/// An invite to add (`Store.add_invite`'s arguments).
#[allow(clippy::struct_excessive_bools)] // the table's columns
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewInvite<'a> {
    /// The invite's id.
    pub invite_id: &'a str,
    /// The group it joins.
    pub group_id: &'a str,
    /// When it expires (unix seconds).
    pub expires_at: i64,
    /// How many joins it allows.
    pub max_uses: i64,
    /// Its state, `open` unless given.
    pub status: &'a str,
    /// A replica invite.
    pub replica: bool,
    /// The device key of the instance a replica invite is for.
    pub instance: Option<&'a str>,
    /// Only the `pinned` rule approves a join on it.
    pub pinned_only: bool,
    /// A request no rule approves is dropped.
    pub no_fallback: bool,
    /// The `introductions` rule may approve a join on it.
    pub or_introduced: bool,
}

const INVITE: &str = "SELECT invite_id, group_id, expires_at, max_uses, status, replica, instance, \
                      pinned_only, no_fallback, or_introduced FROM invites";

fn invite_row(r: &[SqlValue]) -> Result<InviteRow, StorageError> {
    Ok(InviteRow {
        invite_id: text(&r[0], "invites.invite_id")?,
        group_id: text(&r[1], "invites.group_id")?,
        expires_at: int(&r[2], "invites.expires_at")?,
        max_uses: int(&r[3], "invites.max_uses")?,
        status: text(&r[4], "invites.status")?,
        replica: flag(&r[5], "invites.replica")?,
        instance: opt_text(&r[6], "invites.instance")?,
        pinned_only: flag(&r[7], "invites.pinned_only")?,
        no_fallback: flag(&r[8], "invites.no_fallback")?,
        or_introduced: flag(&r[9], "invites.or_introduced")?,
    })
}

/// Add an invite created `now`.
///
/// # Errors
///
/// [`StorageError::Backend`], also for an invite id taken.
pub fn add_invite(tx: &mut dyn Tx, invite: &NewInvite<'_>, now: i64) -> Result<(), StorageError> {
    let b = |v: bool| SqlValue::Integer(i64::from(v));
    tx.execute(
        "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, status, \
         replica, instance, pinned_only, no_fallback, or_introduced) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            t(invite.invite_id),
            t(invite.group_id),
            SqlValue::Integer(invite.expires_at),
            SqlValue::Integer(invite.max_uses),
            SqlValue::Integer(now),
            t(invite.status),
            b(invite.replica),
            opt(invite.instance),
            b(invite.pinned_only),
            b(invite.no_fallback),
            b(invite.or_introduced),
        ],
    )
    .map(drop)
}

/// Whether `group_id` has or had an invite: an ended one's row stays as long as
/// the group.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn any_of(tx: &dyn Tx, group_id: &str) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT 1 FROM invites WHERE group_id = ? LIMIT 1",
        &[t(group_id)],
    )?;
    Ok(!rows.is_empty())
}

/// Forget an invite.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn delete_invite(tx: &mut dyn Tx, invite_id: &str) -> Result<(), StorageError> {
    tx.execute("DELETE FROM invites WHERE invite_id = ?", &[t(invite_id)])
        .map(drop)
}

/// The invite `invite_id`, if any.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn invite(tx: &dyn Tx, invite_id: &str) -> Result<Option<InviteRow>, StorageError> {
    let rows = tx.query(&format!("{INVITE} WHERE invite_id = ?"), &[t(invite_id)])?;
    rows.first().map(|r| invite_row(r)).transpose()
}

/// The invites in `status`, oldest first.
///
/// # Errors
///
/// As [`invite`].
pub fn invites(tx: &dyn Tx, status: &str) -> Result<Vec<InviteRow>, StorageError> {
    tx.query(
        &format!("{INVITE} WHERE status = ? ORDER BY created_at"),
        &[t(status)],
    )?
    .iter()
    .map(|r| invite_row(r))
    .collect()
}

/// Set an invite's state.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_invite_status(
    tx: &mut dyn Tx,
    invite_id: &str,
    status: &str,
) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE invites SET status = ? WHERE invite_id = ?",
        &[t(status), t(invite_id)],
    )
    .map(drop)
}

/// The relay registered the invite: it is `open`, unless it was revoked or
/// closed meanwhile (`Store.open_registered_invite`). Whether it is.
///
/// # Errors
///
/// The store's.
pub fn open_registered_invite(tx: &mut dyn Tx, invite_id: &str) -> Result<bool, StorageError> {
    tx.execute(
        "UPDATE invites SET status = 'open' WHERE invite_id = ? AND status = 'registering'",
        &[t(invite_id)],
    )
    .map(|done| done.changes == 1)
}

// -- join approvals --------------------------------------------------------------

/// A row of `approvals`, as `Store.approval` reads it.
#[derive(Clone, PartialEq, Eq)]
pub struct Approval {
    /// The join request's id.
    pub request_id: String,
    /// The invite it was made on.
    pub invite_id: String,
    /// The group it joins.
    pub group_id: String,
    /// The request's body (its KeyPackage and name), while it may still be
    /// added; empty once decided.
    pub request: String,
    /// The identity it claims.
    pub identity: String,
    /// The name it gives.
    pub display_name: String,
    /// The joiner's mailbox.
    pub mailbox_id: String,
    /// When it was received (unix seconds).
    pub received_at: i64,
    /// `pending`, `approving`, `approved`, `rejected` or another decision.
    pub status: String,
    /// The joiner's instance, if known.
    pub instance_id: Option<String>,
}

crate::redact::redacting_debug!(Approval {
    shown: [
        request_id,
        invite_id,
        group_id,
        identity,
        display_name,
        mailbox_id,
        received_at,
        status,
        instance_id
    ],
    hidden: [request],
});

/// A join request to keep for the human (`Store.add_approval`'s row).
#[derive(Clone, PartialEq, Eq)]
pub struct NewApproval<'a> {
    /// The join request's id.
    pub request_id: &'a str,
    /// The invite it was made on.
    pub invite_id: &'a str,
    /// The group it joins.
    pub group_id: &'a str,
    /// The request's body.
    pub request: &'a str,
    /// The identity it claims.
    pub identity: &'a str,
    /// The name it gives.
    pub display_name: &'a str,
    /// The joiner's mailbox.
    pub mailbox_id: &'a str,
    /// When it was received (unix seconds).
    pub received_at: i64,
    /// Its `KeyPackageRef`, if known.
    pub kp_ref: Option<&'a str>,
    /// The joiner's instance, if known.
    pub instance_id: Option<&'a str>,
}

crate::redact::redacting_debug!(NewApproval<'a> {
    shown: [request_id, invite_id, group_id, identity, display_name, mailbox_id, received_at, kp_ref, instance_id],
    hidden: [request],
});

const APPROVAL: &str = "SELECT request_id, invite_id, group_id, request, identity, display_name, \
                        mailbox_id, received_at, status, instance_id FROM approvals";

fn approval_row(r: &[SqlValue]) -> Result<Approval, StorageError> {
    Ok(Approval {
        request_id: text(&r[0], "approvals.request_id")?,
        invite_id: text(&r[1], "approvals.invite_id")?,
        group_id: text(&r[2], "approvals.group_id")?,
        request: text(&r[3], "approvals.request")?,
        identity: text(&r[4], "approvals.identity")?,
        display_name: text(&r[5], "approvals.display_name")?,
        mailbox_id: text(&r[6], "approvals.mailbox_id")?,
        received_at: int(&r[7], "approvals.received_at")?,
        status: text(&r[8], "approvals.status")?,
        instance_id: opt_text(&r[9], "approvals.instance_id")?,
    })
}

/// Keep a join request, `pending`, unless one with its id is kept already;
/// whether it was added.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn add_approval(tx: &mut dyn Tx, a: &NewApproval<'_>) -> Result<bool, StorageError> {
    let done = tx.execute(
        "INSERT OR IGNORE INTO approvals (request_id, invite_id, group_id, request, identity, \
         display_name, mailbox_id, received_at, kp_ref, instance_id) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            t(a.request_id),
            t(a.invite_id),
            t(a.group_id),
            t(a.request),
            t(a.identity),
            t(a.display_name),
            t(a.mailbox_id),
            SqlValue::Integer(a.received_at),
            opt(a.kp_ref),
            opt(a.instance_id),
        ],
    )?;
    Ok(done.changes == 1)
}

/// The join request `request_id`, if kept.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn approval(tx: &dyn Tx, request_id: &str) -> Result<Option<Approval>, StorageError> {
    let rows = tx.query(
        &format!("{APPROVAL} WHERE request_id = ?"),
        &[t(request_id)],
    )?;
    rows.first().map(|r| approval_row(r)).transpose()
}

/// The join requests in `status`, oldest first.
///
/// # Errors
///
/// As [`approval`].
pub fn approvals(tx: &dyn Tx, status: &str) -> Result<Vec<Approval>, StorageError> {
    tx.query(
        &format!("{APPROVAL} WHERE status = ? ORDER BY received_at"),
        &[t(status)],
    )?
    .iter()
    .map(|r| approval_row(r))
    .collect()
}

/// A pending or approving request with this `KeyPackageRef`, if any.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn open_approval_for(tx: &dyn Tx, kp_ref: &str) -> Result<Option<String>, StorageError> {
    let rows = tx.query(
        "SELECT request_id FROM approvals WHERE kp_ref = ? \
         AND status IN ('pending', 'approving')",
        &[t(kp_ref)],
    )?;
    rows.first()
        .map(|r| text(&r[0], "approvals.request_id"))
        .transpose()
}

/// Join requests of this invite waiting for the human, received at or
/// after `since` (older ones have lapsed).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn pending_approvals_for(
    tx: &dyn Tx,
    invite_id: &str,
    since: i64,
) -> Result<i64, StorageError> {
    count(
        tx,
        "SELECT count(*) FROM approvals WHERE invite_id = ? AND status = 'pending' \
         AND received_at >= ?",
        &[t(invite_id), SqlValue::Integer(since)],
    )
}

/// Join requests of this invite that claim `identity` and wait for the
/// human, received at or after `since`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn pending_approvals_of(
    tx: &dyn Tx,
    invite_id: &str,
    identity: &str,
    since: i64,
) -> Result<i64, StorageError> {
    count(
        tx,
        "SELECT count(*) FROM approvals WHERE invite_id = ? AND identity = ? \
         AND status = 'pending' AND received_at >= ?",
        &[t(invite_id), t(identity), SqlValue::Integer(since)],
    )
}

/// The joiners' mailboxes of the approved joins of this group whose Add is
/// under way (`approving` until the Welcome went out).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn adding_to(tx: &dyn Tx, group_id: &str) -> Result<Vec<String>, StorageError> {
    tx.query(
        "SELECT mailbox_id FROM approvals WHERE group_id = ? AND status = 'approving'",
        &[t(group_id)],
    )?
    .iter()
    .map(|r| text(&r[0], "approvals.mailbox_id"))
    .collect()
}

/// Approvals that hold one of the invite's uses (approving or done).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn uses_taken(tx: &dyn Tx, invite_id: &str) -> Result<i64, StorageError> {
    count(
        tx,
        "SELECT count(*) FROM approvals WHERE invite_id = ? \
         AND status IN ('approving', 'approved')",
        &[t(invite_id)],
    )
}

/// Decide a join request: a decided one no longer keeps its body.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_approval_status(
    tx: &mut dyn Tx,
    request_id: &str,
    status: &str,
) -> Result<(), StorageError> {
    let keep = matches!(status, "pending" | "approving");
    tx.execute(
        "UPDATE approvals SET status = ?, request = CASE WHEN ? THEN request ELSE '' END \
         WHERE request_id = ?",
        &[t(status), SqlValue::Integer(i64::from(keep)), t(request_id)],
    )
    .map(drop)
}

// -- the join replay ledger ------------------------------------------------------

/// Remember a join request of `invite_id` (`""` if none) that passed the
/// inviter's checks until `forget_after` (SPEC §6.2, "Replays"), in the
/// transaction that records what happened to it. A row for the same id can
/// only be one the ledger already forgot, so it is replaced whole.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn ledger_add(
    tx: &mut dyn Tx,
    request_id: &str,
    kp_ref: &str,
    forget_after: i64,
    invite_id: Option<&str>,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO join_ledger (request_id, invite_id, kp_ref, forget_after) \
         VALUES (?, ?, ?, ?) ON CONFLICT(request_id) DO UPDATE SET \
         invite_id = excluded.invite_id, kp_ref = excluded.kp_ref, \
         forget_after = excluded.forget_after",
        &[
            t(request_id),
            t(invite_id.unwrap_or_default()),
            t(kp_ref),
            SqlValue::Integer(forget_after),
        ],
    )
    .map(drop)
}

/// How many join requests of this invite the ledger remembers that are not
/// being added or added: those are in the approvals table, and their
/// KeyPackages are tracked once merged.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn join_ledger_count(tx: &dyn Tx, invite_id: &str) -> Result<i64, StorageError> {
    count(
        tx,
        "SELECT count(*) FROM join_ledger WHERE invite_id = ? AND request_id NOT IN \
         (SELECT request_id FROM approvals WHERE status IN ('approving', 'approved'))",
        &[t(invite_id)],
    )
}

/// Forget an invite's join requests: it was revoked or has expired, both
/// final. How many.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn join_ledger_forget(tx: &mut dyn Tx, invite_id: &str) -> Result<u64, StorageError> {
    Ok(tx
        .execute(
            "DELETE FROM join_ledger WHERE invite_id = ?",
            &[t(invite_id)],
        )?
        .changes)
}

/// `(request_id, kp_ref, forget_after)` of every join request still
/// remembered at `now`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn ledger_rows(tx: &dyn Tx, now: i64) -> Result<Vec<(String, String, i64)>, StorageError> {
    tx.query(
        "SELECT request_id, kp_ref, forget_after FROM join_ledger WHERE forget_after >= ? \
         ORDER BY forget_after, request_id",
        &[SqlValue::Integer(now)],
    )?
    .iter()
    .map(|r| {
        Ok((
            text(&r[0], "join_ledger.request_id")?,
            text(&r[1], "join_ledger.kp_ref")?,
            int(&r[2], "join_ledger.forget_after")?,
        ))
    })
    .collect()
}

/// Forget join requests whose `forget_after` is before `now`; how many.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn ledger_purge(tx: &mut dyn Tx, now: i64) -> Result<u64, StorageError> {
    Ok(tx
        .execute(
            "DELETE FROM join_ledger WHERE forget_after < ?",
            &[SqlValue::Integer(now)],
        )?
        .changes)
}

// -- the joiner's joins ----------------------------------------------------------

/// How deep a join's stored metadata may nest.
const META_DEPTH: usize = limits::MAX_DEPTH + 8;

/// A join this instance started and is waiting on (`Store.pending_joins`).
#[derive(Clone, PartialEq)]
pub struct PendingJoin {
    /// The invite it joins with.
    pub invite_id: String,
    /// What the engine kept of the invite, keys in the order stored.
    pub meta: Json,
    /// The name it asked to join under.
    pub display_name: String,
}

crate::redact::redacting_debug!(PendingJoin {
    shown: [invite_id, display_name],
    hidden: [meta],
});

/// Start a join with `invite_id`, replacing one before (`add_join`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn add_join(
    tx: &mut dyn Tx,
    invite_id: &str,
    meta: &Json,
    display_name: &str,
    now: i64,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR REPLACE INTO joins (invite_id, meta, display_name, created_at) \
         VALUES (?, ?, ?, ?)",
        &[
            t(invite_id),
            SqlValue::Text(pyjson::dumps(meta)),
            t(display_name),
            SqlValue::Integer(now),
        ],
    )
    .map(drop)
}

/// The joins still pending, oldest first.
///
/// # Errors
///
/// [`StorageError::Backend`], also for metadata that isn't JSON.
pub fn pending_joins(tx: &dyn Tx) -> Result<Vec<PendingJoin>, StorageError> {
    tx.query(
        "SELECT invite_id, meta, display_name FROM joins WHERE status = 'pending' \
         ORDER BY created_at",
        &[],
    )?
    .iter()
    .map(|r| {
        Ok(PendingJoin {
            invite_id: text(&r[0], "joins.invite_id")?,
            meta: pyjson::loads(text(&r[1], "joins.meta")?.as_bytes(), META_DEPTH)
                .map_err(|_| bad("joins.meta"))?,
            display_name: text(&r[2], "joins.display_name")?,
        })
    })
    .collect()
}

/// End a join: `joined` (into `group_id`), `failed` or `expired`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn finish_join(
    tx: &mut dyn Tx,
    invite_id: &str,
    status: &str,
    group_id: Option<&str>,
) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE joins SET status = ?, group_id = ? WHERE invite_id = ?",
        &[t(status), opt(group_id), t(invite_id)],
    )
    .map(drop)
}

/// End a join that is still pending as `status` (`failed`, `expired`), with
/// no group, in one statement: a Welcome that joined it meanwhile, on
/// another worker, is never overwritten. Whether it was still pending.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn end_pending_join(
    tx: &mut dyn Tx,
    invite_id: &str,
    status: &str,
) -> Result<bool, StorageError> {
    let done = tx.execute(
        "UPDATE joins SET status = ?, group_id = NULL WHERE invite_id = ? AND status = 'pending'",
        &[t(status), t(invite_id)],
    )?;
    Ok(done.changes > 0)
}

/// The invite ids of joins that ended (joined, failed or expired).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn joined_invites(tx: &dyn Tx) -> Result<Vec<String>, StorageError> {
    tx.query("SELECT invite_id FROM joins WHERE status != 'pending'", &[])?
        .iter()
        .map(|r| text(&r[0], "joins.invite_id"))
        .collect()
}

/// The name a join (in any state) was requested under.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn join_name(tx: &dyn Tx, invite_id: &str) -> Result<Option<String>, StorageError> {
    let rows = tx.query(
        "SELECT display_name FROM joins WHERE invite_id = ?",
        &[t(invite_id)],
    )?;
    rows.first()
        .map(|r| text(&r[0], "joins.display_name"))
        .transpose()
}

/// A join's state and, once joined, its group.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn join_status(
    tx: &dyn Tx,
    invite_id: &str,
) -> Result<Option<(String, Option<String>)>, StorageError> {
    let rows = tx.query(
        "SELECT status, group_id FROM joins WHERE invite_id = ?",
        &[t(invite_id)],
    )?;
    rows.first()
        .map(|r| {
            Ok((
                text(&r[0], "joins.status")?,
                opt_text(&r[1], "joins.group_id")?,
            ))
        })
        .transpose()
}
