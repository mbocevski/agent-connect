//! The messages held for the human's approval (SPEC §10.2), as the Python
//! store (`agentconnect.store`) keeps them in the `held` table: an inbound
//! one waits in its inbox row, an outbound one keeps its queued send
//! (`payload`) until it is decided.
//!
//! An item is decided once: [`set_held_status`] moves it from `pending`
//! only, and drops its payload, so the plaintext doesn't outlive the
//! decision. A concurrent caller that decided it first wins.

use super::{bad, int, opt_int, opt_text, t, text};
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::{self, Json};

/// How deep a stored payload may nest (the outbox's bound).
const STORED_DEPTH: usize = super::outbox::STORED_DEPTH;

/// A held item, every column.
#[derive(Clone, Debug, PartialEq)]
pub struct HeldRow {
    /// Its id.
    pub hold_id: String,
    /// Its group.
    pub group_id: String,
    /// `in` (a peer's message) or `out` (this agent's send).
    pub direction: String,
    /// Who sent it.
    pub sender: String,
    /// The sender's instance (`""` when not known).
    pub instance: String,
    /// Its message id.
    pub msg_id: String,
    /// Its message kind.
    pub kind: String,
    /// Its plaintext's size.
    pub size: i64,
    /// The task it belongs to, if any.
    pub task_id: Option<String>,
    /// An inbound message's inbox row.
    pub inbox_seq: Option<i64>,
    /// An outbound message's queued send, until it is decided.
    pub payload: Option<Json>,
    /// When it was held.
    pub created_at: i64,
    /// When its approval window ends.
    pub expires_at: i64,
    /// `pending`, or how it was decided.
    pub status: String,
}

const COLUMNS: &str = "hold_id, group_id, direction, sender, instance, msg_id, kind, size, \
                       task_id, inbox_seq, payload, created_at, expires_at, status";

fn payload(v: &SqlValue) -> Result<Option<Json>, StorageError> {
    let Some(s) = opt_text(v, "held.payload")? else {
        return Ok(None);
    };
    pyjson::loads(s.as_bytes(), STORED_DEPTH)
        .map(Some)
        .map_err(|_| bad("held.payload"))
}

fn row(r: &[SqlValue]) -> Result<HeldRow, StorageError> {
    Ok(HeldRow {
        hold_id: text(&r[0], "held.hold_id")?,
        group_id: text(&r[1], "held.group_id")?,
        direction: text(&r[2], "held.direction")?,
        sender: text(&r[3], "held.sender")?,
        instance: text(&r[4], "held.instance")?,
        msg_id: text(&r[5], "held.msg_id")?,
        kind: text(&r[6], "held.kind")?,
        size: int(&r[7], "held.size")?,
        task_id: opt_text(&r[8], "held.task_id")?,
        inbox_seq: opt_int(&r[9], "held.inbox_seq")?,
        payload: payload(&r[10])?,
        created_at: int(&r[11], "held.created_at")?,
        expires_at: int(&r[12], "held.expires_at")?,
        status: text(&r[13], "held.status")?,
    })
}

fn opt(s: Option<&str>) -> SqlValue {
    s.map_or(SqlValue::Null, t)
}

/// Keep `item` for the human (`add_held`); its `status` is `pending`,
/// whatever it says. Holding the same message again (a replayed journal
/// entry, the same hold id) changes nothing.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn add_held(tx: &mut dyn Tx, item: &HeldRow) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR IGNORE INTO held (hold_id, group_id, direction, sender, instance, msg_id, \
         kind, size, task_id, inbox_seq, payload, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            t(&item.hold_id),
            t(&item.group_id),
            t(&item.direction),
            t(&item.sender),
            t(&item.instance),
            t(&item.msg_id),
            t(&item.kind),
            SqlValue::Integer(item.size),
            opt(item.task_id.as_deref()),
            item.inbox_seq.map_or(SqlValue::Null, SqlValue::Integer),
            item.payload
                .as_ref()
                .map_or(SqlValue::Null, |p| SqlValue::Text(pyjson::dumps(p))),
            SqlValue::Integer(item.created_at),
            SqlValue::Integer(item.expires_at),
        ],
    )
    .map(drop)
}

/// The held item `hold_id`, decided or not.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn held(tx: &dyn Tx, hold_id: &str) -> Result<Option<HeldRow>, StorageError> {
    tx.query(
        &format!("SELECT {COLUMNS} FROM held WHERE hold_id = ?"),
        &[t(hold_id)],
    )?
    .first()
    .map(|r| row(r))
    .transpose()
}

/// The held items in `status` (`pending`, for the ones waiting), oldest
/// first.
///
/// # Errors
///
/// As [`held`].
pub fn held_items(tx: &dyn Tx, status: &str) -> Result<Vec<HeldRow>, StorageError> {
    tx.query(
        &format!("SELECT {COLUMNS} FROM held WHERE status = ? ORDER BY created_at, hold_id"),
        &[t(status)],
    )?
    .iter()
    .map(|r| row(r))
    .collect()
}

/// Decide a pending held item (`set_held_status`); its payload goes with
/// the decision. `false` if it was decided already, by a concurrent
/// caller, or there is none.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_held_status(tx: &mut dyn Tx, hold_id: &str, status: &str) -> Result<bool, StorageError> {
    let changed = tx.execute(
        "UPDATE held SET status = ?, payload = NULL WHERE hold_id = ? AND status = 'pending'",
        &[t(status), t(hold_id)],
    )?;
    Ok(changed.changes == 1)
}

/// A group's pending holds in one direction (`held_load`), for the held
/// queue's limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeldLoad {
    /// How many.
    pub items: i64,
    /// How many from the instance asked about.
    pub from_instance: i64,
    /// How many from the identity asked about, all its instances.
    pub from_identity: i64,
    /// Their bytes.
    pub bytes: i64,
    /// How many identities have one.
    pub senders: i64,
    /// The identity's bytes.
    pub identity_bytes: i64,
}

/// [`HeldLoad`] of `group_id`'s pending holds in `direction`, counting
/// `instance` and `identity`'s.
///
/// # Errors
///
/// As [`held`].
pub fn held_load(
    tx: &dyn Tx,
    group_id: &str,
    direction: &str,
    instance: &str,
    identity: &str,
) -> Result<HeldLoad, StorageError> {
    let rows = tx.query(
        "SELECT COUNT(*), COALESCE(SUM(instance = ?), 0), COALESCE(SUM(sender = ?), 0), \
         COALESCE(SUM(size), 0), COUNT(DISTINCT sender), \
         COALESCE(SUM(CASE WHEN sender = ? THEN size ELSE 0 END), 0) FROM held \
         WHERE group_id = ? AND direction = ? AND status = 'pending'",
        &[
            t(instance),
            t(identity),
            t(identity),
            t(group_id),
            t(direction),
        ],
    )?;
    // An aggregate always has its one row.
    let r = rows.first().ok_or_else(|| bad("held load"))?;
    Ok(HeldLoad {
        items: int(&r[0], "held load")?,
        from_instance: int(&r[1], "held load")?,
        from_identity: int(&r[2], "held load")?,
        bytes: int(&r[3], "held load")?,
        senders: int(&r[4], "held load")?,
        identity_bytes: int(&r[5], "held load")?,
    })
}
