//! The inbox and what its deliveries leave behind (ADR-004, ADR-005): the
//! `inbox`, `inbox_acks`, `inbox_pending_bytes` and `hops` tables, as the
//! Python store (`agentconnect.store`) reads and writes them.
//!
//! An inbox row is one received message, keyed by `(sender, msg_id)`, and
//! its `state` is where processing got to: `pending` while an adapter is
//! still to take it, then `done` or `dropped` (its plaintext goes then).
//! `inbox_acks` records which adapters took a pending row; once every
//! adapter of the group's list has, the row is done. `inbox_pending_bytes`
//! keeps each group's pending plaintext, by the bytes of the delivery's
//! JSON text, as rows change (never summed over the table), which is why
//! the delivery is written as the Python runtime writes it
//! ([`crate::pyjson`]). `hops` remembers the SPEC §10.3 hop of messages sent
//! and received, for the loop guard.

use serde_json::Value;

use super::{bad, int, kv, opt_int, opt_text, t, text};
use crate::limits;
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::{self, Json};

/// How deep a stored delivery's JSON may nest: the inner message's own
/// bound (SPEC §7.2) and the delivery's few levels around it.
pub const STORED_DEPTH: usize = limits::MAX_DEPTH + 8;

/// A row of `inbox` (`agentconnect.store.InboxRow`).
#[derive(Clone, PartialEq)]
pub struct InboxRow {
    /// Its place in the inbox: rows are handed over in this order.
    pub seq: i64,
    /// Who sent it: an identity, or a mailbox for a frame outside a group.
    pub sender: String,
    /// Its message id.
    pub msg_id: String,
    /// The group it came in, if any.
    pub group_id: Option<String>,
    /// What the adapters get, while it is pending, keys in the order stored.
    pub delivery: Option<Json>,
    /// `pending`, `done`, `dropped` or another step of processing.
    pub state: String,
}

crate::redact::redacting_debug!(InboxRow {
    shown: [seq, sender, msg_id, group_id, state],
    hidden: [delivery],
});

const ROW: &str = "SELECT seq, sender, msg_id, group_id, delivery, state FROM inbox";

fn delivery(v: &SqlValue) -> Result<Option<Json>, StorageError> {
    match v {
        SqlValue::Null => Ok(None),
        SqlValue::Text(s) => pyjson::loads(s.as_bytes(), STORED_DEPTH)
            .map(Some)
            .map_err(|_| bad("inbox.delivery")),
        _ => Err(bad("inbox.delivery")),
    }
}

fn row(r: &[SqlValue]) -> Result<InboxRow, StorageError> {
    Ok(InboxRow {
        seq: int(&r[0], "inbox.seq")?,
        sender: text(&r[1], "inbox.sender")?,
        msg_id: text(&r[2], "inbox.msg_id")?,
        group_id: opt_text(&r[3], "inbox.group_id")?,
        delivery: delivery(&r[4])?,
        state: text(&r[5], "inbox.state")?,
    })
}

fn opt(v: Option<&str>) -> SqlValue {
    v.map_or(SqlValue::Null, t)
}

fn targets_json(targets: &[&str]) -> SqlValue {
    SqlValue::Text(Value::from(targets.to_vec()).to_string())
}

/// The `seq` of `sender`'s message `msg_id`, if it was recorded.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn seq(tx: &dyn Tx, sender: &str, msg_id: &str) -> Result<Option<i64>, StorageError> {
    let rows = tx.query(
        "SELECT seq FROM inbox WHERE sender = ? AND msg_id = ?",
        &[t(sender), t(msg_id)],
    )?;
    rows.first().map(|r| int(&r[0], "inbox.seq")).transpose()
}

/// The row `seq`, if any.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn get(tx: &dyn Tx, seq: i64) -> Result<Option<InboxRow>, StorageError> {
    let rows = tx.query(&format!("{ROW} WHERE seq = ?"), &[SqlValue::Integer(seq)])?;
    rows.first().map(|r| row(r)).transpose()
}

/// The state of `sender`'s message `msg_id`, if it was recorded.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn state(tx: &dyn Tx, sender: &str, msg_id: &str) -> Result<Option<String>, StorageError> {
    let rows = tx.query(
        "SELECT state FROM inbox WHERE sender = ? AND msg_id = ?",
        &[t(sender), t(msg_id)],
    )?;
    rows.first().map(|r| text(&r[0], "inbox.state")).transpose()
}

/// The state of row `seq`, if any.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn row_state(tx: &dyn Tx, seq: i64) -> Result<Option<String>, StorageError> {
    let rows = tx.query(
        "SELECT state FROM inbox WHERE seq = ?",
        &[SqlValue::Integer(seq)],
    )?;
    rows.first().map(|r| text(&r[0], "inbox.state")).transpose()
}

/// A received message, unless `(sender, msg_id)` is already recorded. A
/// pending one with a delivery in a group adds its bytes to the group's
/// pending load.
///
/// # Errors
///
/// [`StorageError::Backend`].
#[allow(clippy::too_many_arguments)] // the Python store's signature
pub fn record(
    tx: &mut dyn Tx,
    sender: &str,
    msg_id: &str,
    group_id: Option<&str>,
    state: &str,
    now: i64,
    delivery: Option<&Json>,
    hop: Option<i64>,
) -> Result<(), StorageError> {
    let text = delivery.map(pyjson::dumps);
    let done = tx.execute(
        "INSERT OR IGNORE INTO inbox (sender, msg_id, group_id, delivery, state, received_at, \
         hop) VALUES (?, ?, ?, ?, ?, ?, ?)",
        &[
            t(sender),
            t(msg_id),
            opt(group_id),
            text.as_deref().map_or(SqlValue::Null, t),
            t(state),
            SqlValue::Integer(now),
            hop.map_or(SqlValue::Null, SqlValue::Integer),
        ],
    )?;
    if done.changes == 1
        && state == "pending"
        && let (Some(text), Some(group_id)) = (&text, group_id)
    {
        pending_add(tx, group_id, len(text))?;
    }
    Ok(())
}

fn len(text: &str) -> i64 {
    i64::try_from(text.len()).unwrap_or(i64::MAX)
}

fn pending_add(tx: &mut dyn Tx, group_id: &str, n: i64) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO inbox_pending_bytes (group_id, bytes) VALUES (?, ?) \
         ON CONFLICT (group_id) DO UPDATE SET bytes = MAX(bytes + excluded.bytes, 0)",
        &[t(group_id), SqlValue::Integer(n)],
    )
    .map(drop)
}

/// A group's pending bytes, kept as rows change ([`pending_load`]).
const PENDING_BYTES: &str = "SELECT bytes FROM inbox_pending_bytes WHERE group_id = ?";

/// When a group's oldest pending message was received ([`pending_load`]).
const PENDING_OLDEST: &str = "SELECT received_at FROM inbox WHERE state = 'pending' \
     AND group_id = ? AND delivery IS NOT NULL ORDER BY seq LIMIT 1";

/// The group's pending plaintext: its bytes, and when its oldest pending
/// message was received (`None`: nothing pending).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn pending_load(tx: &dyn Tx, group_id: &str) -> Result<(i64, Option<i64>), StorageError> {
    let bytes = tx.query(PENDING_BYTES, &[t(group_id)])?;
    let oldest = tx.query(PENDING_OLDEST, &[t(group_id)])?;
    Ok((
        bytes
            .first()
            .map(|r| int(&r[0], "inbox_pending_bytes.bytes"))
            .transpose()?
            .unwrap_or(0),
        oldest
            .first()
            .map(|r| int(&r[0], "inbox.received_at"))
            .transpose()?,
    ))
}

/// The relay keeps this message's copy until it is acked later.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn mark_unacked(tx: &mut dyn Tx, sender: &str, msg_id: &str) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE inbox SET unacked = 1 WHERE sender = ? AND msg_id = ?",
        &[t(sender), t(msg_id)],
    )
    .map(drop)
}

/// The `msg_id`s whose relay copy is to be acked now: the group's marked
/// rows no longer pending (with `pending_too`, all of them), unmarked.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn take_unacked(
    tx: &mut dyn Tx,
    group_id: &str,
    pending_too: bool,
) -> Result<Vec<String>, StorageError> {
    super::savepoint(tx, |tx| {
        let rows = tx.query(
            "SELECT seq, msg_id FROM inbox WHERE unacked = 1 AND group_id = ? \
         AND (? OR state != 'pending')",
            &[t(group_id), SqlValue::Integer(i64::from(pending_too))],
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            tx.execute(
                "UPDATE inbox SET unacked = 0 WHERE seq = ?",
                &[SqlValue::Integer(int(&r[0], "inbox.seq")?)],
            )?;
            out.push(text(&r[1], "inbox.msg_id")?);
        }
        Ok(out)
    })
}

/// Whether `identity`'s message `msg_id` in `group_id` still waits for an
/// adapter.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn delivery_pending(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
    msg_id: &str,
) -> Result<bool, StorageError> {
    Ok(!tx
        .query(
            "SELECT 1 FROM inbox WHERE group_id = ? AND msg_id = ? AND state = 'pending' \
             AND json_extract(delivery, '$.sender.identity') = ?",
            &[t(group_id), t(msg_id), t(identity)],
        )?
        .is_empty())
}

/// Pending rows, oldest first: with `group_id` only that group's that can
/// be handed over, at most `limit` (`None`: all), with `adapter` only those
/// it hasn't taken, and only those after `after`.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn pending(
    tx: &dyn Tx,
    group_id: Option<&str>,
    limit: Option<i64>,
    adapter: Option<&str>,
    after: i64,
) -> Result<Vec<InboxRow>, StorageError> {
    let mut params = Vec::new();
    if let Some(group_id) = group_id {
        params.push(t(group_id));
    }
    params.push(SqlValue::Integer(after));
    if let Some(adapter) = adapter {
        params.push(t(adapter));
    }
    params.push(SqlValue::Integer(limit.unwrap_or(-1)));
    tx.query(&pending_sql(group_id.is_some(), adapter.is_some()), &params)?
        .iter()
        .map(|r| row(r))
        .collect()
}

/// [`pending`]'s statement, one per case, so a group's reads its rows as a
/// range of the `inbox_pending` index (`state, group_id, seq`) in `seq`
/// order, with nothing to sort: a `? IS NULL OR group_id = ?` would keep
/// SQLite from using the index, and every wake would read and sort every
/// pending row.
fn pending_sql(group: bool, adapter: bool) -> String {
    let mut sql = format!("{ROW} WHERE state = 'pending'");
    if group {
        sql.push_str(" AND group_id = ? AND delivery IS NOT NULL");
    }
    sql.push_str(" AND seq > ?");
    if adapter {
        sql.push_str(
            " AND NOT EXISTS (SELECT 1 FROM inbox_acks a WHERE a.inbox_seq = inbox.seq \
             AND a.adapter = ?)",
        );
    }
    sql.push_str(" ORDER BY seq LIMIT ?");
    sql
}

/// The groups with pending rows that can be handed over, by their oldest.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn pending_groups(tx: &dyn Tx) -> Result<Vec<String>, StorageError> {
    tx.query(
        "SELECT group_id FROM inbox WHERE state = 'pending' AND group_id IS NOT NULL \
         AND delivery IS NOT NULL GROUP BY group_id ORDER BY MIN(seq)",
        &[],
    )?
    .iter()
    .map(|r| text(&r[0], "inbox.group_id"))
    .collect()
}

/// Delete the inbox rows that are done, dropped or failed and were
/// received before `before`, with their adapter acks (`purge_settled_inbox`):
/// a message is deduplicated by its row only while the relay can redeliver
/// it. A row still to be acked at the relay (`unacked`) is kept, and so is
/// one whose journal key (`sender/msg_id`) is in `keep`: a pending journal
/// entry's replay reads it. Pending and held rows are never purged here.
/// The rows deleted.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purge_settled(tx: &mut dyn Tx, before: i64, keep: &[String]) -> Result<i64, StorageError> {
    super::savepoint(tx, |tx| {
        const SETTLED: &str = "SELECT seq FROM inbox WHERE state IN ('done', 'dropped', 'failed') \
         AND received_at < ? AND unacked = 0 \
         AND sender || '/' || msg_id NOT IN (SELECT value FROM json_each(?))";
        let keys = Value::from(keep.to_vec()).to_string();
        let params = [SqlValue::Integer(before), t(&keys)];
        tx.execute(
            &format!("DELETE FROM inbox_acks WHERE inbox_seq IN ({SETTLED})"),
            &params,
        )?;
        let done = tx.execute(
            &format!("DELETE FROM inbox WHERE seq IN ({SETTLED})"),
            &params,
        )?;
        Ok(i64::try_from(done.changes).unwrap_or(i64::MAX))
    })
}

/// `adapter` took row `seq`. Once every adapter of `targets` has, the row
/// is done; `true` then. One that became a held message while `adapter` had
/// it only notes that, so that a release doesn't hand it over again. Any
/// other row that isn't pending is left as it is.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn mark_delivered(
    tx: &mut dyn Tx,
    seq: i64,
    adapter: &str,
    targets: &[&str],
) -> Result<bool, StorageError> {
    super::savepoint(tx, |tx| {
        let state = row_state(tx, seq)?;
        if !matches!(state.as_deref(), Some("pending" | "held")) {
            return Ok(false);
        }
        tx.execute(
            "INSERT OR IGNORE INTO inbox_acks (inbox_seq, adapter) VALUES (?, ?)",
            &[SqlValue::Integer(seq), t(adapter)],
        )?;
        if state.as_deref() == Some("held") || missing_acks(tx, seq, targets)? {
            return Ok(false);
        }
        set_state(tx, seq, "done")?;
        Ok(true)
    })
}

/// Whether `adapter` took row `seq`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn delivered_to(tx: &dyn Tx, seq: i64, adapter: &str) -> Result<bool, StorageError> {
    Ok(!missing_acks(tx, seq, &[adapter])?)
}

fn missing_acks(tx: &dyn Tx, seq: i64, targets: &[&str]) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT COUNT(*) FROM json_each(?) j WHERE NOT EXISTS (SELECT 1 FROM inbox_acks a \
         WHERE a.inbox_seq = ? AND a.adapter = j.value)",
        &[targets_json(targets), SqlValue::Integer(seq)],
    )?;
    rows.first()
        .map_or(Ok(false), |r| int(&r[0], "count").map(|n| n > 0))
}

/// Mark done the group's pending rows every one of `targets` has taken.
/// None with no target.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn settle(tx: &mut dyn Tx, group_id: &str, targets: &[&str]) -> Result<i64, StorageError> {
    if targets.is_empty() {
        return Ok(0);
    }
    let rows = tx.query(
        "SELECT DISTINCT a.inbox_seq FROM inbox_acks a JOIN inbox i ON i.seq = a.inbox_seq \
         WHERE i.group_id = ? AND i.state = 'pending'",
        &[t(group_id)],
    )?;
    let mut done = 0;
    for r in &rows {
        let seq = int(&r[0], "inbox_acks.inbox_seq")?;
        if !missing_acks(tx, seq, targets)? {
            set_state(tx, seq, "done")?;
            done += 1;
        }
    }
    Ok(done)
}

/// Move row `seq` to `state`, keeping the group's pending load; a row done
/// or dropped loses its plaintext and its adapters' markers.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_state(tx: &mut dyn Tx, seq: i64, state: &str) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        let old = tx.query(
            "SELECT state, group_id, LENGTH(CAST(delivery AS BLOB)) FROM inbox WHERE seq = ?",
            &[SqlValue::Integer(seq)],
        )?;
        if let Some(r) = old.first()
            && let (Some(group_id), Some(bytes)) = (
                opt_text(&r[1], "inbox.group_id")?,
                opt_int(&r[2], "inbox.delivery")?,
            )
        {
            let was = text(&r[0], "inbox.state")?;
            if was == "pending" && state != "pending" {
                pending_add(tx, &group_id, -bytes)?;
            } else if was != "pending" && state == "pending" {
                pending_add(tx, &group_id, bytes)?;
            }
        }
        let seq = SqlValue::Integer(seq);
        if matches!(state, "done" | "dropped") {
            tx.execute(
                "UPDATE inbox SET state = ?, delivery = NULL WHERE seq = ?",
                &[t(state), seq.clone()],
            )?;
            tx.execute("DELETE FROM inbox_acks WHERE inbox_seq = ?", &[seq])?;
        } else {
            tx.execute("UPDATE inbox SET state = ? WHERE seq = ?", &[t(state), seq])?;
        }
        Ok(())
    })
}

/// Remember the SPEC §10.3 `hop` of a message sent or received, whatever
/// became of it. A known id keeps its first hop, unless a resume marked it
/// [`FROM_BEFORE`]: then it takes the new message's hop. A hop that isn't kept
/// counts for [`reached`] all the same.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn record_hop(
    tx: &mut dyn Tx,
    group_id: &str,
    msg_id: &str,
    hop: i64,
    now: i64,
) -> Result<(), StorageError> {
    let done = tx.execute(
        "INSERT INTO hops (group_id, msg_id, hop, at) VALUES (?, ?, ?, ?) \
         ON CONFLICT (group_id, msg_id) DO UPDATE \
         SET hop = excluded.hop, at = excluded.at \
         WHERE hops.hop = ?",
        &[
            t(group_id),
            t(msg_id),
            SqlValue::Integer(hop),
            SqlValue::Integer(now),
            SqlValue::Integer(FROM_BEFORE),
        ],
    )?;
    if done.changes > 0 || hop <= reused_hop(tx, group_id)? {
        return Ok(());
    }
    kv::set(tx, &format!("{LOOP_HOP}/{group_id}"), &hop.to_string())
}

/// The `kv` key of the largest hop since the group's last `control.resume`
/// of a message whose id another one had already: `hops` keeps the first's.
pub const LOOP_HOP: &str = "loop_hop";

fn reused_hop(tx: &dyn Tx, group_id: &str) -> Result<i64, StorageError> {
    kv::get(tx, &format!("{LOOP_HOP}/{group_id}"))?
        .map_or(Ok(0), |hop| hop.parse().map_err(|_| bad("kv.loop_hop")))
}

/// This instance's own message has `hop` as it is sealed, whatever was
/// known of it.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn sealed_hop(
    tx: &mut dyn Tx,
    group_id: &str,
    msg_id: &str,
    hop: i64,
    now: i64,
) -> Result<(), StorageError> {
    from_before(tx, group_id, msg_id)?;
    record_hop(tx, group_id, msg_id, hop, now)
}

/// The message, if known, is [`FROM_BEFORE`]. So is this instance's own that
/// the relay refused after a resume came since it was queued.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn from_before(tx: &mut dyn Tx, group_id: &str, msg_id: &str) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE hops SET hop = ? WHERE group_id = ? AND msg_id = ?",
        &[SqlValue::Integer(FROM_BEFORE), t(group_id), t(msg_id)],
    )
    .map(drop)
}

/// The `hop` of a message from before the group's last `control.resume`
/// (SPEC §10.3): the next answer to it has hop 1, as one to a person's has.
pub const FROM_BEFORE: i64 = -1;

/// Mark every message known in the group as [`FROM_BEFORE`], but not those
/// in `but`, and remember which unsent messages were queued before this resume.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn mark_from_before(
    tx: &mut dyn Tx,
    group_id: &str,
    but: &[String],
) -> Result<(), StorageError> {
    super::outbox::mark_before_resume(tx, group_id)?;
    tx.execute(
        "UPDATE hops SET hop = ? WHERE group_id = ? AND hop != ? \
         AND msg_id NOT IN (SELECT value FROM json_each(?))",
        &[
            SqlValue::Integer(FROM_BEFORE),
            t(group_id),
            SqlValue::Integer(FROM_BEFORE),
            SqlValue::Text(serde_json::json!(but).to_string()),
        ],
    )?;
    kv::delete(tx, &format!("{LOOP_HOP}/{group_id}"))
}

/// Whether `msg_ids` names a message, and each one named is known and
/// [`FROM_BEFORE`].
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn only_from_before(
    tx: &dyn Tx,
    group_id: &str,
    msg_ids: &[&str],
) -> Result<bool, StorageError> {
    let known = hops(tx, group_id, msg_ids)?;
    Ok(!known.is_empty()
        && known.len() == msg_ids.len()
        && known.into_iter().all(|hop| hop == FROM_BEFORE))
}

/// Whether the group has had a message with this id.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn known(tx: &dyn Tx, group_id: &str, msg_id: &str) -> Result<bool, StorageError> {
    Ok(!hops(tx, group_id, &[msg_id])?.is_empty())
}

/// Whether a message since the group's last `control.resume` had a `hop` of
/// `limit` or more, also one whose id another message had before it.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn reached(tx: &dyn Tx, group_id: &str, limit: i64) -> Result<bool, StorageError> {
    Ok(reused_hop(tx, group_id)? >= limit
        || !tx
            .query(
                "SELECT 1 FROM hops WHERE group_id = ? AND hop >= ? LIMIT 1",
                &[t(group_id), SqlValue::Integer(limit)],
            )?
            .is_empty())
}

/// The delivery of the row `seq` doesn't trigger this instance's agent.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn not_addressed(tx: &mut dyn Tx, seq: i64) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE inbox SET delivery = json_set(delivery, '$.addressed_to_me', json('false')) \
         WHERE seq = ?",
        &[SqlValue::Integer(seq)],
    )
    .map(drop)
}

/// The known `hop` of messages sent or received in a group, in the order
/// asked, skipping the unknown ([`FROM_BEFORE`] for one from before the last
/// resume).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn hops(tx: &dyn Tx, group_id: &str, msg_ids: &[&str]) -> Result<Vec<i64>, StorageError> {
    let mut out = Vec::new();
    for msg_id in msg_ids {
        let rows = tx.query(
            "SELECT hop FROM hops WHERE group_id = ? AND msg_id = ?",
            &[t(group_id), t(msg_id)],
        )?;
        if let Some(r) = rows.first() {
            out.push(int(&r[0], "hops.hop")?);
        }
    }
    Ok(out)
}

/// The tables a message's hop-memory rows are in: its hop, the adapter it
/// went out through, and the task requests and answers it took part in.
/// Each is kept only while a reply can still arrive (`HOP_MEMORY_SECS`).
pub const HOP_MEMORY_TABLES: [&str; 7] = [
    "hops",
    "sent_via",
    "task_requests",
    "answered_tasks",
    "asked_requests",
    "request_tasks",
    "a2a_agent_tasks",
];

/// Forget the hop-memory rows stamped before `before`
/// (`Store.forget_hops`): [`HOP_MEMORY_TABLES`], in the Python's order.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_hops(tx: &mut dyn Tx, before: i64) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        for table in HOP_MEMORY_TABLES {
            tx.execute(
                &format!("DELETE FROM {table} WHERE at < ?"),
                &[SqlValue::Integer(before)],
            )?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{MemoryStorage, Storage as _};

    /// A group's pending rows are an index range in `seq` order: SQLite
    /// searches `inbox_pending` for the rows after the last one taken (a
    /// range on `seq`, so a wake never reads what an adapter already took)
    /// and sorts nothing, with or without an adapter's acks to skip; and the
    /// group's pending load finds its rows by their indexes, the oldest
    /// without a sort. Plans, not times: what a wake
    /// reads doesn't grow with what is pending.
    #[test]
    fn a_groups_pending_rows_are_read_from_the_index_in_order() {
        let db = MemoryStorage::new();
        crate::store::schema::prepare(&db).unwrap();
        let plan = |sql: &str, params: &[SqlValue]| -> Vec<String> {
            db.transaction(|tx| tx.query(&format!("EXPLAIN QUERY PLAN {sql}"), params))
                .unwrap()
                .iter()
                .filter_map(|r| match r.last() {
                    Some(SqlValue::Text(d)) => Some(d.clone()),
                    _ => None,
                })
                .collect()
        };
        for adapter in [false, true] {
            let sql = pending_sql(true, adapter);
            let mut params = vec![t("g"), SqlValue::Integer(0)];
            if adapter {
                params.push(t("a"));
            }
            params.push(SqlValue::Integer(10));
            let detail = plan(&sql, &params);
            assert!(
                detail.iter().any(|d| d.starts_with(
                    "SEARCH inbox USING INDEX inbox_pending (state=? AND group_id=? AND seq>?)"
                )),
                "{detail:?}"
            );
            assert!(
                !detail
                    .iter()
                    .any(|d| d.contains("TEMP B-TREE") || d.starts_with("SCAN inbox")),
                "{detail:?}"
            );
        }
        // Each found by its index, the oldest without a sort.
        for (sql, search) in [
            (
                PENDING_BYTES,
                "SEARCH inbox_pending_bytes USING INDEX \
                 sqlite_autoindex_inbox_pending_bytes_1 (group_id=?)",
            ),
            (
                PENDING_OLDEST,
                "SEARCH inbox USING INDEX inbox_pending (state=? AND group_id=?)",
            ),
        ] {
            let detail = plan(sql, &[t("g")]);
            assert!(detail.iter().any(|d| d.starts_with(search)), "{detail:?}");
            assert!(
                !detail
                    .iter()
                    .any(|d| d.starts_with("SCAN") || d.contains("TEMP B-TREE")),
                "{detail:?}"
            );
        }
    }
}
