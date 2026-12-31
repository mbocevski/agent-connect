//! What waits for in-process adapters and for the SSE stream (ADR-005,
//! ADR-007 Decision 6): the `adapter_events` queue, the `handled` ids,
//! and each audience's feed (`feed` for the main agent, `feed_restricted`
//! for the restricted tier's), as the Python store (`agentconnect.store`)
//! reads and writes them.
//!
//! The queue and the feeds keep their payloads as `json.dumps(payload,
//! sort_keys=True)` writes them ([`pyjson::dumps_sorted`]). A queued item
//! is keyed by `(adapter, event_id)`, a feed item by its `key` (a `msg_id`
//! or an `event_id`); each keeps only its newest items, and a feed
//! remembers the highest `seq` it dropped, so a consumer resuming from
//! before it learns it missed some.

use std::collections::BTreeSet;

use super::{int, kv, opt_text, t, text};
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::{self, Json};
use crate::store::bad;
use crate::store::inbox::STORED_DEPTH;

pub use crate::retention::HANDLED_KEEP;

/// Whose feed: the main agent's or the restricted tier's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Audience {
    /// The main agent (`feed`).
    Agent,
    /// The restricted tier's agent (`feed_restricted`).
    Restricted,
}

impl Audience {
    /// Its table, and the `kv` key of the highest `seq` dropped from it.
    fn table(self) -> (&'static str, &'static str) {
        match self {
            Audience::Agent => ("feed", "feed_purged"),
            Audience::Restricted => ("feed_restricted", "feed_purged_restricted"),
        }
    }
}

fn payload(v: &SqlValue, what: &str) -> Result<Json, StorageError> {
    pyjson::loads(text(v, what)?.as_bytes(), STORED_DEPTH).map_err(|_| bad(what))
}

fn items(rows: &[Vec<SqlValue>], what: &str) -> Result<Vec<(i64, Json)>, StorageError> {
    rows.iter()
        .map(|r| Ok((int(&r[0], what)?, payload(&r[1], what)?)))
        .collect()
}

fn opt(v: Option<&str>) -> SqlValue {
    v.map_or(SqlValue::Null, t)
}

fn n(v: i64) -> SqlValue {
    SqlValue::Integer(v)
}

/// The JSON list of `instances`, sorted (`_instances_args`), or `NULL`.
fn instances_json(instances: Option<&[&str]>) -> SqlValue {
    instances.map_or(SqlValue::Null, |i| {
        let mut sorted = i.to_vec();
        sorted.sort_unstable();
        SqlValue::Text(serde_json::Value::from(sorted).to_string())
    })
}

/// A payload's group, as `_payload_group` takes it: `group.id`.
fn payload_group(payload: &Json) -> Option<String> {
    match payload.get("group")?.get("id")? {
        Json::String(s) => Some(s.clone()),
        Json::Number(n) => Some(n.to_string()),
        Json::Bool(b) => Some(if *b { "True" } else { "False" }.into()),
        Json::Null => Some("None".into()),
        other => Some(pyjson::dumps(other)),
    }
}

const FROM_INSTANCES: &str = "AND (? IS NULL OR json_extract(payload, '$.sender.instance_id') \
     IN (SELECT value FROM json_each(?))) ";

/// Queue an event for an in-process adapter; `false` if it is queued
/// already. Only the newest `keep` per adapter stay. `addressed` marks a
/// message addressed to this agent.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn add(
    tx: &mut dyn Tx,
    adapter: &str,
    event_id: &str,
    payload: &Json,
    keep: i64,
    addressed: bool,
) -> Result<bool, StorageError> {
    super::savepoint(tx, |tx| {
        let done = tx.execute(
            "INSERT OR IGNORE INTO adapter_events \
         (adapter, event_id, payload, group_id, addressed) VALUES (?, ?, ?, ?, ?)",
            &[
                t(adapter),
                t(event_id),
                SqlValue::Text(pyjson::dumps_sorted(payload)),
                payload_group(payload).map_or(SqlValue::Null, SqlValue::Text),
                n(i64::from(addressed)),
            ],
        )?;
        // What the delete drops is the oldest rows past the newest `keep`:
        // remember the highest `seq` gone, never lowering what is kept.
        let gone = tx.query(
            "SELECT MAX(seq) FROM adapter_events WHERE adapter = ? AND seq NOT IN \
             (SELECT seq FROM adapter_events WHERE adapter = ? ORDER BY seq DESC LIMIT ?)",
            &[t(adapter), t(adapter), n(keep)],
        )?;
        let gone = gone
            .first()
            .map(|r| super::opt_int(&r[0], "adapter_events.seq"))
            .transpose()?
            .flatten();
        tx.execute(
            "DELETE FROM adapter_events WHERE adapter = ? AND seq NOT IN \
         (SELECT seq FROM adapter_events WHERE adapter = ? ORDER BY seq DESC LIMIT ?)",
            &[t(adapter), t(adapter), n(keep)],
        )?;
        if let Some(gone) = gone
            && gone > purged(tx, adapter)?
        {
            kv::set(tx, &purged_key(adapter), &gone.to_string())?;
        }
        Ok(done.changes == 1)
    })
}

/// The `kv` key of the highest `seq` evicted from `adapter`'s queue.
fn purged_key(adapter: &str) -> String {
    format!("queue/purged/{adapter}")
}

/// The highest `seq` ever evicted from `adapter`'s queue because it grew
/// past the limit (0: none). Rows acknowledged or withdrawn are not evictions.
///
/// # Errors
///
/// [`StorageError::Backend`], and a stored value that isn't a number.
pub fn purged(tx: &dyn Tx, adapter: &str) -> Result<i64, StorageError> {
    let key = purged_key(adapter);
    match kv::get(tx, &key)? {
        None => Ok(0),
        Some(v) if v.is_empty() => Ok(0),
        Some(v) => v.parse().map_err(|_| crate::store::corrupt_kv(&key)),
    }
}

/// The highest `seq` `adapter_events` ever gave (0: none), read from
/// `sqlite_sequence`.
///
/// # Errors
///
/// [`StorageError::Backend`], and a stored value that isn't a number.
pub fn head(tx: &dyn Tx) -> Result<i64, StorageError> {
    let rows = tx.query(
        "SELECT seq FROM sqlite_sequence WHERE name = 'adapter_events'",
        &[],
    )?;
    rows.first()
        .map_or(Ok(0), |r| int(&r[0], "sqlite_sequence.seq"))
}

/// One row `waiting` reads: its `seq`, its group (if it has one), whether it
/// addresses the agent, and when it was queued (`None` for a row without a
/// stored `queued_at`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitingRow {
    /// Its row in the queue.
    pub seq: i64,
    /// The group it is in, as stored.
    pub group_id: Option<String>,
    /// Whether it addresses the agent.
    pub addressed: bool,
    /// When it was queued (Unix seconds), if the payload has it.
    pub queued_at: Option<i64>,
}

/// Queued rows after `after`, oldest first, at most `limit`: `adapter`'s,
/// of `group_id` (any when `None`), only addressed ones when `addressed`.
/// It reads no payload field but `queued_at`, and takes no lease.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the store wouldn't write.
pub fn waiting(
    tx: &dyn Tx,
    adapter: &str,
    after: i64,
    group_id: Option<&str>,
    addressed: bool,
    limit: i64,
) -> Result<Vec<WaitingRow>, StorageError> {
    let rows = tx.query(
        "SELECT seq, group_id, addressed, json_extract(payload, '$.queued_at') \
         FROM adapter_events WHERE +adapter = ? AND seq > ? \
         AND (? IS NULL OR group_id = ?) AND (? = 0 OR addressed = 1) \
         ORDER BY seq LIMIT ?",
        &[
            t(adapter),
            n(after),
            opt(group_id),
            opt(group_id),
            n(i64::from(addressed)),
            n(limit),
        ],
    )?;
    rows.iter()
        .map(|r| {
            Ok(WaitingRow {
                seq: int(&r[0], "adapter_events.seq")?,
                group_id: opt_text(&r[1], "adapter_events.group_id")?,
                addressed: super::flag(&r[2], "adapter_events.addressed")?,
                queued_at: super::opt_int(&r[3], "adapter_events.payload")?,
            })
        })
        .collect()
}

/// Queued events of `adapter` for `group_id` (`None`: about no group),
/// oldest first, at most `limit`.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn of(
    tx: &dyn Tx,
    adapter: &str,
    group_id: Option<&str>,
    limit: i64,
) -> Result<Vec<(i64, Json)>, StorageError> {
    let rows = tx.query(
        "SELECT seq, payload FROM adapter_events WHERE adapter = ? AND group_id IS ? \
         ORDER BY seq LIMIT ?",
        &[t(adapter), opt(group_id), n(limit)],
    )?;
    items(&rows, "adapter_events")
}

/// The groups (`None`: no group) with queued events for `adapter`, by
/// their oldest.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn groups(tx: &dyn Tx, adapter: &str) -> Result<Vec<Option<String>>, StorageError> {
    tx.query(
        "SELECT group_id FROM adapter_events WHERE adapter = ? \
         GROUP BY group_id ORDER BY MIN(seq)",
        &[t(adapter)],
    )?
    .iter()
    .map(|r| opt_text(&r[0], "adapter_events.group_id"))
    .collect()
}

/// How many events are queued for `adapter`, and the newest's `seq`; `None`
/// if there are none. A `seq` is never used twice.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn left(tx: &dyn Tx, adapter: &str) -> Result<Option<(i64, i64)>, StorageError> {
    let rows = tx.query(
        "SELECT COUNT(*), MAX(seq) FROM adapter_events WHERE adapter = ? HAVING COUNT(*) > 0",
        &[t(adapter)],
    )?;
    rows.first()
        .map(|r| {
            Ok((
                int(&r[0], "adapter_events")?,
                int(&r[1], "adapter_events.seq")?,
            ))
        })
        .transpose()
}

/// How many events are queued for `adapter`, by group (`None`: no group).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn counts(tx: &dyn Tx, adapter: &str) -> Result<Vec<(Option<String>, i64)>, StorageError> {
    tx.query(
        "SELECT group_id, COUNT(*) FROM adapter_events WHERE adapter = ? GROUP BY group_id",
        &[t(adapter)],
    )?
    .iter()
    .map(|r| {
        Ok((
            opt_text(&r[0], "adapter_events.group_id")?,
            int(&r[1], "adapter_events")?,
        ))
    })
    .collect()
}

/// Take the queued item `seq` off the queue.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn done(tx: &mut dyn Tx, seq: i64) -> Result<(), StorageError> {
    tx.execute("DELETE FROM adapter_events WHERE seq = ?", &[n(seq)])
        .map(drop)
}

/// Take `adapter`'s queued item `seq` off the queue; another adapter's
/// item of that number stays.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn done_by(tx: &mut dyn Tx, adapter: &str, seq: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM adapter_events WHERE adapter = ? AND seq = ?",
        &[t(adapter), n(seq)],
    )
    .map(drop)
}

/// Queued items of `adapter` (the delivery queue's), oldest first, without
/// the `skip` seqs: of `group_id` (`None`: every group), only addressed
/// ones with `addressed`. With `before`, the newest `limit` older than
/// that seq instead, still oldest first.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn rows(
    tx: &dyn Tx,
    adapter: &str,
    group_id: Option<&str>,
    skip: &[i64],
    limit: i64,
    addressed: bool,
    before: Option<i64>,
) -> Result<Vec<(i64, Json)>, StorageError> {
    const ROWS: &str = "SELECT seq, payload FROM adapter_events WHERE adapter = ? \
         AND (? IS NULL OR group_id = ?) \
         AND seq NOT IN (SELECT value FROM json_each(?)) \
         AND (? = 0 OR addressed = 1) \
         AND (? IS NULL OR seq < ?) ";
    let order = if before.is_some() { "DESC" } else { "ASC" };
    let before = before.map_or(SqlValue::Null, n);
    let mut out = items(
        &tx.query(
            &format!("{ROWS}ORDER BY seq {order} LIMIT ?"),
            &[
                t(adapter),
                opt(group_id),
                opt(group_id),
                SqlValue::Text(serde_json::Value::from(skip.to_vec()).to_string()),
                n(i64::from(addressed)),
                before.clone(),
                before.clone(),
                n(limit),
            ],
        )?,
        "adapter_events",
    )?;
    if before != SqlValue::Null {
        out.reverse();
    }
    Ok(out)
}

/// Delete the queued messages of `adapter` in `group_id` from `identity`
/// (only from its `instances`, when given); the rows deleted.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn withdraw(
    tx: &mut dyn Tx,
    adapter: &str,
    group_id: &str,
    identity: &str,
    instances: Option<&[&str]>,
) -> Result<Vec<(i64, Json)>, StorageError> {
    let raw = instances_json(instances);
    let rows = tx.query(
        &format!(
            "SELECT seq, payload FROM adapter_events WHERE adapter = ? AND group_id = ? \
             AND json_extract(payload, '$.sender.identity') = ? {FROM_INSTANCES}ORDER BY seq"
        ),
        &[t(adapter), t(group_id), t(identity), raw.clone(), raw],
    )?;
    let out = items(&rows, "adapter_events")?;
    for (seq, _) in &out {
        done(tx, *seq)?;
    }
    Ok(out)
}

/// Whoever sent something in `group_id` that still waits for the agent: a
/// pending delivery, or a message the delivery queues, the SSE feeds or the
/// A2A adapter's context keep. A row that can't be read names nobody.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn waiting_senders(tx: &dyn Tx, group_id: &str) -> Result<BTreeSet<String>, StorageError> {
    let rows = tx.query(
        "SELECT json_extract(delivery, '$.sender.identity') FROM inbox \
         WHERE group_id = ? AND state = 'pending' AND json_valid(delivery) \
         UNION SELECT json_extract(payload, '$.sender.identity') FROM adapter_events \
         WHERE group_id = ? AND json_valid(payload) \
         UNION SELECT json_extract(payload, '$.sender.identity') FROM feed \
         WHERE group_id = ? AND json_valid(payload) \
         UNION SELECT json_extract(payload, '$.sender.identity') FROM feed_restricted \
         WHERE group_id = ? AND json_valid(payload) \
         UNION SELECT sender FROM a2a_context WHERE group_id = ?",
        &std::array::from_fn::<_, 5, _>(|_| t(group_id)),
    )?;
    Ok(rows
        .into_iter()
        .filter_map(|mut r| match r.swap_remove(0) {
            SqlValue::Text(who) => Some(who),
            _ => None,
        })
        .collect())
}

/// The adapters messages of `group_id` are queued for, registered now or
/// not.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn queued_for(tx: &dyn Tx, group_id: &str) -> Result<Vec<String>, StorageError> {
    tx.query(
        "SELECT DISTINCT adapter FROM adapter_events WHERE group_id = ? ORDER BY adapter",
        &[t(group_id)],
    )?
    .iter()
    .map(|r| text(&r[0], "adapter_events.adapter"))
    .collect()
}

/// Take one queued item of `adapter` off the queue and remember its id as
/// handled; `false` if it isn't queued.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn finish(tx: &mut dyn Tx, adapter: &str, seq: i64) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT event_id FROM adapter_events WHERE seq = ? AND adapter = ?",
        &[n(seq), t(adapter)],
    )?;
    let Some(r) = rows.first() else {
        return Ok(false);
    };
    let event_id = text(&r[0], "adapter_events.event_id")?;
    done(tx, seq)?;
    handled_add(tx, &event_id, HANDLED_KEEP)?;
    Ok(true)
}

/// Whether `key` was handled.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn handled_has(tx: &dyn Tx, key: &str) -> Result<bool, StorageError> {
    Ok(!tx
        .query("SELECT 1 FROM handled WHERE key = ?", &[t(key)])?
        .is_empty())
}

/// Remember `key` as handled; only the newest `keep` keys stay.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn handled_add(tx: &mut dyn Tx, key: &str, keep: i64) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        let done = tx.execute("INSERT OR IGNORE INTO handled (key) VALUES (?)", &[t(key)])?;
        if done.changes == 1 {
            tx.execute(
                "DELETE FROM handled WHERE seq <= ?",
                &[n(done.last_insert_rowid - keep)],
            )?;
        }
        Ok(())
    })
}

/// Append to `audience`'s feed: its `seq` is the SSE event id; `None` if
/// `key` is there already. Only the newest `keep` items stay.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn feed_add(
    tx: &mut dyn Tx,
    audience: Audience,
    key: &str,
    group_id: Option<&str>,
    payload: &Json,
    now: i64,
    keep: i64,
) -> Result<Option<i64>, StorageError> {
    super::savepoint(tx, |tx| {
        let (table, _) = audience.table();
        let done = tx.execute(
            &format!(
                "INSERT OR IGNORE INTO {table} (key, group_id, payload, at) VALUES (?, ?, ?, ?)"
            ),
            &[
                t(key),
                opt(group_id),
                SqlValue::Text(pyjson::dumps_sorted(payload)),
                n(now),
            ],
        )?;
        if done.changes != 1 {
            return Ok(None);
        }
        let seq = done.last_insert_rowid;
        drop_through(tx, audience, seq - keep)?;
        Ok(Some(seq))
    })
}

/// Delete feed items up to `seq` and remember it.
fn drop_through(tx: &mut dyn Tx, audience: Audience, seq: i64) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        let (table, purged_key) = audience.table();
        let rows = tx.query(
            &format!("SELECT MAX(seq) FROM {table} WHERE seq <= ?"),
            &[n(seq)],
        )?;
        let Some(gone) = rows
            .first()
            .map(|r| super::opt_int(&r[0], "feed.seq"))
            .transpose()?
            .flatten()
        else {
            return Ok(());
        };
        tx.execute(&format!("DELETE FROM {table} WHERE seq <= ?"), &[n(gone)])?;
        if gone > feed_purged(tx, audience)? {
            kv::set(tx, purged_key, &gone.to_string())?;
        }
        Ok(())
    })
}

/// Delete every feed item stamped before `before`; how many went.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn feed_purge(tx: &mut dyn Tx, audience: Audience, before: i64) -> Result<i64, StorageError> {
    let (table, _) = audience.table();
    let rows = tx.query(
        &format!("SELECT MAX(seq), COUNT(*) FROM {table} WHERE at < ?"),
        &[n(before)],
    )?;
    // An aggregate: always one row.
    let r = rows.first().ok_or_else(|| bad(table))?;
    let Some(seq) = super::opt_int(&r[0], "feed.seq")? else {
        return Ok(0);
    };
    drop_through(tx, audience, seq)?;
    int(&r[1], "count")
}

/// The highest `seq` ever removed from the feed (0: none).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn feed_purged(tx: &dyn Tx, audience: Audience) -> Result<i64, StorageError> {
    let (_, key) = audience.table();
    match kv::get(tx, key)? {
        None => Ok(0),
        Some(v) if v.is_empty() => Ok(0),
        Some(v) => v.parse().map_err(|_| bad(key)),
    }
}

/// Delete the feed's messages in `group_id` from `identity` (only from its
/// `instances`, when given); the items deleted.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn feed_withdraw(
    tx: &mut dyn Tx,
    audience: Audience,
    group_id: &str,
    identity: &str,
    instances: Option<&[&str]>,
) -> Result<Vec<(i64, Json)>, StorageError> {
    super::savepoint(tx, |tx| {
        let (table, _) = audience.table();
        let raw = instances_json(instances);
        let rows = tx.query(
            &format!(
                "SELECT seq, payload FROM {table} WHERE group_id = ? \
             AND json_extract(payload, '$.sender.identity') = ? {FROM_INSTANCES}ORDER BY seq"
            ),
            &[t(group_id), t(identity), raw.clone(), raw],
        )?;
        let out = items(&rows, table)?;
        for (seq, _) in &out {
            tx.execute(&format!("DELETE FROM {table} WHERE seq = ?"), &[n(*seq)])?;
        }
        Ok(out)
    })
}

/// The feed's items after `after` (of `group_id` only, when given), oldest
/// first, at most `limit`.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn feed_since(
    tx: &dyn Tx,
    audience: Audience,
    after: i64,
    group_id: Option<&str>,
    limit: i64,
) -> Result<Vec<(i64, Option<String>, Json)>, StorageError> {
    let (table, _) = audience.table();
    tx.query(
        &format!(
            "SELECT seq, group_id, payload FROM {table} WHERE seq > ? \
             AND (? IS NULL OR group_id = ?) ORDER BY seq LIMIT ?"
        ),
        &[n(after), opt(group_id), opt(group_id), n(limit)],
    )?
    .iter()
    .map(|r| {
        Ok((
            int(&r[0], table)?,
            opt_text(&r[1], table)?,
            payload(&r[2], table)?,
        ))
    })
    .collect()
}

/// The highest `seq` the feed ever gave (0: none).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn feed_last(tx: &dyn Tx, audience: Audience) -> Result<i64, StorageError> {
    let (table, _) = audience.table();
    let rows = tx.query(
        "SELECT seq FROM sqlite_sequence WHERE name = ?",
        &[t(table)],
    )?;
    rows.first()
        .map_or(Ok(0), |r| int(&r[0], "sqlite_sequence.seq"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group_of(text: &str) -> Option<String> {
        payload_group(&pyjson::loads(text.as_bytes(), 8).unwrap())
    }

    /// `_payload_group`: `str(payload["group"]["id"])`, as Python spells it.
    #[test]
    fn a_payloads_group_is_its_id_as_python_spells_it() {
        assert_eq!(
            group_of(r#"{"group": {"id": "g1"}}"#).as_deref(),
            Some("g1")
        );
        assert_eq!(group_of(r#"{"group": {"id": 7}}"#).as_deref(), Some("7"));
        assert_eq!(
            group_of(r#"{"group": {"id": true}}"#).as_deref(),
            Some("True")
        );
        assert_eq!(
            group_of(r#"{"group": {"id": false}}"#).as_deref(),
            Some("False")
        );
        assert_eq!(
            group_of(r#"{"group": {"id": null}}"#).as_deref(),
            Some("None")
        );
        assert_eq!(
            group_of(r#"{"group": {"id": [1]}}"#).as_deref(),
            Some("[1]")
        );
        assert_eq!(group_of(r#"{"group": {"name": "g"}}"#), None);
        assert_eq!(group_of(r#"{"group": "g1"}"#), None);
        assert_eq!(group_of("{}"), None);
    }
}
