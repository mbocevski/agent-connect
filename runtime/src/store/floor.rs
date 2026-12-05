//! The floor register's records (SPEC §9.3, [`crate::floor`]): the
//! `floor_state` and `floor_writes` tables as the Python store
//! (`agentconnect.store`) reads and writes them.
//!
//! `floor_state` keeps a group's holder and the register's state, a JSON
//! object written as `json.dumps(state, sort_keys=True)`; `floor_writes`
//! keeps the writes not yet folded into the state's base value, one per
//! key.

use serde_json::Value;

use super::{bad, int, json, opt_text, t, text};
use crate::floor::{Key, Write, WriteKind};
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson;
use crate::pyjson::Json;

/// `value` with every object's members sorted by key, at every depth:
/// what `json.dumps(state, sort_keys=True)` writes. This is right for any
/// value, not only the shapes the register keeps.
fn sorted(value: &Value) -> Json {
    match value {
        Value::Null => Json::Null,
        Value::Bool(b) => Json::Bool(*b),
        Value::Number(n) => Json::Number(n.clone()),
        Value::String(s) => Json::String(s.clone()),
        Value::Array(items) => Json::Array(items.iter().map(sorted).collect()),
        // A serde_json map iterates in key order.
        Value::Object(members) => Json::Object(
            members
                .iter()
                .map(|(k, v)| (k.clone(), sorted(v)))
                .collect(),
        ),
    }
}

fn integer(n: u64, what: &str) -> Result<SqlValue, StorageError> {
    i64::try_from(n)
        .map(SqlValue::Integer)
        .map_err(|_| bad(what))
}

fn key_params(group_id: &str, key: &Key) -> Result<Vec<SqlValue>, StorageError> {
    Ok(vec![
        t(group_id),
        integer(key.epoch, "floor_writes.epoch")?,
        integer(key.counter, "floor_writes.counter")?,
        t(&key.sender),
        t(&key.instance),
    ])
}

/// The group's floor holder and register state; `None`: no row.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a state that isn't a JSON object.
pub fn get(tx: &dyn Tx, group_id: &str) -> Result<Option<(Option<String>, Value)>, StorageError> {
    let rows = tx.query(
        "SELECT holder, state FROM floor_state WHERE group_id = ?",
        &[t(group_id)],
    )?;
    let Some(r) = rows.first() else {
        return Ok(None);
    };
    let state = json(&r[1], "floor_state.state")?;
    if !state.is_object() {
        return Err(bad("floor_state.state"));
    }
    Ok(Some((opt_text(&r[0], "floor_state.holder")?, state)))
}

/// Keep the group's holder and register state, replacing what was there.
/// The state is written with its keys sorted, as the Python store writes
/// it.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set(
    tx: &mut dyn Tx,
    group_id: &str,
    holder: Option<&str>,
    state: &Value,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO floor_state (group_id, holder, state) VALUES (?, ?, ?) \
         ON CONFLICT(group_id) DO UPDATE SET holder = excluded.holder, state = excluded.state",
        &[
            t(group_id),
            holder.map_or(SqlValue::Null, t),
            SqlValue::Text(pyjson::dumps(&sorted(state))),
        ],
    )
    .map(drop)
}

/// The writes kept for the group's register, in key order.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn writes(tx: &dyn Tx, group_id: &str) -> Result<Vec<Write>, StorageError> {
    let rows = tx.query(
        "SELECT epoch, counter, sender, instance, kind, holder FROM floor_writes \
         WHERE group_id = ? ORDER BY epoch, counter, sender, instance",
        &[t(group_id)],
    )?;
    let count = |v: &SqlValue, what: &str| u64::try_from(int(v, what)?).map_err(|_| bad(what));
    // In key order: SQLite compares text by its UTF-8 bytes, which is the
    // order of code points the Python sorts the rows in.
    rows.iter()
        .map(|r| {
            Ok(Write {
                key: Key {
                    epoch: count(&r[0], "floor_writes.epoch")?,
                    counter: count(&r[1], "floor_writes.counter")?,
                    sender: text(&r[2], "floor_writes.sender")?,
                    instance: text(&r[3], "floor_writes.instance")?,
                },
                kind: WriteKind::parse(&text(&r[4], "floor_writes.kind")?)
                    .ok_or_else(|| bad("floor_writes.kind"))?,
                holder: opt_text(&r[5], "floor_writes.holder")?,
            })
        })
        .collect()
}

/// Keep a write; `false` if one with that key is kept already.
///
/// # Errors
///
/// [`StorageError::Backend`], also for an epoch or counter past an SQLite
/// integer.
pub fn add_write(
    tx: &mut dyn Tx,
    group_id: &str,
    key: &Key,
    kind: WriteKind,
    holder: Option<&str>,
) -> Result<bool, StorageError> {
    let mut params = key_params(group_id, key)?;
    params.push(t(kind.as_str()));
    params.push(holder.map_or(SqlValue::Null, t));
    let done = tx.execute(
        "INSERT OR IGNORE INTO floor_writes \
         (group_id, epoch, counter, sender, instance, kind, holder) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        &params,
    )?;
    Ok(done.changes == 1)
}

/// Forget the write at `key`.
///
/// # Errors
///
/// [`StorageError::Backend`], also for an epoch or counter past an SQLite
/// integer.
pub fn delete_write(tx: &mut dyn Tx, group_id: &str, key: &Key) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM floor_writes WHERE group_id = ? AND epoch = ? AND counter = ? \
         AND sender = ? AND instance = ?",
        &key_params(group_id, key)?,
    )
    .map(drop)
}

/// Forget the writes of the epochs before `before_epoch`.
///
/// # Errors
///
/// [`StorageError::Backend`], also for an epoch past an SQLite integer.
pub fn drop_writes(tx: &mut dyn Tx, group_id: &str, before_epoch: u64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM floor_writes WHERE group_id = ? AND epoch < ?",
        &[t(group_id), integer(before_epoch, "floor_writes.epoch")?],
    )
    .map(drop)
}
