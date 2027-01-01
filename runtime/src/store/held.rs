//! The messages held for the human's approval (SPEC §10.2), as the Python
//! store (`agentconnect.store`) keeps them in the `held` table: an inbound
//! one waits in its inbox row, an outbound one keeps its queued send
//! (`payload`) until it is decided.
//!
//! An item is decided once: [`set_held_status`] moves it from `pending`
//! only, and drops its payload, so the plaintext doesn't outlive the
//! decision. A concurrent caller that decided it first wins.
//!
//! Each row is read on its own ([`held_read`]): one that can't be read
//! (a column of another type, a payload that isn't JSON) fails no other,
//! and what can be read of it is kept apart ([`HeldPartial`]), for the
//! caller to set it aside (status `failed`).

use super::{bad, int, opt_int, opt_text, t, text};
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::{self, Json};

/// How deep a stored payload may nest (the outbox's bound).
const STORED_DEPTH: usize = super::outbox::STORED_DEPTH;

/// A held item, every column.
#[derive(Clone, PartialEq)]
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

crate::redact::redacting_debug!(HeldRow {
    shown: [
        hold_id, group_id, direction, sender, instance, msg_id, kind, size, task_id, inbox_seq,
        created_at, expires_at, status
    ],
    hidden: [payload],
});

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

/// The columns a held listing shows (never the content, where it waits,
/// or the status), each with its place in [`COLUMNS`] and how it reads.
const LISTED: [(&str, usize, Read); 11] = [
    ("hold_id", 0, Read::Text),
    ("group_id", 1, Read::Text),
    ("direction", 2, Read::Text),
    ("sender", 3, Read::Text),
    ("instance", 4, Read::Text),
    ("msg_id", 5, Read::Text),
    ("kind", 6, Read::Text),
    ("size", 7, Read::Int),
    ("task_id", 8, Read::OptText),
    ("created_at", 11, Read::Int),
    ("expires_at", 12, Read::Int),
];

/// How a listed column reads.
#[derive(Clone, Copy)]
enum Read {
    Text,
    OptText,
    Int,
}

/// What can be read of a held row's listed columns, in the listing's
/// order: a row that can't be read whole, or one set aside. Its hold id
/// always reads.
#[derive(Clone, PartialEq)]
pub struct HeldPartial {
    /// Its id.
    pub hold_id: String,
    /// Each listed column that reads, `hold_id` first.
    pub listed: Vec<(String, Json)>,
    /// Where an inbound message waits, if that reads (never listed).
    pub inbox_seq: Option<i64>,
}

crate::redact::redacting_debug!(HeldPartial {
    shown: [hold_id, inbox_seq],
    hidden: [listed],
});

impl HeldPartial {
    /// The listed column `key`, if it reads as text.
    #[must_use]
    pub fn text(&self, key: &str) -> Option<&str> {
        self.listed.iter().find_map(|(k, v)| match v {
            Json::String(s) if k == key => Some(s.as_str()),
            _ => None,
        })
    }
}

/// What can be read of `r`'s listed columns; `None` if not even its hold id
/// can.
fn partial(r: &[SqlValue]) -> Option<HeldPartial> {
    let hold_id = text(&r[0], "held.hold_id").ok()?;
    let listed = LISTED
        .iter()
        .filter_map(|&(name, at, read)| {
            let v = &r[at];
            let value = match read {
                Read::Text => text(v, name).ok().map(Json::String),
                Read::OptText => opt_text(v, name)
                    .ok()
                    .map(|s| s.map_or(Json::Null, Json::String)),
                Read::Int => int(v, name).ok().map(Json::from),
            }?;
            Some((name.to_owned(), value))
        })
        .collect();
    let inbox_seq = opt_int(&r[9], "held.inbox_seq").ok().flatten();
    Some(HeldPartial {
        hold_id,
        listed,
        inbox_seq,
    })
}

/// The held items in a status, each row read on its own ([`held_read`]).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HeldRead {
    /// The rows that read, oldest first.
    pub rows: Vec<HeldRow>,
    /// What can be read of the rows that don't, oldest first.
    pub unreadable: Vec<HeldPartial>,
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

fn rows_in(tx: &dyn Tx, status: &str) -> Result<Vec<Vec<SqlValue>>, StorageError> {
    tx.query(
        &format!("SELECT {COLUMNS} FROM held WHERE status = ? ORDER BY created_at, hold_id"),
        &[t(status)],
    )
}

/// The held items in `status` (`pending`, for the ones waiting), oldest
/// first, each row read on its own (`held_read`): the rows that read, and
/// what can be read of those that don't, so one such row fails no other.
///
/// # Errors
///
/// [`StorageError::Backend`]; [`StorageError::Corrupt`] for a row whose
/// hold id can't be read either.
pub fn held_read(tx: &dyn Tx, status: &str) -> Result<HeldRead, StorageError> {
    let mut read = HeldRead::default();
    for r in rows_in(tx, status)? {
        match row(&r) {
            Ok(item) => read.rows.push(item),
            Err(StorageError::Corrupt(_)) => read
                .unreadable
                .push(partial(&r).ok_or_else(|| bad("held.hold_id"))?),
            Err(e) => return Err(e),
        }
    }
    Ok(read)
}

/// The held items in `status` that read ([`held_read`]), oldest first.
///
/// # Errors
///
/// As [`held_read`].
pub fn held_items(tx: &dyn Tx, status: &str) -> Result<Vec<HeldRow>, StorageError> {
    held_read(tx, status).map(|read| read.rows)
}

/// What can be read of the listed columns of every held row in `status`
/// (`held_listed`), oldest first; a row whose hold id can't be read is left
/// out.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn held_listed(tx: &dyn Tx, status: &str) -> Result<Vec<HeldPartial>, StorageError> {
    Ok(rows_in(tx, status)?
        .iter()
        .filter_map(|r| partial(r))
        .collect())
}

/// A held item's status alone (`held_status`), whether or not the rest of
/// its row can be read.
///
/// # Errors
///
/// [`StorageError::Backend`]; [`StorageError::Corrupt`] for a status that
/// isn't text.
pub fn held_status(tx: &dyn Tx, hold_id: &str) -> Result<Option<String>, StorageError> {
    tx.query("SELECT status FROM held WHERE hold_id = ?", &[t(hold_id)])?
        .first()
        .map(|r| text(&r[0], "held.status"))
        .transpose()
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

/// A pending held item counts as held at `now`, to be decided until `until`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn renew(tx: &mut dyn Tx, hold_id: &str, now: i64, until: i64) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE held SET created_at = ?, expires_at = ? WHERE hold_id = ? AND status = 'pending'",
        &[SqlValue::Integer(now), SqlValue::Integer(until), t(hold_id)],
    )
    .map(drop)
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
         WHERE group_id = ? AND direction = ? AND status = 'pending' \
         AND hold_id NOT LIKE 'gone.%'",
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

/// How many messages of devices that are gone wait for the human in
/// `group_id`: all of them, `identity`'s, and the bytes of all. They have
/// limits of their own ([`held_load`] doesn't count them), so they take no
/// place from other senders' messages.
///
/// # Errors
///
/// As [`held`].
pub fn gone_load(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
) -> Result<(i64, i64, i64), StorageError> {
    let rows = tx.query(
        "SELECT COUNT(*), COALESCE(SUM(sender = ?), 0), COALESCE(SUM(size), 0) FROM held \
         WHERE group_id = ? AND status = 'pending' AND hold_id LIKE 'gone.%'",
        &[t(identity), t(group_id)],
    )?;
    // An aggregate always has its one row.
    let r = rows.first().ok_or_else(|| bad("held load"))?;
    let at = |i: usize| int(&r[i], "held load");
    Ok((at(0)?, at(1)?, at(2)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{MemoryStorage, Storage as _};

    fn store() -> MemoryStorage {
        let s = MemoryStorage::default();
        let schema = include_str!("schema.sql");
        let start = schema.find("CREATE TABLE IF NOT EXISTS held (").unwrap();
        let table = &schema[start..start + schema[start..].find(");").unwrap() + 2];
        s.transaction(|tx| tx.execute(table, &[]).map(drop))
            .unwrap();
        s
    }

    fn item(hold_id: &str, created_at: i64) -> HeldRow {
        HeldRow {
            hold_id: hold_id.into(),
            group_id: "g".into(),
            direction: "out".into(),
            sender: "ac:v0:me".into(),
            instance: String::new(),
            msg_id: format!("m-{hold_id}"),
            kind: "a2a.message".into(),
            size: 5,
            task_id: None,
            inbox_seq: None,
            payload: Some(Json::Object(Vec::new())),
            created_at,
            expires_at: 100,
            status: "pending".into(),
        }
    }

    /// Each row is read on its own: one whose payload isn't JSON, or whose
    /// size isn't a number, fails no other, and what can be read of it is
    /// kept apart, in the listing's order; one whose hold id can't be read
    /// either fails the read.
    #[test]
    fn a_row_that_cant_be_read_fails_no_other() {
        let s = store();
        s.transaction(|tx| {
            for (n, hold_id) in ["h1", "h2", "h3"].iter().enumerate() {
                add_held(tx, &item(hold_id, i64::try_from(n).unwrap()))?;
            }
            tx.execute(
                "UPDATE held SET payload = 'not json' WHERE hold_id = 'h2'",
                &[],
            )?;
            tx.execute("UPDATE held SET size = 'big' WHERE hold_id = 'h3'", &[])?;
            let read = held_read(&*tx, "pending")?;
            assert_eq!(
                read.rows
                    .iter()
                    .map(|r| r.hold_id.as_str())
                    .collect::<Vec<_>>(),
                ["h1"]
            );
            assert_eq!(
                read.unreadable
                    .iter()
                    .map(|p| p.hold_id.as_str())
                    .collect::<Vec<_>>(),
                ["h2", "h3"]
            );
            let names =
                |p: &HeldPartial| p.listed.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>();
            assert_eq!(names(&read.unreadable[0]).len(), LISTED.len());
            assert!(!names(&read.unreadable[1]).contains(&"size".to_owned()));
            assert_eq!(read.unreadable[1].text("direction"), Some("out"));
            assert_eq!(read.unreadable[1].text("size"), None);
            assert_eq!(held_items(&*tx, "pending")?.len(), 1);
            // Set aside: no longer pending, still listed, its status read
            // alone.
            assert!(set_held_status(tx, "h2", "failed")?);
            assert_eq!(held_status(&*tx, "h2")?.as_deref(), Some("failed"));
            assert_eq!(held_status(&*tx, "nope")?, None);
            assert_eq!(
                held_listed(&*tx, "failed")?
                    .iter()
                    .map(|p| p.hold_id.as_str())
                    .collect::<Vec<_>>(),
                ["h2"]
            );
            tx.execute("UPDATE held SET hold_id = X'07' WHERE hold_id = 'h3'", &[])?;
            assert!(held_read(&*tx, "pending").unwrap_err().is_corrupt());
            tx.execute("UPDATE held SET status = X'01' WHERE hold_id = 'h1'", &[])?;
            assert!(held_status(&*tx, "h1").unwrap_err().is_corrupt());
            tx.execute(
                "UPDATE held SET status = 'failed' WHERE hold_id = X'07'",
                &[],
            )?;
            assert_eq!(
                held_listed(&*tx, "failed")?.len(),
                1,
                "no hold id, not listed"
            );
            Ok(())
        })
        .unwrap();
    }
}
