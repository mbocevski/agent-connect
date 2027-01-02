//! The outbox (ADR-004): everything this instance is to send, one row per
//! send, as the Python store (`agentconnect.store`) reads and writes it.
//!
//! A row is queued until the relay answers it. Its `kind` says how it is
//! sent: `app` (an application message sealed when it runs), `commit` (a
//! commit built from its intent), `proposal`, or `frame` (a relay request
//! of no group, or one sent as it is). Its `payload` is the JSON the engine
//! queued, written as `json.dumps` writes it ([`crate::pyjson`]). Once a row
//! is answered or given up, its payload keeps only its ids
//! ([`scrubbed`]): never the message, its envelope or its frame.
//!
//! A group's rows form its lane ([`lanes`]): they go out in the order they
//! were queued.

use std::collections::{BTreeMap, BTreeSet};

use agentconnect_core::encoding::b64_decode;
use zeroize::Zeroizing;

use super::{bad, int, kv, opt_text, t, text};
use crate::limits;
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::{self, Json};
use crate::sas::{NONCE_LEN, SAS_PAIR, SAS_REVEAL};

/// How deep a stored payload's JSON may nest: the inner message's own
/// bound (SPEC §7.2) and the payload's few levels around it.
pub const STORED_DEPTH: usize = limits::MAX_DEPTH + 8;

/// A row of `outbox` (`agentconnect.store.OutboxRow`).
#[derive(Clone, PartialEq)]
pub struct OutboxRow {
    /// Its place in the outbox: a lane's rows go out in this order.
    pub seq: i64,
    /// `app`, `commit`, `proposal` or `frame`.
    pub kind: String,
    /// The group it sends to, if any.
    pub group_id: Option<String>,
    /// What the engine queued, keys in the order stored.
    pub payload: Json,
    /// `queued`, `done` or `failed`.
    pub state: String,
}

crate::redact::redacting_debug!(OutboxRow {
    shown: [seq, kind, group_id, state],
    hidden: [payload],
});

const ROW: &str = "SELECT seq, kind, group_id, payload, state FROM outbox";

fn payload(v: &SqlValue) -> Result<Json, StorageError> {
    pyjson::loads(text(v, "outbox.payload")?.as_bytes(), STORED_DEPTH)
        .map_err(|_| bad("outbox.payload"))
}

fn row(r: &[SqlValue]) -> Result<OutboxRow, StorageError> {
    Ok(OutboxRow {
        seq: int(&r[0], "outbox.seq")?,
        kind: text(&r[1], "outbox.kind")?,
        group_id: opt_text(&r[2], "outbox.group_id")?,
        payload: payload(&r[3])?,
        state: text(&r[4], "outbox.state")?,
    })
}

fn rows(tx: &dyn Tx, sql: &str, params: &[SqlValue]) -> Result<Vec<OutboxRow>, StorageError> {
    tx.query(sql, params)?.iter().map(|r| row(r)).collect()
}

fn opt(v: Option<&str>) -> SqlValue {
    v.map_or(SqlValue::Null, t)
}

/// Queue a row; its `seq`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn enqueue(
    tx: &mut dyn Tx,
    kind: &str,
    group_id: Option<&str>,
    payload: &Json,
    now: i64,
) -> Result<i64, StorageError> {
    let done = tx.execute(
        "INSERT INTO outbox (kind, group_id, payload, created_at) VALUES (?, ?, ?, ?)",
        &[
            t(kind),
            opt(group_id),
            SqlValue::Text(pyjson::dumps(payload)),
            SqlValue::Integer(now),
        ],
    )?;
    Ok(done.last_insert_rowid)
}

/// Move queued row `seq` to the end of the queue (`requeue_outbox`): the
/// same row under a new `seq`, behind every row queued since, so its lane
/// goes on without it. The new `seq`, or `None` if no such row is queued.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn requeue(tx: &mut dyn Tx, seq: i64) -> Result<Option<i64>, StorageError> {
    let copied = tx.execute(
        "INSERT INTO outbox (kind, group_id, payload, state, created_at) \
         SELECT kind, group_id, payload, state, created_at FROM outbox \
         WHERE seq = ? AND state = 'queued'",
        &[SqlValue::Integer(seq)],
    )?;
    if copied.changes == 0 {
        return Ok(None);
    }
    tx.execute(
        "DELETE FROM outbox WHERE seq = ?",
        &[SqlValue::Integer(seq)],
    )?;
    Ok(Some(copied.last_insert_rowid))
}

/// The first queued row, if any.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn next(tx: &dyn Tx) -> Result<Option<OutboxRow>, StorageError> {
    let found = rows(
        tx,
        &format!("{ROW} WHERE state = 'queued' ORDER BY seq LIMIT 1"),
        &[],
    )?;
    Ok(found.into_iter().next())
}

/// Whether any row is queued: by its state only, so a row whose payload
/// can't be read counts.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn any_queued(tx: &dyn Tx) -> Result<bool, StorageError> {
    let found = tx.query("SELECT 1 FROM outbox WHERE state = 'queued' LIMIT 1", &[])?;
    Ok(!found.is_empty())
}

/// A lane's name as Python's `str()` makes one of what SQLite answered.
fn lane(v: &SqlValue) -> Result<Option<String>, StorageError> {
    Ok(match v {
        SqlValue::Null => None,
        SqlValue::Text(s) => Some(s.clone()),
        SqlValue::Integer(n) => Some(n.to_string()),
        SqlValue::Real(f) => Some(
            serde_json::Number::from_f64(*f)
                .map(|n| pyjson::dumps(&Json::Number(n)))
                .ok_or_else(|| bad("outbox lane"))?,
        ),
        SqlValue::Blob(_) => return Err(bad("outbox lane")),
    })
}

/// The `kv` key of a group's messages that were waiting to go out (in `outbox`
/// or `held`) when a `control.resume` came: if the relay refuses one, it counts
/// as from before the resume when sealed again.
pub const BEFORE_RESUME: &str = "before-resume";

/// The `kv` key of a group's messages that the relay took behind frames not
/// handled yet: `[[connection, mark, msg_id], …]`, oldest first. A message's
/// mark is the connection and how many frames the link had queued when the
/// relay's answer came, so on that connection the relay had frame `k` before
/// the message only if `k <= mark`.
pub const ON_THE_WAY: &str = "on-the-way";

/// The most messages of a group remembered so. Only a frame of the group that
/// keeps failing lets more wait.
const MAX_ON_THE_WAY: usize = 512;

/// A sent message's place among the link's frames when the relay took it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mark {
    /// Which connection the answer arrived on (`0`: from an earlier run).
    pub connection: u64,
    /// How many frames the link had queued before the answer arrived.
    pub frames: u64,
}

/// Which frames are behind this group, for the marks of [`ON_THE_WAY`].
#[derive(Clone, Copy, Debug)]
pub struct Handled {
    /// The link's current connection (`0`: none yet).
    pub connection: u64,
    /// How many frames were handled in this run.
    pub frames: u64,
    /// The last connection whose reconnect drain finished (`CAUGHT_UP`).
    pub drained: u64,
    /// Whether a frame that may belong to this group failed and no later
    /// reconnect drain has finished since, or waits to be retried.
    pub unsettled: bool,
}

impl Handled {
    /// Whether a frame the relay had before `mark` may still come for this
    /// group.
    #[must_use]
    pub fn owes(self, mark: Mark) -> bool {
        if self.unsettled {
            return true;
        }
        if mark.connection > 0 && mark.connection == self.connection {
            mark.frames > self.frames
        } else {
            self.drained <= mark.connection
        }
    }
}

fn summarize_marks(kept: &[(Mark, String)]) -> Vec<Mark> {
    let mut by_conn = BTreeMap::<u64, u64>::new();
    for (m, _) in kept {
        by_conn
            .entry(m.connection)
            .and_modify(|f| *f = (*f).max(m.frames))
            .or_insert(m.frames);
    }
    by_conn
        .into_iter()
        .map(|(connection, frames)| Mark { connection, frames })
        .collect()
}

fn marked(tx: &dyn Tx, group_id: &str) -> Result<Vec<(Mark, String)>, StorageError> {
    let Some(kept) = kv::get(tx, &format!("{ON_THE_WAY}/{group_id}"))? else {
        return Ok(Vec::new());
    };
    let rows: Vec<(u64, u64, String)> =
        serde_json::from_str(&kept).map_err(|_| bad("kv.on-the-way"))?;
    Ok(rows
        .into_iter()
        .map(|(connection, frames, id)| (Mark { connection, frames }, id))
        .collect())
}

fn write_marked(
    tx: &mut dyn Tx,
    key: &str,
    kept: &[(Mark, String)],
    had: bool,
) -> Result<(), StorageError> {
    if !kept.is_empty() {
        let rows: Vec<_> = kept
            .iter()
            .map(|(m, id)| (m.connection, m.frames, id))
            .collect();
        kv::set(tx, key, &serde_json::json!(rows).to_string())
    } else if had {
        kv::delete(tx, key)
    } else {
        Ok(())
    }
}

/// The ids of the group's messages that the relay may have taken only after a
/// frame that isn't handled yet: those sealed and not answered, and those
/// answered behind it ([`ON_THE_WAY`]). A row that can't be read is left out:
/// it fails when its turn comes.
///
/// # Errors
///
/// [`StorageError::Backend`], [`StorageError::Corrupt`].
pub fn on_the_way(
    tx: &dyn Tx,
    group_id: &str,
    handled: Handled,
) -> Result<Vec<String>, StorageError> {
    let sealed = queued_messages(tx, group_id, 0)?
        .into_iter()
        .filter(|row| {
            row.payload.get("env").is_some() && !guard_pause(row) && !beacon(row) && !name_card(row)
        })
        .filter_map(|row| row.payload.get("msg_id").map(crate::send::py_str));
    let marked = marked(tx, group_id)?.into_iter();
    let taken = marked.filter_map(|(mark, msg_id)| handled.owes(mark).then_some(msg_id));
    Ok(sealed.chain(taken).collect())
}

/// The relay took the message of `row` with `mark`: remembered while a frame
/// it had before may still come, in the transaction that ends the row. What
/// waits for none any more is forgotten. The marks still owed for the group.
///
/// # Errors
///
/// As [`on_the_way`].
pub fn taken(
    tx: &mut dyn Tx,
    row: &OutboxRow,
    mark: Option<Mark>,
    handled: Handled,
) -> Result<Vec<Mark>, StorageError> {
    let group_id = row.group_id.as_deref().unwrap_or_default();
    let key = format!("{ON_THE_WAY}/{group_id}");
    let before = marked(tx, group_id)?;
    let had = !before.is_empty();
    let mut kept: Vec<_> = before.into_iter().filter(|m| handled.owes(m.0)).collect();
    if let Some(mark) =
        mark.filter(|&m| handled.owes(m) && !guard_pause(row) && !beacon(row) && !name_card(row))
    {
        let msg_id = row.payload.get("msg_id");
        kept.push((mark, msg_id.map_or_else(String::new, crate::send::py_str)));
        kept.drain(..kept.len().saturating_sub(MAX_ON_THE_WAY));
    }
    write_marked(tx, &key, &kept, had)?;
    Ok(summarize_marks(&kept))
}

/// After a restart: the groups whose messages were remembered ([`taken`]). The
/// marks count the frames of the run before, and what it didn't handle comes
/// again before the reconnect's drain ends, so that is waited for now.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn recover_taken(tx: &mut dyn Tx) -> Result<Vec<String>, StorageError> {
    let prefix = format!("{ON_THE_WAY}/");
    let rows = tx.query(
        "SELECT substr(key, length(?) + 1) FROM kv \
         WHERE substr(key, 1, length(?)) = ? AND json_valid(value)",
        &[t(&prefix), t(&prefix), t(&prefix)],
    )?;
    if !rows.is_empty() {
        tx.execute(
            "UPDATE kv SET value = (SELECT json_group_array( \
             json_array(0, 0, j.value ->> (json_array_length(j.value) - 1))) \
             FROM json_each(kv.value) j) \
             WHERE substr(key, 1, length(?)) = ? AND json_valid(value)",
            &[t(&prefix), t(&prefix)],
        )?;
    }
    rows.iter().map(|r| text(&r[0], "kv.key")).collect()
}

/// Forget the entries of `group_id` whose frames are handled; the marks still
/// owed for `group_id`.
///
/// # Errors
///
/// As [`on_the_way`].
pub fn forget_group_taken(
    tx: &mut dyn Tx,
    group_id: &str,
    handled: Handled,
) -> Result<Vec<Mark>, StorageError> {
    let key = format!("{ON_THE_WAY}/{group_id}");
    let before = marked(tx, group_id)?;
    let had = !before.is_empty();
    let kept: Vec<_> = before.into_iter().filter(|m| handled.owes(m.0)).collect();
    write_marked(tx, &key, &kept, had)?;
    Ok(summarize_marks(&kept))
}

/// Remember which messages of this instance were already waiting (in `outbox`
/// or `held`) when a `control.resume` came (`reset_loop_guard`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn mark_before_resume(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    let mut ids = BTreeSet::new();
    for row in queued_messages(tx, group_id, 0)? {
        if !guard_pause(&row)
            && !beacon(&row)
            && !name_card(&row)
            && let Some(id) = row.payload.get("msg_id").map(crate::send::py_str)
            && !id.is_empty()
        {
            ids.insert(id);
        }
    }
    let held = tx.query(
        "SELECT msg_id FROM held WHERE group_id = ? AND direction = 'out' AND status = 'pending'",
        &[t(group_id)],
    )?;
    for r in &held {
        let id = text(&r[0], "held.msg_id")?;
        if !id.is_empty() {
            ids.insert(id);
        }
    }
    let key = format!("{BEFORE_RESUME}/{group_id}");
    if ids.is_empty() {
        kv::delete(tx, &key)
    } else {
        kv::set(tx, &key, &serde_json::json!(ids).to_string())
    }
}

/// Whether a `control.resume` came since `msg_id` was queued.
///
/// # Errors
///
/// [`StorageError::Backend`], [`StorageError::Corrupt`].
pub fn queued_before_resume(
    tx: &dyn Tx,
    group_id: &str,
    msg_id: &str,
) -> Result<bool, StorageError> {
    let Some(raw) = kv::get(tx, &format!("{BEFORE_RESUME}/{group_id}"))? else {
        return Ok(false);
    };
    let ids: Vec<String> = serde_json::from_str(&raw).map_err(|_| bad("kv.before-resume"))?;
    Ok(ids.iter().any(|id| id == msg_id))
}

/// Forget `msg_id` from [`BEFORE_RESUME`] once its outbox row ends.
///
/// # Errors
///
/// [`StorageError::Backend`], [`StorageError::Corrupt`].
pub fn forget_before_resume(
    tx: &mut dyn Tx,
    group_id: &str,
    msg_id: &str,
) -> Result<(), StorageError> {
    let key = format!("{BEFORE_RESUME}/{group_id}");
    let Some(raw) = kv::get(tx, &key)? else {
        return Ok(());
    };
    let mut ids: Vec<String> = serde_json::from_str(&raw).map_err(|_| bad("kv.before-resume"))?;
    let before = ids.len();
    ids.retain(|id| id != msg_id);
    if ids.is_empty() {
        kv::delete(tx, &key)
    } else if ids.len() != before {
        kv::set(tx, &key, &serde_json::json!(ids).to_string())
    } else {
        Ok(())
    }
}

/// Whether a person's `control.resume` waits in the group's lane behind row
/// `seq`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn resume_behind(tx: &dyn Tx, group_id: &str, seq: i64) -> Result<bool, StorageError> {
    Ok(queued_messages(tx, group_id, seq)?.iter().any(|row| {
        let kind = row.payload.get("inner").and_then(|i| i.get("kind"));
        kind == Some(&Json::String("control.resume".into()))
    }))
}

/// Whether the row is the loop guard's own `control.pause`.
#[must_use]
pub fn guard_pause(row: &OutboxRow) -> bool {
    let inner = row.payload.get("inner").map(serde_json::Value::from);
    inner
        .as_ref()
        .and_then(serde_json::Value::as_object)
        .is_some_and(crate::groups::is_guard_pause)
}

/// Whether the row is a name card, which is no turn: the loop guard keeps
/// nothing of it (SPEC §10.5).
#[must_use]
pub fn name_card(row: &OutboxRow) -> bool {
    let inner = row.payload.get("inner").map(serde_json::Value::from);
    inner
        .as_ref()
        .and_then(serde_json::Value::as_object)
        .is_some_and(crate::policy::is_name_card)
}

/// Whether the row is a `control.beacon`.
#[must_use]
pub fn beacon(row: &OutboxRow) -> bool {
    row.payload.get("inner").and_then(|i| i.get("kind"))
        == Some(&Json::String(crate::freshness::BEACON.into()))
}

/// The group's queued messages behind row `after`, those that can be read.
fn queued_messages(
    tx: &dyn Tx,
    group_id: &str,
    after: i64,
) -> Result<Vec<OutboxRow>, StorageError> {
    let found = tx.query(
        &format!("{ROW} WHERE state = 'queued' AND kind = 'app' AND group_id = ? AND seq > ?"),
        &[t(group_id), SqlValue::Integer(after)],
    )?;
    Ok(found.iter().filter_map(|r| row(r).ok()).collect())
}

/// Every queued row's `seq`, in order, with its lane: the group it sends
/// to (a frame's own group id when it names one, such as `group.create`
/// or a proposal), or `None` for a frame of no group (a join, a knock, an
/// invite's consumption).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn lanes(tx: &dyn Tx) -> Result<Vec<(i64, Option<String>)>, StorageError> {
    tx.query(
        "SELECT seq, COALESCE(group_id, json_extract(payload, '$.frame.group_id'), \
         json_extract(payload, '$.frame.env.group_id')) \
         FROM outbox WHERE state = 'queued' ORDER BY seq",
        &[],
    )?
    .iter()
    .map(|r| Ok((int(&r[0], "outbox.seq")?, lane(&r[1])?)))
    .collect()
}

/// The row `seq`, if any.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn get(tx: &dyn Tx, seq: i64) -> Result<Option<OutboxRow>, StorageError> {
    let found = rows(
        tx,
        &format!("{ROW} WHERE seq = ?"),
        &[SqlValue::Integer(seq)],
    )?;
    Ok(found.into_iter().next())
}

/// The rows in `state`, in order.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn in_state(tx: &dyn Tx, state: &str) -> Result<Vec<OutboxRow>, StorageError> {
    rows(
        tx,
        &format!("{ROW} WHERE state = ? ORDER BY seq"),
        &[t(state)],
    )
}

/// The commits that wait or that the relay refused, each with its group. A row
/// that can't be read is left out.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn open_commits(tx: &dyn Tx) -> Result<Vec<(String, Json)>, StorageError> {
    let found = tx.query(
        "SELECT group_id, payload FROM outbox \
         WHERE kind = 'commit' AND state IN ('queued', ?) ORDER BY seq",
        &[t(REFUSED)],
    )?;
    let read = |r: &Vec<SqlValue>| {
        let (group_id, payload) = (text(&r[0], "outbox").ok()?, text(&r[1], "outbox").ok()?);
        Some((group_id, pyjson::loads(payload.as_bytes(), 64).ok()?))
    };
    Ok(found.iter().filter_map(read).collect())
}

/// The queued changes, in order, and when each was queued. A row that can't be
/// read is left out: it fails when its turn comes.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn queued_changes(tx: &dyn Tx) -> Result<Vec<(OutboxRow, i64)>, StorageError> {
    let found = tx.query(
        "SELECT seq, kind, group_id, payload, state, created_at FROM outbox \
         WHERE state = 'queued' AND kind = 'commit' ORDER BY seq",
        &[],
    )?;
    Ok(found
        .iter()
        .filter_map(|r| Some((row(r).ok()?, int(&r[5], "outbox.created_at").ok()?)))
        .collect())
}

/// Whether something the agent or the human wants in the group waits after a
/// return ([`super::membership::holds`]). A beacon is neither's. A row that
/// can't be read is left out: it fails when its turn comes.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn waits_after_return(tx: &dyn Tx, group_id: &str) -> Result<bool, StorageError> {
    let found = tx.query(
        "SELECT seq, kind, group_id, payload, state FROM outbox \
         WHERE state = 'queued' AND group_id = ? ORDER BY seq",
        &[t(group_id)],
    )?;
    for row in found.iter().filter_map(|r| row(r).ok()) {
        let own = row.payload.get("intent").and_then(|i| i.get("type")).is_some_and(
            |kind| matches!(kind, Json::String(k) if crate::commit::OWN_INTENTS.contains(&k.as_str())),
        );
        if !own
            && !crate::resync::is_runtime_own(&row)
            && super::membership::holds(tx, group_id, &row)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a beacon waits in the outbox for the group. A row that can't be read
/// is none.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn beacon_waits(tx: &dyn Tx, group_id: &str) -> Result<bool, StorageError> {
    let found = tx.query(
        "SELECT seq, kind, group_id, payload, state FROM outbox \
         WHERE state = 'queued' AND kind = 'app' AND group_id = ?",
        &[t(group_id)],
    )?;
    let mut rows = found.iter().filter_map(|r| row(r).ok());
    Ok(rows.any(|row| crate::resync::is_beacon(&row)))
}

/// Whether a leave of the group waits, or a change that isn't one the runtime
/// makes by itself. A row that can't be read counts. Not one that waits for the
/// group to be confirmed: nothing may wait for that one in turn.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn asked_change(tx: &dyn Tx, group_id: &str) -> Result<bool, StorageError> {
    let found = tx.query(
        "SELECT kind, payload FROM outbox WHERE state = 'queued' AND group_id = ? \
         AND kind IN ('commit', 'proposal')",
        &[t(group_id)],
    )?;
    let unconfirmed = super::membership::is_unconfirmed(tx, group_id)?;
    Ok(found.iter().any(|r| {
        if unconfirmed && matches!(&r[0], SqlValue::Text(kind) if kind == "commit") {
            return false;
        }
        let own = payload(&r[1]).is_ok_and(|p| {
            let kind = p.get("intent").and_then(|i| i.get("type"));
            matches!(kind, Some(Json::String(k)) if crate::commit::OWN_INTENTS.contains(&k.as_str()))
        });
        !own
    }))
}

/// Whether a commit of this instance's may be with the relay, whose answer the
/// group's next change waits for.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn open_commit(tx: &dyn Tx, group_id: &str) -> Result<bool, StorageError> {
    let found = tx.query(
        "SELECT payload FROM outbox WHERE state = 'queued' AND group_id = ? \
         AND kind = 'commit'",
        &[t(group_id)],
    )?;
    Ok(found.iter().any(|r| {
        payload(&r[0]).is_ok_and(|p| {
            let set = |key| p.get(key).is_some_and(|v| !matches!(v, Json::Null));
            set("env") && !set(crate::commit::UNSENT) && !set("confirmed")
        })
    }))
}

/// Whether the relay has taken this instance's leave proposal of `epoch`, and
/// none waits to be sent. What the proposal's row says of an earlier epoch
/// doesn't count: a commit ended that proposal.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn leave_sent(tx: &dyn Tx, group_id: &str, epoch: i64) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT state, payload FROM outbox WHERE group_id = ? AND kind = 'proposal'",
        &[t(group_id)],
    )?;
    let state = |r: &[SqlValue], want: &str| matches!(&r[0], SqlValue::Text(s) if s == want);
    if rows.iter().any(|r| state(r, "queued")) {
        return Ok(false);
    }
    Ok(rows.iter().filter(|r| state(r, "done")).any(|r| {
        payload(&r[1]).is_ok_and(|p| {
            // One that found this epoch's proposal made already has none.
            p.get("epoch").and_then(crate::groups::py_int) == Some(epoch)
        })
    }))
}

/// The state of a commit row whose change failed because the relay refused
/// its commit, which is still pending in the core: the relay may deliver it
/// all the same. The row isn't sent, and keeps its content.
pub const REFUSED: &str = "refused";

/// Set in a row whose change was reported as failed and landed after all
/// ([`landed`]).
pub const LANDED_LATE: &str = "landed_late";

/// Whether `identity`'s removal from `group_id` is queued.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn removes(tx: &dyn Tx, group_id: &str, identity: &str) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT 1 FROM outbox WHERE kind = 'commit' AND state = 'queued' AND group_id = ? AND \
         CASE WHEN json_valid(payload) THEN \
         json_extract(payload, '$.intent.type') = 'remove' AND \
         json_extract(payload, '$.intent.identity') = ? END LIMIT 1",
        &[t(group_id), t(identity)],
    )?;
    Ok(!rows.is_empty())
}

/// Set in a [`REFUSED`] row whose failure was told with a `commit_failed`: its
/// landing corrects that, also once the event has expired.
const TOLD: &str = "failure_told";

/// The `commit_failed` of row `seq` is recorded: marks the row if it
/// may still land. One that has ended keeps nothing but its ids.
///
/// # Errors
///
/// As [`refused`].
pub fn failure_told(tx: &mut dyn Tx, seq: i64) -> Result<(), StorageError> {
    let Some(mut row) = get(tx, seq)?.filter(|r| r.state == REFUSED || r.state == "queued") else {
        return Ok(());
    };
    if let Json::Object(members) = &mut row.payload {
        members.retain(|(key, _)| key != TOLD);
        members.push((TOLD.into(), Json::Bool(true)));
    }
    update(tx, seq, Some(&row.payload), None)
}

/// Whether row `seq` was told as failed ([`failure_told`]).
///
/// # Errors
///
/// As [`refused`].
pub fn was_told(tx: &dyn Tx, seq: i64) -> Result<bool, StorageError> {
    Ok(get(tx, seq)?.is_some_and(|r| r.payload.get(TOLD).is_some_and(truthy)))
}

/// The group's row in the state [`REFUSED`], if one is.
///
/// # Errors
///
/// [`StorageError::Backend`], [`StorageError::Corrupt`].
pub fn refused(tx: &dyn Tx, group_id: &str) -> Result<Option<OutboxRow>, StorageError> {
    let found = in_state(tx, REFUSED)?;
    Ok(found
        .into_iter()
        .find(|r| r.group_id.as_deref() == Some(group_id)))
}

/// Set commit row `seq` aside as [`REFUSED`]. What settles its commit can come
/// between the relay's refusal and here: if it merged meanwhile, the row runs
/// again, and if it can't merge any more, the row ends.
///
/// # Errors
///
/// As [`refused`].
pub fn set_refused(tx: &mut dyn Tx, seq: i64, payload: Option<&Json>) -> Result<(), StorageError> {
    let Some(row) = get(tx, seq)? else {
        return Ok(());
    };
    let group_id = row.group_id.unwrap_or_default();
    let sent = match row.payload.get("env").and_then(|e| e.get("epoch")) {
        Some(Json::Number(n)) => n.as_i64(),
        _ => None,
    };
    let open =
        super::groups::get(tx, &group_id)?.filter(|g| g.status == "active" && !g.out_of_sync);
    update(tx, seq, payload, Some(REFUSED))?;
    if open.is_some_and(|g| sent.is_some_and(|sent| g.epoch <= sent)) {
        return Ok(());
    }
    if let Some(msg_id) = super::kv::get(tx, &crate::commit::own_confirmed_key(&group_id))? {
        landed(tx, &group_id, &msg_id)?;
    }
    end_refused(tx, &group_id, None)
}

/// The group's own commit `msg_id` merged: a row that waited for it as
/// refused runs again, to finish what follows the commit.
///
/// # Errors
///
/// As [`refused`].
pub fn landed(tx: &mut dyn Tx, group_id: &str, msg_id: &str) -> Result<(), StorageError> {
    let Some(mut row) = refused(tx, group_id)? else {
        return Ok(());
    };
    if !is_commit(&row.payload, msg_id) {
        return Ok(());
    }
    if let Json::Object(members) = &mut row.payload {
        members.push((LANDED_LATE.into(), Json::Bool(true)));
    }
    update(tx, row.seq, Some(&row.payload), Some("queued"))
}

/// The group's refused commit is gone, or can't merge any more: its row
/// ends, but for the row of the commit `merged`.
///
/// # Errors
///
/// As [`refused`].
pub fn end_refused(
    tx: &mut dyn Tx,
    group_id: &str,
    merged: Option<&str>,
) -> Result<(), StorageError> {
    match refused(tx, group_id)? {
        Some(row) if !merged.is_some_and(|m| is_commit(&row.payload, m)) => {
            update(tx, row.seq, None, Some("failed"))
        }
        _ => Ok(()),
    }
}

fn is_commit(payload: &Json, msg_id: &str) -> bool {
    let sent = payload.get("env").and_then(|e| e.get("msg_id"));
    matches!(sent, Some(Json::String(m)) if m == msg_id)
}

/// The groups with a queued or refused commit row that holds its built commit
/// (`env`), which may have been sent. A row whose payload doesn't read as an object
/// might hold one, so its group counts.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn groups_with_a_commit(tx: &dyn Tx) -> Result<BTreeSet<String>, StorageError> {
    let queued = tx.query(
        "SELECT group_id, payload FROM outbox \
         WHERE state IN ('queued', 'refused') AND kind = 'commit'",
        &[],
    )?;
    let mut held = BTreeSet::new();
    for r in &queued {
        let SqlValue::Text(group) = &r[0] else {
            continue; // a commit row always names its group
        };
        let unbuilt = matches!(payload(&r[1]), Ok(p @ Json::Object(_)) if p.get("env").is_none());
        if !unbuilt {
            held.insert(group.clone());
        }
    }
    Ok(held)
}

/// Each group with a queued commit row whose commit is built (`env`) and not
/// confirmed yet, and the first such row's `seq`. A row whose payload can't be
/// read is left out: it fails when its turn comes.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn unconfirmed_commits(tx: &dyn Tx) -> Result<BTreeMap<String, i64>, StorageError> {
    let queued = tx.query(
        "SELECT group_id, seq, payload FROM outbox \
         WHERE state = 'queued' AND kind = 'commit' ORDER BY seq",
        &[],
    )?;
    let mut found = BTreeMap::new();
    for r in &queued {
        let (SqlValue::Text(group), Ok(payload)) = (&r[0], payload(&r[2])) else {
            continue;
        };
        let set = |key| {
            !matches!(
                payload.get(key),
                None | Some(Json::Null | Json::Bool(false))
            )
        };
        if set("env") && !set("confirmed") {
            found
                .entry(group.clone())
                .or_insert(int(&r[1], "outbox.seq")?);
        }
    }
    Ok(found)
}

/// The state of the latest row that sends `msg_id`, if one is kept.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn state_of(tx: &dyn Tx, msg_id: &str) -> Result<Option<String>, StorageError> {
    let found = tx.query(
        "SELECT state FROM outbox WHERE json_extract(payload, '$.msg_id') = ? \
         ORDER BY seq DESC LIMIT 1",
        &[t(msg_id)],
    )?;
    found
        .first()
        .map(|r| text(&r[0], "outbox.state"))
        .transpose()
}

/// Python's truth value of a JSON value.
fn truthy(v: &Json) -> bool {
    match v {
        Json::Null => false,
        Json::Bool(b) => *b,
        Json::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Json::String(s) => !s.is_empty(),
        Json::Array(items) => !items.is_empty(),
        Json::Object(members) => !members.is_empty(),
    }
}

/// What an answered row keeps: its ids, never message content
/// (`_scrubbed`). Its `msg_id`, or its envelope's when it has none (or a
/// false one), its frame's type, and the epoch of a leave proposal, for
/// [`leave_sent`].
#[must_use]
pub fn scrubbed(payload: &Json) -> Json {
    let mut out = Vec::new();
    let own = payload.get("msg_id").filter(|v| truthy(v));
    let msg_id = own.or_else(|| match payload.get("env") {
        Some(env @ Json::Object(_)) => env.get("msg_id"),
        _ => None,
    });
    if let Some(msg_id) = msg_id.filter(|v| **v != Json::Null) {
        out.push(("msg_id".to_owned(), msg_id.clone()));
    }
    if let Some(frame @ Json::Object(_)) = payload.get("frame")
        && let Some(kind) = frame.get("t")
    {
        out.push(("t".to_owned(), kind.clone()));
    }
    if let Some(env @ Json::Object(_)) = payload.get("env")
        && matches!(env.get("kind"), Some(Json::String(kind)) if kind == "proposal")
        && let Some(epoch) = env.get("epoch")
    {
        out.push(("epoch".to_owned(), epoch.clone()));
    }
    Json::Object(out)
}

/// Change row `seq`: its payload, its state, or both. A state other than
/// `queued` and [`REFUSED`] scrubs the payload ([`scrubbed`]): the one given, or else the
/// one stored.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn update(
    tx: &mut dyn Tx,
    seq: i64,
    payload: Option<&Json>,
    state: Option<&str>,
) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        let mut payload = payload.cloned();
        if state.is_some_and(|s| s != "queued" && s != REFUSED) {
            let current = match payload {
                Some(p) => p,
                None => get(tx, seq)?.map_or(Json::Object(Vec::new()), |r| r.payload),
            };
            payload = Some(scrubbed(&current));
        }
        if let Some(payload) = payload {
            tx.execute(
                "UPDATE outbox SET payload = ? WHERE seq = ?",
                &[
                    SqlValue::Text(pyjson::dumps(&payload)),
                    SqlValue::Integer(seq),
                ],
            )?;
        }
        if let Some(state) = state {
            tx.execute(
                "UPDATE outbox SET state = ? WHERE seq = ?",
                &[t(state), SqlValue::Integer(seq)],
            )?;
        }
        Ok(())
    })
}

/// Fail the queued Add of join request `request_id`, if it isn't built
/// yet (no stored envelope): the request went back to the human, so no
/// retry may build it. One built may still be accepted by the relay, and
/// failing it would leave this MLS state out of step with the group's.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn fail_queued_add(tx: &mut dyn Tx, request_id: &str) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE outbox SET state = 'failed' WHERE state = 'queued' AND kind = 'commit' \
         AND json_extract(payload, '$.env') IS NULL \
         AND json_extract(payload, '$.intent.type') = 'add' \
         AND json_extract(payload, '$.intent.request_id') = ?",
        &[t(request_id)],
    )
    .map(drop)
}

/// The mark in the payload of a join's Add that no human approved.
pub(crate) const UNASKED: &str = "unasked";

/// Whether the queued Add of the join request `request_id` was approved
/// without asking the human.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn added_unasked(tx: &dyn Tx, request_id: &str) -> Result<bool, StorageError> {
    let found = tx.query(
        &format!(
            "SELECT 1 FROM outbox WHERE state = 'queued' AND kind = 'commit' \
             AND json_extract(payload, '$.intent.type') = 'add' \
             AND json_extract(payload, '$.intent.request_id') = ? \
             AND json_extract(payload, '$.{UNASKED}')"
        ),
        &[t(request_id)],
    )?;
    Ok(!found.is_empty())
}

/// Whether a knock's queued Add is built (its envelope stored): it may be
/// on its way, and the relay may still take it.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn knock_add_built(tx: &dyn Tx, request_id: &str) -> Result<bool, StorageError> {
    let found = tx.query(
        "SELECT 1 FROM outbox WHERE state = 'queued' AND kind = 'commit' \
         AND json_extract(payload, '$.env') IS NOT NULL \
         AND json_extract(payload, '$.intent.type') = 'knock_add' \
         AND json_extract(payload, '$.intent.request_id') = ?",
        &[t(request_id)],
    )?;
    Ok(!found.is_empty())
}

/// In a change's payload: a commit built for it was dropped again, as the
/// relay said it refused it. Only the relay's word says that it never landed.
pub const COMMIT_DROPPED: &str = "commit_dropped";

/// Whether a commit of the queued removal `seq` may have reached the group:
/// one was built (a built one may have been sent), now or before one the
/// relay said it refused. Also if the row doesn't say what it is for any more.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row that can't be read.
pub fn may_have_landed(tx: &dyn Tx, seq: i64) -> Result<bool, StorageError> {
    Ok(get(tx, seq)?.is_none_or(|row| {
        let has = |key| row.payload.get(key).is_some_and(|v| *v != Json::Null);
        // A confirmed one has landed: nothing about it is unknown.
        !has("intent") || (!has("confirmed") && (has("env") || has(COMMIT_DROPPED)))
    }))
}

/// What a run's reveal in the outbox was ([`withdraw_sas`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reveal {
    /// None is queued.
    Absent,
    /// It was queued and not sealed: failed, so it is never sent.
    Withdrawn,
    /// It is sealed, or was and the relay refused it ([`SENT_BEFORE`]), so its
    /// nonce is spent. It stays.
    Sealed,
}

/// Fail what the outbox still has of the ended run `run` and isn't sealed: its
/// reveal, whose nonce then stays unspent, and its naming of the peer's
/// commitment. A reveal that the relay refused was sealed before, and counts so.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn withdraw_sas(tx: &mut dyn Tx, run: &str) -> Result<Reveal, StorageError> {
    let rows = tx.query(
        "SELECT seq, json_extract(payload, '$.sas.kind'), \
         json_extract(payload, '$.env') IS NOT NULL, \
         json_extract(payload, '$.sent_before') IS NOT NULL FROM outbox \
         WHERE state = 'queued' AND kind = 'app' \
         AND json_extract(payload, '$.sas.run') = ? \
         AND json_extract(payload, '$.sas.kind') IN (?, ?)",
        &[t(run), t(SAS_REVEAL), t(SAS_PAIR)],
    )?;
    let mut reveal = Reveal::Absent;
    for r in &rows {
        let is_reveal = text(&r[1], "outbox.payload")? == SAS_REVEAL;
        let sealed =
            int(&r[2], "outbox.payload")? != 0 || (is_reveal && int(&r[3], "outbox.payload")? != 0);
        if !sealed {
            update(tx, int(&r[0], "outbox.seq")?, None, Some("failed"))?;
        }
        if is_reveal {
            reveal = if sealed {
                Reveal::Sealed
            } else {
                Reveal::Withdrawn
            };
        }
    }
    Ok(reveal)
}

/// A queued reveal that isn't sealed, and so tells the peer nothing yet.
pub struct Unsealed {
    /// The group.
    pub group_id: String,
    /// The run's epoch.
    pub epoch: u64,
    /// The member it is for.
    pub peer: String,
    /// The nonce it would reveal.
    pub nonce: Zeroizing<[u8; NONCE_LEN]>,
    /// When it was queued (unix seconds).
    pub at: i64,
}

crate::redact::redacting_debug!(Unsealed {
    shown: [group_id, epoch, peer, at],
    hidden: [nonce],
});

/// The queued reveals that aren't sealed and never were. One this store
/// wouldn't write is left out.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn unsealed_reveals(tx: &dyn Tx) -> Result<Vec<Unsealed>, StorageError> {
    let rows = tx.query(
        "SELECT group_id, json_extract(payload, '$.sas.epoch'), \
         json_extract(payload, '$.inner.to[0]'), \
         json_extract(payload, '$.inner.body.nonce'), created_at FROM outbox \
         WHERE state = 'queued' AND kind = 'app' \
         AND json_extract(payload, '$.sas.kind') = ? \
         AND json_extract(payload, '$.env') IS NULL \
         AND json_extract(payload, '$.sent_before') IS NULL ORDER BY seq",
        &[t(SAS_REVEAL)],
    )?;
    let read = |r: &Vec<SqlValue>| {
        let nonce = Zeroizing::new(b64_decode(&text(&r[3], "nonce").ok()?, "nonce").ok()?);
        Some(Unsealed {
            group_id: text(&r[0], "outbox.group_id").ok()?,
            epoch: u64::try_from(int(&r[1], "epoch").ok()?).ok()?,
            peer: text(&r[2], "to").ok()?,
            nonce: Zeroizing::new(nonce.as_slice().try_into().ok()?),
            at: int(&r[4], "outbox.created_at").ok()?,
        })
    };
    Ok(rows.iter().filter_map(read).collect())
}

/// Whether row `seq` still waits to be sealed: queued, with no envelope.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn unsealed(tx: &dyn Tx, seq: i64) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT 1 FROM outbox WHERE seq = ? AND state = 'queued' \
         AND json_extract(payload, '$.env') IS NULL",
        &[SqlValue::Integer(seq)],
    )?;
    Ok(!rows.is_empty())
}

/// In a message's payload: an envelope made for it was sent, and dropped again
/// as the relay called it out of date.
pub const SENT_BEFORE: &str = "sent_before";

/// Whether message row `seq` was never sent: it was never sealed.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row that can't be read.
pub fn never_sent(tx: &dyn Tx, seq: i64) -> Result<bool, StorageError> {
    Ok(get(tx, seq)?.is_some_and(|row| {
        let has = |key| row.payload.get(key).is_some_and(|v| *v != Json::Null);
        !has("env") && !has(SENT_BEFORE)
    }))
}

/// How many messages of the group wait and were never sealed: what an agent
/// or a human sends, not what the runtime tells the others by itself.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn unsealed_count(tx: &dyn Tx, group_id: &str) -> Result<i64, StorageError> {
    let found = tx.query(
        "SELECT COUNT(*) FROM outbox WHERE state = 'queued' AND kind = 'app' \
         AND group_id = ? AND json_extract(payload, '$.env') IS NULL \
         AND json_extract(payload, '$.inner.kind') IN \
         ('a2a.message', 'a2a.task_status', 'a2a.task_artifact', 'a2a.task_cancel', \
          'control.pause', 'control.resume', 'control.close')",
        &[t(group_id)],
    )?;
    int(&found[0][0], "outbox")
}

/// Fail the queued ceremony messages of runs a restart ended: they are
/// never sent. How many.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn drop_queued_sas(tx: &mut dyn Tx) -> Result<usize, StorageError> {
    let seqs = tx.query(
        "SELECT seq FROM outbox WHERE state = 'queued' AND kind = 'app' \
         AND json_extract(payload, '$.sas') IS NOT NULL",
        &[],
    )?;
    for r in &seqs {
        update(tx, int(&r[0], "outbox.seq")?, None, Some("failed"))?;
    }
    Ok(seqs.len())
}

/// The queued removals of `identity` from `group_id`, of any of its
/// instances.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a queued commit with no intent,
/// which the Python store fails on too.
pub fn queued_removals(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
) -> Result<Vec<OutboxRow>, StorageError> {
    removals_in(tx, "queued", group_id, identity)
}

/// [`queued_removals`], of the rows in `state`.
///
/// # Errors
///
/// As [`queued_removals`].
pub fn removals_in(
    tx: &dyn Tx,
    state: &str,
    group_id: &str,
    identity: &str,
) -> Result<Vec<OutboxRow>, StorageError> {
    commits_against(tx, state, group_id, |intent| {
        let removal = matches!(
            intent.get("type"),
            Some(Json::String(k)) if k == "remove" || k == "remove_instances"
        );
        removal && intent.get("identity") == Some(&Json::String(identity.to_owned()))
    })
}

/// The successions in `state` that take the group from `old_owner`, in order.
///
/// # Errors
///
/// As [`queued_removals`].
pub fn successions_in(
    tx: &dyn Tx,
    state: &str,
    group_id: &str,
    old_owner: &str,
) -> Result<Vec<OutboxRow>, StorageError> {
    commits_against(tx, state, group_id, |intent| {
        succession_from(intent) == Some(old_owner)
    })
}

/// The owner that the commit of `intent` replaces, if it is a succession.
#[must_use]
pub fn succession_from(intent: &Json) -> Option<&str> {
    match (intent.get("type"), intent.get("old_owner")) {
        (Some(Json::String(kind)), Some(Json::String(old))) if kind == "succession" => Some(old),
        _ => None,
    }
}

fn commits_against(
    tx: &dyn Tx,
    state: &str,
    group_id: &str,
    wanted: impl Fn(&Json) -> bool,
) -> Result<Vec<OutboxRow>, StorageError> {
    let mut out = Vec::new();
    for r in in_state(tx, state)? {
        if r.kind != "commit" || r.group_id.as_deref() != Some(group_id) {
            continue;
        }
        let Some(intent @ Json::Object(_)) = r.payload.get("intent") else {
            return Err(bad("outbox.payload intent"));
        };
        if wanted(intent) {
            out.push(r);
        }
    }
    Ok(out)
}

/// Fail the first queued row whose payload this store can't read (one this
/// runtime's JSON refuses: NaN or Infinity, a lone surrogate, nesting past
/// the limit, an integer of 2^64 or more, all of which Python's
/// `json.dumps` can write), with an empty payload; its `seq`, if one was. Read without SQLite's JSON functions,
/// which fail on such a row.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn fail_unreadable(tx: &mut dyn Tx) -> Result<Option<i64>, StorageError> {
    let rows = tx.query(
        "SELECT seq, payload FROM outbox WHERE state = 'queued' ORDER BY seq",
        &[],
    )?;
    for r in &rows {
        if payload(&r[1]).is_err() {
            let seq = int(&r[0], "outbox.seq")?;
            tx.execute(
                "UPDATE outbox SET state = 'failed', payload = '{}' WHERE seq = ?",
                &[SqlValue::Integer(seq)],
            )?;
            return Ok(Some(seq));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lane_is_read_as_pythons_str_of_what_sqlite_answers() {
        assert_eq!(lane(&SqlValue::Null).unwrap(), None);
        assert_eq!(
            lane(&SqlValue::Text("g".into())).unwrap().as_deref(),
            Some("g")
        );
        assert_eq!(lane(&SqlValue::Integer(3)).unwrap().as_deref(), Some("3"));
        assert_eq!(lane(&SqlValue::Real(1.5)).unwrap().as_deref(), Some("1.5"));
        // A REAL that isn't a number (from a database no daemon wrote), or a
        // BLOB, names no lane.
        assert!(lane(&SqlValue::Real(f64::NAN)).is_err());
        assert!(lane(&SqlValue::Blob(vec![1])).is_err());
    }
}
