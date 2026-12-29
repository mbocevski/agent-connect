//! The daemon's events (ADR-005, SPEC §10.2): the `events` and `event_acks`
//! tables, as the Python store (`agentconnect.store`) reads and writes them.
//!
//! An event is recorded once per `event_id` (one regenerated after a crash
//! is the same event), not yet notified. Events an agent may see get the
//! next number of that agent's own sequence, gap-free: `agent_seq` for the
//! main agent, `restricted_seq` for the restricted tier's (ADR-007 Decision
//! 6). One no agent may see is notified as it is recorded. `event_acks`
//! records which adapters accepted an event; once every adapter of the
//! group's list has, it is notified and its markers go. Retention keeps
//! the highest number each sequence lost in `kv` (`events/purged`,
//! `events/purged_agent`, `events/purged_restricted`), so a reader that
//! asks for less learns it missed some.

use super::{int, kv, opt_int, opt_text, t, text};
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::{self, Json};
use crate::store::bad;
use crate::store::inbox::STORED_DEPTH;

/// An event as the store hands it out (`agentconnect.store.Store._event`).
#[derive(Clone, PartialEq)]
pub struct Event {
    /// Its place: the table's `seq`, or the agent's own number when read
    /// by an agent ([`agent`], [`restricted`]).
    pub seq: i64,
    /// The group it is about, if any.
    pub group_id: Option<String>,
    /// Its type (`member_joined`, `epoch_changed`, ...).
    pub kind: String,
    /// What it says, keys in the order recorded.
    pub data: Json,
    /// When (unix seconds).
    pub at: i64,
    /// Its id, the same for the same cause.
    pub event_id: Option<String>,
}

crate::redact::redacting_debug!(Event {
    shown: [seq, group_id, kind, at, event_id],
    hidden: [data],
});

fn event(r: &[SqlValue]) -> Result<Event, StorageError> {
    Ok(Event {
        seq: int(&r[0], "events.seq")?,
        group_id: opt_text(&r[1], "events.group_id")?,
        kind: text(&r[2], "events.type")?,
        data: pyjson::loads(text(&r[3], "events.data")?.as_bytes(), STORED_DEPTH)
            .map_err(|_| bad("events.data"))?,
        at: int(&r[4], "events.at")?,
        event_id: opt_text(&r[5], "events.event_id")?,
    })
}

const COLUMNS: &str = "group_id, type, data, at, event_id";

/// The events about someone the human hasn't let in: everything in their
/// data was chosen by that person (the name, the identity, the ids), so an
/// agent gets them without any. An event only the human sees isn't here
/// ([`crate::emit::HUMAN_EVENTS`]).
const OF_THE_UNAPPROVED: [&str; 1] = ["pending_approval"];

/// The agents' copies of `events`. Every read an agent or an adapter gets
/// goes through here ([`agent`], [`restricted`], [`unnotified_for`]).
fn agents_copies(mut events: Vec<Event>) -> Vec<Event> {
    for event in &mut events {
        if OF_THE_UNAPPROVED.contains(&event.kind.as_str()) {
            event.data = Json::Object(Vec::new());
        }
    }
    events
}

fn select(tx: &dyn Tx, sql: &str, params: &[SqlValue]) -> Result<Vec<Event>, StorageError> {
    tx.query(sql, params)?.iter().map(|r| event(r)).collect()
}

fn opt(v: Option<&str>) -> SqlValue {
    v.map_or(SqlValue::Null, t)
}

fn hidden_json(hidden: &[&str]) -> SqlValue {
    let mut sorted = hidden.to_vec();
    sorted.sort_unstable();
    SqlValue::Text(serde_json::Value::from(sorted).to_string())
}

fn kv_int(tx: &dyn Tx, key: &str) -> Result<i64, StorageError> {
    match kv::get(tx, key)? {
        None => Ok(0),
        Some(v) if v.is_empty() => Ok(0),
        Some(v) => v.parse().map_err(|_| bad(key)),
    }
}

/// Record an event, not yet notified; `false` if one with this id is
/// already recorded. One the agent may see (`agent`) gets the next number
/// of the agent's sequence; one the restricted tier's agent may see
/// (`restricted`), the next of that agent's. One neither may see is
/// notified as it is recorded.
///
/// # Errors
///
/// [`StorageError::Backend`].
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)] // the Python store's
pub fn add(
    tx: &mut dyn Tx,
    group_id: Option<&str>,
    kind: &str,
    data: &Json,
    now: i64,
    event_id: &str,
    agent: bool,
    restricted: bool,
) -> Result<bool, StorageError> {
    let done = tx.execute(
        "INSERT OR IGNORE INTO events (group_id, type, data, at, event_id, agent_seq, \
         restricted_seq, notified) VALUES (?, ?, ?, ?, ?, CASE WHEN ? THEN \
         (SELECT COALESCE(MAX(agent_seq), 0) + 1 FROM events) END, CASE WHEN ? THEN \
         (SELECT COALESCE(MAX(restricted_seq), 0) + 1 FROM events) END, ?)",
        &[
            opt(group_id),
            t(kind),
            SqlValue::Text(pyjson::dumps(data)),
            SqlValue::Integer(now),
            t(event_id),
            SqlValue::Integer(i64::from(agent)),
            SqlValue::Integer(i64::from(restricted)),
            SqlValue::Integer(i64::from(!(agent || restricted))),
        ],
    )?;
    Ok(done.changes == 1)
}

/// Once, for a database from before the agent's own sequence: number the
/// events the agent may see (every type but `hidden`) in order.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn number_agent_events(tx: &mut dyn Tx, hidden: &[&str]) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        if kv::get(tx, "schema/agent_seq")?.as_deref() == Some("1") {
            return Ok(());
        }
        let rows = tx.query(
            "SELECT seq FROM events WHERE agent_seq IS NULL \
         AND type NOT IN (SELECT value FROM json_each(?)) ORDER BY seq",
            &[hidden_json(hidden)],
        )?;
        let start = tx.query("SELECT COALESCE(MAX(agent_seq), 0) FROM events", &[])?;
        let mut n = start
            .first()
            .map(|r| int(&r[0], "events.agent_seq"))
            .transpose()?
            .unwrap_or(0);
        for r in &rows {
            n += 1;
            tx.execute(
                "UPDATE events SET agent_seq = ? WHERE seq = ?",
                &[SqlValue::Integer(n), r[0].clone()],
            )?;
        }
        kv::set(tx, "schema/agent_seq", "1")
    })
}

/// A group became the agent's to see: its events so far the agent may see
/// (every type but `hidden`) get the next numbers of its sequence (the
/// restricted agent's, with `restricted`), in order, and are to be told to
/// the adapters again. Returns them.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn release(
    tx: &mut dyn Tx,
    group_id: &str,
    hidden: &[&str],
    restricted: bool,
) -> Result<Vec<Event>, StorageError> {
    super::savepoint(tx, |tx| {
        let column = if restricted {
            "restricted_seq"
        } else {
            "agent_seq"
        };
        let rows = tx.query(
            &format!(
                "SELECT seq FROM events WHERE group_id = ? AND {column} IS NULL \
             AND type NOT IN (SELECT value FROM json_each(?)) ORDER BY seq"
            ),
            &[t(group_id), hidden_json(hidden)],
        )?;
        let mut seqs = Vec::with_capacity(rows.len());
        for r in &rows {
            let seq = int(&r[0], "events.seq")?;
            tx.execute(
                &format!(
                    "UPDATE events SET notified = 0, {column} = \
                 (SELECT COALESCE(MAX({column}), 0) + 1 FROM events) WHERE seq = ?"
                ),
                &[SqlValue::Integer(seq)],
            )?;
            tx.execute(
                "DELETE FROM event_acks WHERE event_id = (SELECT event_id FROM events \
             WHERE seq = ?)",
                &[SqlValue::Integer(seq)],
            )?;
            seqs.push(seq);
        }
        select(
            tx,
            &format!(
                "SELECT seq, {COLUMNS} FROM events \
             WHERE seq IN (SELECT value FROM json_each(?)) ORDER BY seq"
            ),
            &[SqlValue::Text(serde_json::Value::from(seqs).to_string())],
        )
    })
}

/// Whether an event with this id is recorded.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn recorded(tx: &dyn Tx, event_id: &str) -> Result<bool, StorageError> {
    let found = tx.query("SELECT 1 FROM events WHERE event_id = ?", &[t(event_id)])?;
    Ok(!found.is_empty())
}

/// Whether an agent, the main one or the restricted tier's, may see this
/// event.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn agent_visible(tx: &dyn Tx, event_id: &str) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT agent_seq IS NOT NULL OR restricted_seq IS NOT NULL FROM events \
         WHERE event_id = ?",
        &[t(event_id)],
    )?;
    Ok(rows
        .first()
        .map(|r| int(&r[0], "visible"))
        .transpose()?
        .is_some_and(|v| v != 0))
}

/// Events no adapter has accepted yet, oldest first.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn unnotified(tx: &dyn Tx) -> Result<Vec<Event>, StorageError> {
    select(
        tx,
        &format!("SELECT seq, {COLUMNS} FROM events WHERE notified = 0 ORDER BY seq"),
        &[],
    )
}

/// Whether every adapter has the event.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn notified(tx: &dyn Tx, event_id: &str) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT notified FROM events WHERE event_id = ?",
        &[t(event_id)],
    )?;
    Ok(rows
        .first()
        .map(|r| int(&r[0], "events.notified"))
        .transpose()?
        .is_some_and(|v| v != 0))
}

/// Every adapter has the event: its per-adapter markers go.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn mark_notified(tx: &mut dyn Tx, event_id: &str) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        tx.execute(
            "UPDATE events SET notified = 1 WHERE event_id = ?",
            &[t(event_id)],
        )?;
        tx.execute("DELETE FROM event_acks WHERE event_id = ?", &[t(event_id)])
            .map(drop)
    })
}

/// Retention: events stamped before `before` that every adapter has (the
/// ones only the human sees only once the human read them), and any beyond
/// the newest `keep`. The event holding each sequence's highest number
/// stays; the highest number gone in each is kept.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purge(tx: &mut dyn Tx, before: i64, keep: i64) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        const GONE: &str = "((at < ? AND notified = 1 AND (agent_seq IS NOT NULL \
         OR restricted_seq IS NOT NULL OR seq <= ?)) OR seq <= \
         (SELECT seq FROM events ORDER BY seq DESC LIMIT 1 OFFSET ?)) \
         AND (agent_seq IS NULL OR agent_seq < (SELECT MAX(agent_seq) FROM events)) \
         AND (restricted_seq IS NULL OR restricted_seq < \
         (SELECT MAX(restricted_seq) FROM events))";
        let args = [
            SqlValue::Integer(before),
            SqlValue::Integer(human_read(tx)?),
            SqlValue::Integer(keep),
        ];
        let rows = tx.query(
            &format!(
                "SELECT MAX(seq), MAX(agent_seq), MAX(restricted_seq) FROM events WHERE {GONE}"
            ),
            &args,
        )?;
        // An aggregate: always one row.
        let r = rows.first().ok_or_else(|| bad("events"))?;
        let Some(seq) = opt_int(&r[0], "events.seq")? else {
            return Ok(());
        };
        let (was_seq, was_agent) = purged(tx)?;
        kv::set(tx, "events/purged", &was_seq.max(seq).to_string())?;
        if let Some(agent) = opt_int(&r[1], "events.agent_seq")? {
            kv::set(tx, "events/purged_agent", &was_agent.max(agent).to_string())?;
        }
        if let Some(restricted) = opt_int(&r[2], "events.restricted_seq")? {
            let was = restricted_purged(tx)?;
            kv::set(
                tx,
                "events/purged_restricted",
                &was.max(restricted).to_string(),
            )?;
        }
        tx.execute(&format!("DELETE FROM events WHERE {GONE}"), &args)?;
        tx.execute(
            "DELETE FROM event_acks WHERE event_id NOT IN \
         (SELECT event_id FROM events WHERE event_id IS NOT NULL)",
            &[],
        )
        .map(drop)
    })
}

/// The highest `seq` and the highest agent number retention removed (0:
/// none).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purged(tx: &dyn Tx) -> Result<(i64, i64), StorageError> {
    Ok((
        kv_int(tx, "events/purged")?,
        kv_int(tx, "events/purged_agent")?,
    ))
}

/// The highest number of the restricted tier's sequence retention removed
/// (0: none).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn restricted_purged(tx: &dyn Tx) -> Result<i64, StorageError> {
    kv_int(tx, "events/purged_restricted")
}

/// The human has read every event up to `seq` (it never moves back).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn read(tx: &mut dyn Tx, seq: i64) -> Result<(), StorageError> {
    if seq > human_read(tx)? {
        kv::set(tx, "events/human_read", &seq.to_string())?;
    }
    Ok(())
}

fn human_read(tx: &dyn Tx) -> Result<i64, StorageError> {
    kv_int(tx, "events/human_read")
}

/// The groups (`None`: events of no group) with events not every adapter
/// has yet.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn unnotified_groups(tx: &dyn Tx) -> Result<Vec<Option<String>>, StorageError> {
    tx.query(
        "SELECT DISTINCT group_id FROM events WHERE notified = 0 AND \
         (agent_seq IS NOT NULL OR restricted_seq IS NOT NULL)",
        &[],
    )?
    .iter()
    .map(|r| opt_text(&r[0], "events.group_id"))
    .collect()
}

/// Mark notified the events no agent may see that an older database left
/// unnotified. Returns how many.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn settle_unseen(tx: &mut dyn Tx) -> Result<i64, StorageError> {
    let done = tx.execute(
        "UPDATE events SET notified = 1 WHERE notified = 0 AND agent_seq IS NULL \
         AND restricted_seq IS NULL",
        &[],
    )?;
    Ok(i64::try_from(done.changes).unwrap_or(i64::MAX))
}

/// The group's events `adapter` hasn't accepted yet, oldest first, at
/// most `limit`, as an agent gets them.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn unnotified_for(
    tx: &dyn Tx,
    group_id: Option<&str>,
    adapter: &str,
    limit: i64,
) -> Result<Vec<Event>, StorageError> {
    select(
        tx,
        &format!(
            "SELECT seq, {COLUMNS} FROM events e WHERE notified = 0 \
             AND (agent_seq IS NOT NULL OR restricted_seq IS NOT NULL) AND group_id IS ? \
             AND NOT EXISTS (SELECT 1 FROM event_acks a \
             WHERE a.event_id = e.event_id AND a.adapter = ?) ORDER BY seq LIMIT ?"
        ),
        &[opt(group_id), t(adapter), SqlValue::Integer(limit)],
    )
    .map(agents_copies)
}

/// Mark accepted for `adapter` the group's unnotified events its kind
/// couldn't see when they were recorded: a restricted endpoint those with
/// no `restricted_seq`, any other adapter those with no `agent_seq`. An
/// adapter is handed only what its kind could see then, whatever the group's
/// row says now, and these still settle. Returns how many.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn pass_unseen(
    tx: &mut dyn Tx,
    group_id: Option<&str>,
    adapter: &str,
    restricted: bool,
) -> Result<i64, StorageError> {
    let seen = if restricted {
        "restricted_seq"
    } else {
        "agent_seq"
    };
    let done = tx.execute(
        &format!(
            "INSERT OR IGNORE INTO event_acks (event_id, adapter) \
             SELECT event_id, ? FROM events WHERE notified = 0 AND event_id IS NOT NULL \
             AND (agent_seq IS NOT NULL OR restricted_seq IS NOT NULL) AND group_id IS ? \
             AND {seen} IS NULL"
        ),
        &[t(adapter), opt(group_id)],
    )?;
    Ok(i64::try_from(done.changes).unwrap_or(i64::MAX))
}

/// Mark notified the group's events every one of `targets` has (with no
/// target, all of them). Returns how many.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn settle(
    tx: &mut dyn Tx,
    group_id: Option<&str>,
    targets: &[&str],
) -> Result<i64, StorageError> {
    super::savepoint(tx, |tx| {
        let rows = tx.query(
            "SELECT event_id FROM events WHERE notified = 0 AND group_id IS ?",
            &[opt(group_id)],
        )?;
        let mut n = 0;
        for r in &rows {
            let event_id = text(&r[0], "events.event_id")?;
            let mut all = true;
            for target in targets {
                if !marked(tx, &event_id, target)? {
                    all = false;
                    break;
                }
            }
            if all {
                mark_notified(tx, &event_id)?;
                n += 1;
            }
        }
        Ok(n)
    })
}

/// Whether `adapter` accepted this event already.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn marked(tx: &dyn Tx, event_id: &str, adapter: &str) -> Result<bool, StorageError> {
    Ok(!tx
        .query(
            "SELECT 1 FROM event_acks WHERE event_id = ? AND adapter = ?",
            &[t(event_id), t(adapter)],
        )?
        .is_empty())
}

/// `adapter` accepted this event.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn mark(tx: &mut dyn Tx, event_id: &str, adapter: &str) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR IGNORE INTO event_acks (event_id, adapter) VALUES (?, ?)",
        &[t(event_id), t(adapter)],
    )
    .map(drop)
}

fn by(
    tx: &dyn Tx,
    column: &str,
    after: i64,
    limit: i64,
    group_id: Option<&str>,
) -> Result<Vec<Event>, StorageError> {
    select(
        tx,
        &format!(
            "SELECT {column}, {COLUMNS} FROM events WHERE {column} > ? \
             AND (? IS NULL OR group_id = ?) ORDER BY {column} LIMIT ?"
        ),
        &[
            SqlValue::Integer(after),
            opt(group_id),
            opt(group_id),
            SqlValue::Integer(limit),
        ],
    )
}

/// Every event after `after` (the human's view), oldest first.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn all(
    tx: &dyn Tx,
    after: i64,
    limit: i64,
    group_id: Option<&str>,
) -> Result<Vec<Event>, StorageError> {
    by(tx, "seq", after, limit, group_id)
}

/// The events of these `kinds` after `after`, by the human's sequence, oldest
/// first.
///
/// # Errors
///
/// As [`all`].
#[cfg(all(feature = "sqlite", any(test, not(feature = "native"))))]
pub(crate) fn of_kinds(
    tx: &dyn Tx,
    after: i64,
    limit: i64,
    kinds: &[&str],
) -> Result<Vec<Event>, StorageError> {
    let marks = vec!["?"; kinds.len()].join(", ");
    let mut values = vec![SqlValue::Integer(after)];
    values.extend(kinds.iter().copied().map(t));
    values.push(SqlValue::Integer(limit));
    select(
        tx,
        &format!(
            "SELECT seq, {COLUMNS} FROM events WHERE seq > ? AND type IN ({marks}) \
             ORDER BY seq LIMIT ?"
        ),
        &values,
    )
}

/// The active groups whose owner asked everyone to leave and whose human
/// hasn't answered (`close_pending/{group}`), each with the event that told
/// of it, if it is still there. Oldest first, those without their event
/// before the others.
///
/// # Errors
///
/// As [`all`].
#[cfg(all(feature = "sqlite", any(test, not(feature = "native"))))]
pub(crate) fn closes_asked(tx: &dyn Tx) -> Result<Vec<(String, Option<Event>)>, StorageError> {
    let groups = tx.query(
        "SELECT g.group_id FROM groups g JOIN kv ON kv.key = 'close_pending/' || g.group_id \
         WHERE g.status = 'active' AND kv.value <> '' ORDER BY g.group_id",
        &[],
    )?;
    if groups.is_empty() {
        return Ok(Vec::new());
    }
    let told = select(
        tx,
        &format!(
            "SELECT seq, {COLUMNS} FROM events WHERE seq IN (SELECT MAX(seq) FROM events \
             WHERE type = 'close_requested' GROUP BY group_id)"
        ),
        &[],
    )?;
    let mut asked = groups
        .iter()
        .map(|row| {
            let group = text(&row[0], "groups.group_id")?;
            let event = told.iter().find(|e| e.group_id.as_ref() == Some(&group));
            Ok((group, event.cloned()))
        })
        .collect::<Result<Vec<_>, StorageError>>()?;
    // By group where the time is the same.
    asked.sort_by_key(|(_, event)| event.as_ref().map(|e| e.at));
    Ok(asked)
}

/// The `seq` of the newest event there is (0: none).
///
/// # Errors
///
/// [`StorageError::Backend`].
#[cfg(all(feature = "sqlite", any(test, not(feature = "native"))))]
pub(crate) fn newest(tx: &dyn Tx) -> Result<i64, StorageError> {
    let rows = tx.query("SELECT MAX(seq) FROM events", &[])?;
    // An aggregate: always one row.
    let row = rows.first().ok_or_else(|| bad("events"))?;
    Ok(opt_int(&row[0], "events.seq")?.unwrap_or(0))
}

/// The events the agent may see, as it gets them, by its own gap-free
/// sequence.
///
/// # Errors
///
/// As [`all`].
pub fn agent(
    tx: &dyn Tx,
    after: i64,
    limit: i64,
    group_id: Option<&str>,
) -> Result<Vec<Event>, StorageError> {
    by(tx, "agent_seq", after, limit, group_id).map(agents_copies)
}

/// The events the restricted tier's agent may see, as it gets them, by its
/// own sequence.
///
/// # Errors
///
/// As [`all`].
pub fn restricted(
    tx: &dyn Tx,
    after: i64,
    limit: i64,
    group_id: Option<&str>,
) -> Result<Vec<Event>, StorageError> {
    by(tx, "restricted_seq", after, limit, group_id).map(agents_copies)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{Executed, Rows};

    /// A transaction that answers every query with the same rows.
    struct Canned(Rows);

    impl Tx for Canned {
        fn query(&self, _sql: &str, _params: &[SqlValue]) -> Result<Rows, StorageError> {
            Ok(self.0.clone())
        }

        fn execute(&mut self, _sql: &str, _params: &[SqlValue]) -> Result<Executed, StorageError> {
            Ok(Executed {
                changes: 0,
                last_insert_rowid: 0,
            })
        }

        fn poison(&mut self) {}
    }

    #[test]
    fn an_event_that_is_not_there_is_not_visible() {
        assert!(!agent_visible(&Canned(vec![]), "e").unwrap());
        assert!(agent_visible(&Canned(vec![vec![SqlValue::Integer(1)]]), "e").unwrap());
        assert!(!agent_visible(&Canned(vec![vec![SqlValue::Integer(0)]]), "e").unwrap());
    }

    /// Settling an older store's unseen events counts what the store says
    /// it changed: none here.
    #[test]
    fn settling_unseen_events_counts_what_changed() {
        assert_eq!(settle_unseen(&mut Canned(vec![])).unwrap(), 0);
    }

    #[test]
    fn a_visibility_that_is_not_an_integer_is_refused() {
        let rows = vec![vec![SqlValue::Text("yes".into())]];
        assert!(agent_visible(&Canned(rows), "e").is_err());
    }
}
