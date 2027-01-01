//! The safety policy's tables and their retention, as the Python store
//! keeps them (`agentconnect.store`): a group's overrides, decided tasks,
//! the audit log and the transcripts (SPEC §10).

use serde_json::{Map, Value};

use super::{bad, int, opt_text, t, text};
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::{self, Json};

/// A group's safety overrides (`safety_overrides`); empty when it has
/// none.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a stored value that isn't a JSON
/// object.
pub fn safety_overrides(tx: &dyn Tx, group_id: &str) -> Result<Map<String, Value>, StorageError> {
    let rows = tx.query(
        "SELECT settings FROM group_safety WHERE group_id = ?",
        &[t(group_id)],
    )?;
    let Some(row) = rows.first() else {
        return Ok(Map::new());
    };
    match serde_json::from_str(&text(&row[0], "group_safety.settings")?) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(bad("group_safety.settings")),
    }
}

/// Keep a group's safety overrides (`set_safety_overrides`), as sorted
/// JSON; none deletes its row.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_safety_overrides(
    tx: &mut dyn Tx,
    group_id: &str,
    overrides: &Map<String, Value>,
) -> Result<(), StorageError> {
    if overrides.is_empty() {
        return tx
            .execute(
                "DELETE FROM group_safety WHERE group_id = ?",
                &[t(group_id)],
            )
            .map(drop);
    }
    let text = pyjson::dumps_sorted(&Json::from(&Value::Object(overrides.clone())));
    tx.execute(
        "INSERT INTO group_safety (group_id, settings) VALUES (?, ?) \
         ON CONFLICT(group_id) DO UPDATE SET settings = excluded.settings",
        &[t(group_id), SqlValue::Text(text)],
    )
    .map(drop)
}

/// Forget the decided tasks not touched since `before`
/// (`task_states_purge`); pending ones stay.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn task_states_purge(tx: &mut dyn Tx, before: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM task_decisions WHERE at < ? AND state != 'pending'",
        &[SqlValue::Integer(before)],
    )
    .map(drop)
}

/// Decisions that deliver a message to the agent (`DELIVERED`).
const DELIVERED: [&str; 2] = ["deliver", "deliver_as_context"];
/// Delivered kinds that change the group's or a task's state
/// (`STATE_KINDS`).
const STATE_KINDS: [&str; 5] = [
    "control.close",
    "control.pause",
    "control.resume",
    "control.floor",
    "a2a.task_cancel",
];
/// What closes a hold (`HOLD_OUTCOMES`).
const HOLD_OUTCOMES: [&str; 4] = ["approved", "rejected", "cancelled", "expired"];
/// Refusals that say a sender tried what it may not (`SECURITY_DROPS`).
const SECURITY_DROPS: [&str; 7] = [
    "not_human",
    "not_owner",
    "not_for_agents",
    "malformed",
    "part_kind",
    "bad_signature",
    "processing_failed",
];

/// An audit row: metadata only, never a body (`Safety.audit`'s arguments).
#[derive(Clone, Copy)]
pub struct AuditRow<'a> {
    /// The group, or `""` (a knock, a rule).
    pub group_id: &'a str,
    /// When, unix seconds.
    pub at: i64,
    /// `in`, `out` or `local`.
    pub direction: &'a str,
    /// Who it came from.
    pub sender: &'a str,
    /// The message or request.
    pub msg_id: &'a str,
    /// What it was.
    pub kind: &'a str,
    /// Its size in bytes.
    pub size: i64,
    /// What was decided.
    pub decision: &'a str,
    /// Why.
    pub reason: &'a str,
    /// What a name card did to the name that is shown.
    pub names: Option<&'a super::cards::Named>,
}

// The names are a peer's words: for the human's reads, never for a log.
crate::redact::redacting_debug!(AuditRow<'a> {
    shown: [group_id, at, direction, sender, msg_id, kind, size, decision, reason],
    hidden: [names],
});

/// How many audit rows to keep (`audit_add`'s `keep`, `keep_group` and
/// `keep_sender`); `None` trims nothing that way.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditKeep {
    /// Of a class, in all.
    pub total: Option<i64>,
    /// Of a class, in a group.
    pub group: Option<i64>,
    /// From a sender in a group: of a class, or of a security decision.
    pub sender: Option<i64>,
}

/// A row's class (`audit_class`): four classes that never evict each other.
///
/// * `security`: in a group, content that reached the agent or left it, a
///   hold and its outcome, and the refusals that say a sender tried what it
///   may not; a knock's human outcome; a standing rule's change and its
///   approvals, and a succession vote.
/// * `decision`: a delivered control that changes state, and a knock's hold
///   and expiry.
/// * `routine`: the other deliveries.
/// * `drop`: every other refusal.
#[must_use]
pub fn audit_class(group_id: &str, decision: &str, kind: &str, reason: &str) -> &'static str {
    let in_group = !group_id.is_empty();
    if matches!(
        decision,
        "rule_changed" | "auto_approved" | "succession_vote"
    ) || (decision == "hold_for_approval" && in_group)
    {
        return "security";
    }
    if decision == "drop" {
        return if in_group && SECURITY_DROPS.contains(&reason) {
            "security"
        } else {
            "drop"
        };
    }
    if HOLD_OUTCOMES.contains(&decision) {
        return if in_group || decision != "expired" {
            "security"
        } else {
            "decision"
        };
    }
    if DELIVERED.contains(&decision) {
        if crate::schemas::CONTENT_KINDS.contains(&kind)
            || (kind == "a2a.agent_card" && reason == "card_changed")
        {
            return "security";
        }
        return if STATE_KINDS.contains(&kind) {
            "decision"
        } else {
            "routine"
        };
    }
    "decision"
}

/// How many rows to take from each of `counts` (largest first) so that
/// `target` go in all, taken from the top: every count above some level
/// comes down to it, and the remainder comes from the first ones
/// (`_water_level`).
#[must_use]
pub fn water_level(counts: &[i64], target: i64) -> Vec<i64> {
    let Some(&first) = counts.first() else {
        return Vec::new();
    };
    let (mut level, mut taken) = (first, 0);
    while taken < target && level > 0 {
        level -= 1;
        taken = counts.iter().map(|n| (n - level).max(0)).sum();
    }
    let mut cut: Vec<i64> = counts.iter().map(|n| (n - level).max(0)).collect();
    // The last step took one too many from each of these.
    let mut extra = taken - target;
    for i in (0..cut.len()).rev() {
        if extra <= 0 {
            break;
        }
        if cut[i] > 0 && counts[i] - cut[i] == level {
            cut[i] -= 1;
            extra -= 1;
        }
    }
    cut
}

/// Write one audit row, in its class, and trim (`Store.audit_add`):
///
/// * `security` rows are trimmed by age ([`audit_purge`]), and only a
///   sender's own rows trim its own: of a decision it keeps `keep.sender`
///   per group, the oldest half and a rolling newest half, and counts the
///   rows between in `audit_suppressed`. So no flood erases a sender's
///   earliest record, nobody else's rows push out any of its own, and its
///   latest rows stay visible.
/// * `drop` and `routine` rows keep the newest `keep.sender` of their class
///   from a sender in a group.
/// * `drop`, `routine` and `decision` rows each keep `keep.group` in a
///   group, the senders holding the most giving way first, and `keep.total`
///   in all.
///
/// The row and its trims are written all or nothing, in the caller's
/// transaction.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn audit_add(tx: &mut dyn Tx, row: &AuditRow<'_>, keep: AuditKeep) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| add_and_trim_audit(tx, row, keep))
}

/// [`audit_add`]'s writes, in its savepoint.
fn add_and_trim_audit(
    tx: &mut dyn Tx,
    row: &AuditRow<'_>,
    keep: AuditKeep,
) -> Result<(), StorageError> {
    let class = audit_class(row.group_id, row.decision, row.kind, row.reason);
    tx.execute(
        "INSERT INTO audit (group_id, at, direction, sender, msg_id, kind, size, decision, \
         reason, class, names) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            t(row.group_id),
            SqlValue::Integer(row.at),
            t(row.direction),
            t(row.sender),
            t(row.msg_id),
            t(row.kind),
            SqlValue::Integer(row.size),
            t(row.decision),
            t(row.reason),
            t(class),
            row.names.map_or(SqlValue::Null, |names| {
                SqlValue::Text(crate::pyjson::dumps(&names.to_json()))
            }),
        ],
    )?;
    if class == "security" {
        if let Some(n) = keep.sender {
            trim_security(tx, row.group_id, row.sender, row.decision, n)?;
        }
        return Ok(());
    }
    if let Some(n) = keep.sender
        && class != "decision"
    {
        trim_where(
            tx,
            "group_id = ? AND sender = ? AND class = ?",
            &[t(row.group_id), t(row.sender), t(class)],
            n,
        )?;
    }
    if let Some(n) = keep.group {
        trim_fairly(tx, row.group_id, class, n)?;
    }
    if let Some(n) = keep.total {
        trim_audit(tx, class, n)?;
    }
    Ok(())
}

/// Past `keep` security rows of one decision from a sender in a group,
/// delete the oldest row after its oldest half (which stays until it ages
/// out) and count it in `audit_suppressed`, so the newest half rolls
/// (`_trim_security`).
fn trim_security(
    tx: &mut dyn Tx,
    group_id: &str,
    sender: &str,
    decision: &str,
    keep: i64,
) -> Result<(), StorageError> {
    let filter = "group_id = ? AND sender = ? AND decision = ? AND class = 'security'";
    let of = |n: i64| [t(group_id), t(sender), t(decision), SqlValue::Integer(n)];
    let over = tx.query(
        &format!("SELECT 1 FROM audit WHERE {filter} LIMIT 1 OFFSET ?"),
        &of(keep),
    )?;
    if over.is_empty() {
        return Ok(());
    }
    let gap = tx.query(
        &format!("SELECT seq, at FROM audit WHERE {filter} ORDER BY seq LIMIT 1 OFFSET ?"),
        &of((keep + 1) / 2),
    )?;
    let Some(gap) = gap.first() else {
        return Ok(());
    };
    let (seq, at) = (int(&gap[0], "audit.seq")?, int(&gap[1], "audit.at")?);
    tx.execute("DELETE FROM audit WHERE seq = ?", &[SqlValue::Integer(seq)])?;
    tx.execute(
        "INSERT INTO audit_suppressed (group_id, sender, decision, count, first_at, last_at) \
         VALUES (?, ?, ?, 1, ?, ?) ON CONFLICT(group_id, sender, decision) \
         DO UPDATE SET count = count + 1, first_at = MIN(first_at, excluded.first_at), \
         last_at = MAX(last_at, excluded.last_at)",
        &[
            t(group_id),
            t(sender),
            t(decision),
            SqlValue::Integer(at),
            SqlValue::Integer(at),
        ],
    )?;
    Ok(())
}

/// Keep at most `keep` of a group's rows of a class: past that, the senders
/// holding the most give way down to a common level, oldest first, and at a
/// tie the sender whose oldest row is oldest goes first; 1% below `keep` at
/// once (`_trim_audit_fairly`).
fn trim_fairly(
    tx: &mut dyn Tx,
    group_id: &str,
    class: &str,
    keep: i64,
) -> Result<(), StorageError> {
    let total = tx.query(
        "SELECT COUNT(*) FROM audit WHERE group_id = ? AND class = ?",
        &[t(group_id), t(class)],
    )?;
    let total = total.first().map_or(Ok(0), |r| int(&r[0], "audit count"))?;
    if total <= keep {
        return Ok(());
    }
    let target = total - keep + keep / 100;
    let rows = tx.query(
        "SELECT sender, COUNT(*) AS n FROM audit WHERE group_id = ? AND class = ? \
         GROUP BY sender ORDER BY n DESC, MIN(seq)",
        &[t(group_id), t(class)],
    )?;
    let mut counts = Vec::with_capacity(rows.len());
    for r in &rows {
        counts.push((text(&r[0], "audit.sender")?, int(&r[1], "audit count")?));
    }
    let cut = water_level(&counts.iter().map(|(_, n)| *n).collect::<Vec<_>>(), target);
    for ((sender, _), n) in counts.iter().zip(cut) {
        if n > 0 {
            tx.execute(
                "DELETE FROM audit WHERE seq IN (SELECT seq FROM audit WHERE group_id = ? \
                 AND sender = ? AND class = ? ORDER BY seq LIMIT ?)",
                &[t(group_id), t(sender), t(class), SqlValue::Integer(n)],
            )?;
        }
    }
    Ok(())
}

/// Delete the audit rows matching `filter` beyond the newest `keep`
/// (`_trim_audit`: an indexed walk, not a table scan).
fn trim_where(
    tx: &mut dyn Tx,
    filter: &str,
    args: &[SqlValue],
    keep: i64,
) -> Result<(), StorageError> {
    let mut params = args.to_vec();
    params.push(SqlValue::Integer(keep));
    let edge = tx.query(
        &format!("SELECT seq FROM audit WHERE {filter} ORDER BY seq DESC LIMIT 1 OFFSET ?"),
        &params,
    )?;
    if let Some(row) = edge.first() {
        let mut params = args.to_vec();
        params.push(SqlValue::Integer(int(&row[0], "audit.seq")?));
        tx.execute(
            &format!("DELETE FROM audit WHERE {filter} AND seq <= ?"),
            &params,
        )?;
    }
    Ok(())
}

/// Delete the audit rows matching `class = ?` beyond the newest `keep`
/// (`_trim_audit`: an indexed walk, not a table scan).
fn trim_audit(tx: &mut dyn Tx, class: &str, keep: i64) -> Result<(), StorageError> {
    let edge = tx.query(
        "SELECT seq FROM audit WHERE class = ? ORDER BY seq DESC LIMIT 1 OFFSET ?",
        &[t(class), SqlValue::Integer(keep)],
    )?;
    if let Some(row) = edge.first() {
        let seq = int(&row[0], "audit.seq")?;
        tx.execute(
            "DELETE FROM audit WHERE class = ? AND seq <= ?",
            &[t(class), SqlValue::Integer(seq)],
        )?;
    }
    Ok(())
}

/// Delete the audit rows and suppressed counts older than `before` and, in
/// each class but `security`, all but the newest `keep` (`audit_purge`):
/// one class never pushes out another, and volume never trims security
/// rows.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn audit_purge(tx: &mut dyn Tx, before: i64, keep: i64) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        let before = [SqlValue::Integer(before)];
        tx.execute("DELETE FROM audit WHERE at < ?", &before)?;
        tx.execute("DELETE FROM audit_suppressed WHERE last_at < ?", &before)?;
        let classes = tx.query("SELECT DISTINCT class FROM audit", &[])?;
        for row in classes {
            let class = text(&row[0], "audit.class")?;
            if class != "security" {
                trim_audit(tx, &class, keep)?;
            }
        }
        Ok(())
    })
}

/// The groups with transcript entries (`transcript_groups`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn transcript_groups(tx: &dyn Tx) -> Result<Vec<String>, StorageError> {
    tx.query("SELECT DISTINCT group_id FROM transcript", &[])?
        .iter()
        .map(|r| text(&r[0], "transcript.group_id"))
        .collect()
}

/// Delete the group's transcript entries older than `before`, and take
/// their bytes off its total (`transcript_purge`); a total that reaches
/// zero goes.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn transcript_purge(tx: &mut dyn Tx, group_id: &str, before: i64) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        let args = [t(group_id), SqlValue::Integer(before)];
        let gone = tx.query(
            "SELECT COALESCE(SUM(size), 0) FROM transcript WHERE group_id = ? AND at < ?",
            &args,
        )?;
        // An aggregate: one row, always.
        let gone = int(&gone[0][0], "transcript.size")?;
        tx.execute(
            "DELETE FROM transcript WHERE group_id = ? AND at < ?",
            &args,
        )?;
        tx.execute(
            "INSERT INTO transcript_bytes (group_id, bytes) VALUES (?, ?) \
         ON CONFLICT(group_id) DO UPDATE SET bytes = bytes + excluded.bytes",
            &[t(group_id), SqlValue::Integer(-gone)],
        )?;
        tx.execute("DELETE FROM transcript_bytes WHERE bytes <= 0", &[])
            .map(drop)
    })
}

/// A transcript entry: the whole message, kept while the group has its
/// transcript on (`Safety.transcribe`'s arguments). Its `Debug` leaves the
/// message out.
#[derive(Clone, Copy)]
pub struct TranscriptRow<'a> {
    /// The group.
    pub group_id: &'a str,
    /// When, unix seconds.
    pub at: i64,
    /// `in` or `out`.
    pub direction: &'a str,
    /// Who sent it.
    pub sender: &'a str,
    /// The message.
    pub msg_id: &'a str,
    /// Its kind.
    pub kind: &'a str,
    /// The inner message.
    pub inner: &'a crate::pyjson::Json,
}

impl std::fmt::Debug for TranscriptRow<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TranscriptRow")
            .field("group_id", &self.group_id)
            .field("at", &self.at)
            .field("direction", &self.direction)
            .field("sender", &self.sender)
            .field("msg_id", &self.msg_id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// How much of a transcript is kept (`transcript_add`'s limits): a sender's
/// newest rows in a group, a group's newest rows and bytes, and the bytes
/// of all groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TranscriptKeep {
    /// A group's rows.
    pub rows: i64,
    /// A sender's rows in a group.
    pub sender_rows: i64,
    /// A group's bytes.
    pub group_bytes: i64,
    /// All groups' bytes.
    pub total_bytes: i64,
}

/// Add `delta` to the group's byte total; a total that reaches zero goes.
fn add_transcript_bytes(tx: &mut dyn Tx, group_id: &str, delta: i64) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO transcript_bytes (group_id, bytes) VALUES (?, ?) \
         ON CONFLICT(group_id) DO UPDATE SET bytes = bytes + excluded.bytes",
        &[t(group_id), SqlValue::Integer(delta)],
    )?;
    tx.execute("DELETE FROM transcript_bytes WHERE bytes <= 0", &[])
        .map(drop)
}

/// Delete the entries matching `filter` beyond the newest `keep`, and take
/// their bytes off the group's total (`_trim_transcript`).
fn trim_transcript(
    tx: &mut dyn Tx,
    filter: &str,
    args: &[SqlValue],
    keep: i64,
    group_id: &str,
) -> Result<(), StorageError> {
    let mut params = args.to_vec();
    params.push(SqlValue::Integer(keep));
    let edge = tx.query(
        &format!("SELECT seq FROM transcript WHERE {filter} ORDER BY seq DESC LIMIT 1 OFFSET ?"),
        &params,
    )?;
    let Some(edge) = edge.first() else {
        return Ok(());
    };
    let mut params = args.to_vec();
    params.push(SqlValue::Integer(int(&edge[0], "transcript.seq")?));
    let gone = tx.query(
        &format!("SELECT COALESCE(SUM(size), 0) FROM transcript WHERE {filter} AND seq <= ?"),
        &params,
    )?;
    // An aggregate: one row, always.
    let gone = int(&gone[0][0], "transcript.size")?;
    tx.execute(
        &format!("DELETE FROM transcript WHERE {filter} AND seq <= ?"),
        &params,
    )?;
    add_transcript_bytes(tx, group_id, -gone)
}

/// Delete the group's oldest entry (`_drop_oldest_transcript`); a group with
/// none left loses its total. Whether it deleted anything: a trim stops
/// once there is nothing left to drop.
fn drop_oldest_transcript(tx: &mut dyn Tx, group_id: &str) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT seq, size FROM transcript WHERE group_id = ? ORDER BY seq LIMIT 1",
        &[t(group_id)],
    )?;
    let Some(row) = rows.first() else {
        let gone = tx.execute(
            "DELETE FROM transcript_bytes WHERE group_id = ?",
            &[t(group_id)],
        )?;
        return Ok(gone.changes > 0);
    };
    let (seq, size) = (
        int(&row[0], "transcript.seq")?,
        int(&row[1], "transcript.size")?,
    );
    tx.execute(
        "DELETE FROM transcript WHERE seq = ?",
        &[SqlValue::Integer(seq)],
    )?;
    add_transcript_bytes(tx, group_id, -size)?;
    Ok(true)
}

/// The bytes kept in one group's transcript, or in all of them
/// (`transcript_bytes`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn transcript_bytes(tx: &dyn Tx, group_id: Option<&str>) -> Result<i64, StorageError> {
    let rows = match group_id {
        None => tx.query("SELECT COALESCE(SUM(bytes), 0) FROM transcript_bytes", &[])?,
        Some(g) => tx.query(
            "SELECT bytes FROM transcript_bytes WHERE group_id = ?",
            &[t(g)],
        )?,
    };
    rows.first()
        .map_or(Ok(0), |row| int(&row[0], "transcript_bytes.bytes"))
}

/// Keep one transcript entry, and trim (`transcript_add`), all or nothing:
/// its sender keeps
/// its newest `keep.sender_rows` in the group, the group its newest
/// `keep.rows` and `keep.group_bytes`, and over `keep.total_bytes` for all
/// groups the group holding the most gives way first, oldest entries first:
/// one sender can't flush the record of the others. The message is kept as
/// `json.dumps(inner, sort_keys=True)`, and the byte totals as they change,
/// never summed over the table.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a limit below zero.
pub fn transcript_add(
    tx: &mut dyn Tx,
    row: &TranscriptRow<'_>,
    keep: TranscriptKeep,
) -> Result<(), StorageError> {
    if [
        keep.rows,
        keep.sender_rows,
        keep.group_bytes,
        keep.total_bytes,
    ]
    .iter()
    .any(|&limit| limit < 0)
    {
        // The config's are at least their minimums: a caller's mistake,
        // which would empty the transcript.
        return Err(StorageError::Backend(
            "a transcript limit below zero".into(),
        ));
    }
    super::savepoint(tx, |tx| add_and_trim(tx, row, keep))
}

/// [`transcript_add`]'s writes, in its savepoint.
fn add_and_trim(
    tx: &mut dyn Tx,
    row: &TranscriptRow<'_>,
    keep: TranscriptKeep,
) -> Result<(), StorageError> {
    let text = crate::pyjson::dumps_sorted(row.inner);
    let size = i64::try_from(text.len()).map_err(|_| bad("transcript.size"))?;
    let group_id = row.group_id;
    tx.execute(
        "INSERT INTO transcript (group_id, at, direction, sender, msg_id, kind, inner, size) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            t(group_id),
            SqlValue::Integer(row.at),
            t(row.direction),
            t(row.sender),
            t(row.msg_id),
            t(row.kind),
            t(&text),
            SqlValue::Integer(size),
        ],
    )?;
    add_transcript_bytes(tx, group_id, size)?;
    trim_transcript(
        tx,
        "group_id = ? AND sender = ?",
        &[t(group_id), t(row.sender)],
        keep.sender_rows,
        group_id,
    )?;
    trim_transcript(tx, "group_id = ?", &[t(group_id)], keep.rows, group_id)?;
    trim_bytes(tx, group_id, keep)
}

/// Trim the group to `keep.group_bytes`, then every group to
/// `keep.total_bytes`, the group holding the most first. Each turn drops an
/// entry or a total, and the trim stops when there is none left to drop,
/// even still over a limit (one below nothing, which [`transcript_add`]
/// refuses): it never spins.
fn trim_bytes(tx: &mut dyn Tx, group_id: &str, keep: TranscriptKeep) -> Result<(), StorageError> {
    while transcript_bytes(tx, Some(group_id))? > keep.group_bytes
        && drop_oldest_transcript(tx, group_id)?
    {}
    while transcript_bytes(tx, None)? > keep.total_bytes && drop_from_biggest(tx)? {}
    Ok(())
}

/// Drop the oldest entry of the group holding the most bytes, or its total;
/// whether there was one.
fn drop_from_biggest(tx: &mut dyn Tx) -> Result<bool, StorageError> {
    let biggest = tx.query(
        "SELECT group_id FROM transcript_bytes ORDER BY bytes DESC, group_id LIMIT 1",
        &[],
    )?;
    biggest.first().map_or(Ok(false), |row| {
        drop_oldest_transcript(tx, &text_of(&row[0])?)
    })
}

fn text_of(v: &SqlValue) -> Result<String, StorageError> {
    text(v, "transcript_bytes.group_id")
}

/// The group's transcript after `after`, up to `limit` entries, oldest
/// first (`transcript`): each entry's columns, and its message.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn transcript(
    tx: &dyn Tx,
    group_id: &str,
    after: i64,
    limit: i64,
) -> Result<Vec<crate::pyjson::Json>, StorageError> {
    use crate::pyjson::Json;
    let rows = tx.query(
        "SELECT seq, group_id, at, direction, sender, msg_id, kind, inner FROM transcript \
         WHERE group_id = ? AND seq > ? ORDER BY seq LIMIT ?",
        &[
            t(group_id),
            SqlValue::Integer(after),
            SqlValue::Integer(limit),
        ],
    )?;
    rows.iter()
        .map(|r| {
            let inner = crate::pyjson::loads(text(&r[7], "transcript.inner")?.as_bytes(), 64)
                .map_err(|_| bad("transcript.inner"))?;
            let n = |i: usize, what| int(&r[i], what).map(|n| Json::Number(n.into()));
            let s = |i: usize, what| text(&r[i], what).map(Json::String);
            Ok(Json::Object(vec![
                ("seq".into(), n(0, "transcript.seq")?),
                ("group_id".into(), s(1, "transcript.group_id")?),
                ("at".into(), n(2, "transcript.at")?),
                ("direction".into(), s(3, "transcript.direction")?),
                ("sender".into(), s(4, "transcript.sender")?),
                ("msg_id".into(), s(5, "transcript.msg_id")?),
                ("kind".into(), s(6, "transcript.kind")?),
                ("inner".into(), inner),
            ]))
        })
        .collect()
}

/// The audit's rows after `after`, of `group_id` or of every group, up to
/// `limit`, oldest first (`audit`): each row's columns but its class, and
/// `names` only where there are some.
///
/// # Errors
///
/// [`StorageError::Backend`], or a row this runtime wouldn't write.
pub fn audit(
    tx: &dyn Tx,
    group_id: Option<&str>,
    after: i64,
    limit: i64,
) -> Result<Vec<Json>, StorageError> {
    const COLUMNS: [&str; 10] = [
        "seq",
        "group_id",
        "at",
        "direction",
        "sender",
        "msg_id",
        "kind",
        "size",
        "decision",
        "reason",
    ];
    let group = group_id.map_or(SqlValue::Null, t);
    let rows = tx.query(
        "SELECT seq, group_id, at, direction, sender, msg_id, kind, size, decision, reason, \
         names FROM audit WHERE seq > ? AND (? IS NULL OR group_id = ?) ORDER BY seq LIMIT ?",
        &[
            SqlValue::Integer(after),
            group.clone(),
            group,
            SqlValue::Integer(limit),
        ],
    )?;
    rows.iter()
        .map(|r| {
            let cells = COLUMNS.iter().enumerate().map(|(i, name)| {
                let value = if matches!(*name, "seq" | "at" | "size") {
                    Json::Number(int(&r[i], "audit")?.into())
                } else {
                    Json::String(text(&r[i], "audit")?)
                };
                Ok(((*name).to_owned(), value))
            });
            let mut cells = cells.collect::<Result<Vec<_>, StorageError>>()?;
            if let Some(names) = opt_text(&r[COLUMNS.len()], "audit.names")? {
                let names = crate::pyjson::loads(names.as_bytes(), 2).map_err(|_| bad("audit"))?;
                cells.push(("names".to_owned(), names));
            }
            Ok(Json::Object(cells))
        })
        .collect()
}

/// The security rows counted instead of kept, of `group_id` or of every
/// group, per group, sender and decision (`audit_suppressed`).
///
/// # Errors
///
/// [`StorageError::Backend`], or a row this runtime wouldn't write.
pub fn audit_suppressed(tx: &dyn Tx, group_id: Option<&str>) -> Result<Vec<Json>, StorageError> {
    let group = group_id.map_or(SqlValue::Null, t);
    let rows = tx.query(
        "SELECT group_id, sender, decision, count, first_at, last_at FROM audit_suppressed \
         WHERE (? IS NULL OR group_id = ?) ORDER BY group_id, sender, decision",
        &[group.clone(), group],
    )?;
    rows.iter()
        .map(|r| {
            let s = |i: usize| text(&r[i], "audit_suppressed").map(Json::String);
            let n = |i: usize| int(&r[i], "audit_suppressed").map(|v| Json::Number(v.into()));
            Ok(Json::Object(vec![
                ("group_id".into(), s(0)?),
                ("sender".into(), s(1)?),
                ("decision".into(), s(2)?),
                ("count".into(), n(3)?),
                ("first_at".into(), n(4)?),
                ("last_at".into(), n(5)?),
            ]))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;
    use crate::platform::{MemoryStorage, Storage as _};

    /// No group counts, nothing to trim: no cut, whatever the target.
    #[test]
    fn a_water_level_over_no_counts_is_empty() {
        assert_eq!(water_level(&[], 0), Vec::<i64>::new());
        assert_eq!(water_level(&[], 100), Vec::<i64>::new());
    }

    /// `trim_bytes` with `keep` on a store holding one entry of group `g`:
    /// what is left, or `None` if it hadn't returned within the bound (a
    /// trim that spins fails here, not by hanging the suite).
    fn trim_within_bound(keep: TranscriptKeep) -> Option<(i64, i64)> {
        let (done, got) = mpsc::channel();
        std::thread::spawn(move || {
            let db = MemoryStorage::new();
            crate::store::schema::prepare(&db).unwrap();
            let left = db
                .transaction(|tx| {
                    let inner = Json::Object(vec![("v".into(), Json::Number(0.into()))]);
                    let roomy = TranscriptKeep {
                        rows: 10,
                        sender_rows: 10,
                        group_bytes: 1 << 20,
                        total_bytes: 1 << 30,
                    };
                    let row = TranscriptRow {
                        group_id: "g",
                        at: 1,
                        direction: "in",
                        sender: "ac:v0:a",
                        msg_id: "m1",
                        kind: "a2a.message",
                        inner: &inner,
                    };
                    transcript_add(tx, &row, roomy)?;
                    trim_bytes(tx, "g", keep)?;
                    let n = tx.query("SELECT count(*) FROM transcript", &[])?;
                    Ok((int(&n[0][0], "count")?, transcript_bytes(tx, None)?))
                })
                .unwrap();
            let _ = done.send(left);
        });
        got.recv_timeout(Duration::from_secs(20)).ok()
    }

    /// Limits below nothing, past the refusal in `transcript_add`: each trim
    /// drops all there is, then stops, the group's and the total's alike.
    #[test]
    fn a_trim_below_nothing_stops_once_nothing_is_left() {
        for (group_bytes, total_bytes) in [(-1, 1 << 30), (1 << 20, -1), (-1, -1)] {
            let keep = TranscriptKeep {
                rows: 10,
                sender_rows: 10,
                group_bytes,
                total_bytes,
            };
            assert_eq!(
                trim_within_bound(keep),
                Some((0, 0)),
                "group {group_bytes}, total {total_bytes}"
            );
        }
    }

    /// A limit below zero is refused before anything is written.
    #[test]
    fn a_limit_below_zero_is_refused() {
        let db = MemoryStorage::new();
        crate::store::schema::prepare(&db).unwrap();
        let inner = Json::Object(vec![]);
        let row = TranscriptRow {
            group_id: "g",
            at: 1,
            direction: "in",
            sender: "ac:v0:a",
            msg_id: "m1",
            kind: "a2a.message",
            inner: &inner,
        };
        for i in 0..4 {
            let mut limits = [10, 10, 1 << 20, 1 << 30];
            limits[i] = -1;
            let keep = TranscriptKeep {
                rows: limits[0],
                sender_rows: limits[1],
                group_bytes: limits[2],
                total_bytes: limits[3],
            };
            let got = db
                .transaction(|tx| {
                    let got = transcript_add(tx, &row, keep);
                    Ok((got, tx.query("SELECT 1 FROM transcript", &[])?.len()))
                })
                .unwrap();
            assert_eq!(
                got,
                (
                    Err(StorageError::Backend(
                        "a transcript limit below zero".into()
                    )),
                    0
                ),
                "limit {i}"
            );
        }
    }
}
