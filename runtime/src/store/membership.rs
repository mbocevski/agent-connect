//! Writing a group's records (SPEC §9): its `groups` row, its `members`
//! and their Agent Cards (`agent_cards`), and forgetting a group's data,
//! as the Python store (`agentconnect.store`) writes them. The readers are
//! [`super::groups`] and [`super::members`].
//!
//! The values come as JSON ([`Json`]), the way the Python store gets them
//! as Python values: a JSON column (`policy`, `origin`, `adapters`, a
//! member's `instances`, a card) is written as `json.dumps` writes it,
//! keys in the order given, so both runtimes leave the same text.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;

use super::{SqlValue, StorageError, Tx, groups, t};
use crate::pyjson::{self, Json};

/// `kv` keys `{prefix}/{group_id}` (and, for `trigger_from`, `/{sender}`
/// after it) that hold a group's state while it runs
/// (`Store.GROUP_KEYS`): [`delete_data`] forgets them.
pub const GROUP_KEYS: [&str; 41] = [
    "close_pending",
    "card_held",
    "card_full",
    "name",
    "renames",
    "name_due",
    "name_told",
    "name_sent_at",
    "before_me",
    "trigger_msg",
    "trigger_hop",
    "trigger_from",
    super::inbox::LOOP_HOP,
    super::outbox::BEFORE_RESUME,
    super::outbox::ON_THE_WAY,
    "loop_paused",
    "group_paused",
    crate::groups::GUARD_NOTICE,
    "introductions/agent_sent",
    "leaving",
    "leaving_since",
    "leave_blocked",
    "leave_seen",
    "fork-watch",
    "no-winner",
    "own-commit-confirmed",
    "silent-joiner",
    "last-heard",
    "key-renewal",
    "vote-came",
    REJOINED,
    BEFORE_RETURN,
    UNFINISHED_STEP,
    "owner-in-browser",
    "changes-unseen",
    "resync-waits",
    UNCONFIRMED,
    CONFIRMED_AT,
    REMOVAL_FIRST,
    ENDED_BY_WORD,
    super::asking::ASKING,
];

/// The `kv` key of a group that this instance came back to by re-sync and that
/// isn't confirmed yet: when it came back. It may be a false copy (ADR-014), so
/// nothing the human decided ends by who is missing from it.
const UNCONFIRMED: &str = "unconfirmed";

/// The `kv` key of when a group was confirmed last: what waited for that waits
/// for the relay from then on.
const CONFIRMED_AT: &str = "confirmed-at";

/// The `kv` key of a group that was confirmed while somebody was in it whom the
/// human was removing: everything else waits until they are out.
const REMOVAL_FIRST: &str = "removal-first";

/// The `kv` key of the connections that ended because their peer was missing from
/// a group that only the human confirmed.
const ENDED_BY_WORD: &str = "ended-by-word";

/// What is kept while the group isn't confirmed.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Unconfirmed {
    /// When this instance came back, in unix seconds.
    pub since: i64,
    /// The identities that were heard since and whose word counts.
    pub heard: BTreeSet<String>,
    /// The messages that were opened before this return and still wait here, by
    /// sender and `msg_id`: they say nothing for the group it is in now.
    pub older: BTreeSet<(String, String)>,
    /// The identities whose short codes matched since, on a device that this
    /// instance didn't try to remove.
    #[serde(default)]
    pub compared: BTreeSet<String>,
    /// The human wanted another way back: they don't trust this group, whatever
    /// became of that request. So nobody confirms it but themselves, also after
    /// the next return.
    #[serde(default)]
    pub doubted: bool,
    /// Who had let this instance in when they asked, as far as that is known.
    #[serde(default)]
    pub distrusted: Option<String>,
    /// What was kept can't be read. Nobody knows any more what was from before
    /// the return, so the group counts as doubted.
    #[serde(skip)]
    pub unreadable: bool,
}

impl Unconfirmed {
    /// What is kept from now on of a return at `since`, with the messages `older`
    /// than it. It takes along that the human doubted the group `before`, and
    /// nothing else: what was heard or compared says nothing for this one.
    #[must_use]
    pub fn returned(before: Option<Self>, since: i64, older: Vec<(String, String)>) -> Self {
        let before = before.unwrap_or_default();
        Self {
            since,
            older: older.into_iter().collect(),
            doubted: before.doubted,
            distrusted: before.distrusted,
            ..Self::default()
        }
    }
}

/// Whether the group isn't confirmed yet ([`set_unconfirmed`]).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn is_unconfirmed(tx: &dyn Tx, group_id: &str) -> Result<bool, StorageError> {
    match super::kv::get(tx, &format!("{UNCONFIRMED}/{group_id}")) {
        Err(StorageError::Corrupt(_)) => Ok(true),
        kept => Ok(kept?.is_some()),
    }
}

/// What is kept of the group, if it isn't confirmed. What can't be read counts as
/// doubted ([`Unconfirmed::unreadable`]).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn unconfirmed(tx: &dyn Tx, group_id: &str) -> Result<Option<Unconfirmed>, StorageError> {
    let kept = match super::kv::get(tx, &format!("{UNCONFIRMED}/{group_id}")) {
        Err(StorageError::Corrupt(_)) => Some(String::new()),
        kept => kept?,
    };
    Ok(kept.map(|text| {
        serde_json::from_str(&text).unwrap_or_else(|_| {
            tracing::warn!("unconfirmed_unreadable");
            Unconfirmed {
                doubted: true,
                unreadable: true,
                ..Unconfirmed::default()
            }
        })
    }))
}

/// This instance came back to the group by re-sync, or heard somebody since.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_unconfirmed(
    tx: &mut dyn Tx,
    group_id: &str,
    kept: &Unconfirmed,
) -> Result<(), StorageError> {
    let text = json!(kept).to_string();
    super::kv::set(tx, &format!("{UNCONFIRMED}/{group_id}"), &text)
}

/// When this instance came back to a group that isn't confirmed yet.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn unconfirmed_since(tx: &dyn Tx, group_id: &str) -> Result<Option<i64>, StorageError> {
    Ok(unconfirmed(tx, group_id)?.map(|kept| kept.since))
}

/// The group is confirmed, `now`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn clear_unconfirmed(tx: &mut dyn Tx, group_id: &str, now: i64) -> Result<(), StorageError> {
    delete_keys(tx, group_id, &[UNCONFIRMED])?;
    super::kv::set(tx, &format!("{CONFIRMED_AT}/{group_id}"), &now.to_string())
}

/// Whether everything else waits for a removal ([`set_removal_first`]).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn is_removal_first(tx: &dyn Tx, group_id: &str) -> Result<bool, StorageError> {
    Ok(super::kv::get(tx, &format!("{REMOVAL_FIRST}/{group_id}"))?.is_some())
}

/// Whether a removal goes before everything else in the group from now on.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_removal_first(tx: &mut dyn Tx, group_id: &str, first: bool) -> Result<(), StorageError> {
    if first {
        super::kv::set(tx, &format!("{REMOVAL_FIRST}/{group_id}"), "1")
    } else {
        delete_keys(tx, group_id, &[REMOVAL_FIRST])
    }
}

/// A connection that ended because its peer was missing from a group that only
/// the human confirmed.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EndedByWord {
    /// The request that made it.
    pub request_id: String,
    /// When it ended.
    pub at: i64,
    /// Why it is to end if it goes on, by what the human decided since.
    pub then: Option<String>,
    /// And whether that is for every instance of the peer.
    pub whole: bool,
}

/// Those of the group, by identity.
///
/// # Errors
///
/// [`StorageError::Backend`], and [`StorageError::Corrupt`] if it can't be read.
pub fn ended_by_word(
    tx: &dyn Tx,
    group_id: &str,
) -> Result<BTreeMap<String, EndedByWord>, StorageError> {
    let kept = super::kv::get(tx, &format!("{ENDED_BY_WORD}/{group_id}"))?;
    let kept = kept.map(|text| {
        serde_json::from_str(&text).map_err(|_| StorageError::Corrupt(ENDED_BY_WORD.into()))
    });
    Ok(kept.transpose()?.unwrap_or_default())
}

/// The human ends, for `reason`, what `which` picks of all connections: those
/// that are marked are to end as well, if they go on.
///
/// # Errors
///
/// [`ended_by_word`]'s, or a corrupt connection row's.
pub fn end_marked(
    tx: &mut dyn Tx,
    reason: &str,
    which: &dyn Fn(&super::trust::AutoConnection) -> bool,
) -> Result<(), StorageError> {
    let ids = tx.query("SELECT group_id FROM groups", &[])?;
    for id in ids {
        let group_id = super::text(&id[0], "groups.group_id")?;
        let mut marked = ended_by_word(tx, &group_id)?;
        if marked.is_empty() {
            continue;
        }
        let autos = super::trust::autos(tx, &group_id)?;
        for (identity, mark) in &mut marked {
            let same = autos.get(identity);
            if mark.then.is_none()
                && same.is_some_and(|c| c.request_id == mark.request_id && which(c))
            {
                mark.then = Some(reason.to_owned());
            }
        }
        set_ended_by_word(tx, &group_id, &marked)?;
    }
    Ok(())
}

/// The human revokes the connection with `identity` in the group, which ended by
/// their word alone (`None`: the only one that did), with every instance of the
/// peer if `whole`. It is kept until the connection goes on. The connection, if
/// there is such a one.
///
/// # Errors
///
/// [`ended_by_word`]'s, or a corrupt connection row's.
pub fn revoke_marked(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: Option<&str>,
    whole: bool,
) -> Result<Option<super::trust::AutoConnection>, StorageError> {
    let mut marked = ended_by_word(tx, group_id)?;
    let only = marked.keys().next().filter(|_| marked.len() == 1);
    let Some(identity) = identity.map(str::to_owned).or_else(|| only.cloned()) else {
        return Ok(None);
    };
    let Some(mark) = marked.get_mut(&identity) else {
        return Ok(None);
    };
    let mut autos = super::trust::autos(tx, group_id)?;
    let same = autos.remove(&identity);
    let Some(connection) = same.filter(|c| c.request_id == mark.request_id) else {
        return Ok(None);
    };
    mark.then.get_or_insert_with(|| "revoked".to_owned());
    mark.whole |= whole;
    set_ended_by_word(tx, group_id, &marked)?;
    Ok(Some(connection))
}

/// Keep [`ended_by_word`].
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_ended_by_word(
    tx: &mut dyn Tx,
    group_id: &str,
    ended: &BTreeMap<String, EndedByWord>,
) -> Result<(), StorageError> {
    if ended.is_empty() {
        return delete_keys(tx, group_id, &[ENDED_BY_WORD]);
    }
    let text = json!(ended).to_string();
    super::kv::set(tx, &format!("{ENDED_BY_WORD}/{group_id}"), &text)
}

/// Whether the outbox `row` of the group waits after this instance came back to
/// it: for the group to be confirmed, or for a removal to land first. The one
/// place that says so.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn holds(
    tx: &dyn Tx,
    group_id: &str,
    row: &super::outbox::OutboxRow,
) -> Result<bool, StorageError> {
    use crate::resync::{goes_before_removal, goes_unconfirmed};
    Ok(is_unconfirmed(tx, group_id)? && !goes_unconfirmed(row)
        || is_removal_first(tx, group_id)? && !goes_before_removal(row))
}

/// When the group was confirmed last, if this instance ever came back to it.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn confirmed_at(tx: &dyn Tx, group_id: &str) -> Result<Option<i64>, StorageError> {
    let kept = super::kv::get(tx, &format!("{CONFIRMED_AT}/{group_id}"))?;
    let read = |at: String| {
        at.parse()
            .map_err(|_| StorageError::Corrupt(CONFIRMED_AT.into()))
    };
    kept.map(read).transpose()
}

/// The `kv` key, with the group and the identity, of the last message (its
/// `inbox.seq`) that a member had sent before it returned to the group, if one
/// still waited here then.
const BEFORE_RETURN: &str = "before-return";

// With more epochs, a message from before a removal could be read, and get its
// place in the inbox, after the return.
const _: () = assert!(
    crate::floor::PAST_EPOCHS == 1,
    "`before-return` counts on one past epoch"
);

/// The `kv` key of a group this instance rejoined: the epoch it did that in,
/// and whether the human was told that messages from before it are lost.
pub const REJOINED: &str = "rejoined";

/// The `kv` key of a group with a step that the runtime can't finish yet: which,
/// for how long, and whether the human was told.
pub const UNFINISHED_STEP: &str = "unfinished-step";

/// `kv` keys kept while the group's row stays, for a rejoin's check (SPEC
/// §9.1, `Store.REJOIN_KEYS`): only [`delete`] forgets them.
pub const REJOIN_KEYS: [&str; 3] = ["group_creator", "group_roster", MEMBERS_UNTOLD];

/// The `kv` key of a group whose last join didn't finish: its member rows are
/// what the core had then, which the human wasn't told of.
pub const MEMBERS_UNTOLD: &str = "members_untold";

/// The tables whose rows of a group [`delete_data`] deletes, in the order
/// the Python store deletes them.
const GROUP_TABLES: [&str; 22] = [
    "members",
    "admissions",
    "agent_cards",
    "card_names",
    "group_safety",
    "task_decisions",
    "listed_peers",
    "floor_state",
    "floor_writes",
    "task_requests",
    "request_tasks",
    "answered_tasks",
    "asked_requests",
    "a2a_agent_tasks",
    "a2a_context",
    "sas_answered",
    "sas_sent",
    "sas_held",
    "sas_warnings",
    // Signed votes naming the voter and both owners.
    "succession_votes",
    "resyncs",
    // What a message names after a rejoin is new to this member again.
    "hops",
];

/// What a return by re-sync drops of a group (ADR-014, "What a return
/// drops"): the tables whose rows are of the epoch or the leaf that this
/// instance had, or of messages that it missed. Every other row stays. A
/// return comes by itself, at a time that a member or the relay can choose, so
/// it must undo nothing that the human decided and nothing that limits the
/// agent.
pub(crate) const TABLES_DROPPED_ON_RETURN: [&str; 7] = [
    // Kept as the last confirmed ones; everybody is compared with anew.
    "admissions",
    // Who may speak: said in messages that may have been missed.
    "floor_state",
    "floor_writes",
    // Short-code runs, which end with the epoch.
    "sas_answered",
    "sas_sent",
    "sas_held",
    // The request that was answered.
    "resyncs",
];

/// Those of [`GROUP_KEYS`] that a return drops, as [`TABLES_DROPPED_ON_RETURN`].
pub(crate) const KEYS_DROPPED_ON_RETURN: [&str; 13] = [
    // The way back that was asked for is found.
    super::asking::ASKING,
    "name_due",
    "name_told",
    "name_sent_at",
    // Who followed this instance's last commit, and how that went.
    "fork-watch",
    "no-winner",
    "own-commit-confirmed",
    // Who has sent nothing yet: they may have, meanwhile.
    "silent-joiner",
    // When the key of the leaf is due: the leaf is new.
    "key-renewal",
    // A step of what the Welcome replaced.
    UNFINISHED_STEP,
    // When this instance commits a succession, and that it did: those commits
    // fail. The votes stay, and are checked again.
    "succession/due",
    "succession/queued",
    "succession/failed",
];

/// A value bound as Python's `sqlite3` binds the Python value this JSON
/// stands for: `None` as NULL, a bool as 0 or 1, a number and a string as
/// they are. A list or a dict can't be bound.
fn bound(v: &Json, column: &str) -> Result<SqlValue, StorageError> {
    Ok(match v {
        Json::Null => SqlValue::Null,
        Json::Bool(b) => SqlValue::Integer(i64::from(*b)),
        Json::String(s) => t(s),
        Json::Number(n) => match n.as_i64() {
            Some(i) => SqlValue::Integer(i),
            None if n.is_f64() => SqlValue::Real(n.as_f64().unwrap_or_default()),
            None => return Err(StorageError::Backend(format!("{column}: too large"))),
        },
        Json::Array(_) | Json::Object(_) => {
            return Err(StorageError::Backend(format!("{column}: unsupported type")));
        }
    })
}

fn dumped(v: &Json) -> SqlValue {
    SqlValue::Text(pyjson::dumps(v))
}

/// A group to add, every column as `GroupRow` has it.
#[derive(Clone, PartialEq)]
pub struct NewGroup {
    /// The group's id (b64url).
    pub group_id: String,
    /// Its name.
    pub name: String,
    /// What it is for.
    pub purpose: String,
    /// `ac_group_policy`, keys in the order to store them.
    pub policy: Json,
    /// The adapter column, kept for older readers.
    pub adapter: String,
    /// `active`, or how it ended.
    pub status: String,
    /// Whether this instance's view fell out of sync.
    pub out_of_sync: bool,
    /// Why it is out of sync.
    pub out_of_sync_reason: Option<String>,
    /// The MLS epoch this instance is at.
    pub epoch: i64,
    /// When it was created or joined (unix seconds).
    pub created_at: i64,
    /// When this instance last committed with a new leaf key (unix seconds).
    pub last_own_commit_at: i64,
    /// Messages since that commit.
    pub msgs_since_commit: i64,
    /// Not the agent's to see.
    pub hidden: bool,
    /// Where the group came from.
    pub origin: Option<Json>,
    /// The adapters the human pinned it to; `None`: the config's.
    pub adapters: Option<Vec<String>>,
    /// A restricted tier's group.
    pub tier: bool,
}

// A joined group's name and purpose are its creator's words.
crate::redact::redacting_debug!(NewGroup {
    shown: [
        group_id,
        policy,
        adapter,
        status,
        out_of_sync,
        out_of_sync_reason,
        epoch,
        created_at,
        last_own_commit_at,
        msgs_since_commit,
        hidden,
        origin,
        adapters,
        tier
    ],
    hidden: [name, purpose],
});

/// Add `row`, replacing a group of the same id (`Store.add_group`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn add(tx: &mut dyn Tx, row: &NewGroup) -> Result<(), StorageError> {
    let adapters = row.adapters.as_ref().map(|a| {
        dumped(&Json::Array(
            a.iter().map(|s| Json::String(s.clone())).collect(),
        ))
    });
    let values = [
        t(&row.group_id),
        t(&row.name),
        t(&row.purpose),
        dumped(&row.policy),
        t(&row.adapter),
        t(&row.status),
        SqlValue::Integer(i64::from(row.out_of_sync)),
        row.out_of_sync_reason.as_deref().map_or(SqlValue::Null, t),
        SqlValue::Integer(row.epoch),
        SqlValue::Integer(row.created_at),
        SqlValue::Integer(row.last_own_commit_at),
        SqlValue::Integer(row.msgs_since_commit),
        SqlValue::Integer(i64::from(row.hidden)),
        row.origin.as_ref().map_or(SqlValue::Null, dumped),
        adapters.unwrap_or(SqlValue::Null),
        SqlValue::Integer(i64::from(row.tier)),
    ];
    let marks = vec!["?"; groups::COLUMNS.len()].join(", ");
    tx.execute(
        &format!(
            "INSERT OR REPLACE INTO groups ({}) VALUES ({marks})",
            groups::COLUMNS.join(", ")
        ),
        &values,
    )
    .map(drop)
}

/// Set some of the group's columns (`Store.update_group`): `policy` as its
/// JSON text, `origin` and `adapters` too unless `None`, and any other
/// column as Python's `sqlite3` binds its value. No fields change nothing.
///
/// # Errors
///
/// [`StorageError::Backend`] for a column that isn't one, or is the key,
/// and for a value that can't be bound.
pub fn update(
    tx: &mut dyn Tx,
    group_id: &str,
    fields: &[(&str, Json)],
) -> Result<(), StorageError> {
    if fields.is_empty() {
        return Ok(());
    }
    for (column, _) in fields {
        if !groups::COLUMNS.contains(column) || *column == "group_id" {
            return Err(StorageError::Backend(format!(
                "unknown group column {column}"
            )));
        }
    }
    let mut values = Vec::with_capacity(fields.len() + 1);
    for (column, v) in fields {
        values.push(match (*column, v) {
            ("policy", v) => dumped(v),
            ("origin" | "adapters", v) if *v != Json::Null => dumped(v),
            (column, v) => bound(v, column)?,
        });
    }
    values.push(t(group_id));
    let sets = fields
        .iter()
        .map(|(column, _)| format!("{column} = ?"))
        .collect::<Vec<_>>()
        .join(", ");
    tx.execute(
        &format!("UPDATE groups SET {sets} WHERE group_id = ?"),
        &values,
    )
    .map(drop)
}

/// One more message since this instance's last commit (`bump_messages`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn bump_messages(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE groups SET msgs_since_commit = msgs_since_commit + 1 WHERE group_id = ?",
        &[t(group_id)],
    )
    .map(drop)
}

/// Forget the `kv` keys `{prefix}/{group_id}` and those under it.
fn delete_keys(tx: &mut dyn Tx, group_id: &str, prefixes: &[&str]) -> Result<(), StorageError> {
    for prefix in prefixes {
        let key = format!("{prefix}/{group_id}");
        tx.execute(
            "DELETE FROM kv WHERE key = ? OR substr(key, 1, length(?) + 1) = ? || '/'",
            &[t(&key), t(&key), t(&key)],
        )?;
    }
    Ok(())
}

/// Forget a group's members, cards, safety settings, held messages but for
/// the received ones that wait for the human or that they approved,
/// succession votes, join approvals, ended invites ([`ENDED_INVITES`]) with
/// their join requests, this instance's finished joins of it and per-group
/// keys ([`GROUP_KEYS`]); its other held inbox rows are dropped
/// (`delete_group_data`). An open or revoking invite stays until it is
/// revoked at the relay, which forgets its secret
/// ([`forget_ended_invite`]). Audit rows, transcript entries and the ended
/// connections rules made stay until their retention ends, and so do the
/// approvals those connections name; a connection still live goes with the
/// group.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn delete_data(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        super::admissions::drop_confirmed(tx, group_id)?;
        tx.execute(
            "DELETE FROM auto_connections WHERE group_id = ? AND ended_at IS NULL",
            &[t(group_id)],
        )?;
        for table in GROUP_TABLES {
            tx.execute(
                &format!("DELETE FROM {table} WHERE group_id = ?"),
                &[t(group_id)],
            )?;
        }
        tx.execute(
            "UPDATE inbox SET state = 'dropped', delivery = NULL \
         WHERE group_id = ?1 AND state = 'held' AND seq NOT IN \
         (SELECT inbox_seq FROM held WHERE group_id = ?1 AND direction = 'in' \
         AND status = 'pending' AND inbox_seq IS NOT NULL)",
            &[t(group_id)],
        )?;
        tx.execute(
            "DELETE FROM held WHERE group_id = ? AND NOT (direction = 'in' \
         AND status IN ('pending', 'approved') AND inbox_seq IS NOT NULL)",
            &[t(group_id)],
        )?;
        tx.execute(
            "DELETE FROM approvals WHERE group_id = ? \
         AND request_id NOT IN (SELECT request_id FROM auto_connections)",
            &[t(group_id)],
        )?;
        // Its ended invites (their secrets went as they ended) and their join
        // requests; an open or revoking one goes once revoked at the relay.
        let ended = "SELECT invite_id FROM invites WHERE group_id = ? AND status IN (?, ?, ?)";
        let args = [
            t(group_id),
            t(ENDED_INVITES[0]),
            t(ENDED_INVITES[1]),
            t(ENDED_INVITES[2]),
        ];
        tx.execute(
            &format!("DELETE FROM join_ledger WHERE invite_id IN ({ended})"),
            &args,
        )?;
        tx.execute(
            &format!("DELETE FROM invites WHERE invite_id IN ({ended})"),
            &args,
        )?;
        // This instance's finished joins of it, and their marks.
        tx.execute(
            "DELETE FROM kv WHERE key IN \
         (SELECT 'join_closed/' || invite_id FROM joins WHERE group_id = ?)",
            &[t(group_id)],
        )?;
        tx.execute("DELETE FROM joins WHERE group_id = ?", &[t(group_id)])?;
        delete_keys(tx, group_id, &GROUP_KEYS)
    })
}

/// An invite's final statuses (`ENDED_INVITES`): its secret went at the
/// transition.
pub const ENDED_INVITES: [&str; 3] = ["revoked", "expired", "exhausted"];

/// Forget an invite of a group that is gone, once it can't be used: revoked
/// at the relay, or expired (`forget_ended_invite`). Its join requests go
/// with it.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_ended_invite(tx: &mut dyn Tx, invite_id: &str) -> Result<(), StorageError> {
    // Both or neither on the caller's transaction, even if it commits after
    // an error.
    super::savepoint(tx, |tx| {
        tx.execute(
            "DELETE FROM join_ledger WHERE invite_id = ?",
            &[t(invite_id)],
        )?;
        tx.execute("DELETE FROM invites WHERE invite_id = ?", &[t(invite_id)])
            .map(drop)
    })
}

/// Forget a group entirely: its row, its data ([`delete_data`]) and the
/// keys a rejoin checks ([`REJOIN_KEYS`]) (`delete_group`). Only for a
/// group nobody but this instance was ever in: the row of one another
/// member was in is what makes this instance refuse a Welcome for the same
/// id (SPEC §9.1, "Rejoining").
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn delete(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        delete_data(tx, group_id)?;
        // With no row of the group, nothing says what its messages were.
        tx.execute(
            "UPDATE inbox SET state = 'dropped', delivery = NULL \
         WHERE group_id = ? AND state = 'held'",
            &[t(group_id)],
        )?;
        tx.execute("DELETE FROM held WHERE group_id = ?", &[t(group_id)])?;
        delete_keys(tx, group_id, &REJOIN_KEYS)?;
        tx.execute("DELETE FROM groups WHERE group_id = ?", &[t(group_id)])
            .map(drop)
    })
}

/// What a message's sender is to the group, by the membership it sent it in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderNow {
    /// Still the member that sent it, as far as this node knows. Also in a
    /// group the store doesn't know.
    Member,
    /// No member any more, or this node isn't.
    Gone,
    /// A member again: it, or this node, was gone since it sent the message.
    Returned,
}

/// What `identity` is to the group now, seen from its message `msg_id`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn sender_now(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
    msg_id: &str,
) -> Result<SenderNow, StorageError> {
    let gone = tx.query(
        "SELECT 1 FROM groups g WHERE g.group_id = ? AND (g.status != 'active' OR NOT EXISTS \
         (SELECT 1 FROM members m WHERE m.group_id = g.group_id AND m.identity = ?))",
        &[t(group_id), t(identity)],
    )?;
    if !gone.is_empty() {
        return Ok(SenderNow::Gone);
    }
    let before = tx.query(
        "SELECT 1 FROM inbox i JOIN kv k ON k.key = ? \
         WHERE i.state = 'pending' AND i.group_id = ? AND i.msg_id = ? \
         AND i.seq <= CAST(k.value AS INTEGER) AND json_valid(i.delivery) \
         AND json_extract(i.delivery, '$.sender.identity') = ?",
        &[
            t(&before_return(group_id, identity)),
            t(group_id),
            t(msg_id),
            t(identity),
        ],
    )?;
    Ok(if before.is_empty() {
        SenderNow::Member
    } else {
        SenderNow::Returned
    })
}

fn before_return(group_id: &str, identity: &str) -> String {
    format!("{BEFORE_RETURN}/{group_id}/{identity}")
}

/// The last inbox row of `identity`'s earlier membership in `group_id`, or `0`
/// if none waits from before its return.
pub(super) fn before_return_seq(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
) -> Result<i64, StorageError> {
    let rows = tx.query(
        "SELECT CAST(value AS INTEGER) FROM kv WHERE key = ?",
        &[t(&before_return(group_id, identity))],
    )?;
    rows.first()
        .map_or(Ok(0), |r| super::int(&r[0], "kv.value"))
}

/// These are in the group again, or for the first time. What one had sent
/// before and still waits here is of its earlier membership. Its place in the
/// inbox tells: a message is read in its epoch or the next one
/// ([`crate::floor::PAST_EPOCHS`]), and a removal and a return are two
/// commits, so none from before comes in after this. A commit that removes an
/// identity and adds it again, or replaces its leaf, ends no membership: the
/// identity was in every epoch, and isn't among `joined`.
fn returned(tx: &mut dyn Tx, group_id: &str, joined: &[String]) -> Result<(), StorageError> {
    if joined.is_empty() {
        return Ok(());
    }
    let mut last = BTreeMap::new();
    for r in tx.query(
        "SELECT json_extract(delivery, '$.sender.identity'), MAX(seq) FROM inbox \
         WHERE state IN ('pending', 'held') AND group_id = ? AND json_valid(delivery) \
         GROUP BY 1",
        &[t(group_id)],
    )? {
        if let Some(identity) = super::opt_text(&r[0], "inbox.delivery")? {
            last.insert(identity, super::int(&r[1], "inbox.seq")?);
        }
    }
    for identity in joined {
        let key = before_return(group_id, identity);
        match last.get(identity) {
            Some(seq) => super::kv::set(tx, &key, &seq.to_string())?,
            None => super::kv::delete(tx, &key)?,
        }
    }
    Ok(())
}

/// This instance is back in the group by re-sync: what is of its old state
/// goes (`TABLES_DROPPED_ON_RETURN`, `KEYS_DROPPED_ON_RETURN`), and nobody
/// counts as verified. The join requests that wait on a closed invite have
/// ended with it: approving one could only be refused. An approved one has
/// failed, as its Add does; else it would stand in the way of the joiner's
/// next. The members stay until they are read again
/// ([`set_members`]), which finds who joined and who is gone.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn drop_for_return(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        for table in TABLES_DROPPED_ON_RETURN {
            tx.execute(
                &format!("DELETE FROM {table} WHERE group_id = ?"),
                &[t(group_id)],
            )?;
        }
        delete_keys(tx, group_id, &KEYS_DROPPED_ON_RETURN)?;
        tx.execute(
            "UPDATE approvals SET status = 'failed', request = '' \
             WHERE group_id = ? AND status = 'approving'",
            &[t(group_id)],
        )?;
        tx.execute(
            "UPDATE approvals SET status = 'rejected', request = '' \
             WHERE group_id = ?1 AND status = 'pending' AND invite_id IN \
             (SELECT invite_id FROM invites WHERE group_id = ?1 AND status = 'revoking')",
            &[t(group_id)],
        )?;
        unverify(tx, group_id)
    })
}

/// Nobody in the group counts as verified.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn unverify(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    super::names::clear_group_verified(tx, group_id)?;
    let sql = "UPDATE members SET verified = 0, verified_epoch = NULL WHERE group_id = ?";
    tx.execute(sql, &[t(group_id)]).map(drop)
}

/// Member display-name change caused by a device removal (`(identity, old, new)`).
pub type MemberRename = (String, Option<String>, Option<String>);

/// `(joined, gone, renamed)` answered by [`set_members_named`].
pub type MembersChange = (Vec<String>, Vec<String>, Vec<MemberRename>);

/// Replace the group's member set with `members`, `(identity, role,
/// instances)` in the order to write them (`Store.set_members`). Members
/// that stay keep their display names and verified flags, but a card of a
/// device that is gone counts no more ([`super::cards`]). The identities
/// that joined and that are gone, each sorted.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_members(
    tx: &mut dyn Tx,
    group_id: &str,
    members: &[(&str, &str, &Json)],
) -> Result<(Vec<String>, Vec<String>), StorageError> {
    let (joined, gone, _) = set_members_named(tx, group_id, members)?;
    Ok((joined, gone))
}

/// [`set_members`], also answering any display-name changes where a removed
/// device's card gave way to a remaining device's card.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_members_named(
    tx: &mut dyn Tx,
    group_id: &str,
    members: &[(&str, &str, &Json)],
) -> Result<MembersChange, StorageError> {
    super::savepoint(tx, |tx| {
        let mut before = Vec::new();
        for r in tx.query(
            "SELECT identity FROM members WHERE group_id = ?",
            &[t(group_id)],
        )? {
            before.push(super::text(&r[0], "members.identity")?);
        }
        let mut gone: Vec<String> = before
            .iter()
            .filter(|b| !members.iter().any(|(i, _, _)| i == b))
            .cloned()
            .collect();
        gone.sort();
        for identity in &gone {
            for table in ["members", "agent_cards", "card_names"] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE group_id = ? AND identity = ?"),
                    &[t(group_id), t(identity)],
                )?;
            }
            super::names::forget_member(tx, group_id, identity)?;
        }
        let mut renamed = Vec::new();
        for (identity, role, instances) in members {
            tx.execute(
                "INSERT INTO members (group_id, identity, role, instances) VALUES (?, ?, ?, ?) \
             ON CONFLICT(group_id, identity) DO UPDATE SET role = excluded.role, \
             instances = excluded.instances",
                &[t(group_id), t(identity), t(role), dumped(instances)],
            )?;
            if let Some((old, new)) = super::cards::only_of(tx, group_id, identity, instances)? {
                renamed.push(((*identity).to_owned(), old, new));
            }
        }
        let mut joined: Vec<String> = members
            .iter()
            .map(|(i, _, _)| (*i).to_owned())
            .filter(|i| !before.contains(i))
            .collect();
        joined.sort();
        joined.dedup();
        returned(tx, group_id, &joined)?;
        Ok((joined, gone, renamed))
    })
}

/// Set a member's display name.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_display_name(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    name: &str,
) -> Result<(), StorageError> {
    let cleaned = crate::names::clean(name);
    tx.execute(
        "UPDATE members SET display_name = ? WHERE group_id = ? AND identity = ?",
        &[
            cleaned.map_or(SqlValue::Null, SqlValue::Text),
            t(group_id),
            t(identity),
        ],
    )
    .map(drop)
}

/// Keep a member's Agent Card while the member is in the group, replacing
/// the one before (`put_card`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn put_card(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    card: &Json,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR REPLACE INTO agent_cards (group_id, identity, card) \
         SELECT ?, ?, ? WHERE EXISTS \
         (SELECT 1 FROM members WHERE group_id = ? AND identity = ?)",
        &[
            t(group_id),
            t(identity),
            dumped(card),
            t(group_id),
            t(identity),
        ],
    )
    .map(drop)
}

/// The group's Agent Cards, by member, in the order the table gives them
/// (`Store.cards`).
///
/// # Errors
///
/// [`StorageError::Backend`], also for a card that isn't JSON.
pub fn cards(tx: &dyn Tx, group_id: &str) -> Result<Vec<(String, Json)>, StorageError> {
    let mut out: Vec<(String, Json)> = Vec::new();
    for r in tx.query(
        "SELECT identity, card FROM agent_cards WHERE group_id = ?",
        &[t(group_id)],
    )? {
        let identity = super::text(&r[0], "agent_cards.identity")?;
        let card = pyjson::loads(
            super::text(&r[1], "agent_cards.card")?.as_bytes(),
            CARD_DEPTH,
        )
        .map_err(|_| super::bad("agent_cards.card"))?;
        out.push((identity, card));
    }
    Ok(out)
}

/// How deep a stored card's JSON may nest: an Agent Card's own bound
/// (SPEC §7.2) and a few levels around it.
const CARD_DEPTH: usize = crate::limits::MAX_DEPTH + 8;
