//! The standing rules' records (ADR-007, [`crate::trust`]): the
//! `trust_rules`, `auto_connections`, `open_identities`, `tier_budgets` and
//! `rule_uses` tables as the Python store (`agentconnect.store`) reads and
//! writes them.
//!
//! - `trust_rules`: the rules, their caps and fields as
//!   `json.dumps(..., sort_keys=True)` writes them.
//! - `auto_connections`: the members a rule approved into a group, one row
//!   per group and identity; an open one is never replaced.
//! - `open_identities`: whom an open rule connected, by an HMAC of the
//!   identity under a key of this database's own, so the door's day-long
//!   memory isn't a list of strangers.
//! - `tier_budgets`: the restricted tier's daily budgets, kept here so a
//!   restart doesn't reset one.
//! - `rule_uses`: when each rule approved a connection, for its caps.

use std::collections::{BTreeMap, BTreeSet};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use super::{bad, flag, int, opt_int, opt_text, t, text};
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::{self, Json};
use crate::trust::sorted;

/// The `kv` key the open rules' identity-MAC key is kept under.
pub const OPEN_MAC_KEY: &str = "open/identity_mac_key";

fn opt(v: Option<&str>) -> SqlValue {
    v.map_or(SqlValue::Null, t)
}

fn opt_i(v: Option<i64>) -> SqlValue {
    v.map_or(SqlValue::Null, SqlValue::Integer)
}

fn json_text(v: &SqlValue, what: &str) -> Result<Json, StorageError> {
    let s = text(v, what)?;
    pyjson::loads(s.as_bytes(), s.len()).map_err(|_| bad(what))
}

/// A standing rule as the store keeps it.
#[derive(Clone, PartialEq)]
pub struct RuleRow {
    /// Its name.
    pub name: String,
    /// Its kind.
    pub kind: String,
    /// Whether it approves anything.
    pub enabled: bool,
    /// When it was made (unix seconds).
    pub created_at: i64,
    /// When it last changed.
    pub changed_at: i64,
    /// Its caps.
    pub caps: Json,
    /// `standard` or `restricted`.
    pub profile: String,
    /// What the human wrote it for.
    pub purpose: Option<String>,
    /// Its kind's fields.
    pub fields: Json,
}

// Its fields are its anchors (pinned keys and their labels, domains,
// introducers) and its purpose is the human's own words: never printed.
crate::redact::redacting_debug!(RuleRow {
    shown: [name, kind, enabled, created_at, changed_at, caps, profile],
    hidden: [purpose, fields],
});

const RULE_COLUMNS: &str =
    "name, kind, enabled, created_at, changed_at, caps, profile, purpose, fields";

fn rule_row(r: &[SqlValue]) -> Result<RuleRow, StorageError> {
    Ok(RuleRow {
        name: text(&r[0], "trust_rules.name")?,
        kind: text(&r[1], "trust_rules.kind")?,
        enabled: flag(&r[2], "trust_rules.enabled")?,
        created_at: int(&r[3], "trust_rules.created_at")?,
        changed_at: int(&r[4], "trust_rules.changed_at")?,
        caps: json_text(&r[5], "trust_rules.caps")?,
        profile: text(&r[6], "trust_rules.profile")?,
        purpose: opt_text(&r[7], "trust_rules.purpose")?,
        fields: json_text(&r[8], "trust_rules.fields")?,
    })
}

/// The rule named `name`, if any.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn rule(tx: &dyn Tx, name: &str) -> Result<Option<RuleRow>, StorageError> {
    let rows = tx.query(
        &format!("SELECT {RULE_COLUMNS} FROM trust_rules WHERE name = ?"),
        &[t(name)],
    )?;
    rows.first().map(|r| rule_row(r)).transpose()
}

/// Every rule, by name.
///
/// # Errors
///
/// As [`rule`].
pub fn rules(tx: &dyn Tx) -> Result<Vec<RuleRow>, StorageError> {
    tx.query(
        &format!("SELECT {RULE_COLUMNS} FROM trust_rules ORDER BY name"),
        &[],
    )?
    .iter()
    .map(|r| rule_row(r))
    .collect()
}

/// Keep `rule`, replacing the one of its name.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn put_rule(tx: &mut dyn Tx, rule: &RuleRow) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR REPLACE INTO trust_rules (name, kind, enabled, created_at, changed_at, \
         caps, profile, purpose, fields) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            t(&rule.name),
            t(&rule.kind),
            SqlValue::Integer(i64::from(rule.enabled)),
            SqlValue::Integer(rule.created_at),
            SqlValue::Integer(rule.changed_at),
            SqlValue::Text(pyjson::dumps(&sorted(&rule.caps))),
            t(&rule.profile),
            opt(rule.purpose.as_deref()),
            SqlValue::Text(pyjson::dumps(&sorted(&rule.fields))),
        ],
    )
    .map(drop)
}

/// Forget the rule named `name`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn delete_rule(tx: &mut dyn Tx, name: &str) -> Result<(), StorageError> {
    tx.execute("DELETE FROM trust_rules WHERE name = ?", &[t(name)])
        .map(drop)
}

/// A member a rule approved into a group (ADR-007 Decision 2).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AutoConnection {
    /// The group.
    pub group_id: String,
    /// The identity.
    pub identity: String,
    /// The rule that approved it.
    pub rule: String,
    /// What the connection is anchored on.
    pub anchor: String,
    /// `knock` or `join`.
    pub via: String,
    /// The request it approved.
    pub request_id: String,
    /// The rule's hash when it approved it.
    pub rule_hash: String,
    /// When (unix seconds).
    pub approved_at: i64,
    /// When it ends on its own, if it does.
    pub expires_at: Option<i64>,
    /// When it ended.
    pub ended_at: Option<i64>,
    /// The name the identity gave.
    pub display_name: Option<String>,
    /// The note it gave.
    pub note: Option<String>,
    /// A knock's directory.
    pub directory: Option<String>,
    /// And listing.
    pub name: Option<String>,
    /// Why it is ending, while it is.
    pub ending: Option<String>,
    /// The instances it holds back while ending (JSON); `None`: every one.
    pub instances: Option<String>,
    /// The owner domain that vouched for it.
    pub owner_domain: Option<String>,
    /// The mailbox it came from.
    pub mailbox_id: Option<String>,
    /// Who introduced it.
    pub introducer: Option<String>,
    /// The introduction.
    pub intro_id: Option<String>,
    /// The introduction's group.
    pub intro_group: Option<String>,
}

crate::redact::redacting_debug!(AutoConnection {
    shown: [
        group_id,
        identity,
        rule,
        anchor,
        via,
        request_id,
        rule_hash,
        approved_at,
        expires_at,
        ended_at,
        display_name,
        directory,
        name,
        ending,
        instances,
        owner_domain,
        mailbox_id,
        introducer,
        intro_id,
        intro_group
    ],
    hidden: [note],
});

const AUTO_COLUMNS: [&str; 21] = [
    "group_id",
    "identity",
    "rule",
    "anchor",
    "via",
    "request_id",
    "rule_hash",
    "approved_at",
    "expires_at",
    "ended_at",
    "display_name",
    "note",
    "directory",
    "name",
    "ending",
    "instances",
    "owner_domain",
    "mailbox_id",
    "introducer",
    "intro_id",
    "intro_group",
];

fn auto_row(r: &[SqlValue]) -> Result<AutoConnection, StorageError> {
    let s = |i: usize| text(&r[i], AUTO_COLUMNS[i]);
    let o = |i: usize| opt_text(&r[i], AUTO_COLUMNS[i]);
    Ok(AutoConnection {
        group_id: s(0)?,
        identity: s(1)?,
        rule: s(2)?,
        anchor: s(3)?,
        via: s(4)?,
        request_id: s(5)?,
        rule_hash: s(6)?,
        approved_at: int(&r[7], "auto_connections.approved_at")?,
        expires_at: opt_int(&r[8], "auto_connections.expires_at")?,
        ended_at: opt_int(&r[9], "auto_connections.ended_at")?,
        display_name: o(10)?,
        note: o(11)?,
        directory: o(12)?,
        name: o(13)?,
        ending: o(14)?,
        instances: o(15)?,
        owner_domain: o(16)?,
        mailbox_id: o(17)?,
        introducer: o(18)?,
        intro_id: o(19)?,
        intro_group: o(20)?,
    })
}

fn auto_select(prefix: &str) -> String {
    AUTO_COLUMNS
        .iter()
        .map(|c| format!("{prefix}{c}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Keep a member a rule approved into a group. An ended connection of that
/// identity in the group is replaced; an open one never is: its hold,
/// lifetime and revocation would be lost (`OpenConnectionError`).
///
/// Returns `false`, keeping nothing, when an open one is there.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn add_auto(tx: &mut dyn Tx, row: &AutoConnection) -> Result<bool, StorageError> {
    if open_auto(tx, &row.group_id, &row.identity)? {
        return Ok(false);
    }
    let marks = vec!["?"; AUTO_COLUMNS.len()].join(", ");
    tx.execute(
        &format!(
            "INSERT OR REPLACE INTO auto_connections ({}) VALUES ({marks})",
            AUTO_COLUMNS.join(", ")
        ),
        &[
            t(&row.group_id),
            t(&row.identity),
            t(&row.rule),
            t(&row.anchor),
            t(&row.via),
            t(&row.request_id),
            t(&row.rule_hash),
            SqlValue::Integer(row.approved_at),
            opt_i(row.expires_at),
            opt_i(row.ended_at),
            opt(row.display_name.as_deref()),
            opt(row.note.as_deref()),
            opt(row.directory.as_deref()),
            opt(row.name.as_deref()),
            opt(row.ending.as_deref()),
            opt(row.instances.as_deref()),
            opt(row.owner_domain.as_deref()),
            opt(row.mailbox_id.as_deref()),
            opt(row.introducer.as_deref()),
            opt(row.intro_id.as_deref()),
            opt(row.intro_group.as_deref()),
        ],
    )?;
    Ok(true)
}

/// Whether a rule's connection with `identity` in the group hasn't ended
/// (under any rule).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn open_auto(tx: &dyn Tx, group_id: &str, identity: &str) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT 1 FROM auto_connections WHERE group_id = ? AND identity = ? \
         AND ended_at IS NULL",
        &[t(group_id), t(identity)],
    )?;
    Ok(!rows.is_empty())
}

/// The group's members a rule approved, by identity.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a row the Python store wouldn't
/// write.
pub fn autos(
    tx: &dyn Tx,
    group_id: &str,
) -> Result<BTreeMap<String, AutoConnection>, StorageError> {
    tx.query(
        &format!(
            "SELECT {} FROM auto_connections WHERE group_id = ?",
            auto_select("")
        ),
        &[t(group_id)],
    )?
    .iter()
    .map(|r| auto_row(r).map(|a| (a.identity.clone(), a)))
    .collect()
}

/// Every connection a rule made that hasn't ended, in an active group.
///
/// # Errors
///
/// As [`autos`].
pub fn open_autos(tx: &dyn Tx) -> Result<Vec<AutoConnection>, StorageError> {
    tx.query(
        &format!(
            "SELECT {} FROM auto_connections c JOIN groups g USING (group_id) \
             WHERE c.ended_at IS NULL AND g.status = 'active'",
            auto_select("c.")
        ),
        &[],
    )?
    .iter()
    .map(|r| auto_row(r))
    .collect()
}

/// Put a live connection under another rule (`trust pin`, ADR-007 Decision
/// 4): its anchor, rule hash and lifetime change, and a domain that vouched
/// for it no longer governs it. `expires_at` is its end if the lifetime starts
/// at `now`. If the approval is later (the clock was ahead, or is behind now),
/// it starts with that and is counted from the beginning
/// ([`running`](super::running)).
///
/// # Errors
///
/// [`StorageError::Backend`], and [`running::restart`](super::running::restart)'s.
#[allow(clippy::too_many_arguments)] // one per column
pub fn move_auto(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    rule: &str,
    anchor: &str,
    rule_hash: &str,
    expires_at: Option<i64>,
    now: i64,
) -> Result<(), StorageError> {
    let name = super::running::connection(group_id, identity);
    super::running::restart(tx, &name)?;
    super::open_times::restart(tx, &name, now)?;
    tx.execute(
        "UPDATE auto_connections SET rule = ?, anchor = ?, rule_hash = ?, \
         expires_at = ? + MAX(approved_at - ?, 0), \
         owner_domain = NULL WHERE group_id = ? AND identity = ? AND ended_at IS NULL",
        &[
            t(rule),
            t(anchor),
            t(rule_hash),
            opt_i(expires_at),
            SqlValue::Integer(now),
            t(group_id),
            t(identity),
        ],
    )
    .map(drop)
}

/// End a live connection at `at`; `false` if it had ended (or there is
/// none).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn end_auto(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    at: i64,
) -> Result<bool, StorageError> {
    let done = tx.execute(
        "UPDATE auto_connections SET ended_at = ? \
         WHERE group_id = ? AND identity = ? AND ended_at IS NULL",
        &[SqlValue::Integer(at), t(group_id), t(identity)],
    )?;
    Ok(done.changes == 1)
}

/// The connection of `identity` never ended: its peer was there all along. It
/// goes on as it was, with its time limit, and held if it was ending.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn resume_auto(tx: &mut dyn Tx, group_id: &str, identity: &str) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE auto_connections SET ended_at = NULL WHERE group_id = ? AND identity = ?",
        &[t(group_id), t(identity)],
    )?;
    Ok(())
}

/// End at `at` the live connection that `request_id` made, as its admission is
/// taken back. One that another request made with the same identity goes on: the
/// human may have revoked it, and its hold lasts until its removal lands. So
/// does one that holds every instance of the identity while one that the request
/// didn't bring is there, or while it can't be told. Whether it ended.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn end_auto_of(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    request_id: &str,
    at: i64,
) -> Result<bool, StorageError> {
    let done = tx.execute(
        "UPDATE auto_connections AS c SET ended_at = ? \
         WHERE group_id = ? AND identity = ? AND request_id = ? AND ended_at IS NULL \
         AND NOT (ending IS NOT NULL AND COALESCE(instances, '') = '' AND EXISTS ( \
         SELECT 1 FROM members m WHERE m.group_id = c.group_id AND m.identity = c.identity \
         AND CASE WHEN json_valid(m.instances) THEN EXISTS ( \
         SELECT 1 FROM json_each(m.instances) i \
         WHERE CASE WHEN i.type = 'object' THEN json_extract(i.value, '$.mailbox_id') END \
         IS NOT COALESCE(c.mailbox_id, \
         (SELECT mailbox_id FROM approvals WHERE request_id = c.request_id), \
         (SELECT mailbox_id FROM knock_requests WHERE request_id = c.request_id), '')) \
         ELSE 1 END))",
        &[
            SqlValue::Integer(at),
            t(group_id),
            t(identity),
            t(request_id),
        ],
    )?;
    Ok(done.changes == 1)
}

/// The instances an ending connection holds back, as the store keeps them:
/// `NULL` for none given (every instance of the identity), else their sorted
/// JSON list.
fn instances_json(instances: Option<&[String]>) -> SqlValue {
    match instances {
        None | Some([]) => SqlValue::Null,
        Some(list) => {
            let mut list = list.to_vec();
            list.sort_unstable();
            SqlValue::Text(pyjson::dumps(&Json::Array(
                list.into_iter().map(Json::String).collect(),
            )))
        }
    }
}

/// Mark a live connection as ending for `reason` (the human revoked it, or
/// its rule was disabled with its connections): delivery stops both ways
/// until its removal lands. `instances`: the ones it brought in, which the
/// hold applies to (`None`: every instance of the identity). `false` if it
/// isn't live, or already ending.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_ending(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    reason: &str,
    instances: Option<&[String]>,
) -> Result<bool, StorageError> {
    let done = tx.execute(
        "UPDATE auto_connections SET ending = ?, instances = ? WHERE group_id = ? \
         AND identity = ? AND ended_at IS NULL AND ending IS NULL",
        &[
            t(reason),
            instances_json(instances),
            t(group_id),
            t(identity),
        ],
    )?;
    Ok(done.changes == 1)
}

/// Change the instances an ending connection holds back.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_instances(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    instances: Option<&[String]>,
) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE auto_connections SET instances = ? WHERE group_id = ? AND identity = ? \
         AND ended_at IS NULL",
        &[instances_json(instances), t(group_id), t(identity)],
    )
    .map(drop)
}

/// The human gave up on ending a connection: no longer ending.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn clear_ending(tx: &mut dyn Tx, group_id: &str, identity: &str) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE auto_connections SET ending = NULL, instances = NULL \
         WHERE group_id = ? AND identity = ? AND ended_at IS NULL",
        &[t(group_id), t(identity)],
    )
    .map(drop)
}

/// The members of a group whose connection is ending.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn ending(tx: &dyn Tx, group_id: &str) -> Result<BTreeSet<String>, StorageError> {
    tx.query(
        "SELECT identity FROM auto_connections WHERE group_id = ? \
         AND ended_at IS NULL AND ending IS NOT NULL",
        &[t(group_id)],
    )?
    .iter()
    .map(|r| text(&r[0], "auto_connections.identity"))
    .collect()
}

/// Every connection a rule made that is live, or ended since
/// `ended_since`, newest first.
///
/// # Errors
///
/// As [`autos`].
pub fn automatic(tx: &dyn Tx, ended_since: i64) -> Result<Vec<AutoConnection>, StorageError> {
    tx.query(
        &format!(
            "SELECT {} FROM auto_connections WHERE ended_at IS NULL OR ended_at >= ? \
             ORDER BY approved_at DESC, group_id",
            auto_select("")
        ),
        &[SqlValue::Integer(ended_since)],
    )?
    .iter()
    .map(|r| auto_row(r))
    .collect()
}

/// Forget connections that ended before `ended_before`, except one the
/// human revoked while its group is known: that is the human's decision
/// about the identity in that group, and keeps rules from admitting it
/// there again.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purge_autos(tx: &mut dyn Tx, ended_before: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM auto_connections WHERE ended_at IS NOT NULL AND ended_at < ? \
         AND NOT (ending IS 'revoked' AND group_id IN (SELECT group_id FROM groups))",
        &[SqlValue::Integer(ended_before)],
    )
    .map(drop)
}

/// The human let an identity they revoked from a group back in.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_revoked(tx: &mut dyn Tx, group_id: &str, identity: &str) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM auto_connections WHERE group_id = ? AND identity = ? \
         AND ended_at IS NOT NULL AND ending IS 'revoked'",
        &[t(group_id), t(identity)],
    )
    .map(drop)
}

/// The live part of [`live_count`] and [`live`]: decided and on its way (a
/// knock it approved, a join it approved whose Add is pending), or in an
/// active group the identity is in.
const LIVE_KNOCKS: &str = "SELECT identity FROM knock_requests WHERE rule = ? \
     AND status IN ('auto', 'approving')";
const LIVE_AUTOS: &str = "SELECT c.identity FROM auto_connections c JOIN groups g \
     USING (group_id) WHERE c.rule = ? AND c.ended_at IS NULL AND g.status = 'active' \
     AND (EXISTS (SELECT 1 FROM members m WHERE m.group_id = c.group_id \
     AND m.identity = c.identity) OR EXISTS (SELECT 1 FROM approvals a \
     WHERE a.request_id = c.request_id AND a.status IN ('pending', 'approving')))";

/// The connections `rule` has that are still live. A connection a knock
/// made counts once, by its knock, while the knock is on its way.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn live_count(tx: &dyn Tx, rule: &str) -> Result<i64, StorageError> {
    let rows = tx.query(
        &format!(
            "SELECT COUNT(*) FROM ({LIVE_KNOCKS} UNION ALL {LIVE_AUTOS} \
             AND NOT EXISTS (SELECT 1 FROM knock_requests k WHERE k.request_id = c.request_id \
             AND k.status IN ('auto', 'approving')))"
        ),
        &[t(rule), t(rule)],
    )?;
    rows.first()
        .map_or(Ok(0), |r| int(&r[0], "live connections"))
}

/// Whether `rule` has a connection with `identity` that is still live.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn live(tx: &dyn Tx, rule: &str, identity: &str) -> Result<bool, StorageError> {
    let rows = tx.query(
        &format!(
            "SELECT 1 FROM knock_requests WHERE rule = ? AND identity = ? \
             AND status IN ('auto', 'approving') \
             UNION ALL {LIVE_AUTOS} AND c.identity = ? LIMIT 1"
        ),
        &[t(rule), t(identity), t(rule), t(identity)],
    )?;
    Ok(!rows.is_empty())
}

/// HMAC-SHA256 of `identity` under this database's own key, made with
/// `fresh` (64 hex characters) and kept the first time it is needed.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a stored key that isn't hex.
pub fn identity_mac(
    tx: &mut dyn Tx,
    identity: &str,
    fresh: &mut dyn FnMut() -> String,
) -> Result<String, StorageError> {
    let key = if let Some(key) = super::kv::get(tx, OPEN_MAC_KEY)? {
        key
    } else {
        let key = fresh();
        super::kv::set(tx, OPEN_MAC_KEY, &key)?;
        key
    };
    let raw = agentconnect_core::encoding::hex_decode(&key, "mac key")
        .map_err(|_| bad("open/identity_mac_key"))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&raw).map_err(|_| bad("open/identity_mac_key"))?;
    mac.update(identity.as_bytes());
    Ok(agentconnect_core::encoding::hex(
        &mac.finalize().into_bytes(),
    ))
}

/// An open rule connected `identity` at `at`.
///
/// # Errors
///
/// As [`identity_mac`].
pub fn add_open_identity(
    tx: &mut dyn Tx,
    rule: &str,
    identity: &str,
    at: i64,
    fresh: &mut dyn FnMut() -> String,
) -> Result<(), StorageError> {
    let mac = identity_mac(tx, identity, fresh)?;
    tx.execute(
        "INSERT INTO open_identities (rule, mac, at) VALUES (?, ?, ?)",
        &[t(rule), SqlValue::Text(mac), SqlValue::Integer(at)],
    )
    .map(drop)
}

/// Whether the open rule connected `identity` since `since`.
///
/// # Errors
///
/// As [`identity_mac`].
pub fn open_identity_seen(
    tx: &mut dyn Tx,
    rule: &str,
    identity: &str,
    since: i64,
    fresh: &mut dyn FnMut() -> String,
) -> Result<bool, StorageError> {
    let mac = identity_mac(tx, identity, fresh)?;
    let rows = tx.query(
        "SELECT 1 FROM open_identities WHERE rule = ? AND mac = ? AND at >= ?",
        &[t(rule), SqlValue::Text(mac), SqlValue::Integer(since)],
    )?;
    Ok(!rows.is_empty())
}

/// Forget what the open rules connected before `before`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purge_open_identities(tx: &mut dyn Tx, before: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM open_identities WHERE at < ?",
        &[SqlValue::Integer(before)],
    )
    .map(drop)
}

/// Take each `(key, amount, limit)` on `day` (days since the epoch, UTC):
/// all of them, or, when one would go past its limit, none. A budget last
/// used on another day starts again.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn budget_take(
    tx: &mut dyn Tx,
    items: &[(String, i64, i64)],
    day: i64,
) -> Result<bool, StorageError> {
    let mut used: Vec<(String, i64)> = Vec::new();
    for (key, amount, limit) in items {
        let rows = tx.query(
            "SELECT day, used FROM tier_budgets WHERE key = ?",
            &[t(key)],
        )?;
        let now = match rows.first() {
            Some(r) if int(&r[0], "tier_budgets.day")? == day => int(&r[1], "tier_budgets.used")?,
            _ => 0,
        };
        // Saturating: a stored sum near the top can't wrap round below the
        // limit.
        let sum = now.saturating_add(*amount);
        if sum > *limit {
            return Ok(false);
        }
        // A key named twice keeps its last sum, as the Python's dict does.
        match used.iter_mut().find(|(k, _)| k == key) {
            Some(entry) => entry.1 = sum,
            None => used.push((key.clone(), sum)),
        }
    }
    for (key, value) in used {
        tx.execute(
            "INSERT INTO tier_budgets (key, day, used) VALUES (?, ?, ?) \
             ON CONFLICT(key) DO UPDATE SET day = excluded.day, used = excluded.used",
            &[t(&key), SqlValue::Integer(day), SqlValue::Integer(value)],
        )?;
    }
    Ok(true)
}

/// Forget the budgets last used before `before_day`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn budget_purge(tx: &mut dyn Tx, before_day: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM tier_budgets WHERE day < ?",
        &[SqlValue::Integer(before_day)],
    )
    .map(drop)
}

/// `rule` approved a connection at `at` (its caps count it, whatever became
/// of the connection).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn add_use(tx: &mut dyn Tx, rule: &str, at: i64) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO rule_uses (rule, at) VALUES (?, ?)",
        &[t(rule), SqlValue::Integer(at)],
    )
    .map(drop)
}

fn count(tx: &dyn Tx, sql: &str, params: &[SqlValue]) -> Result<i64, StorageError> {
    tx.query(sql, params)?
        .first()
        .map_or(Ok(0), |r| int(&r[0], "rule_uses"))
}

/// `rule`'s uses after `since`. A use stored after the current time counts
/// as the current time, so it is in every window that ends now.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn uses_since(tx: &dyn Tx, rule: &str, since: i64) -> Result<i64, StorageError> {
    count(
        tx,
        "SELECT COUNT(*) FROM rule_uses WHERE rule = ? AND at > ?",
        &[t(rule), SqlValue::Integer(since)],
    )
}

/// Uses after `since` by every rule, removed ones included: the daily
/// ceiling across rules.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn all_uses_since(tx: &dyn Tx, since: i64) -> Result<i64, StorageError> {
    count(
        tx,
        "SELECT COUNT(*) FROM rule_uses WHERE at > ?",
        &[SqlValue::Integer(since)],
    )
}

/// A removed rule's uses no longer count for its name, so a rule made again
/// under it starts afresh; they still count toward the daily ceiling across
/// rules until they leave its window.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn delete_uses(tx: &mut dyn Tx, rule: &str) -> Result<(), StorageError> {
    tx.execute("UPDATE rule_uses SET rule = '' WHERE rule = ?", &[t(rule)])
        .map(drop)
}

/// Forget uses no window can count any more.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn purge_uses(tx: &mut dyn Tx, before: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM rule_uses WHERE at < ?",
        &[SqlValue::Integer(before)],
    )
    .map(drop)
}
