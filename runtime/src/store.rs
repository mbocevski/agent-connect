//! The runtime's records, typed: the tables of `daemon.sqlite3` as the
//! Python store (`agentconnect.store`) defines them, read and written
//! through the [`Storage`] seam (ADR-011, phase 2).
//!
//! The schema is the Python store's: [`schema`] makes and migrates it as
//! the Python store does, word for word (`testdata/runtime-store-schema.json`),
//! and a change to it is made in both in the same change. Each engine path
//! adds its table functions here as it is ported, with the Python store's
//! names, column lists and encodings (JSON in TEXT columns, booleans as 0
//! and 1); the tables themselves are all in [`schema::SCHEMA`] already.
//!
//! Every table has free functions over a [`Tx`], so a path composes reads
//! and writes in one transaction (ADR-004), and [`Store`] wraps each in a
//! transaction of its own for a caller that needs just that one.
//!
//! A stored value a reader can't interpret is [`StorageError::Corrupt`],
//! and fails what reads it rather than being retried: reading it again
//! finds the same. That is safe only because both runtimes refuse a file
//! at a schema version they don't know ([`schema`]). So a change that
//! writes a value an older reader would refuse (a new state, a column's new
//! type or JSON shape) raises the schema version, in both stores, even
//! when no table changes: such a value must only ever meet a reader that
//! knows it.

use serde_json::Value;

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::platform::{POISONED, SqlValue, Storage, StorageError, Tx};

/// A row the store couldn't read as its table's type: a column the Python
/// store would never write so.
fn bad(what: &str) -> StorageError {
    StorageError::Corrupt(what.to_owned())
}

/// A `kv` value its reader can't interpret, named by its key's first two
/// segments: a key's later segments name a group, which the error (and
/// the log it reaches) doesn't carry.
pub(crate) fn corrupt_kv(key: &str) -> StorageError {
    let name: Vec<&str> = key.splitn(3, '/').take(2).collect();
    StorageError::Corrupt(format!("kv.{}", name.join("/")))
}

fn text(v: &SqlValue, what: &str) -> Result<String, StorageError> {
    match v {
        SqlValue::Text(s) => Ok(s.clone()),
        _ => Err(bad(what)),
    }
}

fn opt_text(v: &SqlValue, what: &str) -> Result<Option<String>, StorageError> {
    match v {
        SqlValue::Null => Ok(None),
        other => text(other, what).map(Some),
    }
}

fn int(v: &SqlValue, what: &str) -> Result<i64, StorageError> {
    match v {
        SqlValue::Integer(n) => Ok(*n),
        _ => Err(bad(what)),
    }
}

fn opt_int(v: &SqlValue, what: &str) -> Result<Option<i64>, StorageError> {
    match v {
        SqlValue::Null => Ok(None),
        other => int(other, what).map(Some),
    }
}

/// A boolean as the Python store writes one: 0 or 1.
fn flag(v: &SqlValue, what: &str) -> Result<bool, StorageError> {
    match int(v, what)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(bad(what)),
    }
}

/// A JSON document in a TEXT column.
fn json(v: &SqlValue, what: &str) -> Result<Value, StorageError> {
    serde_json::from_str(&text(v, what)?).map_err(|_| bad(what))
}

fn opt_json(v: &SqlValue, what: &str) -> Result<Option<Value>, StorageError> {
    match v {
        SqlValue::Null => Ok(None),
        other => json(other, what).map(Some),
    }
}

/// Open a savepoint in `tx`, named for this step alone so that a step
/// inside it never closes it: the start of one step's writes.
fn open_step(tx: &mut dyn Tx) -> Result<String, StorageError> {
    static STEPS: AtomicU64 = AtomicU64::new(0);
    let name = format!("store_step_{}", STEPS.fetch_add(1, Ordering::Relaxed));
    tx.execute(&format!("SAVEPOINT {name}"), &[])?;
    Ok(name)
}

/// Close the step: kept (released), or rolled back to where it began and
/// released; the caller's own writes stay either way. When it answers an
/// error, nothing the step wrote is kept: a step whose release failed is
/// rolled back, and one that can't be rolled back poisons the transaction
/// ([`Tx::poison`]) and answers [`StorageError::Aborted`].
fn close_step(tx: &mut dyn Tx, name: &str, kept: bool) -> Result<(), StorageError> {
    let mut failed = None;
    if kept {
        match tx.execute(&format!("RELEASE {name}"), &[]) {
            Ok(_) => return Ok(()),
            Err(e) => failed = Some(e),
        }
    }
    if tx.execute(&format!("ROLLBACK TO {name}"), &[]).is_err() {
        tx.poison();
        return Err(StorageError::Aborted(POISONED.into()));
    }
    let released = tx.execute(&format!("RELEASE {name}"), &[]).map(drop);
    failed.map_or(released, Err)
}

/// What a step answers: `f`'s answer, unless closing it failed; then the
/// failure, which wins over `f`'s own error only when the transaction is
/// poisoned (else `f`'s error says more).
fn step_answer<R, E: From<StorageError>>(
    out: Result<R, E>,
    closed: Result<(), StorageError>,
) -> Result<R, E> {
    match (out, closed) {
        (out, Ok(())) => out,
        (Ok(_), Err(e)) | (Err(_), Err(e @ StorageError::Aborted(_))) => Err(e.into()),
        (Err(e), Err(_)) => Err(e),
    }
}

/// Run `f`'s writes in the caller's transaction as one step: a savepoint
/// that is released when `f` succeeds, and rolled back (then released) when
/// it fails, so a helper that writes more than once is all or nothing even
/// when the caller goes on and commits. Steps nest. A step that can't be
/// rolled back poisons the transaction: its commit fails, and nothing in it
/// is kept. What the step leaves for after the commit
/// ([`crate::after_commit`]) goes with its writes: dropped if it is rolled
/// back, else it waits for the transaction. A step that panics is rolled
/// back before the panic goes on, so a caller that catches it and commits
/// keeps nothing of the step.
///
/// # Errors
///
/// What `f` returned, or the savepoint's [`StorageError`]
/// ([`StorageError::Aborted`] when the transaction is poisoned).
pub fn savepoint<R, E: From<StorageError>>(
    tx: &mut dyn Tx,
    f: impl FnOnce(&mut dyn Tx) -> Result<R, E>,
) -> Result<R, E> {
    // What the step leaves for after the commit goes with its writes.
    crate::after_commit::step(|| {
        let name = open_step(tx)?;
        let out = match catch_unwind(AssertUnwindSafe(|| f(&mut *tx))) {
            Ok(out) => out,
            Err(panic) => {
                // Undone before the panic goes on: a caller that catches it
                // and commits keeps nothing of the step.
                let _ = close_step(tx, &name, false);
                resume_unwind(panic)
            }
        };
        let closed = close_step(tx, &name, out.is_ok());
        step_answer(out, closed)
    })
}

/// [`savepoint`] for a helper that reaches the transaction through a host
/// (`tx` lends it from `ctx`), so `f` can use the host's other methods in
/// the same step.
///
/// # Errors
///
/// What `f` returned, or the savepoint's [`StorageError`]
/// ([`StorageError::Aborted`] when the transaction is poisoned).
pub fn lent_savepoint<C: ?Sized, R, E: From<StorageError>>(
    ctx: &mut C,
    tx: fn(&mut C) -> &mut dyn Tx,
    f: impl FnOnce(&mut C) -> Result<R, E>,
) -> Result<R, E> {
    crate::after_commit::step(|| {
        let name = open_step(tx(ctx))?;
        let out = match catch_unwind(AssertUnwindSafe(|| f(&mut *ctx))) {
            Ok(out) => out,
            Err(panic) => {
                let _ = close_step(tx(ctx), &name, false);
                resume_unwind(panic)
            }
        };
        let closed = close_step(tx(ctx), &name, out.is_ok());
        step_answer(out, closed)
    })
}

/// [`savepoint`] for a host whose methods each borrow the transaction for
/// themselves (a node host over a lent transaction): `on_tx` lends it to
/// open the step and to close it, and `f` runs between, free to use the
/// host's other methods.
///
/// # Errors
///
/// What `f` returned, or the savepoint's [`StorageError`]
/// ([`StorageError::Aborted`] when the transaction is poisoned).
#[cfg(feature = "sqlite")]
pub(crate) fn borrowed_savepoint<R, E: From<StorageError>>(
    mut on_tx: impl FnMut(&mut dyn FnMut(&mut dyn Tx)),
    f: impl FnOnce() -> Result<R, E>,
) -> Result<R, E> {
    // What the step leaves for after the commit goes with its writes.
    crate::after_commit::step(|| {
        let mut opened = None;
        on_tx(&mut |tx| opened = Some(open_step(tx)));
        let name = opened.ok_or_else(|| StorageError::Backend("no transaction lent".into()))??;
        let out = f();
        let mut closed = Ok(());
        on_tx(&mut |tx| closed = close_step(tx, &name, out.is_ok()));
        step_answer(out, closed)
    })
}

fn t(s: &str) -> SqlValue {
    SqlValue::Text(s.to_owned())
}

/// The `SET` list of an update of `fields`, as the Python store's
/// `update_*(**fields)` builds it: each column must be one of `columns` and
/// none of `keys`. No fields make an empty list, which the database refuses
/// as the Python store's does.
fn assignments(
    fields: &[(&str, SqlValue)],
    columns: &[&str],
    keys: &[&str],
    what: &str,
) -> Result<String, StorageError> {
    for (column, _) in fields {
        if !columns.contains(column) || keys.contains(column) {
            return Err(StorageError::Backend(format!(
                "unknown {what} column {column}"
            )));
        }
    }
    Ok(fields
        .iter()
        .map(|(column, _)| format!("{column} = ?"))
        .collect::<Vec<_>>()
        .join(", "))
}

pub mod a2a;
pub mod a2a_context;
pub mod admissions;
pub mod attempts;
pub mod budgets;
pub mod clocks;
pub mod doors;
pub mod events;
pub mod floor;
pub mod held;
pub mod held_times;
pub mod inbox;
pub mod introductions;
pub mod invites;
pub mod knocks;
pub mod leaves;
pub mod ledger;
pub mod listings;
pub mod membership;
pub mod open_times;
pub mod outbox;
pub mod owner_domains;
pub mod policy;
pub mod queue;
pub mod running;
pub mod sas;
pub mod schema;
pub mod sent;
pub mod settled;
pub mod succession;
pub mod tasks;
pub mod trust;
pub mod trusted;

/// The `kv` table: small values the runtime keeps by name.
pub mod kv {
    use super::{SqlValue, StorageError, Tx, t, text};

    /// The value kept under `key`, if any.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    pub fn get(tx: &dyn Tx, key: &str) -> Result<Option<String>, StorageError> {
        let rows = tx.query("SELECT value FROM kv WHERE key = ?", &[t(key)])?;
        rows.first().map(|r| text(&r[0], "kv.value")).transpose()
    }

    /// Keep `value` under `key`, replacing what was there.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    pub fn set(tx: &mut dyn Tx, key: &str, value: &str) -> Result<(), StorageError> {
        tx.execute(
            "INSERT INTO kv (key, value) VALUES (?, ?) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            &[t(key), SqlValue::Text(value.to_owned())],
        )
        .map(drop)
    }

    /// Forget what is kept under `key` (`Store.kv_delete`).
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    pub fn delete(tx: &mut dyn Tx, key: &str) -> Result<(), StorageError> {
        tx.execute("DELETE FROM kv WHERE key = ?", &[t(key)])
            .map(drop)
    }
}

/// A row of `groups` (`agentconnect.store.GroupRow`).
#[derive(Clone, PartialEq)]
pub struct GroupRow {
    /// The group's id (b64url).
    pub group_id: String,
    /// Its name.
    pub name: String,
    /// What it is for.
    pub purpose: String,
    /// `ac_group_policy`, as the core last gave it (SPEC §9.1).
    pub policy: Value,
    /// The one adapter a group was bound to before `adapters`; kept, not read.
    pub adapter: String,
    /// `active`, or how it ended.
    pub status: String,
    /// Whether this instance's view fell out of sync, and why.
    pub out_of_sync: bool,
    /// Why it is out of sync.
    pub out_of_sync_reason: Option<String>,
    /// The MLS epoch this instance is at.
    pub epoch: i64,
    /// When it was created or joined (unix seconds).
    pub created_at: i64,
    /// When this instance last committed with a new leaf key (unix seconds).
    pub last_own_commit_at: i64,
    /// Messages since that commit (SPEC §3.1 cadence).
    pub msgs_since_commit: i64,
    /// Not the agent's to see (an approved knock's group until the knocker is in).
    pub hidden: bool,
    /// Where the group came from (`{"kind": "knock", ...}`).
    pub origin: Option<Value>,
    /// The adapters the human pinned it to; `None`: the config's.
    pub adapters: Option<Vec<String>>,
    /// A restricted tier's group (ADR-007 Decision 6).
    pub tier: bool,
}

// A joined group's name and purpose are its creator's words.
crate::redact::redacting_debug!(GroupRow {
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

/// The `groups` table.
pub mod groups {
    use super::{
        GroupRow, SqlValue, StorageError, Tx, bad, flag, int, json, opt_json, opt_text, t, text,
    };

    /// Whether a group with these flags (`hidden`, `tier`; `None` for a
    /// group with no row) is kept from the agent: a hidden or tier group,
    /// or one that is gone, failing closed (`Engine.hidden_from_agent`).
    #[must_use]
    pub fn hidden(flags: Option<(bool, bool)>) -> bool {
        flags.is_none_or(|(hidden, tier)| hidden || tier)
    }

    /// Whether the restricted tier's agent may see a group with these
    /// flags: a tier group that isn't hidden.
    #[must_use]
    pub fn restricted(flags: Option<(bool, bool)>) -> bool {
        flags.is_some_and(|(hidden, tier)| tier && !hidden)
    }

    /// The `hidden` and `tier` flags of `group_id`, if it has a row.
    ///
    /// # Errors
    ///
    /// As [`get`].
    pub fn flags(tx: &dyn Tx, group_id: &str) -> Result<Option<(bool, bool)>, StorageError> {
        Ok(get(tx, group_id)?.map(|group| (group.hidden, group.tier)))
    }

    /// The columns, in the order [`GroupRow`] reads them
    /// (`agentconnect.store.GROUP_COLUMNS`).
    pub const COLUMNS: [&str; 16] = [
        "group_id",
        "name",
        "purpose",
        "policy",
        "adapter",
        "status",
        "out_of_sync",
        "out_of_sync_reason",
        "epoch",
        "created_at",
        "last_own_commit_at",
        "msgs_since_commit",
        "hidden",
        "origin",
        "adapters",
        "tier",
    ];

    fn row(r: &[SqlValue]) -> Result<GroupRow, StorageError> {
        let adapters = match opt_json(&r[14], "groups.adapters")? {
            None => None,
            Some(v) => {
                Some(serde_json::from_value::<Vec<String>>(v).map_err(|_| bad("groups.adapters"))?)
            }
        };
        Ok(GroupRow {
            group_id: text(&r[0], "groups.group_id")?,
            name: text(&r[1], "groups.name")?,
            purpose: text(&r[2], "groups.purpose")?,
            policy: json(&r[3], "groups.policy")?,
            adapter: text(&r[4], "groups.adapter")?,
            status: text(&r[5], "groups.status")?,
            out_of_sync: flag(&r[6], "groups.out_of_sync")?,
            out_of_sync_reason: opt_text(&r[7], "groups.out_of_sync_reason")?,
            epoch: int(&r[8], "groups.epoch")?,
            created_at: int(&r[9], "groups.created_at")?,
            last_own_commit_at: int(&r[10], "groups.last_own_commit_at")?,
            msgs_since_commit: int(&r[11], "groups.msgs_since_commit")?,
            hidden: flag(&r[12], "groups.hidden")?,
            origin: opt_json(&r[13], "groups.origin")?,
            adapters,
            tier: flag(&r[15], "groups.tier")?,
        })
    }

    fn select(filter: &str) -> String {
        format!("SELECT {} FROM groups {filter}", COLUMNS.join(", "))
    }

    /// The group `group_id`, if this instance holds it.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`], also for a row the Python store wouldn't
    /// write.
    pub fn get(tx: &dyn Tx, group_id: &str) -> Result<Option<GroupRow>, StorageError> {
        let rows = tx.query(&select("WHERE group_id = ?"), &[t(group_id)])?;
        rows.first().map(|r| row(r)).transpose()
    }

    /// Every group, oldest first (as `Store.groups`).
    ///
    /// # Errors
    ///
    /// As [`get`].
    pub fn all(tx: &dyn Tx) -> Result<Vec<GroupRow>, StorageError> {
        tx.query(&select("ORDER BY created_at"), &[])?
            .iter()
            .map(|r| row(r))
            .collect()
    }
}

/// A row of `members` (`agentconnect.store.MemberRow`).
#[derive(Clone, PartialEq)]
pub struct MemberRow {
    /// The member's identity (`ac:v0:...`).
    pub identity: String,
    /// The name it gave, if any.
    pub display_name: Option<String>,
    /// `owner`, `admin` or `member`.
    pub role: String,
    /// Whether this instance's human verified it.
    pub verified: bool,
    /// Its instances, as the Python store keeps them (`instance_id`,
    /// `mailbox_id`, `joined_epoch`, ...).
    pub instances: Vec<Value>,
    /// The epoch whose short code was compared, while verified.
    pub verified_epoch: Option<i64>,
}

// A member's display name is what the peer calls itself.
crate::redact::redacting_debug!(MemberRow {
    shown: [identity, role, verified, instances, verified_epoch],
    hidden: [display_name],
});

#[cfg(feature = "sqlite")]
impl MemberRow {
    /// Whether an instance first seen in the epoch `joined` is new since the
    /// human compared short codes with this member: `None` when that epoch
    /// wasn't recorded. Always `false` for a member that isn't verified: there
    /// is nothing for the instance to be newer than.
    pub(crate) fn new_since_verified(&self, joined: i64) -> Option<bool> {
        if !self.verified {
            return Some(false);
        }
        self.verified_epoch.map(|epoch| joined > epoch)
    }

    /// [`MemberRow::new_since_verified`] for the instance with this id. For a
    /// verified member, one it doesn't have (any more), or whose first epoch
    /// can't be read, is unknown (`None`), never known.
    pub(crate) fn instance_new(&self, instance_id: &str) -> Option<bool> {
        if !self.verified {
            return Some(false);
        }
        let joined = self
            .instances
            .iter()
            .filter(|i| i.get("instance_id").and_then(Value::as_str) == Some(instance_id))
            .map(|i| {
                i.get("joined_epoch")
                    .map_or(Some(0), crate::groups::py_int_value)
            });
        // Two leaves never share an id; if they did, the newer one counts.
        let latest = joined.collect::<Option<Vec<i64>>>()?.into_iter().max()?;
        self.new_since_verified(latest)
    }
}

/// The `members` table.
pub mod members {
    use super::{MemberRow, StorageError, Tx, bad, flag, json, opt_int, opt_text, t, text};
    use serde_json::Value;

    /// The columns [`MemberRow`] reads.
    pub const COLUMNS: [&str; 6] = [
        "identity",
        "display_name",
        "role",
        "verified",
        "instances",
        "verified_epoch",
    ];

    /// The group's members, by identity (as `Store.members`). A member
    /// that isn't verified reads with no `verified_epoch`, whatever the
    /// column holds, as the Python store reads it.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`], also for a row the Python store wouldn't
    /// write.
    pub fn of(tx: &dyn Tx, group_id: &str) -> Result<Vec<MemberRow>, StorageError> {
        let sql = format!(
            "SELECT {} FROM members WHERE group_id = ? ORDER BY identity",
            COLUMNS.join(", ")
        );
        tx.query(&sql, &[t(group_id)])?
            .iter()
            .map(|r| {
                let verified = flag(&r[3], "members.verified")?;
                let Value::Array(instances) = json(&r[4], "members.instances")? else {
                    return Err(bad("members.instances"));
                };
                Ok(MemberRow {
                    identity: text(&r[0], "members.identity")?,
                    display_name: opt_text(&r[1], "members.display_name")?,
                    role: text(&r[2], "members.role")?,
                    verified,
                    instances,
                    verified_epoch: if verified {
                        opt_int(&r[5], "members.verified_epoch")?
                    } else {
                        None
                    },
                })
            })
            .collect()
    }

    /// Who is in `group_id`, by the key alone: also a member whose row [`of`]
    /// can't read, and `None` for one whose key can't be read either.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    pub fn identities(tx: &dyn Tx, group_id: &str) -> Result<Vec<Option<String>>, StorageError> {
        let rows = tx.query(
            "SELECT identity FROM members WHERE group_id = ? ORDER BY identity",
            &[t(group_id)],
        )?;
        let read = rows.iter().map(|r| text(&r[0], "members.identity").ok());
        Ok(read.collect())
    }
}

/// The typed store over a [`Storage`]: each table's functions in a
/// transaction of their own. A path that needs several in one transaction
/// calls [`Store::transaction`] and the table modules' functions.
#[derive(Debug)]
pub struct Store<S> {
    storage: S,
}

impl<S: Storage> Store<S> {
    /// The store over `storage` (a data directory's `daemon.sqlite3`,
    /// already checked by [`crate::data_dir::DataDir::open`]).
    pub fn new(storage: S) -> Self {
        Self { storage }
    }

    /// The storage underneath.
    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// Run `f` as one transaction (see [`Storage::transaction`]).
    ///
    /// # Errors
    ///
    /// What `f` returned, or [`StorageError::Backend`].
    pub fn transaction<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        self.storage.transaction(f)
    }

    /// [`kv::get`].
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    pub fn kv_get(&self, key: &str) -> Result<Option<String>, StorageError> {
        self.transaction(|tx| kv::get(tx, key))
    }

    /// [`kv::set`].
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    pub fn kv_set(&self, key: &str, value: &str) -> Result<(), StorageError> {
        self.transaction(|tx| kv::set(tx, key, value))
    }

    /// [`groups::get`].
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    pub fn group(&self, group_id: &str) -> Result<Option<GroupRow>, StorageError> {
        self.transaction(|tx| groups::get(tx, group_id))
    }

    /// [`groups::all`].
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    pub fn groups(&self) -> Result<Vec<GroupRow>, StorageError> {
        self.transaction(|tx| groups::all(tx))
    }

    /// [`members::of`].
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`].
    pub fn members(&self, group_id: &str) -> Result<Vec<MemberRow>, StorageError> {
        self.transaction(|tx| members::of(tx, group_id))
    }
}

#[cfg(test)]
mod corrupt_tests {
    use super::*;

    /// A `kv` value no retry can read is named by its key's first two
    /// segments, never the group a later one names.
    #[test]
    fn a_corrupt_kv_value_is_named_without_its_group() {
        let named = |key: &str| corrupt_kv(key);
        assert_eq!(
            named("introductions/agent_sent/fIdXQ_h9VnIUKzSKeIp6xw"),
            StorageError::Corrupt("kv.introductions/agent_sent".into())
        );
        assert_eq!(
            named("introductions/agent_allowed"),
            StorageError::Corrupt("kv.introductions/agent_allowed".into())
        );
        assert!(named("x").is_corrupt());
        assert!(!StorageError::Backend("disk".into()).is_corrupt());
    }

    /// What no retry can pass fails its message alone, never retried: a row
    /// no reader can interpret, and a store transaction asked for under the
    /// core's client lock (a lock-order bug). The backend's failures are
    /// retried.
    #[test]
    fn a_lock_order_bug_fails_alone_like_a_corrupt_row() {
        use crate::inbound::{Failure, Kind};
        let bug = StorageError::LockOrder(crate::platform::UNDER_CORE_LOCK.into());
        assert!(bug.is_permanent());
        assert!(StorageError::Corrupt("t.c".into()).is_permanent());
        assert!(!StorageError::Backend("disk".into()).is_permanent());
        let failed = Failure::of_storage(&bug);
        assert_eq!(
            (failed.kind, failed.reason.as_str()),
            (Kind::Fails, "LockOrder")
        );
        assert!(!failed.retried());
        assert_eq!(crate::emit::stored(bug).kind, Kind::Fails);
        assert_eq!(
            crate::emit::stored(StorageError::Backend("disk".into())).kind,
            Kind::Transient
        );
    }
}
