//! The `admissions` table: each time an instance was let into a group, and
//! whether it counts as verified (SPEC §11.5, [`crate::admissions`]).
//!
//! `members.verified` follows from it: a member counts as verified while
//! every instance it has in the group is confirmed. It is worked out again
//! whenever the admissions or the group's leaves change, and nothing else
//! writes it. An instance with no entry isn't confirmed.

use std::collections::BTreeMap;

use serde_json::Value;

use super::{bad, flag, int, kv, members, opt_int, opt_text, t, text};
use crate::admissions::{Admission, Admissions, Change, Instance};
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::Json;

/// The group's admissions.
///
/// # Errors
///
/// [`StorageError::Backend`], and [`StorageError::Corrupt`] for a row this
/// can't read. It is never read as "not there": a chain would be cut.
pub fn load(tx: &dyn Tx, group_id: &str) -> Result<Admissions, StorageError> {
    let rows = tx.query(
        "SELECT id, identity, instance_id, mailbox_id, confirmed, let_in_by, in_group, \
         since, added_by          FROM admissions WHERE group_id = ? ORDER BY id",
        &[t(group_id)],
    )?;
    let stored: Result<Vec<Admission>, StorageError> = rows
        .iter()
        .map(|r| {
            Ok(Admission {
                id: int(&r[0], "admissions.id")?,
                instance: Instance {
                    identity: text(&r[1], "admissions.identity")?,
                    instance_id: text(&r[2], "admissions.instance_id")?,
                    mailbox_id: text(&r[3], "admissions.mailbox_id")?,
                },
                confirmed: flag(&r[4], "admissions.confirmed")?,
                let_in_by: opt_int(&r[5], "admissions.let_in_by")?,
                in_group: flag(&r[6], "admissions.in_group")?,
                since: int(&r[7], "admissions.since")?,
                added_by: added_by(&r[8])?,
            })
        })
        .collect();
    Ok(Admissions::new(stored?))
}

fn added_by(v: &SqlValue) -> Result<Option<Instance>, StorageError> {
    let Some(stored) = opt_text(v, "admissions.added_by")? else {
        return Ok(None);
    };
    let by: Value = serde_json::from_str(&stored).map_err(|_| bad("admissions.added_by"))?;
    let identity = by.get("identity").and_then(Value::as_str);
    instance(identity.ok_or_else(|| bad("admissions.added_by"))?, &by).map(Some)
}

/// Keep `now` as the group's admissions, and what follows for its members.
///
/// # Errors
///
/// [`load`]'s, and [`StorageError::Corrupt`] for a member's row.
pub fn save(tx: &mut dyn Tx, group_id: &str, now: &Admissions) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        let stored = load(tx, group_id)?;
        let before: BTreeMap<i64, &Admission> = stored.all().iter().map(|a| (a.id, a)).collect();
        for id in before.keys() {
            if !now.all().iter().any(|a| a.id == *id) {
                tx.execute(
                    "DELETE FROM admissions WHERE group_id = ? AND id = ?",
                    &[t(group_id), SqlValue::Integer(*id)],
                )?;
            }
        }
        for a in now.all().iter().filter(|a| before.get(&a.id) != Some(a)) {
            tx.execute(
                "INSERT OR REPLACE INTO admissions (group_id, id, identity, instance_id, \
                 mailbox_id, confirmed, let_in_by, in_group, since, \
                 added_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                &[
                    t(group_id),
                    SqlValue::Integer(a.id),
                    t(&a.instance.identity),
                    t(&a.instance.instance_id),
                    t(&a.instance.mailbox_id),
                    SqlValue::Integer(i64::from(a.confirmed)),
                    a.let_in_by.map_or(SqlValue::Null, SqlValue::Integer),
                    SqlValue::Integer(i64::from(a.in_group)),
                    SqlValue::Integer(a.since),
                    a.added_by.as_ref().map_or(SqlValue::Null, |by| {
                        t(&serde_json::json!({
                            "identity": by.identity,
                            "instance_id": by.instance_id,
                            "mailbox_id": by.mailbox_id,
                        })
                        .to_string())
                    }),
                ],
            )?;
        }
        mark(tx, group_id, now)
    })
}

/// What a merged commit did ([`Admissions::settle`]), from its `summary`,
/// once the group's leaves were read again.
///
/// # Errors
///
/// [`save`]'s, and [`StorageError::Corrupt`] for a summary that doesn't name
/// its instances.
pub fn after_commit(
    tx: &mut dyn Tx,
    group_id: &str,
    mailbox: &str,
    summary: &Json,
) -> Result<(), StorageError> {
    let mut known = load(tx, group_id)?;
    let own = |a: &&Admission| a.in_group && a.instance.mailbox_id == mailbox;
    let Some(me) = known.all().iter().find(own).map(|a| a.instance.clone()) else {
        return Ok(()); // not in the group (any more)
    };
    let list = |name: &str| match summary.get(name) {
        Some(Json::Array(all)) => all.iter().map(summarised).collect(),
        _ => Ok(Vec::new()),
    };
    let epoch = match summary.get("epoch") {
        Some(Json::Number(n)) => n.as_i64(),
        _ => None,
    };
    let change = Change {
        epoch: epoch.ok_or_else(|| bad("a commit's summary"))?,
        committer: &summarised(summary.get("committer").unwrap_or(&Json::Null))?,
        added: &list("added")?,
        removed: &list("removed")?,
        left: &list("left")?,
        returned: &[],
    };
    known.settle(&change, &me);
    save(tx, group_id, &known)
}

/// An instance as a commit's summary names it.
fn summarised(m: &Json) -> Result<Instance, StorageError> {
    let field = |name: &str| match m.get(name) {
        Some(Json::String(s)) => Ok(s.clone()),
        _ => Err(bad("a commit's summary")),
    };
    Ok(Instance {
        identity: field("identity")?,
        instance_id: field("instance_id_hex")?,
        mailbox_id: field("mailbox_id")?,
    })
}

/// Confirm the instance that a comparison in `epoch` was made with
/// ([`Admissions::compared`]); whether it is still there. The member keeps
/// the epoch, for whom joins later.
///
/// # Errors
///
/// [`save`]'s.
pub fn confirm(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    instance_id: &str,
    epoch: i64,
) -> Result<bool, StorageError> {
    let mut known = load(tx, group_id)?;
    let Some(compared) = known.compared(identity, instance_id, epoch).cloned() else {
        return Ok(false);
    };
    known.confirm(&compared);
    tx.execute(
        "UPDATE members SET verified_epoch = ? WHERE group_id = ? AND identity = ?",
        &[SqlValue::Integer(epoch), t(group_id), t(identity)],
    )?;
    save(tx, group_id, &known)?;
    Ok(true)
}

/// Codes that differed, or a human who takes back what was confirmed: no
/// instance of `identity` is any more. Whether it is a member.
///
/// # Errors
///
/// [`save`]'s.
pub fn mismatch(tx: &mut dyn Tx, group_id: &str, identity: &str) -> Result<bool, StorageError> {
    let mut known = load(tx, group_id)?;
    known.mismatch(identity);
    save(tx, group_id, &known)?;
    Ok(members::of(tx, group_id)?
        .iter()
        .any(|m| m.identity == identity))
}

/// The group's leaves were read again into `members`. A group with no
/// admissions was just made or joined: it starts with `mailbox`, this
/// instance's own, confirmed and nobody else.
///
/// # Errors
///
/// [`save`]'s.
pub fn follow(tx: &mut dyn Tx, group_id: &str, mailbox: &str) -> Result<(), StorageError> {
    let known = load(tx, group_id)?;
    if !known.all().is_empty() {
        return mark(tx, group_id, &known);
    }
    let mut there = Vec::new();
    for m in members::of(tx, group_id)? {
        for i in &m.instances {
            there.push(instance(&m.identity, i)?);
        }
    }
    let Some(me) = there.iter().find(|i| i.mailbox_id == mailbox) else {
        return Ok(()); // not in the group (any more): nobody is confirmed
    };
    let epoch = super::groups::get(tx, group_id)?.map_or(0, |g| g.epoch);
    save(tx, group_id, &Admissions::welcomed(&there, me, epoch))
}

/// Where the update leaves what it did in a group, for the human's notice: a
/// JSON object of its once verified members, each with the instances that are
/// `confirmed` and those that are `unconfirmed`. Empty for a group whose
/// members can't be read, in which nobody is confirmed any more.
pub const NOTICE: &str = "notice/admissions";
/// Set by the update until this instance's own identity is confirmed
/// ([`confirm_own`]).
const OWN_PENDING: &str = "schema/admissions_own";

/// The admissions of every group as a version left it that kept "verified"
/// for each identity. An instance of a verified member is confirmed if it was
/// there when the codes were compared. One that came later isn't, as nobody
/// recorded who let it in, nor is any where either epoch isn't known.
///
/// # Errors
///
/// [`StorageError::Backend`]. A group whose members can't be read has nobody
/// confirmed.
pub fn from_identities(tx: &mut dyn Tx) -> Result<(), StorageError> {
    for r in tx.query("SELECT DISTINCT group_id FROM members", &[])? {
        let group_id = text(&r[0], "members.group_id")?;
        match super::savepoint(tx, |tx| from_identities_in(tx, &group_id)) {
            Err(StorageError::Corrupt(_)) => {
                let reset = tx.execute(
                    "UPDATE members SET verified = 0 WHERE group_id = ? AND verified = 1",
                    &[t(&group_id)],
                )?;
                if reset.changes > 0 {
                    // Nobody keeps the mark, and nobody can be named.
                    kv::set(tx, &format!("{NOTICE}/{group_id}"), "{}")?;
                }
            }
            done => done?,
        }
    }
    kv::set(tx, OWN_PENDING, "1")
}

fn from_identities_in(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    let mut all = Vec::new();
    let mut told = serde_json::Map::new();
    for m in members::of(tx, group_id)? {
        let compared = m.verified_epoch.filter(|_| m.verified);
        let (mut confirmed, mut unconfirmed) = (Vec::new(), Vec::new());
        for stored in &m.instances {
            let joined = stored.get("joined_epoch").and_then(Value::as_i64);
            let there = joined.zip(compared).is_some_and(|(j, c)| j <= c);
            let instance = instance(&m.identity, stored)?;
            let of = if there {
                &mut confirmed
            } else {
                &mut unconfirmed
            };
            of.push(instance.instance_id.clone());
            all.push(Admission {
                id: i64::try_from(all.len()).map_or(i64::MAX, |n| n + 1),
                instance,
                confirmed: there,
                added_by: None,
                let_in_by: None,
                in_group: true,
                since: joined.unwrap_or(0),
            });
        }
        if m.verified {
            let of = serde_json::json!({"confirmed": confirmed, "unconfirmed": unconfirmed});
            told.insert(m.identity, of);
        }
    }
    save(tx, group_id, &Admissions::new(all))?;
    if !told.is_empty() {
        let told = Value::Object(told).to_string();
        kv::set(tx, &format!("{NOTICE}/{group_id}"), &told)?;
    }
    Ok(())
}

/// The groups whose notice ([`NOTICE`]) the human hasn't seen, with it.
///
/// # Errors
///
/// [`StorageError::Backend`], or a notice that can't be read.
pub fn notices(tx: &dyn Tx) -> Result<Vec<(String, Value)>, StorageError> {
    let prefix = format!("{NOTICE}/");
    let rows = tx.query(
        "SELECT key, value FROM kv WHERE substr(key, 1, ?) = ? ORDER BY key",
        &[
            SqlValue::Integer(i64::try_from(prefix.len()).unwrap_or(i64::MAX)),
            t(&prefix),
        ],
    )?;
    rows.iter()
        .map(|r| {
            let told = serde_json::from_str(&text(&r[1], "kv.value")?);
            Ok((
                text(&r[0], "kv.key")?[prefix.len()..].to_owned(),
                told.map_err(|_| bad("the update's notice"))?,
            ))
        })
        .collect()
}

/// Ends the notice of `group_id`, once the human was told.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn noticed(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    kv::delete(tx, &format!("{NOTICE}/{group_id}"))
}

/// The part of the update that needs this instance's identity, `me`: its
/// other instances are confirmed, as nothing told them apart before. Done
/// once, before any commit is handled.
///
/// # Errors
///
/// [`save`]'s.
pub fn confirm_own(tx: &mut dyn Tx, me: &str) -> Result<(), StorageError> {
    if kv::get(tx, OWN_PENDING)?.is_none() {
        return Ok(());
    }
    for r in tx.query(
        "SELECT DISTINCT group_id FROM admissions WHERE identity = ?",
        &[t(me)],
    )? {
        let group_id = text(&r[0], "admissions.group_id")?;
        let mut known = load(tx, &group_id)?;
        let own = |a: &&Admission| a.instance.identity == me;
        let own: Vec<Instance> = known
            .all()
            .iter()
            .filter(own)
            .map(|a| a.instance.clone())
            .collect();
        for instance in &own {
            known.confirm(instance);
        }
        save(tx, &group_id, &known)?;
    }
    kv::delete(tx, OWN_PENDING)
}

/// An entry of `members.instances`.
fn instance(identity: &str, stored: &Value) -> Result<Instance, StorageError> {
    let field = |name: &str| {
        let value = stored.get(name).and_then(Value::as_str);
        value
            .map(str::to_owned)
            .ok_or_else(|| bad("members.instances"))
    };
    Ok(Instance {
        identity: identity.to_owned(),
        instance_id: field("instance_id")?,
        mailbox_id: field("mailbox_id")?,
    })
}

/// Sets `members.verified` from the leaves and what is known of them.
fn mark(tx: &mut dyn Tx, group_id: &str, known: &Admissions) -> Result<(), StorageError> {
    for m in members::of(tx, group_id)? {
        let mut verified = !m.instances.is_empty();
        for i in &m.instances {
            verified &= known.confirmed(&instance(&m.identity, i)?);
        }
        if verified != m.verified {
            tx.execute(
                "UPDATE members SET verified = ? WHERE group_id = ? AND identity = ?",
                &[
                    SqlValue::Integer(i64::from(verified)),
                    t(group_id),
                    t(&m.identity),
                ],
            )?;
        }
    }
    Ok(())
}
