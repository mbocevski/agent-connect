//! The `admissions` table: each time an instance was let into a group, and
//! whether it counts as verified (SPEC §11.5, [`crate::admissions`]).
//!
//! `members.verified` follows from it: a member counts as verified while
//! every instance it has in the group is confirmed. It is worked out again
//! whenever the admissions or the group's leaves change, and nothing else
//! writes it. An instance with no entry isn't confirmed.

use std::collections::BTreeMap;

use serde_json::Value;

use super::{bad, flag, int, kv, members, opt_int, t, text};
use crate::admissions::{Admission, Admissions, Change, Instance, Origin};
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::Json;

/// What an admission has, in the order that [`load_from`] reads.
const COLUMNS: &str = "id, identity, instance_id, mailbox_id, confirmed, let_in_by, in_group, \
     since, before";

/// Keep the group's admissions as those of its last confirmed state, before a
/// return by re-sync replaces them. If a return is still unconfirmed, the ones
/// kept then stay: what came after them, nobody vouched for.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn keep_confirmed(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    // Row for row, so one that can't be read isn't taken for one not there.
    let sql = format!(
        "INSERT INTO admissions_confirmed (group_id, {COLUMNS}) SELECT group_id, {COLUMNS} \
         FROM admissions WHERE group_id = ?1 AND NOT EXISTS \
         (SELECT 1 FROM admissions_confirmed WHERE group_id = ?1)"
    );
    tx.execute(&sql, &[t(group_id)]).map(drop)
}

/// The admissions that [`keep_confirmed`] kept. They say who let in an
/// instance that vouches for the group (ADR-014); nobody, if none are kept.
///
/// # Errors
///
/// [`load`]'s.
pub fn confirmed(tx: &dyn Tx, group_id: &str) -> Result<Admissions, StorageError> {
    load_from(tx, "admissions_confirmed", group_id)
}

/// The group is confirmed, or gone: what [`keep_confirmed`] kept goes.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn drop_confirmed(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    let sql = "DELETE FROM admissions_confirmed WHERE group_id = ?";
    tx.execute(sql, &[t(group_id)]).map(drop)
}

/// Nobody counts as verified in the group any more, and nothing says who did.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        drop_confirmed(tx, group_id)?;
        tx.execute("DELETE FROM admissions WHERE group_id = ?", &[t(group_id)])?;
        super::names::clear_group_verified(tx, group_id)?;
        let sql = "UPDATE members SET verified = 0, verified_epoch = NULL WHERE group_id = ?";
        tx.execute(sql, &[t(group_id)]).map(drop)
    })
}

/// The group's admissions.
///
/// # Errors
///
/// [`StorageError::Backend`], and [`StorageError::Corrupt`] for a row this
/// can't read. It is never read as "not there": a chain would be cut.
pub fn load(tx: &dyn Tx, group_id: &str) -> Result<Admissions, StorageError> {
    load_from(tx, "admissions", group_id)
}

fn load_from(tx: &dyn Tx, table: &str, group_id: &str) -> Result<Admissions, StorageError> {
    let sql = format!("SELECT {COLUMNS} FROM {table} WHERE group_id = ? ORDER BY id");
    let rows = tx.query(&sql, &[t(group_id)])?;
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
                origin: origin(&r[5], &r[8])?,
                in_group: flag(&r[6], "admissions.in_group")?,
                since: int(&r[7], "admissions.since")?,
            })
        })
        .collect();
    Ok(Admissions::new(stored?))
}

fn origin(let_in_by: &SqlValue, before: &SqlValue) -> Result<Origin, StorageError> {
    let before = flag(before, "admissions.before")?;
    Ok(match opt_int(let_in_by, "admissions.let_in_by")? {
        Some(id) => Origin::By(id),
        None if before => Origin::Before,
        None => Origin::Unknown,
    })
}

/// Keep `now` as the group's admissions, and what follows for its members.
/// It ends what the update may still confirm ([`confirm_own`]): nobody could
/// tell what the update found from what came after it.
///
/// # Errors
///
/// [`load`]'s, and [`StorageError::Corrupt`] for a member's row.
pub fn save(tx: &mut dyn Tx, group_id: &str, now: &Admissions) -> Result<(), StorageError> {
    save_inner(tx, group_id, now, true)
}

fn save_inner(
    tx: &mut dyn Tx,
    group_id: &str,
    now: &Admissions,
    record_names: bool,
) -> Result<(), StorageError> {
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
                 before) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                &[
                    t(group_id),
                    SqlValue::Integer(a.id),
                    t(&a.instance.identity),
                    t(&a.instance.instance_id),
                    t(&a.instance.mailbox_id),
                    SqlValue::Integer(i64::from(a.confirmed)),
                    match a.origin {
                        Origin::By(id) => SqlValue::Integer(id),
                        Origin::Before | Origin::Unknown => SqlValue::Null,
                    },
                    SqlValue::Integer(a.in_group.into()),
                    SqlValue::Integer(a.since),
                    SqlValue::Integer(i64::from(a.origin == Origin::Before)),
                ],
            )?;
        }
        mark(tx, group_id, Some(&stored), now, record_names)?;
        kv::delete(tx, OWN_PENDING)
    })
}

/// What a merged commit did ([`Admissions::settle`]), from its `summary`,
/// once the group's leaves were read again. The data of the human's
/// `devices_unverified`, if an instance that stays isn't confirmed any more.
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
) -> Result<Option<Json>, StorageError> {
    let mut known = load(tx, group_id)?;
    let own = |a: &&Admission| a.in_group && a.instance.mailbox_id == mailbox;
    let Some(me) = known.all().iter().find(own).map(|a| a.instance.clone()) else {
        return Ok(None); // not in the group (any more)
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
    let before = known.clone();
    known.settle(&change, &me);
    save(tx, group_id, &known)?;
    let gone_from = known.lost_since(&before);
    if gone_from.is_empty() {
        return Ok(None);
    }
    let named = |all: &[&Instance]| {
        let one = |i: &&Instance| serde_json::json!({"identity": i.identity, "instance_id": i.instance_id});
        Json::from(&Value::from(all.iter().map(one).collect::<Vec<_>>()))
    };
    let back = |i: &Instance| change.removed.contains(i) && change.added.contains(i);
    let (returned, others): (Vec<_>, Vec<_>) = gone_from.into_iter().partition(|i| back(i));
    let removed: Vec<_> = change
        .removed
        .iter()
        .filter(|i| !change.left.contains(i) && !back(i))
        .collect();
    Ok(Some(crate::json_object! {
        "epoch": change.epoch,
        "by": change.committer.identity.as_str(),
        "devices": named(&others),
        "removed": named(&removed),
        "returned": named(&returned),
    }))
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
    super::names::record_verified(tx, group_id, identity)?;
    Ok(true)
}

/// Confirm the instance of `identity` at `mailbox` that is in the group since
/// `since`: the one the human was shown. Whether it still is that one; an
/// instance that left or came back meanwhile isn't.
///
/// # Errors
///
/// [`save`]'s.
pub fn confirm_shown(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    (mailbox, since): (&str, i64),
) -> Result<bool, StorageError> {
    let mut known = load(tx, group_id)?;
    let shown = |a: &&Admission| {
        a.in_group
            && a.instance.identity == identity
            && a.instance.mailbox_id == mailbox
            && a.since == since
    };
    let Some(instance) = known.all().iter().find(shown).map(|a| a.instance.clone()) else {
        return Ok(false);
    };
    known.confirm(&instance);
    save(tx, group_id, &known)?;
    super::names::record_verified(tx, group_id, identity)?;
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

/// The human takes back what was confirmed of one instance of `identity`, in
/// the group or gone, and with it those of `identity` that it ever let in. Whether the record
/// has one of that id other than this instance's own, at `mailbox`.
///
/// # Errors
///
/// [`save`]'s.
pub fn distrust(
    tx: &mut dyn Tx,
    group_id: &str,
    mailbox: &str,
    (identity, instance_id): (&str, &str),
) -> Result<bool, StorageError> {
    let mut known = load(tx, group_id)?;
    let own = |a: &&Admission| a.in_group && a.instance.mailbox_id == mailbox;
    let Some(me) = known.all().iter().find(own).map(|a| a.instance.clone()) else {
        return Ok(false);
    };
    let found = known.distrust_id(identity, instance_id, &me);
    save(tx, group_id, &known)?;
    Ok(found)
}

/// The group's leaves were read again into `members`. A group with no
/// admissions was just made or joined: it starts with `mailbox`, this
/// instance's own, confirmed and nobody else.
///
/// # Errors
///
/// [`save`]'s.
pub fn follow(
    tx: &mut dyn Tx,
    group_id: &str,
    mailbox: &str,
    epoch: i64,
) -> Result<(), StorageError> {
    let known = load(tx, group_id)?;
    if !known.all().is_empty() {
        return mark(tx, group_id, None, &known, false);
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
    save(tx, group_id, &Admissions::welcomed(&there, me, epoch))
}

/// Where the update leaves what it did in a group, for the human's notice: a
/// JSON object of its once verified members, each with the instances that are
/// `confirmed` and those that are `unconfirmed`, and of this instance's own
/// other instances, if it has any ([`confirm_own`]). Empty for a group whose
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
                origin: Origin::Before,
                in_group: true,
                since: joined.unwrap_or(0),
            });
        }
        if m.verified {
            let of = serde_json::json!({"confirmed": confirmed, "unconfirmed": unconfirmed});
            told.insert(m.identity, of);
        }
    }
    save_inner(tx, group_id, &Admissions::new(all), false)?;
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

/// The part of the update that needs to know this instance, `mailbox` of the
/// identity `me`: the instances of `me` that were there at the update are
/// confirmed, as nothing told them apart before, and the group's notice
/// names those other than this one. Done once, by the first start, before it
/// handles a commit. If that start couldn't do it, a later one does only if
/// no group's admissions changed since ([`save`]). Otherwise they stay
/// unconfirmed.
///
/// # Errors
///
/// [`save`]'s.
pub fn confirm_own(tx: &mut dyn Tx, me: &str, mailbox: &str) -> Result<(), StorageError> {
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
        let mut others = Vec::new();
        for instance in &own {
            known.confirm(instance);
            if known.in_group(instance) && instance.mailbox_id != mailbox {
                others.push(instance.instance_id.as_str());
            }
        }
        if !others.is_empty() {
            let key = format!("{NOTICE}/{group_id}");
            let told = kv::get(tx, &key)?.unwrap_or_else(|| "{}".into());
            let mut told: Value =
                serde_json::from_str(&told).map_err(|_| bad("the update's notice"))?;
            told[me] = serde_json::json!({"confirmed": others});
            kv::set(tx, &key, &told.to_string())?;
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

/// Sets `members.verified` from the leaves and what is known of them, and
/// keeps `name/<group>/<identity>`'s recorded verification name in step.
fn mark(
    tx: &mut dyn Tx,
    group_id: &str,
    before: Option<&Admissions>,
    known: &Admissions,
    record_names: bool,
) -> Result<(), StorageError> {
    for m in members::of(tx, group_id)? {
        let mut verified = !m.instances.is_empty();
        let mut any_now = false;
        let mut any_before = false;
        for i in &m.instances {
            let inst = instance(&m.identity, i)?;
            let c_now = known.confirmed(&inst);
            verified &= c_now;
            any_now |= c_now;
            if let Some(prev) = before {
                any_before |= prev.confirmed(&inst);
            }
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
        if !any_now {
            super::names::clear_verified(tx, group_id, &m.identity)?;
        } else if record_names && !any_before {
            super::names::record_verified_if_unset(
                tx,
                group_id,
                &m.identity,
                m.display_name.as_deref(),
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::platform::{MemoryStorage, Storage as _};
    use crate::store::schema;

    fn of(id: &str) -> Instance {
        Instance {
            identity: "ann".into(),
            instance_id: id.into(),
            mailbox_id: format!("mb-{id}"),
        }
    }

    /// A group `g` with this instance, `me`, and two more, let in by it and by
    /// nobody known.
    fn group() -> MemoryStorage {
        let db = MemoryStorage::new();
        schema::prepare(&db).unwrap();
        let origins = [Origin::Before, Origin::By(1), Origin::Unknown];
        let all = ["me", "a", "b"].iter().zip(origins).zip(1..);
        let all = all.map(|((id, origin), n)| Admission {
            id: n,
            instance: of(id),
            confirmed: true,
            origin,
            in_group: true,
            since: 1,
        });
        let known = Admissions::new(all.collect());
        db.transaction(|tx| save(tx, "g", &known)).unwrap();
        assert_eq!(db.transaction(|tx| load(tx, "g")).unwrap(), known);
        db
    }

    /// A commit's summary that doesn't name its instances is an error, and
    /// nobody's mark changes for it: what it did isn't known. One that names
    /// none added or removed did nothing to them.
    #[test]
    fn a_summary_that_names_nobody_changes_nothing() {
        let db = group();
        let before = db.transaction(|tx| load(tx, "g")).unwrap();
        let leaf = |id: &str| json!({"identity": "ann", "instance_id_hex": id, "mailbox_id": format!("mb-{id}")});
        let told = |summary: Value| {
            db.transaction(|tx| after_commit(tx, "g", "mb-me", &Json::from(&summary)))
        };
        for bad in [
            json!({"epoch": 2}),
            json!({"committer": leaf("a")}),
            json!({"epoch": 2, "committer": leaf("a"), "removed": [{"identity": "ann"}]}),
        ] {
            let refused = told(bad.clone());
            assert!(
                matches!(refused, Err(StorageError::Corrupt(_))),
                "{bad}: {refused:?}"
            );
        }
        assert_eq!(
            told(json!({"epoch": 2, "committer": leaf("a")})).unwrap(),
            None
        );
        assert_eq!(db.transaction(|tx| load(tx, "g")).unwrap(), before);
    }

    /// Nothing is taken back in a group that this instance isn't in.
    #[test]
    fn nothing_is_taken_back_in_a_group_this_instance_left() {
        let db = group();
        let take_back =
            |mailbox: &str| db.transaction(|tx| distrust(tx, "g", mailbox, ("ann", "a")));
        assert!(!take_back("mb-gone").unwrap());
        assert!(
            db.transaction(|tx| load(tx, "g"))
                .unwrap()
                .confirmed(&of("a"))
        );
        assert!(take_back("mb-me").unwrap());
        assert!(
            !db.transaction(|tx| load(tx, "g"))
                .unwrap()
                .confirmed(&of("a"))
        );
    }
}
