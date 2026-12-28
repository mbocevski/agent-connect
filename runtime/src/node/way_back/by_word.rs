//! The connections that ended because their peer was missing from a group that
//! only the human's word confirmed (ADR-014). They may have been wrong: if the
//! peer is there after a later return, and nobody was seen to add them since,
//! they had never left, and their connection goes on as it was. What the human
//! decided meanwhile, and a time limit that ran out, end it in the same step.

use std::collections::BTreeMap;

use crate::inbound::Failure;
use crate::json_object;
use crate::node::groups::GroupsHost;
use crate::node::tx::InTx;
use crate::platform::{Timer, Transport};
use crate::rules::connections;
use crate::store::membership::EndedByWord;
use crate::store::{admissions, members, membership, trust};

/// The connections of the group that are live, by identity.
pub(in crate::node) type Live = BTreeMap<String, trust::AutoConnection>;

/// # Errors
///
/// The store's.
pub(in crate::node) fn live<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<Live, Failure> {
    let mut all = t.stored(|tx| trust::autos(tx, group_id))?;
    all.retain(|_, c| c.ended_at.is_none());
    Ok(all)
}

/// The group is about to be confirmed: a connection that is marked goes on if
/// its peer is there, by the instance that it brought in, unless they were seen
/// to be added after the return, in an epoch later than `returned_at` (`None`:
/// it isn't known any more, and the limits of a connection are the safer side).
///
/// # Errors
///
/// The store's.
pub(in crate::node) fn resume<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    returned_at: Option<u64>,
) -> Result<(), Failure> {
    let mut marked = t.stored(|tx| membership::ended_by_word(tx, group_id))?;
    if marked.is_empty() {
        return Ok(());
    }
    let (there, seen, autos) = t.stored(|tx| {
        Ok((
            members::of(tx, group_id)?,
            admissions::load(tx, group_id)?,
            trust::autos(tx, group_id)?,
        ))
    })?;
    let returned_at = returned_at.map(|epoch| i64::try_from(epoch).unwrap_or(i64::MAX));
    let mut resumed = Vec::new();
    marked.retain(|identity, mark| {
        let Some(c) = autos.get(identity) else {
            return false;
        };
        if c.request_id != mark.request_id || c.ended_at != Some(mark.at) {
            return false;
        }
        let is_theirs = |mailbox: &str| c.mailbox_id.as_deref().is_none_or(|m| m == mailbox);
        let member = there.iter().find(|m| m.identity == *identity);
        let mailbox = |i: &serde_json::Value| i["mailbox_id"].as_str().is_some_and(is_theirs);
        if !member.is_some_and(|m| m.instances.iter().any(mailbox)) {
            return true;
        }
        let added = seen.all().iter().any(|a| {
            a.in_group
                && a.instance.identity == *identity
                && is_theirs(&a.instance.mailbox_id)
                && returned_at.is_some_and(|epoch| a.since > epoch)
        });
        if !added {
            resumed.push((c.clone(), mark.clone()));
        }
        false
    });
    t.stored(|tx| membership::set_ended_by_word(tx, group_id, &marked))?;
    let host = GroupsHost::new(t);
    for (mut c, mark) in resumed {
        c.ended_at = None;
        let held = host
            .connections(|h, tx| {
                trust::resume_auto(tx, group_id, &c.identity)?;
                let over = connections::ends_at(h, tx, &c)?.is_some_and(|ends| ends <= h.now());
                let reason = c.ending.clone().or(mark.then);
                let reason = reason.or_else(|| over.then(|| "lifetime".to_owned()));
                // Held as a whole already, if no instance is named.
                let all = c.ending.is_some() && c.instances.is_none();
                if let Some(reason) = &reason {
                    connections::end_now(h, tx, &c, reason, mark.whole || all)?;
                }
                Ok(reason.is_some())
            })
            .map_err(|e| host.failure(group_id, e))?;
        let data = json_object! {
            "rule": c.rule.as_str(),
            "group_id": group_id,
            "identity": c.identity.as_str(),
            "held": held,
        };
        t.emit(Some(group_id), "auto_connection_resumed", None, &data)?;
    }
    Ok(())
}

/// The group was confirmed: `by_word` marks those of the connections `before`
/// that ended by it. If the members confirmed it, nobody marked was there.
///
/// # Errors
///
/// The store's.
pub(in crate::node) fn mark<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    before: &Live,
    by_word: bool,
) -> Result<(), Failure> {
    let mut marked = BTreeMap::new();
    if by_word {
        marked = t.stored(|tx| membership::ended_by_word(tx, group_id))?;
        for (identity, c) in t.stored(|tx| trust::autos(tx, group_id))? {
            if let Some(at) = c.ended_at.filter(|_| before.contains_key(&identity)) {
                let request_id = c.request_id;
                let mark = EndedByWord {
                    request_id,
                    at,
                    then: None,
                    whole: false,
                };
                marked.insert(identity, mark);
            }
        }
    }
    t.stored(|tx| membership::set_ended_by_word(tx, group_id, &marked))
}

/// The members changed by a commit: whoever is there now was seen to be added,
/// so nothing goes on for them. Not in a group that isn't confirmed, which
/// [`resume`] looks at.
///
/// # Errors
///
/// The store's.
pub(in crate::node) fn added<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    t.stored(|tx| {
        if membership::is_unconfirmed(tx, group_id)? {
            return Ok(());
        }
        let mut marked = membership::ended_by_word(tx, group_id)?;
        if marked.is_empty() {
            return Ok(());
        }
        let there = members::of(tx, group_id)?;
        marked.retain(|identity, _| !there.iter().any(|m| m.identity == *identity));
        membership::set_ended_by_word(tx, group_id, &marked)
    })
}
