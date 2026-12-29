//! Whom the human was removing when this instance fell out of sync goes first
//! once the group is confirmed (ADR-014): until they are out, nothing else goes
//! to a group that they can still read, whoever wanted it.

use std::collections::{BTreeMap, BTreeSet};

use agentconnect_core::group::MemberInfo;

use crate::groups::PolicyHost as _;
use crate::inbound::Failure;
use crate::json_object;
use crate::node::groups::GroupsHost;
use crate::node::tx::InTx;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::store::{membership, outbox};

/// The members in the group whose removal is noted: their instances that are to
/// go, in hex, or `None` for all of them.
type Open = BTreeMap<String, Option<BTreeSet<String>>>;

fn open<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<Open, Failure> {
    let host = GroupsHost::new(t);
    let read = host.with_group(group_id, |group, client| {
        let members = group.members()?;
        let mut open = Open::new();
        for noted in group.noted_removals(client)? {
            let theirs = members.iter().filter(|m| m.identity == noted.identity);
            let named =
                theirs.filter(|m| noted.mailbox.as_ref().is_none_or(|n| *n == m.mailbox_id));
            let named: BTreeSet<String> = named.map(MemberInfo::instance_id_hex).collect();
            if named.is_empty() {
                continue;
            }
            let entry = open
                .entry(noted.identity)
                .or_insert_with(|| Some(BTreeSet::new()));
            match (entry.as_mut(), noted.mailbox) {
                (Some(some), Some(_)) => some.extend(named),
                _ => *entry = None,
            }
        }
        Ok(open)
    });
    read.map_err(|e| host.failure(group_id, e))
}

/// The group was just confirmed: each removal that is still open is queued, if
/// it isn't, and holds everything else back.
///
/// # Errors
///
/// The store's, or the core's.
pub(in crate::node) fn goes_first<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    let open = open(t, group_id)?;
    t.stored(|tx| membership::set_removal_first(tx, group_id, !open.is_empty()))?;
    let host = GroupsHost::new(t);
    for (identity, instances) in open {
        if !t
            .stored(|tx| outbox::queued_removals(tx, group_id, &identity))?
            .is_empty()
        {
            continue;
        }
        let intent = match instances {
            None => json_object! {"type": "remove", "identity": identity},
            Some(ids) => json_object! {
                "type": "remove_instances",
                "identity": identity,
                "instances": Json::Array(ids.into_iter().map(Json::String).collect()),
            },
        };
        host.enqueue_commit(group_id, &json_object! {"intent": intent})
            .map_err(|e| host.failure(group_id, e))?;
    }
    Ok(())
}

/// The members or the noted removals changed: what waited goes once none is
/// open. Not while the group isn't confirmed, as whoever is missing from it may
/// be in the real one.
///
/// # Errors
///
/// The store's, or the core's.
pub(in crate::node) fn settle<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    let waits = t.stored(|tx| {
        Ok(membership::is_removal_first(tx, group_id)?
            && !membership::is_unconfirmed(tx, group_id)?)
    })?;
    if waits && open(t, group_id)?.is_empty() {
        t.stored(|tx| membership::set_removal_first(tx, group_id, false))?;
        t.wake_outbox();
    }
    Ok(())
}
