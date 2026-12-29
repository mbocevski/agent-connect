//! What the human hears of the asking: that this instance asked, that nobody
//! will answer or did, and that it stops ([`crate::store::asking`]). And of the
//! return: who let it in, and what is different.

use std::collections::{BTreeMap, BTreeSet};

use agentconnect_core::encoding::b64;

use super::confirm::View;
use crate::inbound::Failure;
use crate::json_object;
use crate::node::Node;
use crate::node::api::resync::{Names, changes};
use crate::node::tx::InTx;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::resync::{GIVE_UP_SECS, UNANSWERED_SECS};
use crate::store::{asking, groups, invites, members, membership};

/// How long until what is counted while the runtime runs is looked at again at
/// the soonest: it is counted about once a minute.
const LOOK_SECS: i64 = 60;

/// Kept in [`asking::Asking::told`] once a request was out.
pub(super) const REQUESTED: &str = "requested";

/// Tell `kind` once while this instance asks `group_id`; `reason` is why.
fn once<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    (kind, reason): (&str, &str),
    data: impl FnOnce(&asking::Asking) -> Json,
) -> Result<(), Failure> {
    let Some(mut asked) = t.stored(|tx| asking::get(tx, group_id))? else {
        return Ok(());
    };
    if !asked.told.insert(reason.to_owned()) {
        return Ok(());
    }
    t.stored(|tx| asking::put(tx, group_id, &asked))?;
    let cause = format!("asking/{}/{reason}", asked.since);
    t.emit(Some(group_id), kind, Some(&cause), &data(&asked))
}

fn set_unable<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    unable: Option<(String, Vec<String>)>,
) -> Result<(), Failure> {
    t.stored(|tx| match asking::get(tx, group_id)? {
        Some(asked) if asked.unable != unable => {
            asking::put(tx, group_id, &asking::Asking { unable, ..asked })
        }
        _ => Ok(()),
    })
}

/// A request is out: somebody may answer it.
///
/// # Errors
///
/// The store's.
pub(super) fn requested<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    set_unable(t, group_id, None)?;
    once(t, group_id, ("resync_requested", REQUESTED), |asked| {
        json_object! {"since": asked.since}
    })
}

/// Nobody answered, or nobody will, for `reason`; `who` has to upgrade first.
///
/// # Errors
///
/// The store's.
pub(super) fn unanswered<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    reason: &str,
    who: &[String],
) -> Result<(), Failure> {
    let policy = t.stored(|tx| groups::get(tx, group_id))?.map(|g| g.policy);
    if !["no_answer", "given_up"].contains(&reason) {
        set_unable(t, group_id, Some((reason.to_owned(), who.to_vec())))?;
    }
    let own = policy.is_some_and(|p| p["owner"] == t.node.me().as_str());
    once(t, group_id, ("resync_unanswered", reason), |asked| {
        json_object! {
            "since": asked.since,
            "owner": own,
            "reason": reason,
            "members": Json::Array(who.iter().map(|i| Json::from(i.as_str())).collect()),
        }
    })
}

/// This instance's invites into the group, which a return closes, each with the
/// number of join requests that end with it: those that wait for the human, and
/// those that they approved and that aren't in yet.
///
/// # Errors
///
/// The store's.
pub(super) fn open_invites(
    tx: &dyn Tx,
    group_id: &str,
) -> Result<BTreeMap<String, u64>, StorageError> {
    let mut open = BTreeMap::new();
    for status in ["open", "registering"] {
        let of_group = invites::invites(tx, status)?.into_iter();
        let of_group = of_group.filter(|i| i.group_id == group_id);
        open.extend(of_group.map(|i| (i.invite_id, 0)));
    }
    if open.is_empty() {
        return Ok(open);
    }
    for status in ["pending", "approving"] {
        for request in invites::approvals(tx, status)? {
            if let Some(waiting) = open.get_mut(&request.invite_id) {
                *waiting += 1;
            }
        }
    }
    Ok(open)
}

/// This instance is back in the group, as `view` has it: the human hears who let
/// it in, what is different, and what it takes to confirm the group. The agent
/// hears that what it knew may not hold any more. `closed` are the invites of
/// before, and `doubted` let it into a copy that the human didn't trust.
///
/// # Errors
///
/// The store's.
pub(super) fn returned<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    view: Option<&View>,
    closed: &BTreeMap<String, u64>,
    doubted: Option<&str>,
) -> Result<(), Failure> {
    let (names, group, unconfirmed) = t.stored(|tx| {
        Ok((
            Names(members::of(tx, group_id)?),
            groups::get(tx, group_id)?,
            membership::is_unconfirmed(tx, group_id)?,
        ))
    })?;
    let policy = group.map_or(serde_json::Value::Null, |g| g.policy);
    let last = view.and_then(|v| v.last.as_ref());
    let before = last.and_then(|l| serde_json::to_value(&l.policy).ok());
    let differ = |of: &serde_json::Value| {
        let fields = view.into_iter().flat_map(|v| &v.changes.policy);
        Json::Object(fields.map(|f| (f.clone(), Json::from(&of[f]))).collect())
    };
    let closed = closed.iter().map(|(id, requests)| {
        json_object! {"invite_id": id.as_str(), "requests": *requests}
    });
    let ways = view.filter(|_| unconfirmed).map(|v| &v.ways);
    let names_of = |w: &crate::resync::ways::Ways| {
        Json::Array(w.names().into_iter().map(Json::from).collect())
    };
    let barred = view.map_or_else(BTreeSet::new, View::barred);
    let data = json_object! {
        "answered_by": last.map_or(Json::Null, |l| names.person(&l.answered_by.identity)),
        "answered_again": last.is_some_and(|l| doubted == Some(&*l.answered_by.identity)),
        "confirmed": !unconfirmed,
        "ways": ways.map_or_else(|| Json::Array(Vec::new()), names_of),
        "hint": ways.and_then(crate::resync::ways::Ways::hint).map_or(Json::Null, Json::from),
        "removing": Json::Array(barred.iter().map(|i| names.person(i)).collect()),
        "owner_after": Json::from(&policy["owner"]),
        "changes": view.and_then(|v| changes(v, &names)).unwrap_or(Json::Null),
        "policy_before": before.as_ref().map_or(Json::Null, differ),
        "policy_after": differ(&policy),
        "verification": "reset",
        "invites_closed": Json::Array(closed.collect()),
    };
    // One that the store lost after the core confirmed the group has no number.
    let cause = last.map(|l| format!("return/{}", b64(&l.request)));
    t.emit(Some(group_id), "group_resynced", cause.as_deref(), &data)?;
    t.emit(
        Some(group_id),
        "resynced",
        cause.as_deref(),
        &Json::Object(Vec::new()),
    )
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Tell of each group that nobody answered for within a day, and stop asking
    /// after [`GIVE_UP_SECS`]: what waits for the way back fails then. When the
    /// next is due (unix seconds).
    pub(in crate::node) fn look_at_asking(&self, now: i64) -> Result<Option<i64>, Failure> {
        let asked = self.tx(|tx| {
            let mut found = Vec::new();
            for group in groups::all(tx)?.into_iter().filter(super::fell_out) {
                if let Some(asked) = asking::get(tx, &group.group_id)?.filter(|a| !a.over) {
                    found.push((group.group_id, asked));
                }
            }
            Ok(found)
        })?;
        let mut next: Option<i64> = None;
        for (group_id, asked) in asked {
            if asked.ran >= GIVE_UP_SECS {
                self.transact(None, |t| {
                    unanswered(t, &group_id, "given_up", &[])?;
                    t.stored(|tx| {
                        if let Some(mut asked) = asking::get(tx, &group_id)? {
                            asked.over = true;
                            asking::put(tx, &group_id, &asked)?;
                        }
                        Ok(())
                    })?;
                    t.wake_outbox();
                    Ok(())
                })?;
                continue;
            }
            let until = if asked.ran >= UNANSWERED_SECS {
                self.transact(None, |t| unanswered(t, &group_id, "no_answer", &[]))?;
                GIVE_UP_SECS
            } else {
                UNANSWERED_SECS
            };
            let due = now.saturating_add((until - asked.ran).max(LOOK_SECS));
            next = Some(next.map_or(due, |n| n.min(due)));
        }
        Ok(next)
    }
}
