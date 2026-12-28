//! What the human hears of the asking: that this instance asked, that nobody
//! will answer or did, and that it stops ([`crate::store::asking`]).

use crate::inbound::Failure;
use crate::json_object;
use crate::node::Node;
use crate::node::tx::InTx;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::resync::{GIVE_UP_SECS, UNANSWERED_SECS};
use crate::store::{asking, groups};

/// How long until what is counted while the runtime runs is looked at again at
/// the soonest: it is counted about once a minute.
const LOOK_SECS: i64 = 60;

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

/// A request is out.
///
/// # Errors
///
/// The store's.
pub(super) fn requested<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    once(t, group_id, ("resync_requested", "requested"), |asked| {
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
