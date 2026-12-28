//! Telling the human that the others haven't been seen to follow this
//! instance's own changes (`changes_unseen`, ADR-014).
//!
//! A relay can accept a commit and pass it on to nobody, and members that are
//! offline look the same. So the group's details always show how many own
//! changes there are, since when, and who hasn't been heard since. The event
//! names nobody, as that changes, and comes twice at most for each stretch of silence: at [`QUIET_AT_KEYS`] leaf keys, and at
//! [`MAX_LEAVES`], from where on the core no longer keeps every key.

use agentconnect_core::ChangesUnseen;
use agentconnect_core::group::{Group, QUIET_AT_KEYS};
use agentconnect_core::resync::MAX_LEAVES;

use super::api::group_info::named;
use super::group_timer::AGAIN_SECS;
use super::groups::GroupsHost;
use super::tx::InTx;
use crate::groups::LeaveTimeoutHost as _;
use crate::inbound::Failure;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::store::kv;

/// The event.
const EVENT: &str = "changes_unseen";

fn number(n: impl TryInto<i64>) -> Json {
    Json::Number(n.try_into().unwrap_or(i64::MAX).into())
}

/// What the group's details show: who hasn't been heard only `to_human`, who
/// can ask or remove them. An agent has no use for it, and needn't know whose
/// devices are quiet.
pub(super) fn view(unseen: Option<ChangesUnseen>, to_human: bool) -> Json {
    unseen.map_or(Json::Null, |u| {
        let mut shown = fields(&u);
        if to_human {
            shown.push(("not_heard".into(), named(u.not_heard)));
        }
        Json::Object(shown)
    })
}

fn fields(unseen: &ChangesUnseen) -> Vec<(String, Json)> {
    vec![
        ("changes".into(), number(unseen.count)),
        ("since".into(), number(unseen.since)),
    ]
}

/// Tell the human if there are too many, once for each of the two numbers;
/// when to look again (unix seconds). While what waited at the relay isn't
/// handled, a sign of life may be among it, so nothing is told.
pub(super) fn tell<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<Option<i64>, Failure> {
    let groups = GroupsHost::new(t);
    let unseen = groups
        .active_or_applying(group_id, Group::changes_unseen)
        .map_err(|e| groups.failure(group_id, e))?
        .flatten(); // nothing to tell either while a leave or a removal is applied
    let key = format!("changes-unseen/{group_id}");
    let told = t.stored(|tx| kv::get(tx, &key))?;
    let Some(unseen) = unseen.filter(|u| u.leaf_keys >= QUIET_AT_KEYS) else {
        // The others followed most changes. An early one may be left if a
        // member that was there then is silent for good.
        if told.is_some() {
            t.stored(|tx| kv::delete(tx, &key))?;
        }
        return Ok(None);
    };
    let at_limit = unseen.leaf_keys >= MAX_LEAVES;
    // The first unseen change stays the same until the others follow it.
    let of = |limit| format!("{}/{limit}", unseen.first_epoch);
    let (many, full) = (of(QUIET_AT_KEYS), of(MAX_LEAVES));
    if told.is_some_and(|told| told == full || (told == many && !at_limit)) {
        return Ok(None);
    }
    if !groups.caught_up() {
        return Ok(Some(t.now_secs() + AGAIN_SECS));
    }
    let mut data = fields(&unseen);
    data.push(("at_limit".into(), Json::Bool(at_limit)));
    t.emit(Some(group_id), EVENT, None, &Json::Object(data))?;
    t.stored(|tx| kv::set(tx, &key, if at_limit { &full } else { &many }))?;
    Ok(None)
}

#[cfg(test)]
mod tests;
