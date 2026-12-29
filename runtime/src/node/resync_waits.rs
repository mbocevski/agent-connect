//! Telling the human that nobody can come back into their group until they
//! change something in it as its owner (`resync_waits`, ADR-014).
//!
//! A device that lost track of a group can be let back in only while every leaf
//! lists `ac_resync`. After an upgrade an instance lists it from its next commit
//! on, and makes an Update for that by itself ([`super::renewal`]). An owner's
//! doesn't while `succession` is set, as each commit of theirs ends a vote. So
//! the human is told, once for each group. It ends when the leaf lists it,
//! whichever commit brought that.

use agentconnect_core::policy::Role;

use super::group_timer::AGAIN_SECS;
use super::groups::GroupsHost;
use super::tx::InTx;
use crate::groups::LeaveTimeoutHost as _;
use crate::inbound::Failure;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::store::kv;

/// The event.
const EVENT: &str = "resync_waits";

/// Tell the human once if a way back waits for them; when to look again (unix
/// seconds). While what waited at the relay isn't handled, the policy may be an
/// old one, so nothing is told.
pub(super) fn tell<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<Option<i64>, Failure> {
    let groups = GroupsHost::new(t);
    let (me, instance) = (t.node.me(), t.node.instance().cert().instance_id_hex());
    let waits = groups
        .active_or_applying(group_id, |g, c| {
            if !g.own_leaf(c)?.lacks_resync {
                return Ok(Some(false));
            }
            let policy = g.policy()?;
            let owners = policy.role_of(&me) == Role::Owner && policy.succession.is_some();
            // Otherwise this instance's own Update brings it, also the one that
            // seals the votes.
            let unready = g.members_without_sealed_votes()?;
            let renews = !owners || unready.iter().any(|m| m.instance_id_hex() == instance);
            Ok((!renews && g.members()?.len() > 1).then_some(true))
        })
        .map_err(|e| groups.failure(group_id, e))?
        .flatten();
    let key = format!("resync-waits/{group_id}");
    let told = t.stored(|tx| kv::get(tx, &key))?.is_some();
    match waits {
        Some(false) if told => t.stored(|tx| kv::delete(tx, &key))?,
        Some(true) if !told => {
            if !groups.caught_up() {
                return Ok(Some(t.now_secs() + AGAIN_SECS));
            }
            t.emit(Some(group_id), EVENT, None, &Json::Object(Vec::new()))?;
            t.stored(|tx| kv::set(tx, &key, "1"))?;
        }
        _ => {}
    }
    Ok(None)
}
