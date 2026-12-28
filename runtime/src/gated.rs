//! SPEC §10.4's gate on deliveries (`Engine._gated`): whether a group's
//! messages wait in the inbox instead of reaching the agent.
//!
//! - A group hidden from the agent (an approved knock's, until the knocker
//!   is in) holds its deliveries, unless it is the restricted tier's, whose
//!   agent sees it.
//! - With `require_verified`, they wait until the human verified the group
//!   (`verification_holds`: the trust state's `self` is `verified`). For an
//!   active group, the core's policy is the source of truth, and a policy
//!   the core can't read holds them (fail closed). For any other group, the
//!   stored policy's value counts, read as Python's `bool()` reads it.
//! - A group with no row, or no group, holds nothing.

use serde_json::{Map, Value};

use crate::policy::verification_holds;
use crate::pyjson::{Json, truthy};
use crate::store::GroupRow;

/// Whether `group` asks for its members to be verified before its messages
/// reach the agent. `core_required` is as in [`gated`]. A group that
/// ended while it was out of sync counts as asking, whatever its stored policy
/// says.
pub fn requires_verified(g: &GroupRow, core_required: impl FnOnce() -> Option<bool>) -> bool {
    if g.status == "active" {
        core_required().unwrap_or(true)
    } else {
        g.out_of_sync
            || g.policy
                .get("require_verified")
                .is_some_and(|v| truthy(&Json::from(v)))
    }
}

/// Whether `group`'s deliveries wait (`_gated`).
///
/// - `core_required` is the core's policy's `require_verified` for the
///   group, or `None` when the core can't read it. It is asked only of an
///   active group.
/// - `trust_state` is the group's trust state (`trust_state`), asked only
///   when the rest doesn't decide.
///
/// # Errors
///
/// What `trust_state` fails with.
pub fn gated<E>(
    group: Option<&GroupRow>,
    core_required: impl FnOnce() -> Option<bool>,
    trust_state: impl FnOnce() -> Result<Map<String, Value>, E>,
) -> Result<bool, E> {
    let Some(g) = group else {
        return Ok(false);
    };
    // Hidden from the agent and not the tier's agent's to see
    // (`hidden_from_agent` and not `visible_to_restricted`).
    let hidden_from_agent = g.hidden || g.tier;
    let visible_to_restricted = g.tier && !g.hidden;
    if hidden_from_agent && !visible_to_restricted {
        return Ok(true);
    }
    let required = requires_verified(g, core_required);
    Ok(verification_holds(required, &trust_state()?))
}
