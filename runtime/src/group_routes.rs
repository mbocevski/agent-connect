//! What the local API's policy, role and owner routes ask of the group
//! service for a request (`ApiServer._policy`, `_role`, `_owner` and
//! `AgentApi.set_policy`): the caller's and the body's checks, in the
//! Python handlers' order and with their answers. What the call then does
//! is [`crate::groups`]'s.
//!
//! - **Policy.** The human changes any field (the group service reads
//!   them, `policy_changes`). The agent may only turn `require_verified`
//!   on, which tightens the gate (SPEC §10.4): any other field, or turning
//!   it off, is the human's (`403 human_only`).
//! - **Role**, **owner** and a member's **removal** are the human's alone;
//!   the node's methods take its proof.

use std::collections::BTreeSet;

use crate::errors::{ApiError, status_for};
use crate::groups::GroupError;
use crate::pyjson::Json;

/// What a policy request asks for.
#[derive(Clone, Debug, PartialEq)]
pub enum PolicyCall {
    /// The human's change: the body's fields, as the group service reads
    /// them (`Engine.change_policy`).
    Human(Json),
    /// The agent's: turn `require_verified` on (`AgentApi.set_policy`).
    RequireVerified,
}

fn bad(message: impl Into<String>) -> ApiError {
    ApiError::new(400, "bad_request", message)
}

fn human_only(message: &str) -> ApiError {
    ApiError::new(403, "human_only", message)
}

fn members(body: &Json) -> &[(String, Json)] {
    match body {
        Json::Object(members) => members,
        _ => &[],
    }
}

/// `body[key]` as a string, `default` when it's absent (`_str`).
fn string(body: &Json, key: &str, default: Option<&str>) -> Result<String, ApiError> {
    match (body.get(key), default) {
        (Some(Json::String(s)), _) => Ok(s.clone()),
        (None, Some(d)) => Ok(d.to_owned()),
        _ => Err(bad(format!("{key} must be a string"))),
    }
}

/// `POST /v0/groups/{gid}/policy`'s request (`_policy`): `human` is the
/// caller's scope.
///
/// # Errors
///
/// `403 human_only` for an agent asking more than turning
/// `require_verified` on; `400 bad_request` for a value that isn't a
/// boolean.
pub fn policy_request(human: bool, body: &Json) -> Result<PolicyCall, ApiError> {
    if human {
        return Ok(PolicyCall::Human(body.clone()));
    }
    let fields = members(body);
    if fields.len() != 1 || fields[0].0 != "require_verified" {
        return Err(human_only(
            "changing the group policy needs the human token, except turning require_verified on",
        ));
    }
    match &fields[0].1 {
        Json::Bool(true) => Ok(PolicyCall::RequireVerified),
        Json::Bool(false) => Err(human_only("relaxing verification needs the human token")),
        _ => Err(bad("require_verified must be a boolean")),
    }
}

/// `POST /v0/groups/{gid}/members/{identity}/role`'s request (`_role`):
/// the role asked for.
///
/// # Errors
///
/// `400 bad_request` for a role that isn't a string.
pub fn role_request(body: &Json) -> Result<String, ApiError> {
    string(body, "role", None)
}

/// `POST /v0/groups/{gid}/owner`'s request (`_owner`): the new owner, and
/// whether the old one stays an admin (`keep_admin`, by default).
///
/// # Errors
///
/// `400 bad_request` for a `keep_admin` that isn't a boolean, then for an
/// identity that isn't a string.
pub fn owner_request(body: &Json) -> Result<(String, bool), ApiError> {
    let keep = match body.get("keep_admin") {
        None => true,
        Some(Json::Bool(b)) => *b,
        Some(_) => return Err(bad("keep_admin must be a boolean")),
    };
    Ok((string(body, "identity", None)?, keep))
}

/// `POST /v0/groups/{gid}/members/{identity}/remove`'s request (`_remove`):
/// the instances to remove, or `None` for the whole member (no
/// `instances`, or `null`).
///
/// # Errors
///
/// `400 bad_request` for `instances` that aren't a list of strings.
pub fn remove_request(body: &Json) -> Result<Option<Vec<String>>, ApiError> {
    match body.get("instances") {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Array(items)) => items
            .iter()
            .map(|i| match i {
                Json::String(s) => Ok(s.clone()),
                _ => Err(bad("instances must be a list of instance ids")),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(bad("instances must be a list of instance ids")),
    }
}

/// `POST /v0/groups/{gid}/removals/withdraw`'s request: whose removal, and
/// the mailbox of one instance, or `None` for the whole member.
///
/// # Errors
///
/// `400 bad_request` for an `identity` or a `mailbox_id` that isn't a string.
pub fn withdraw_request(body: &Json) -> Result<(String, Option<String>), ApiError> {
    let mailbox = match body.get("mailbox_id") {
        None | Some(Json::Null) => None,
        Some(Json::String(mailbox)) => Some(mailbox.clone()),
        Some(_) => return Err(bad("mailbox_id must be a string")),
    };
    Ok((string(body, "identity", None)?, mailbox))
}

/// What the human confirms of a group that this instance came back to: what
/// they were shown, and who they say has left it.
///
/// # Errors
///
/// `400 bad_request`.
pub fn confirm_resync_request(body: &Json) -> Result<(String, BTreeSet<String>), ApiError> {
    if matches!(body, Json::Object(fields) if fields.iter().any(|(k, _)| k != "shown" && k != "out"))
    {
        return Err(bad("only shown and out can be given"));
    }
    let shown = string(body, "shown", None)?;
    let named = |i: &Json| match i {
        Json::String(s) => Some(s.clone()),
        _ => None,
    };
    let out = match body.get("out") {
        None | Some(Json::Null) => Some(BTreeSet::new()),
        Some(Json::Array(all)) => all.iter().map(named).collect(),
        Some(_) => None,
    };
    let out = out.ok_or_else(|| bad("out must be a list of identities"))?;
    Ok((shown, out))
}

/// What a leave does (`GroupService.leave`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeavePlan {
    /// This instance is the group's sole member: the group is gone at once
    /// (`left`), and the relay may delete it.
    Gone,
    /// A leave is already under way (`leaving`): nothing new.
    AlreadyLeaving,
    /// Start the leave (`leaving`): its flags, the `control.leave`
    /// notice and the leave proposal.
    Start,
}

fn refused(code: &str, message: &str) -> GroupError {
    GroupError::Refused(ApiError::new(status_for(code), code, message))
}

/// What `POST /v0/groups/{gid}/leave` does (`ApiServer._leave`,
/// `AgentApi.leave`, `Engine.leave`, `GroupService.leave`), each fact
/// read only when the ones before it haven't decided, in the Python's
/// order: whether the caller sees the group (`_visible`, the agent's view
/// for the human too); for an agent, whether the owner's close waits for
/// the human (`close_pending`, `409 human_decides`); the group active;
/// this instance its sole member; this owner bound to hand ownership over
/// first (`403 forbidden`); a leave already under way.
///
/// # Errors
///
/// The refusals above, or what reading a fact failed with.
#[allow(clippy::too_many_arguments)] // one fact each, read in order
pub fn leave_plan(
    human: bool,
    shown: impl FnOnce() -> Result<bool, GroupError>,
    close_pending: impl FnOnce() -> Result<bool, GroupError>,
    active: impl FnOnce() -> Result<bool, GroupError>,
    sole: impl FnOnce() -> Result<bool, GroupError>,
    must_transfer: impl FnOnce() -> Result<bool, GroupError>,
    leaving: impl FnOnce() -> Result<bool, GroupError>,
) -> Result<LeavePlan, GroupError> {
    if !shown()? {
        return Err(refused("not_found", "no such active group"));
    }
    if !human && close_pending()? {
        return Err(refused(
            "human_decides",
            "the owner asked everyone to leave: your human decides whether to",
        ));
    }
    if !active()? {
        return Err(refused("not_found", "no such active group"));
    }
    if sole()? {
        return Ok(LeavePlan::Gone);
    }
    if must_transfer()? {
        return Err(refused(
            "forbidden",
            "transfer ownership before leaving (SPEC 9.2)",
        ));
    }
    Ok(if leaving()? {
        LeavePlan::AlreadyLeaving
    } else {
        LeavePlan::Start
    })
}

/// What a create request asks for (`Engine.create_group`'s arguments).
#[derive(Clone, PartialEq)]
pub struct CreateCall {
    /// The group's name.
    pub name: String,
    /// Its purpose.
    pub purpose: String,
    /// The policy fields over the defaults (`policy_changes`), or none.
    pub policy: Option<Json>,
}

crate::redact::redacting_debug!(CreateCall {
    shown: [name, purpose],
    hidden: [policy],
});

/// `POST /v0/groups`'s request (`ApiServer._create_group`,
/// `AgentApi.create_group`): `human` is the caller's scope. The human's
/// non-empty `policy` is passed as it is (the group service reads it); the
/// agent may only ask for `require_verified`, a boolean, which tightens the
/// gate. An empty policy, or the agent's `require_verified: false`, is the
/// defaults.
///
/// # Errors
///
/// `400 bad_request` for a name or purpose that isn't a string, a policy
/// that isn't an object, or a `require_verified` that isn't a boolean;
/// `403 human_only` for the agent's policy beyond `require_verified`.
pub fn create_request(human: bool, body: &Json) -> Result<CreateCall, ApiError> {
    let name = string(body, "name", None)?;
    let purpose = string(body, "purpose", Some(""))?;
    let empty = Json::Object(Vec::new());
    let Json::Object(policy) = body.get("policy").unwrap_or(&empty) else {
        return Err(bad("policy must be an object"));
    };
    if human && !policy.is_empty() {
        return Ok(CreateCall {
            name,
            purpose,
            policy: Some(Json::Object(policy.clone())),
        });
    }
    if policy.iter().any(|(k, _)| k != "require_verified") {
        return Err(human_only(
            "a group policy beyond require_verified needs the human token",
        ));
    }
    let verified = match policy.iter().find(|(k, _)| k == "require_verified") {
        None | Some((_, Json::Bool(false))) => false,
        Some((_, Json::Bool(true))) => true,
        Some(_) => return Err(bad("require_verified must be a boolean")),
    };
    Ok(CreateCall {
        name,
        purpose,
        policy: verified.then(|| Json::Object(vec![("require_verified".into(), Json::Bool(true))])),
    })
}
