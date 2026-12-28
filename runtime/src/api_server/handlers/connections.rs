//! The connections standing rules made, and introductions:
//! `GET /v0/trust/connections`, `POST /v0/trust/connections/revoke` and
//! `.../revoke-introduced`, `POST /v0/trust/agent-introductions` and `POST
//! /v0/groups/{gid}/introductions` (`ApiServer._trust_connections`,
//! `_trust_revoke`, `_trust_revoke_introduced`, `_agent_introductions`,
//! `_introduce`). Each body is read as the Python's handler reads it, with
//! its messages.

use super::{Request, Served, human_only, ready, refuse};
use crate::errors::ApiError;
use crate::introductions::Asker;
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &[
    "_trust_connections",
    "_trust_revoke",
    "_trust_revoke_introduced",
    "_agent_introductions",
    "_introduce",
];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &[
    "runtime-api-routes-connections.json",
];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static, const ALL: bool>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_trust_connections" if ALL => list(node, req),
        "_trust_revoke" if ALL => revoke(node, req),
        "_trust_revoke_introduced" if ALL => revoke_introduced(node, req),
        "_agent_introductions" if ALL => agent_introductions(node, req),
        "_introduce" if ALL => introduce(node, req),
        _ => return None,
    })
}

fn bad(message: &str) -> ApiError {
    refuse(400, "bad_request", message)
}

/// The body's keys, as a set.
fn keys(body: &Json) -> Vec<&str> {
    match body {
        Json::Object(members) => members.iter().map(|(k, _)| k.as_str()).collect(),
        _ => Vec::new(),
    }
}

/// `GET /v0/trust/connections`.
pub(super) fn list<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.trust_connections(human))
}

/// `POST /v0/trust/connections/revoke`: `group_id`, optionally
/// `identity` (strings), `all_instances` and `abandon` (booleans).
pub(super) fn revoke<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    let b = &req.body;
    let flag = |name: &str| match b.get(name) {
        None => Some(false),
        Some(Json::Bool(v)) => Some(*v),
        Some(_) => None,
    };
    let identity = match b.get("identity") {
        None | Some(Json::Null) => Some(None),
        Some(Json::String(s)) => Some(Some(s.as_str())),
        Some(_) => None,
    };
    let (Some(Json::String(group_id)), Some(identity), Some(whole), Some(abandon)) = (
        b.get("group_id"),
        identity,
        flag("all_instances"),
        flag("abandon"),
    ) else {
        return ready(Err(bad(
            "group_id, optionally identity (strings), all_instances and abandon (booleans)",
        )));
    };
    ready(node.trust_revoke(human, group_id, identity, whole, abandon))
}

/// `POST /v0/trust/connections/revoke-introduced`: exactly `introducer`, a
/// string, and `expect`, a list of group ids.
pub(super) fn revoke_introduced<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    let b = &req.body;
    let mut names = keys(b);
    names.sort_unstable();
    names.dedup();
    let expect: Option<Vec<String>> = match b.get("expect") {
        Some(Json::Array(items)) => items
            .iter()
            .map(|g| match g {
                Json::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => None,
    };
    let (true, Some(Json::String(introducer)), Some(expect)) = (
        names == ["expect", "introducer"],
        b.get("introducer"),
        expect,
    ) else {
        return ready(Err(bad(
            "the body is introducer, a string, and expect, a list of group ids",
        )));
    };
    ready(node.trust_revoke_introduced(human, introducer, &expect))
}

/// `POST /v0/trust/agent-introductions`: exactly `group_id`, a string, and
/// `allow`, a boolean.
pub(super) fn agent_introductions<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    let b = &req.body;
    let mut names = keys(b);
    names.sort_unstable();
    names.dedup();
    let (true, Some(Json::String(group_id))) = (names == ["allow", "group_id"], b.get("group_id"))
    else {
        return ready(Err(bad("the body is group_id, a string, and allow")));
    };
    let Some(Json::Bool(allow)) = b.get("allow") else {
        return ready(Err(bad("allow is true or false")));
    };
    ready(node.agent_introductions(human, group_id, *allow))
}

/// `POST /v0/groups/{gid}/introductions`: `identity`, a string, and
/// optionally `confirm_stale`, a boolean; the human's, or the agent's.
pub(super) fn introduce<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let b = &req.body;
    let only_known = keys(b)
        .iter()
        .all(|k| ["identity", "confirm_stale"].contains(k));
    let (true, Some(Json::String(identity))) = (only_known, b.get("identity")) else {
        return ready(Err(bad("the body is identity, a string")));
    };
    let confirm = match b.get("confirm_stale") {
        None => false,
        Some(Json::Bool(v)) => *v,
        Some(_) => return ready(Err(bad("confirm_stale is true or false"))),
    };
    let asker = match &req.caller {
        Caller::Human(human) => Asker::Human(human),
        Caller::Agent => Asker::Agent,
        // The router's admission refuses the restricted tier here first.
        Caller::Restricted => {
            return ready(Err(refuse(404, "not_found", "no such endpoint")));
        }
    };
    ready(node.introduce(asker, req.params.path("gid"), identity, confirm))
}
