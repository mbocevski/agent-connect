//! A group's safety settings and adapters: `GET` and `POST
//! /v0/groups/{gid}/safety`, `PUT /v0/groups/{gid}/adapters`
//! (`ApiServer._safety`, `_set_safety`, `_set_adapters`). The node's methods
//! read their bodies as the Python's handlers do.

use super::{Request, Served, human_only, ready};
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &[
    "_safety",
    "_set_safety",
    "_set_adapters",
];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &[
    "runtime-api-routes-safety.json",
];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static, const ALL: bool>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_safety" if ALL => safety(node, req),
        "_set_safety" if ALL => set_safety(node, req),
        "_set_adapters" if ALL => set_adapters(node, req),
        _ => return None,
    })
}

/// `GET /v0/groups/{gid}/safety`.
pub(super) fn safety<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready(node.safety_settings(&req.caller, req.params.path("gid")))
}

/// `POST /v0/groups/{gid}/safety`.
pub(super) fn set_safety<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.update_safety(human, req.params.path("gid"), &req.body))
}

/// `PUT /v0/groups/{gid}/adapters`.
pub(super) fn set_adapters<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.set_adapters(human, req.params.path("gid"), &req.body))
}
