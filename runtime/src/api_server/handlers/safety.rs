//! A group's safety settings and adapters: `GET` and `POST
//! /v0/groups/{gid}/safety`, `PUT /v0/groups/{gid}/adapters`
//! (`ApiServer._safety`, `_set_safety`, `_set_adapters`). The node's methods
//! read their bodies as the Python's handlers do.

use super::{Request, Served, human_only, ready};
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};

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
