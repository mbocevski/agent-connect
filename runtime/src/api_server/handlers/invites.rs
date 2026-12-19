//! The invite routes: `POST /v0/groups/{gid}/invites`, `DELETE
//! /v0/invites/{invite_id}`, `POST /v0/invites/inspect` and `POST
//! /v0/invites/accept` (`ApiServer._create_invite`, `_revoke`, `_inspect`,
//! `_accept`). The node's methods read their bodies and tell the human's
//! requests from the agent's, as the Python's handlers do.

use super::{Request, Served};
use crate::node::Node;
use crate::platform::{Timer, Transport};

/// `POST /v0/groups/{gid}/invites`.
pub(super) fn create<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(node.create_invite(&req.caller, req.params.path("gid"), &req.body))
}

/// `DELETE /v0/invites/{invite_id}`.
pub(super) fn revoke<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(node.revoke_invite(&req.caller, req.params.path("invite_id")))
}

/// `POST /v0/invites/inspect`.
pub(super) fn inspect<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(node.inspect_invite(&req.caller, &req.body))
}

/// `POST /v0/invites/accept`.
pub(super) fn accept<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(node.accept_invite(&req.caller, &req.body))
}
