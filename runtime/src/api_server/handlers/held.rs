//! What waits for the human: `GET /v0/approvals`, and a held message's
//! `GET /v0/approvals/messages/{hid}`, `.../approve` and `.../reject`
//! (`ApiServer._list_approvals`, `_held_message`, `_approve_message`,
//! `_reject_message`). The held message routes are the human's only, by
//! the proof from admission; the list is either caller's, the agent's
//! holding its own held sends only.

use super::{Request, Served, human_only, ready};
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &[
    "_list_approvals",
    "_held_message",
    "_approve_message",
    "_reject_message",
];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &["runtime-api-routes-held.json"];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static, const ALL: bool>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_list_approvals" if ALL => list(node, req),
        "_held_message" if ALL => message(node, req),
        "_approve_message" if ALL => approve(node, req),
        "_reject_message" if ALL => reject(node, req),
        _ => return None,
    })
}

/// `GET /v0/approvals`.
pub(super) fn list<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready(node.approvals_list(&req.caller))
}

/// `GET /v0/approvals/messages/{hid}`.
pub(super) fn message<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.held_message(human, req.params.path("hid")))
}

/// `POST /v0/approvals/messages/{hid}/approve`.
pub(super) fn approve<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.approve_message(human, req.params.path("hid")))
}

/// `POST /v0/approvals/messages/{hid}/reject`.
pub(super) fn reject<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.reject_message(human, req.params.path("hid")))
}
