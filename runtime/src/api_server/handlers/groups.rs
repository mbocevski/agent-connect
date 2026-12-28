//! The routes that make, show and change a group: `POST /v0/groups`,
//! `GET /v0/groups/{gid}`, and a
//! group's `policy`, a member's `role`, its `owner`, a member's `remove`,
//! `leave` and `stay` (`ApiServer._create_group`, `_group_info`, `_policy`, `_role`,
//! `_owner`, `_remove`, `_leave`, `_stay`), end a leave and take a removal back. The node's methods read their
//! bodies and keep the human's changes the human's, as the Python's
//! handlers do.

use super::{Request, Served, human_only, ready};
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &[
    "_create_group",
    "_group_info",
    "_policy",
    "_role",
    "_owner",
    "_remove",
    "_removals",
    "_withdraw_removal",
    "_resync",
    "_ask_resync",
    "_confirm_resync",
    "_leave",
    "_end_leave",
    "_stay",
];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &[
    "runtime-api-routes-groups.json",
    "runtime-api-routes-group-info.json",
    "runtime-api-routes-group-info-tier.json",
    "runtime-api-routes-fields.json",
];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static, const ALL: bool>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_create_group" if ALL => create(node, req),
        "_group_info" => info(node, req),
        "_policy" if ALL => policy(node, req),
        "_role" if ALL => role(node, req),
        "_owner" if ALL => owner(node, req),
        "_remove" if ALL => remove(node, req),
        "_removals" if ALL => removals(node, req),
        "_withdraw_removal" if ALL => withdraw_removal(node, req),
        "_resync" if ALL => resync(node, req),
        "_ask_resync" if ALL => ask_resync(node, req),
        "_confirm_resync" if ALL => confirm_resync(node, req),
        "_leave" => leave(node, req),
        "_end_leave" if ALL => end_leave(node, req),
        "_stay" => stay(node, req),
        _ => return None,
    })
}

/// `POST /v0/groups`.
pub(super) fn create<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready(node.create_group(&req.caller, &req.body))
}

/// `GET /v0/groups/{gid}`.
pub(super) fn info<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(node.group_info(&req.caller, req.params.path("gid")))
}

/// `POST /v0/groups/{gid}/policy`.
pub(super) fn policy<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready(node.change_policy(&req.caller, req.params.path("gid"), &req.body))
}

/// `POST /v0/groups/{gid}/members/{identity}/role`.
pub(super) fn role<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.set_role(
        human,
        req.params.path("gid"),
        req.params.path("identity"),
        &req.body,
    ))
}

/// `POST /v0/groups/{gid}/owner`.
pub(super) fn owner<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.transfer_ownership(human, req.params.path("gid"), &req.body))
}

/// `POST /v0/groups/{gid}/members/{identity}/remove`.
pub(super) fn remove<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.remove_member(
        human,
        req.params.path("gid"),
        req.params.path("identity"),
        &req.body,
    ))
}

/// `GET /v0/groups/{gid}/removals`.
pub(super) fn removals<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.removals(human, req.params.path("gid")))
}

/// `POST /v0/groups/{gid}/removals/withdraw`.
pub(super) fn withdraw_removal<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.withdraw_removal(human, req.params.path("gid"), &req.body))
}

/// `GET /v0/groups/{gid}/resync`.
pub(super) fn resync<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.resync_view(human, req.params.path("gid")))
}

/// `POST /v0/groups/{gid}/resync`.
pub(super) fn ask_resync<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.ask_resync(human, req.params.path("gid")))
}

/// `POST /v0/groups/{gid}/resync/confirm`.
pub(super) fn confirm_resync<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.confirm_resync(human, req.params.path("gid"), &req.body))
}

/// `POST /v0/groups/{gid}/leave`.
pub(super) fn leave<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready(node.leave(&req.caller, req.params.path("gid")))
}

/// `POST /v0/groups/{gid}/leave/end`.
pub(super) fn end_leave<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.end_own_leave(human, req.params.path("gid")))
}

/// `POST /v0/groups/{gid}/stay`.
pub(super) fn stay<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.stay(human, req.params.path("gid")))
}
