//! A group's messages and its floor: `POST /v0/groups/{gid}/messages` and
//! `POST /v0/groups/{gid}/floor` (`ApiServer._send`, `_floor`). Either
//! token: the human's sends and grants as the human, the agent's (and, for
//! a message, the restricted tier's agent's) as the agent, in a group it
//! sees.

use super::{Request, Served, ready, refuse};
use crate::errors::ApiError;
use crate::node::Node;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &["_send", "_floor"];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &["runtime-api-routes-messages.json"];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static, const ALL: bool>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_send" => send(node, req),
        "_floor" if ALL => floor(node, req),
        _ => return None,
    })
}

fn bad(message: &str) -> ApiError {
    refuse(400, "bad_request", message)
}

/// `POST /v0/groups/{gid}/messages`: the body's fields are read by the
/// node's send path, in the Python's order.
pub(super) fn send<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready(node.send_message(&req.caller, req.params.path("gid"), &req.body))
}

/// `POST /v0/groups/{gid}/floor`: `holder`, an identity or `null`, which
/// the body must hold.
pub(super) fn floor<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let holder = match req.body.get("holder") {
        None => return ready(Err(bad("holder is required (an identity or null)"))),
        Some(Json::Null) => None,
        Some(Json::String(holder)) => Some(holder.as_str()),
        Some(_) => return ready(Err(bad("holder must be an identity or null"))),
    };
    ready(node.grant_floor(&req.caller, req.params.path("gid"), holder))
}
