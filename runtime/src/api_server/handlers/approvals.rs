//! The human's decisions on join requests and knocks: `POST
//! /v0/approvals/{rid}/approve` and `POST /v0/approvals/{rid}/reject`
//! (`ApiServer._approve`, `_reject`). Each is the human's only: it takes the
//! human's proof from admission.

use crate::api_server::params::opt_str;
use super::{Request, Served, human_only, ready};
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};
use crate::tokens::Human;

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &["_approve", "_reject"];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &["runtime-api-routes-approvals.json"];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static, const ALL: bool>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_approve" if ALL => approve(node, req),
        "_reject" if ALL => reject(node, req),
        _ => return None,
    })
}

/// The human's proof, or the refusal the router's admission gives first.
fn human<'a>(req: &'a Request<'a>) -> Option<&'a Human<'a>> {
    match &req.caller {
        Caller::Human(human) => Some(human),
        _ => None,
    }
}

/// `POST /v0/approvals/{rid}/approve`: `purpose` and `device_key`, if given,
/// must be text.
fn approve<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    let purpose = match opt_str(&req.body, "purpose") {
        Ok(purpose) => purpose,
        Err(e) => return ready(Err(e)),
    };
    let device_key = match opt_str(&req.body, "device_key") {
        Ok(device_key) => device_key,
        Err(e) => return ready(Err(e)),
    };
    let rid = req.params.path("rid");
    ready(match device_key {
        Some(device_key) => node.approve_device(human, rid, purpose.as_deref(), &device_key),
        None => node.approve(human, rid, purpose.as_deref()),
    })
}

/// `POST /v0/approvals/{rid}/reject`.
fn reject<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    ready(node.reject(human, req.params.path("rid")))
}
