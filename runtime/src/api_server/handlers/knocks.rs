//! The knocker's side and the human's owner-domain claim: `POST
//! /v0/knocks/inspect`, `POST /v0/knocks`, `GET /v0/knocks`, and `GET` and
//! `POST /v0/trust/claim-domain` (`ApiServer._knock_inspect`, `_knock`,
//! `_knocks`, `_claimed_domain`, `_claim_domain`). The node's methods read
//! their bodies as the Python's handlers do; the claim is the human's.

use super::{Request, Served, human_only, ready};
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &[
    "_knock_inspect",
    "_knock",
    "_knocks",
    "_claimed_domain",
    "_claim_domain",
];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &["runtime-api-routes-knocks.json"];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_knock_inspect" => inspect(node, req),
        "_knock" => knock(node, req),
        "_knocks" => list(node, req),
        "_claimed_domain" => claimed_domain(node, req),
        "_claim_domain" => claim_domain(node, req),
        _ => return None,
    })
}

/// `POST /v0/knocks/inspect`.
pub(super) fn inspect<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(node.knock_inspect(&req.caller, &req.body))
}

/// `POST /v0/knocks`.
pub(super) fn knock<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(node.knock(&req.caller, &req.body))
}

/// `GET /v0/knocks`.
pub(super) fn list<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready(node.knocks(&req.caller))
}

/// `GET /v0/trust/claim-domain`.
pub(super) fn claimed_domain<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.claimed_domain(human))
}

/// `POST /v0/trust/claim-domain`.
pub(super) fn claim_domain<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.claim_domain(human, &req.body))
}
