//! The knocker's side and the human's owner-domain claim: `POST
//! /v0/knocks/inspect`, `POST /v0/knocks`, `GET /v0/knocks`, and `GET` and
//! `POST /v0/trust/claim-domain` (`ApiServer._knock_inspect`, `_knock`,
//! `_knocks`, `_claimed_domain`, `_claim_domain`). The node's methods read
//! their bodies as the Python's handlers do; the claim is the human's. And
//! whom the human blocks: `GET` and `POST /v0/trust/blocks`, and `DELETE
//! /v0/trust/blocks/{identity}`, the human's only.

use super::{Request, Served, human_only, ready, refuse};
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &[
    "_knock_inspect",
    "_knock",
    "_knocks",
    "_claimed_domain",
    "_claim_domain",
    "_blocks",
    "_block",
    "_unblock",
];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &["runtime-api-routes-knocks.json", "runtime-api-routes-blocks.json"];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static, const ALL: bool>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_knock_inspect" if ALL => inspect(node, req),
        "_knock" if ALL => knock(node, req),
        "_knocks" if ALL => list(node, req),
        "_claimed_domain" if ALL => claimed_domain(node, req),
        "_claim_domain" if ALL => claim_domain(node, req),
        "_blocks" if ALL => blocks(node, req),
        "_block" if ALL => block(node, req),
        "_unblock" if ALL => unblock(node, req),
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

/// `GET /v0/trust/blocks`.
pub(super) fn blocks<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.blocks(human))
}

/// `POST /v0/trust/blocks`: `identity` (a string) and nothing else.
pub(super) fn block<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    let identity = match &req.body {
        Json::Object(members) => match &members[..] {
            [(key, Json::String(identity))] if key == "identity" => identity,
            _ => return ready(Err(refuse(400, "bad_request", "the body takes identity"))),
        },
        _ => return ready(Err(refuse(400, "bad_request", "the body takes identity"))),
    };
    ready(node.block(human, identity))
}

/// `DELETE /v0/trust/blocks/{identity}`.
pub(super) fn unblock<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.unblock(human, req.params.path("identity")))
}
