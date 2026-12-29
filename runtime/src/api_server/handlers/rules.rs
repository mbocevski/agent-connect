//! The human's standing rules: `GET /v0/trust/rules`, `GET`, `DELETE
//! /v0/trust/rules/{name}`, `POST /v0/trust/rules/preview`, `POST
//! /v0/trust/rules` and `POST /v0/trust/rules/{name}/disable`
//! (`ApiServer._rules`, `_rule`, `_rule_remove`, `_rule_preview`,
//! `_rule_commit`, `_rule_disable`). Each is the human's only: it takes the
//! human's proof from admission.

use super::{Request, Served, human_only, ready, refuse};
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::rules::DisableOptions;
use crate::tokens::Human;

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &[
    "_rules",
    "_rule",
    "_rule_preview",
    "_rule_commit",
    "_rule_disable",
    "_rule_remove",
];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &[
    "runtime-api-routes-rules.json",
    "runtime-api-routes-named.json",
];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static, const ALL: bool>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_rules" if ALL => list(node, req),
        "_rule" if ALL => get(node, req),
        "_rule_preview" if ALL => preview(node, req),
        "_rule_commit" if ALL => commit(node, req),
        "_rule_disable" if ALL => disable(node, req),
        "_rule_remove" if ALL => remove(node, req),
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

/// `GET /v0/trust/rules`.
pub(super) fn list<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    ready(node.trust_rules(human))
}

/// `GET /v0/trust/rules/{name}`.
pub(super) fn get<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    ready(node.trust_rule(human, req.params.path("name")))
}

/// `POST /v0/trust/rules/preview`.
pub(super) fn preview<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    ready(node.trust_rule_preview(human, &req.body))
}

/// `POST /v0/trust/rules`.
pub(super) fn commit<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    ready(node.trust_rule_commit(human, &req.body))
}

/// `DELETE /v0/trust/rules/{name}`.
pub(super) fn remove<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    ready(node.trust_rule_remove(human, req.params.path("name")))
}

/// The disable's flags, as `_rule_disable` reads them: only
/// `end_connections`, `withdraw_listing` and `withdraw`, each a boolean,
/// missing being `false`.
fn disable_options(body: &Json) -> Option<DisableOptions> {
    const FLAGS: [&str; 3] = ["end_connections", "withdraw_listing", "withdraw"];
    let Json::Object(members) = body else {
        return None;
    };
    if members.iter().any(|(k, _)| !FLAGS.contains(&k.as_str())) {
        return None;
    }
    let flag = |name: &str| match body.get(name) {
        None => Some(false),
        Some(Json::Bool(b)) => Some(*b),
        Some(_) => None,
    };
    Some(DisableOptions {
        end_connections: flag("end_connections")?,
        withdraw_listing: flag("withdraw_listing")?,
        withdraw: flag("withdraw")?,
    })
}

/// `POST /v0/trust/rules/{name}/disable`.
pub(super) fn disable<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    let Some(options) = disable_options(&req.body) else {
        return ready(Err(refuse(
            400,
            "bad_request",
            "the body takes only end_connections, withdraw_listing and withdraw, booleans",
        )));
    };
    Box::pin(node.trust_rule_disable(human, req.params.path("name"), options))
}
