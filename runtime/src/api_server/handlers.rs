//! What serves each bound route on the node: the table's handler name,
//! mapped to the node method behind it, as the Python's `ApiServer` maps
//! its `_name` to a method. A handler reads its parameters and body as the
//! Python's does ([`params`](super::params)) and answers the node's JSON or
//! its [`ApiError`].
//!
//! Each group of routes has a module of its own; [`serve`] dispatches to
//! it. A name it doesn't know is not on the node yet, and its route answers
//! `501 not_ported`.

mod connections;
mod groups;
mod invites;
mod reads;
mod rules;
mod safety;

use crate::errors::ApiError;
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::send::BoxFuture;

use super::params::Params;

/// A routed request, admitted, with its body read.
pub(super) struct Request<'r> {
    /// Who its token proved.
    pub caller: Caller<'r>,
    /// Its path's and query's parameters.
    pub params: Params<'r>,
    /// Its body, a JSON object.
    pub body: Json,
    /// Its `Accept` header.
    pub accept: &'r str,
}

/// What a route answers: its JSON, or a refusal.
pub(super) type Served<'a> = BoxFuture<'a, Result<Json, ApiError>>;

/// The bound route `handler`, run on `node` for `req`; `None` for a name
/// that isn't bound.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_status" => reads::status(node, req),
        "_list_groups" => reads::list_groups(node, req),
        "_audit" => reads::audit(node, req),
        "_transcript" => reads::transcript(node, req),
        "_events" => reads::events(node, req),
        "_safety" => safety::safety(node, req),
        "_set_safety" => safety::set_safety(node, req),
        "_set_adapters" => safety::set_adapters(node, req),
        "_create_invite" => invites::create(node, req),
        "_revoke" => invites::revoke(node, req),
        "_inspect" => invites::inspect(node, req),
        "_accept" => invites::accept(node, req),
        "_create_group" => groups::create(node, req),
        "_group_info" => groups::info(node, req),
        "_policy" => groups::policy(node, req),
        "_role" => groups::role(node, req),
        "_owner" => groups::owner(node, req),
        "_remove" => groups::remove(node, req),
        "_leave" => groups::leave(node, req),
        "_stay" => groups::stay(node, req),
        "_rules" => rules::list(node, req),
        "_rule" => rules::get(node, req),
        "_rule_preview" => rules::preview(node, req),
        "_rule_commit" => rules::commit(node, req),
        "_rule_disable" => rules::disable(node, req),
        "_rule_remove" => rules::remove(node, req),
        "_trust_connections" => connections::list(node, req),
        "_trust_revoke" => connections::revoke(node, req),
        "_trust_revoke_introduced" => connections::revoke_introduced(node, req),
        "_agent_introductions" => connections::agent_introductions(node, req),
        "_introduce" => connections::introduce(node, req),
        _ => return None,
    })
}

/// The handler names [`serve`] knows.
#[cfg(test)]
pub(super) const SERVED: &[&str] = &[
    "_status",
    "_list_groups",
    "_audit",
    "_transcript",
    "_events",
    "_safety",
    "_set_safety",
    "_set_adapters",
    "_create_invite",
    "_revoke",
    "_inspect",
    "_accept",
    "_create_group",
    "_group_info",
    "_policy",
    "_role",
    "_owner",
    "_remove",
    "_leave",
    "_stay",
    "_rules",
    "_rule",
    "_rule_preview",
    "_rule_commit",
    "_rule_disable",
    "_rule_remove",
    "_trust_connections",
    "_trust_revoke",
    "_trust_revoke_introduced",
    "_agent_introductions",
    "_introduce",
];

/// A refusal of `status`, `code` and `message`.
fn refuse(status: u16, code: &str, message: &str) -> ApiError {
    ApiError::new(status, code, message)
}

/// A human-only route reached without the human's proof: the router's
/// admission refuses that first, so this answers as it would.
fn human_only() -> ApiError {
    refuse(403, "human_only", "this operation needs the human token")
}

/// An answer that is ready.
fn ready<'a>(answer: Result<Json, ApiError>) -> Served<'a> {
    Box::pin(std::future::ready(answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the router lists as bound is exactly what is served here.
    #[test]
    fn the_bound_names_are_the_served_ones() {
        let mut served = SERVED.to_vec();
        served.sort_unstable();
        let mut bound = super::super::router::BOUND.to_vec();
        bound.sort_unstable();
        assert_eq!(served, bound);
    }

    /// A human-only route reached by the agent or the restricted tier's
    /// agent (the router's admission refuses that first) is refused by its
    /// handler too, `403 human_only`, before the node is asked anything.
    #[tokio::test]
    async fn a_human_only_handler_refuses_any_other_caller() {
        let (_dir, node, _) = crate::node::test_support::node();
        let human_only: Vec<_> = super::super::routes::table()
            .iter()
            .filter(|e| e.human && SERVED.contains(&e.handler.as_str()))
            .collect();
        assert_ne!(human_only.len(), 0, "a human-only route is served");
        for entry in human_only {
            let path: Vec<(String, String)> = entry
                .path
                .split('/')
                .filter_map(|s| s.strip_prefix('{')?.strip_suffix('}'))
                .map(|name| (name.to_owned(), "x".to_owned()))
                .collect();
            for caller in [Caller::Agent, Caller::Restricted] {
                let request = Request {
                    caller,
                    params: Params::new(&path, &[]),
                    body: Json::Object(Vec::new()),
                    accept: "",
                };
                let served = serve(&node, &entry.handler, &request).expect("bound");
                let refused = served.await.expect_err(&entry.handler);
                assert_eq!(
                    (refused.status, refused.code.as_str()),
                    (403, "human_only"),
                    "{}",
                    entry.handler
                );
            }
        }
    }
}
