//! What serves each bound route on the node: the table's handler name,
//! mapped to the node method behind it, as the Python's `ApiServer` maps
//! its `_name` to a method. A handler reads its parameters and body as the
//! Python's does ([`params`](super::params)) and answers the node's JSON or
//! its [`ApiError`].
//!
//! Each group of routes has a module of its own; [`serve`] dispatches to
//! it. A name it doesn't know is not on the node yet, and its route answers
//! `501 not_ported`.

mod reads;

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
    #[expect(dead_code, reason = "no bound route takes a body yet")]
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
];

/// A refusal of `status`, `code` and `message`.
fn refuse(status: u16, code: &str, message: &str) -> ApiError {
    ApiError::new(status, code, message)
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
}
