//! The reads: `GET /v0/status`, `/v0/groups`, `/v0/audit`,
//! `/v0/groups/{gid}/transcript` and `/v0/events` as JSON (`ApiServer._status`,
//! `_list_groups`, `_audit`, `_transcript`, `_events`).
//!
//! The event stream (`Accept: text/event-stream`) isn't served by the node
//! yet: such a request answers `501 not_ported`.

use super::{Request, Served, human_only, ready, refuse};
use crate::api_server::params::query_int;
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &[
    "_status",
    "_list_groups",
    "_audit",
    "_transcript",
    "_events",
];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &[
    "runtime-api-routes-reads.json",
];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_status" => status(node, req),
        "_list_groups" => list_groups(node, req),
        "_audit" => audit(node, req),
        "_transcript" => transcript(node, req),
        "_events" => events(node, req),
        _ => return None,
    })
}

/// `GET /v0/status`.
pub(super) fn status<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready(node.status(&req.caller))
}

/// `GET /v0/groups`.
pub(super) fn list_groups<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready(node.list_groups(&req.caller))
}

/// `GET /v0/audit`: `after` read first, as the Python's handler reads it.
pub(super) fn audit<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready((|| {
        let after = query_int(&req.params, "after")?;
        let Caller::Human(human) = &req.caller else {
            return Err(human_only());
        };
        node.audit(human, req.params.non_empty("group"), after)
    })())
}

/// `GET /v0/groups/{gid}/transcript`.
pub(super) fn transcript<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready((|| {
        let after = query_int(&req.params, "after")?;
        let Caller::Human(human) = &req.caller else {
            return Err(human_only());
        };
        node.transcript(human, req.params.path("gid"), after)
    })())
}

/// `GET /v0/events`, as JSON; the stream isn't on the node yet.
pub(super) fn events<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    if req.accept.contains("text/event-stream") {
        return ready(Err(refuse(
            501,
            "not_ported",
            "the event stream isn't served by the node yet",
        )));
    }
    ready(node.events(
        &req.caller,
        req.params.get("after"),
        req.params.non_empty("group"),
    ))
}
