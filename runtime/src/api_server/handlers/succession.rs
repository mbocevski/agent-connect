//! A group's owner succession (ADR-008): `GET /v0/groups/{gid}/succession`
//! and `POST /v0/groups/{gid}/succession/{vote,withdraw,present}`
//! (`ApiServer._succession`, `_succession_vote`, `_succession_withdraw`,
//! `_succession_present`), the human's alone. The vote's body is read as the
//! Python's handler reads it; the node's methods do the rest.

use super::{Request, Served, human_only, ready};
use crate::errors::ApiError;
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;

use super::super::params::str_field;

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &[
    "_succession",
    "_succession_vote",
    "_succession_withdraw",
    "_succession_present",
];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &["runtime-api-routes-succession.json"];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static, const ALL: bool>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_succession" if ALL => status(node, req),
        "_succession_vote" if ALL => vote(node, req),
        "_succession_withdraw" if ALL => withdraw(node, req),
        "_succession_present" if ALL => present(node, req),
        _ => return None,
    })
}

/// `GET /v0/groups/{gid}/succession`.
pub(super) fn status<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.succession_status(human, req.params.path("gid")))
}

/// `POST /v0/groups/{gid}/succession/vote`: `new_owner` and, optionally,
/// `old_owner`, nothing else.
pub(super) fn vote<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(vote_body(&req.body).and_then(|(new_owner, old_owner)| {
        node.succession_vote(
            human,
            req.params.path("gid"),
            &new_owner,
            old_owner.as_deref(),
        )
    }))
}

/// The vote's `new_owner` and `old_owner`, as `_succession_vote` reads them:
/// no other key, an `old_owner` that is a string or `null`, then a string
/// `new_owner`.
fn vote_body(body: &Json) -> Result<(String, Option<String>), ApiError> {
    // The router hands over an object (`read_body`).
    if matches!(body, Json::Object(fields)
        if fields.iter().any(|(k, _)| k != "new_owner" && k != "old_owner"))
    {
        return Err(only_owners());
    }
    let old_owner = match body.get("old_owner") {
        None | Some(Json::Null) => None,
        Some(Json::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(ApiError::new(
                400,
                "bad_request",
                "old_owner must be a string",
            ));
        }
    };
    Ok((str_field(body, "new_owner", None)?, old_owner))
}

fn only_owners() -> ApiError {
    ApiError::new(
        400,
        "bad_request",
        "the body is new_owner and, optionally, old_owner",
    )
}

/// `POST /v0/groups/{gid}/succession/withdraw`.
pub(super) fn withdraw<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.succession_withdraw(human, req.params.path("gid")))
}

/// `POST /v0/groups/{gid}/succession/present`.
pub(super) fn present<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    ready(node.succession_present(human, req.params.path("gid")))
}
