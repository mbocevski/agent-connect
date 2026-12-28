//! The owner's listing and the directories' listings: `POST
//! /v0/listing/preview`, `.../publish` and `.../withdraw`, `GET
//! /v0/listing` and `POST /v0/listings/search` (`ApiServer._listing_preview`,
//! `_listing_publish`, `_listing_withdraw`, `_listing_status`,
//! `_listings_search`). The node's methods read their bodies as the
//! Python's handlers do; previewing and publishing are the human's.

use super::{Request, Served, human_only, ready};
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &[
    "_listing_preview",
    "_listing_publish",
    "_listing_withdraw",
    "_listing_status",
    "_listings_search",
];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &[
    "runtime-api-routes-listings.json",
    "runtime-api-routes-listing-status.json",
];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static, const ALL: bool>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_listing_preview" if ALL => preview(node, req),
        "_listing_publish" if ALL => publish(node, req),
        "_listing_withdraw" if ALL => withdraw(node, req),
        "_listing_status" if ALL => status(node, req),
        "_listings_search" if ALL => search(node, req),
        _ => return None,
    })
}

/// `POST /v0/listing/preview`.
pub(super) fn preview<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    Box::pin(node.listing_preview(human, &req.body))
}

/// `POST /v0/listing/publish`.
pub(super) fn publish<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Caller::Human(human) = &req.caller else {
        return ready(Err(human_only()));
    };
    Box::pin(node.listing_publish(human, &req.body))
}

/// `POST /v0/listing/withdraw`.
pub(super) fn withdraw<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(node.listing_withdraw(&req.caller, &req.body))
}

/// `GET /v0/listing`.
pub(super) fn status<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready(node.listing_status(&req.caller))
}

/// `POST /v0/listings/search`.
pub(super) fn search<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(node.listings_search(&req.caller, &req.body))
}
