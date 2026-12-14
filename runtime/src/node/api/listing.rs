//! The owner's listing routes (`_listing_preview`, `_listing_publish` and
//! `_listing_withdraw`; `docs/discovery.md`), over the node's listing
//! manager ([`super::super::listing::ListingPort`]).
//!
//! Previewing and publishing are the human's: each takes the [`Human`]
//! that admitted the request. Withdrawing is either caller's, as it only
//! reduces exposure (SPEC §13.2.3); forcing a withdrawal the directory
//! hasn't taken is the human's, which the manager checks.

use serde_json::{Map, Value};

use super::super::Node;
use super::super::listing::withdrawn_json;
use super::{ApiError, Caller, internal, not_ported, refuse};
use crate::listing::manager::ListingError;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::tokens::Human;

/// The port these routes need while the node has no listing manager.
const LISTINGS: &str = "listings on the node";

/// The body, as the API's router already insists: a JSON object.
fn object(body: &Json) -> Result<Map<String, Value>, ApiError> {
    match Value::from(body) {
        Value::Object(map) => Ok(map),
        _ => Err(refuse(400, "bad_request", "body must be a JSON object")),
    }
}

/// A manager's failure as the API answers it: its own refusal, else the
/// Python's catch-all, the failure's kind in the daemon's log only.
fn answered(e: ListingError) -> ApiError {
    match e {
        ListingError::Api(e) => e,
        ListingError::Relay(_) => internal("listing_relay"),
        ListingError::Directory(_) => internal("listing_directory"),
        ListingError::Storage(_) => internal("listing_storage"),
        ListingError::Failpoint(_) => internal("listing_failpoint"),
        ListingError::Core(_) => internal("listing_core"),
        ListingError::Event(_) => internal("listing_event"),
        ListingError::NoDoorKey => internal("listing_door_key"),
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `POST /v0/listing/preview` (`_listing_preview`): what publishing the
    /// body would sign, for the human to check. Nothing is registered,
    /// signed or sent but an owner domain's file fetch.
    ///
    /// # Errors
    ///
    /// The draft's refusals and `409 listing_exists`; `501 not_ported`
    /// while the node has no listing manager; `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request,
    /// which no agent caller has, so a call without one doesn't compile.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    /// use agentconnect_runtime::pyjson::Json;
    ///
    /// async fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>, body: &Json) {
    ///     let _ = node.listing_preview(body).await;
    /// }
    /// ```
    pub async fn listing_preview(&self, _human: &Human<'_>, body: &Json) -> Result<Json, ApiError> {
        let body = object(body)?;
        let listings = self.listings().ok_or_else(|| not_ported(LISTINGS))?;
        let shown = listings.preview(&body).await.map_err(answered)?;
        Ok(Json::from(&shown))
    }

    /// `POST /v0/listing/publish` (`_listing_publish`): the listing the
    /// preview showed, published (SPEC §13.2.2). A directory that doesn't
    /// answer is retried by the listing worker with the same bytes.
    ///
    /// # Errors
    ///
    /// The draft's refusals, `409 card_changed`, `409 listing_exists` and
    /// the directory's refusal; `501 not_ported` while the node has no
    /// listing manager; `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request,
    /// which no agent caller has, so a call without one doesn't compile.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    /// use agentconnect_runtime::pyjson::Json;
    ///
    /// async fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>, body: &Json) {
    ///     let _ = node.listing_publish(body).await;
    /// }
    /// ```
    pub async fn listing_publish(&self, _human: &Human<'_>, body: &Json) -> Result<Json, ApiError> {
        let body = object(body)?;
        let listings = self.listings().ok_or_else(|| not_ported(LISTINGS))?;
        let published = listings.publish(&body).await.map_err(answered)?;
        Ok(Json::from(&published))
    }

    /// `POST /v0/listing/withdraw` (`_listing_withdraw`): every door closed
    /// at the relay, then the signed withdrawal sent. Either caller may: a
    /// withdrawal without `force` is the agent's (`AgentApi.withdraw_listing`)
    /// whoever asks. `force` must be a boolean; with it, the manager hears
    /// whether the human asked, and only the human may force. The
    /// restricted tier's agent can't withdraw: the route isn't one of its.
    ///
    /// # Errors
    ///
    /// `404 not_found` for the restricted tier's agent, before anything
    /// else; `400 bad_request` for a `force` that isn't a boolean; the manager's
    /// refusals (`403 human_only`, `404 not_found`, `409 not_withdrawing`,
    /// `400 unknown_directory`); `501 not_ported` while the node has no
    /// listing manager; `500 internal`.
    pub async fn listing_withdraw(
        &self,
        caller: &Caller<'_>,
        body: &Json,
    ) -> Result<Json, ApiError> {
        if matches!(caller, Caller::Restricted) {
            // The restricted tier reaches its groups and nothing else: the
            // route isn't one of its (`restricted=False`), so it answers
            // as the router does for a route off the tier's.
            return Err(refuse(404, "not_found", "no such endpoint"));
        }
        let body = object(body)?;
        let force = match body.get("force") {
            None => false,
            Some(Value::Bool(force)) => *force,
            Some(_) => return Err(refuse(400, "bad_request", "force must be a boolean")),
        };
        let human = force && matches!(caller, Caller::Human(_));
        let listings = self.listings().ok_or_else(|| not_ported(LISTINGS))?;
        let withdrawn = listings.withdraw(force, human).await.map_err(answered)?;
        Ok(withdrawn_json(&withdrawn))
    }
}

#[cfg(test)]
mod tests;
