//! The human's decisions on join requests and knocks on the node: `POST
//! /v0/approvals/{rid}/approve` and `POST /v0/approvals/{rid}/reject`
//! (`Engine.approve`, `Engine.reject`). A knock request is the knock
//! service's ([`Node::knock_approve`], [`Node::knock_reject`]); any other
//! request id is a join request's ([`crate::approvals`]).
//!
//! Both are the human's alone: their methods take [`Human`], which only the
//! human token's admission makes.

use crate::errors::ApiError;
use crate::node::Node;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::tokens::Human;

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `POST /v0/approvals/{rid}/approve` (`Engine.approve`): a knock is
    /// approved by the knock service, with `purpose` as the new group's
    /// scope; a join request's Add is queued (`approving`), and a revoke of
    /// the human's no longer holds this identity's next joins in its group.
    /// `purpose` for a join request is refused. A refusal that settles the
    /// request (past its hour, its invite closed, not from the mailbox it
    /// names) keeps what it marked, as the Python's store does. The
    /// human's alone:
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.approve("jr-1", None);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// The knock service's refusal, `bad_request` (a purpose for a join
    /// request), `not_found` (no such pending request), `expired`,
    /// `invite_not_open`, `removal_pending` or `group_full`, `501
    /// not_ported` (a seam), or `500 internal`.
    pub fn approve(
        &self,
        human: &Human<'_>,
        request_id: &str,
        purpose: Option<&str>,
    ) -> Result<Json, ApiError> {
        if let Some(done) = self.knock_approve(human, request_id, purpose)? {
            return Ok(done);
        }
        self.count_running();
        self.route(|t| super::super::joins::human_approve(t, human, request_id, purpose, None))?
    }

    /// The same for a join request whose joiner's device key the human knows
    /// from that device: it is approved only if it comes from the one named
    /// by `device_key`, and stays pending otherwise.
    ///
    /// # Errors
    ///
    /// `bad_request` for text that is no device key, `device_mismatch`,
    /// `not_found` (a knock too: it isn't a device's), or as
    /// [`Node::approve`].
    pub fn approve_device(
        &self,
        human: &Human<'_>,
        request_id: &str,
        purpose: Option<&str>,
        device_key: &str,
    ) -> Result<Json, ApiError> {
        self.count_running();
        self.route(|t| {
            let expected = Some(device_key);
            super::super::joins::human_approve(t, human, request_id, purpose, expected)
        })?
    }

    /// `POST /v0/approvals/{rid}/reject` (`Engine.reject`): a knock is
    /// rejected by the knock service; a pending join request is marked
    /// `rejected`. Neither peer is told. The human's alone:
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.reject("jr-1");
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// The knock service's refusal, `not_found` (no such pending request),
    /// or `500 internal`.
    pub fn reject(&self, human: &Human<'_>, request_id: &str) -> Result<Json, ApiError> {
        if let Some(done) = self.knock_reject(human, request_id)? {
            return Ok(done);
        }
        self.route(|t| {
            let answer = crate::approvals::reject(&mut **t.lend(), request_id, human);
            (answer.map_err(super::Stop::from), None)
        })
    }
}
