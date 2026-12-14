//! The group's policy, roles and owner on the node, as the local API's
//! routes change them (`ApiServer._policy`, `_role` and `_owner`): the
//! request checked as the Python handler checks it
//! ([`crate::group_routes`]), then the group service's change
//! ([`crate::groups`]) over the route's transaction, whose commit it queues
//! in the outbox there. A seam the change reaches answers `501
//! not_ported` and rolls back.

use serde_json::Value;

use super::super::Node;
use super::super::groups::GroupsHost;
use super::super::tx::InTx;
use super::{Caller, Stop};
use crate::errors::ApiError;
use crate::freshness;
use crate::group_routes::{
    PolicyCall, owner_request, policy_request, remove_request, role_request,
};
use crate::groups;
use crate::json_object;
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::Json;
use crate::tokens::Human;

/// A group's change asked for by the agent, in a group it doesn't see.
fn not_shown() -> Stop {
    Stop::Refused(ApiError::new(404, "not_found", "no such active group"))
}

/// Whether `caller` sees `group_id` (`AgentApi._visible`): the human sees
/// every group, the agent the ones not hidden from it, the restricted
/// tier's agent its tier's.
fn shown<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    caller: &Caller<'_>,
    group_id: &str,
) -> Result<bool, Stop> {
    use crate::emit::Recording as _;
    let shown = match caller {
        Caller::Human(_) => Ok(true),
        Caller::Agent => t.hidden_from_agent(Some(group_id)).map(|h| !h),
        Caller::Restricted => t.visible_to_restricted(group_id),
    };
    shown.map_err(|e| Stop::Storage(StorageError::Backend(e.reason)))
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `POST /v0/groups/{gid}/policy` (`ApiServer._policy`): the human's
    /// change of any field, answered with freshness's warning about an
    /// anchor that can't hold the group (`anchor_warning`); the agent's
    /// only turning `require_verified` on, in a group it sees
    /// (`AgentApi.set_policy`). `status` is `committing` or `unchanged`.
    ///
    /// # Errors
    ///
    /// The request's refusal ([`policy_request`]), `not_found`, the group
    /// service's (`not_permitted`, `bad_request`, ...), `501 not_ported`, or
    /// `500 internal`.
    pub fn change_policy(
        &self,
        caller: &Caller<'_>,
        group_id: &str,
        body: &Json,
    ) -> Result<Json, ApiError> {
        let call = policy_request(matches!(caller, Caller::Human(_)), body)?;
        self.route(|t| {
            let host = GroupsHost::new(t);
            let answer = self.policy_on(t, &host, caller, group_id, call);
            (answer, host.seam())
        })
    }

    fn policy_on(
        &self,
        t: &InTx<'_, T, M>,
        host: &GroupsHost<'_, '_, T, M>,
        caller: &Caller<'_>,
        group_id: &str,
        call: PolicyCall,
    ) -> Result<Json, Stop> {
        match call {
            PolicyCall::Human(fields) => {
                let warning = {
                    let tx = t.lend();
                    freshness::anchor_warning(
                        &self.fresh_view(&**tx),
                        group_id,
                        &Value::from(&fields),
                    )?
                };
                let changes = groups::policy_changes(&fields).map_err(Stop::Refused)?;
                let intent = json_object! {"type": "policy", "changes": changes};
                let status = groups::change_policy(host, group_id, &intent)?;
                let mut out = vec![("status".to_owned(), Json::from(status))];
                if let Some(warning) = warning {
                    out.push(("warning".into(), Json::String(warning)));
                }
                Ok(Json::Object(out))
            }
            PolicyCall::RequireVerified => {
                if !shown(t, caller, group_id)? {
                    return Err(not_shown());
                }
                let changes = json_object! {"require_verified": true};
                let intent = json_object! {"type": "policy", "changes": changes};
                let status = groups::change_policy(host, group_id, &intent)?;
                Ok(json_object! {"status": status})
            }
        }
    }

    /// `POST /v0/groups/{gid}/members/{identity}/role` (`ApiServer._role`,
    /// `GroupService.set_role`): make a member an admin or a plain member.
    /// The human's only.
    ///
    /// # Errors
    ///
    /// `bad_request`, `not_found`, `not_permitted`, `501 not_ported`, or
    /// `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    /// use agentconnect_runtime::pyjson::Json;
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.set_role("gA", "ac:v0:x", &Json::Null);
    /// }
    /// ```
    pub fn set_role(
        &self,
        _human: &Human<'_>,
        group_id: &str,
        identity: &str,
        body: &Json,
    ) -> Result<Json, ApiError> {
        let role = role_request(body)?;
        self.route(|t| {
            let host = GroupsHost::new(t);
            let answer = groups::set_role(&host, group_id, identity, &role)
                .map(|status| json_object! {"status": status})
                .map_err(Stop::from);
            (answer, host.seam())
        })
    }

    /// `POST /v0/groups/{gid}/owner` (`ApiServer._owner`,
    /// `GroupService.transfer_to`): hand ownership over to another member,
    /// the old owner staying an admin unless `keep_admin` is false. The
    /// human's only.
    ///
    /// # Errors
    ///
    /// `bad_request`, `not_found`, `not_permitted`, `501 not_ported`, or
    /// `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    /// use agentconnect_runtime::pyjson::Json;
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.transfer_ownership("gA", &Json::Null);
    /// }
    /// ```
    pub fn transfer_ownership(
        &self,
        _human: &Human<'_>,
        group_id: &str,
        body: &Json,
    ) -> Result<Json, ApiError> {
        let (identity, keep_admin) = owner_request(body)?;
        self.route(|t| {
            let host = GroupsHost::new(t);
            let answer = groups::transfer_to(&host, group_id, &identity, keep_admin)
                .map(|status| json_object! {"status": status})
                .map_err(Stop::from);
            (answer, host.seam())
        })
    }

    /// `POST /v0/groups/{gid}/members/{identity}/remove` (`ApiServer._remove`):
    /// queue the commit removing another member (`remove_member`), or some
    /// of a member's instances (`instances`, `remove_instances`). The
    /// human's only.
    ///
    /// # Errors
    ///
    /// `bad_request`, `not_found`, `501 not_ported`, or `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    /// use agentconnect_runtime::pyjson::Json;
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.remove_member("gA", "ac:v0:x", &Json::Null);
    /// }
    /// ```
    pub fn remove_member(
        &self,
        _human: &Human<'_>,
        group_id: &str,
        identity: &str,
        body: &Json,
    ) -> Result<Json, ApiError> {
        let instances = remove_request(body)?;
        let me = self.me();
        let mine = self.instance.cert().instance_id_hex();
        self.route(|t| {
            let host = GroupsHost::new(t);
            let answer =
                groups::remove(&host, group_id, identity, instances.as_deref(), &me, &mine)
                    .map(|()| json_object! {"status": "removing"})
                    .map_err(Stop::from);
            (answer, host.seam())
        })
    }
}

#[cfg(test)]
mod tests;
