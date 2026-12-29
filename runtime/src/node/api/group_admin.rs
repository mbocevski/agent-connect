//! The group's policy, roles and owner on the node, as the local API's
//! routes change them (`ApiServer._policy`, `_role` and `_owner`): the
//! request checked as the Python handler checks it
//! ([`crate::group_routes`]), then the group service's change
//! ([`crate::groups`]) over the route's transaction, whose commit it queues
//! in the outbox there. A seam the change reaches answers `501
//! not_ported` and rolls back.

use std::cell::Cell;

use serde_json::Value;

use super::super::Node;
use super::super::groups::GroupsHost;
use super::super::tx::InTx;
use super::{Caller, Stop};
use crate::errors::ApiError;
use crate::freshness;
use crate::group_routes::{
    LeavePlan, PolicyCall, leave_plan, owner_request, policy_request, remove_request, role_request,
};
use crate::groups;
use crate::groups::{FollowupHost as _, GroupError, LeaveKept, MemberHost as _};
use crate::json_object;
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::Json;
use crate::send::Message;
use crate::store::outbox;
use crate::store::{groups as group_rows, kv};
use crate::tokens::Human;

/// A group's change asked for by the agent, in a group it doesn't see.
pub(super) fn not_shown() -> Stop {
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
                waiting(t, group_id, Json::Object(out))
            }
            PolicyCall::RequireVerified => {
                if !shown(t, caller, group_id)? {
                    return Err(not_shown());
                }
                let changes = json_object! {"require_verified": true};
                let intent = json_object! {"type": "policy", "changes": changes};
                let status = groups::change_policy(host, group_id, &intent)?;
                waiting(t, group_id, json_object! {"status": status})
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
                .map_err(Stop::from)
                .and_then(|status| waiting(t, group_id, json_object! {"status": status}));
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
                .map_err(Stop::from)
                .and_then(|status| waiting(t, group_id, json_object! {"status": status}));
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
                    .map_err(Stop::from)
                    .and_then(|()| {
                        let of = (identity, instances.as_deref());
                        let let_in = super::devices::let_in_by(t, group_id, of)?;
                        let answer = json_object! {"status": "removing", "let_in": let_in};
                        waiting(t, group_id, answer)
                    });
            (answer, host.seam())
        })
    }

    /// `POST /v0/groups/{gid}/leave` (`ApiServer._leave`, `AgentApi.leave`,
    /// `Engine.leave`): leave the group, for any caller in a group the
    /// agent's view shows (the restricted tier's agent, its tier's).
    /// [`leave_plan`] decides: a sole member's group is gone at once
    /// (`left`, and the relay may delete it); otherwise the leave starts
    /// (`leaving`): its flags, the `control.leave` notice and the leave
    /// proposal, queued in the route's transaction, and the group timer
    /// woken once it commits. While the owner's close waits for the human,
    /// only the human may leave. Any leave that answers ends that wait.
    ///
    /// # Errors
    ///
    /// `not_found`, `409 human_decides`, `403 forbidden` (the owner must
    /// hand ownership over first), `501 not_ported`, or `500 internal`.
    pub fn leave(&self, caller: &Caller<'_>, group_id: &str) -> Result<Json, ApiError> {
        let sent = Cell::new(None);
        self.route(|t| {
            let host = GroupsHost::new(t);
            let answer = self.leave_on(t, &host, caller, group_id, &sent);
            (answer, host.seam().or(sent.get()))
        })
    }

    /// `POST /v0/groups/{gid}/stay` (`ApiServer._stay`, `Engine.stay`): the
    /// human's answer to the owner's close. The instance stays in the
    /// group, the close no longer waits for the human, and the agent may
    /// leave on its own judgement again.
    ///
    /// # Errors
    ///
    /// `404 not_found` for a group that isn't active, or `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.stay("gA");
    /// }
    /// ```
    pub fn stay(&self, _human: &Human<'_>, group_id: &str) -> Result<Json, ApiError> {
        self.route(|t| {
            let answer = (|| {
                let active = t
                    .stored(|tx| group_rows::get(tx, group_id))
                    .map_err(|f| Stop::Storage(StorageError::Backend(f.reason)))?
                    .is_some_and(|g| g.status == "active");
                if !active {
                    return Err(not_shown());
                }
                t.stored(|tx| kv::set(tx, &format!("close_pending/{group_id}"), ""))
                    .map_err(|f| Stop::Storage(StorageError::Backend(f.reason)))?;
                Ok(json_object! {"status": "staying"})
            })();
            (answer, None)
        })
    }

    /// `POST /v0/groups/{gid}/leave/end`: end a leave that nobody commits now,
    /// as its timeout would: this instance's state of the group is deleted,
    /// and the others list it until one of them removes it. Everything is read
    /// and done in one transaction, so a commit that carries the leave comes
    /// before it or finds the group gone.
    ///
    /// # Errors
    ///
    /// `404 not_found` for a group that isn't active, `409 not_leaving`,
    /// `409 leave_not_ended` with the reason in words, or `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.end_own_leave("gA");
    /// }
    /// ```
    pub fn end_own_leave(&self, _human: &Human<'_>, group_id: &str) -> Result<Json, ApiError> {
        self.route(|t| {
            let host = GroupsHost::new(t);
            (end_leave_on(t, &host, group_id), host.seam())
        })
    }

    fn leave_on(
        &self,
        t: &InTx<'_, T, M>,
        host: &GroupsHost<'_, '_, T, M>,
        caller: &Caller<'_>,
        group_id: &str,
        sent: &Cell<Option<&'static str>>,
    ) -> Result<Json, Stop> {
        let human = matches!(caller, Caller::Human(_));
        let stored = |f: &dyn Fn(&mut dyn crate::platform::Tx) -> Result<bool, StorageError>| {
            t.stored(|tx| f(tx))
                .map_err(|e| GroupError::Failed(e.reason))
        };
        let unconfirmed = groups::PolicyHost::is_unconfirmed(host, group_id)?;
        let plan = leave_plan(
            human,
            // The agent's view, for the human too (`AgentApi._visible`).
            || {
                let viewer = if matches!(caller, Caller::Restricted) {
                    Caller::Restricted
                } else {
                    Caller::Agent
                };
                shown(t, &viewer, group_id).map_err(|_| GroupError::Failed("shown".into()))
            },
            || {
                stored(&|tx| {
                    Ok(kv::get(tx, &format!("close_pending/{group_id}"))?
                        .is_some_and(|v| !v.is_empty()))
                })
            },
            || {
                stored(&|tx| {
                    Ok(group_rows::get(tx, group_id)?.is_some_and(|g| g.status == "active"))
                })
            },
            || {
                // Alone in a copy that isn't confirmed, an owner isn't alone.
                Ok(core_leaves(t, group_id)? == 1
                    && !(unconfirmed && groups::owner_must_transfer(host, group_id)?))
            },
            || groups::owner_must_transfer(host, group_id),
            || groups::leaving(host, group_id),
        )
        .map_err(|e| lost_owner(host, group_id, e))?;
        let status = match plan {
            LeavePlan::Gone => {
                let confirmed = json_object! {"confirmed": !unconfirmed};
                super::super::apply::run_to_end(groups::gone(
                    host, group_id, "left", None, confirmed,
                ))
                .ok_or_else(|| Stop::Storage(StorageError::Backend("suspended".into())))??;
                if !unconfirmed {
                    groups::release(host, group_id)?;
                }
                "left"
            }
            LeavePlan::AlreadyLeaving => "leaving",
            LeavePlan::Start => {
                let now = t.now_secs().to_string();
                t.stored(|tx| {
                    kv::set(tx, &format!("leaving/{group_id}"), "1")?;
                    kv::set(tx, &format!("leaving_since/{group_id}"), &now)?;
                    kv::set(tx, &format!("leave_blocked/{group_id}"), "")
                })
                .map_err(|f| Stop::Storage(StorageError::Backend(f.reason)))?;
                // SPEC 7.3: a notice right before the proposal; it changes
                // nothing.
                t.queue_message(&Message {
                    group_id: group_id.to_owned(),
                    body: Json::Object(Vec::new()),
                    to: None,
                    kind: "control.leave".into(),
                    origin: "agent".into(),
                    reply_to: None,
                    internal: true,
                    addressee: None,
                    floor_grant: false,
                    daemon_control: false,
                    instance: None,
                })
                .map_err(|f| send_failure(f, sent))?;
                host.enqueue("proposal", Some(group_id), &Json::Object(Vec::new()))?;
                self.wake_groups();
                "leaving"
            }
        };
        t.stored(|tx| kv::set(tx, &format!("close_pending/{group_id}"), ""))
            .map_err(|f| Stop::Storage(StorageError::Backend(f.reason)))?;
        waiting(t, group_id, json_object! {"status": status})
    }
}

/// The refusal `e` of a leave, for an owner's last instance that lost track of
/// the group: it can't hand ownership over before it is back.
fn lost_owner<T: Transport + 'static, M: Timer + 'static>(
    host: &GroupsHost<'_, '_, T, M>,
    group_id: &str,
    e: GroupError,
) -> GroupError {
    let GroupError::Refused(refusal) = &e else {
        return e;
    };
    let group = groups::PolicyHost::group(host, group_id);
    if refusal.code != "forbidden" || !matches!(group, Ok(Some(g)) if g.out_of_sync) {
        return e;
    }
    let way = groups::PolicyHost::way_back(host, group_id);
    let way = way.unwrap_or(crate::resync::lost::WayBack::Off);
    let message = format!(
        "{}. This device lost track of the group, so that is possible once it is back: {}",
        refusal.message.trim_end_matches('.'),
        way.says(group_id, true)
    );
    ApiError::new(refusal.status, &refusal.code, message).into()
}

fn end_leave_on<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    host: &GroupsHost<'_, '_, T, M>,
    group_id: &str,
) -> Result<Json, Stop> {
    let failed = |f: crate::inbound::Failure| Stop::Storage(StorageError::Backend(f.reason));
    let kept = |message: &str| {
        let refused = ApiError::new(409, "leave_not_ended", message);
        Err(Stop::Refused(refused))
    };
    let active = t
        .stored(|tx| group_rows::get(tx, group_id))
        .map_err(failed)?
        .is_some_and(|g| g.status == "active");
    if !active {
        return Err(not_shown());
    }
    if !groups::leaving(host, group_id)? {
        let refused = ApiError::new(409, "not_leaving", "this instance isn't leaving the group");
        return Err(Stop::Refused(refused));
    }
    match groups::leave_kept(host, group_id)? {
        None => {}
        Some(LeaveKept::OutOfSync) => {
            return kept("the group is out of sync, so who owns it may have changed");
        }
        Some(LeaveKept::Owner) => {
            return kept(
                "this is an instance of the group's owner: hand ownership over, or remove \
                 it from another instance of yours",
            );
        }
        Some(LeaveKept::Behind) => {
            return kept(
                "the daemon isn't connected to the relay, or hasn't handled everything \
                 that waited there: try again once it has",
            );
        }
        Some(LeaveKept::NotMember) => {
            return kept(
                "the group has removed this instance already; the daemon is finishing that",
            );
        }
    }
    let epoch = host.epoch(group_id)?;
    let (open, sent) = t
        .stored(|tx| {
            let open = outbox::open_commit(tx, group_id)?;
            Ok((open, outbox::leave_sent(tx, group_id, epoch)?))
        })
        .map_err(failed)?;
    if open {
        return kept("a change of yours to this group still waits for the relay's answer");
    }
    // A copy that isn't confirmed and makes this instance its owner takes no
    // leave from it: there is nothing to wait for.
    let me = Json::from(groups::PolicyHost::me(host));
    let untellable = groups::PolicyHost::is_unconfirmed(host, group_id)?
        && groups::PolicyHost::policy(host, group_id)?.get("owner") == Some(&me);
    if !sent && !untellable {
        return kept(
            "the relay hasn't taken the leave yet, so the others may not know of it: \
             try again once it is sent",
        );
    }
    let since = t
        .stored(|tx| kv::get(tx, &format!("leaving_since/{group_id}")))
        .map_err(failed)?
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or_else(|| t.now_secs());
    super::super::apply::run_to_end(groups::end_leave(host, group_id, since))
        .ok_or_else(|| Stop::Storage(StorageError::Backend("suspended".into())))??;
    Ok(json_object! {"status": "left"})
}

/// `answer` to a change that was queued, with `waiting` if an earlier commit of
/// this instance's may be with the relay: the change is made only once that is
/// settled. A group left, and a change that changes nothing, wait for nothing.
pub(super) fn waiting<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    mut answer: Json,
) -> Result<Json, Stop> {
    let queued = matches!(answer.get("status"), Some(Json::String(s))
        if matches!(s.as_str(), "committing" | "removing" | "leaving"));
    if queued
        && t.stored(|tx| outbox::open_commit(tx, group_id))
            .map_err(|f| Stop::Storage(StorageError::Backend(f.reason)))?
        && let Json::Object(members) = &mut answer
    {
        members.push(("waiting".into(), Json::Bool(true)));
    }
    Ok(answer)
}

/// The send path's failure as the route's: a seam it reached (`not_ported`)
/// is the route's seam, answered `501 not_ported`; any other failure is the
/// store's.
fn send_failure(f: crate::inbound::Failure, sent: &Cell<Option<&'static str>>) -> Stop {
    if f.reason.starts_with("not_ported") {
        sent.set(Some(SEND_PATH));
    }
    Stop::Storage(StorageError::Backend(f.reason))
}

/// The port a seam the send path reaches names.
const SEND_PATH: &str = "send path";

/// How many leaves the core's group has (`len(client.members(gid))`): this
/// instance alone is one.
fn core_leaves<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<usize, GroupError> {
    let core =
        |e: agentconnect_core::Error| GroupError::Failed(format!("core: {}", e.kind().as_str()));
    let gid = agentconnect_core::encoding::b64_decode(group_id, "group_id").map_err(core)?;
    let client = t
        .databases()
        .client()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let group = client
        .load_group(&gid)
        .map_err(core)?
        .ok_or_else(|| GroupError::Failed("core: unknown group".into()))?;
    Ok(group.members().map_err(core)?.len())
}

#[cfg(test)]
mod tests;
