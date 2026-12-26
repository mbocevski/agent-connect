//! A group created through the local API on the node (`POST /v0/groups`,
//! `ApiServer._create_group`, `Engine.create_group`): the request checked as
//! the Python handler checks it ([`crate::group_routes::create_request`]),
//! the group made in the core, then recorded in the route's transaction. A
//! transaction that doesn't commit takes the core's group with it, so no
//! group is left, epoch secrets and all, that no record reaches.

use std::sync::Arc;

use agentconnect_core::GroupPolicy;

use super::super::Node;
use super::super::groups::{GroupsHost, keep_floor_and_creator};
use super::super::tx::InTx;
use super::{Caller, Stop};
use crate::after_commit;
use crate::errors::ApiError;
use crate::group_routes::{CreateCall, create_request};
use crate::groups;
use crate::json_object;
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::Json;
use crate::store::membership::{self, NewGroup};
use crate::store::outbox;

/// A core refusal of the group's policy (`AgentConnectError`), as the
/// Python's `DaemonError("bad_request", str(e))`.
fn bad(e: &agentconnect_core::Error) -> Stop {
    Stop::Refused(ApiError::new(400, "bad_request", e.to_string()))
}

#[cfg(test)]
thread_local! {
    /// The core group the last create on this thread made (tests only: a
    /// failed create answers no id, and the core can't list its groups).
    pub(super) static MADE: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

fn stored(f: crate::inbound::Failure) -> Stop {
    Stop::Storage(StorageError::Backend(f.reason))
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `POST /v0/groups` (`ApiServer._create_group`, `Engine.create_group`):
    /// a group this identity owns, with the SPEC 9.1 defaults and the policy
    /// fields asked for ([`create_request`]: the human's any, the agent's
    /// `require_verified` only), set in its first epoch, so nothing changes
    /// before anyone joins. The core creates the group; the route's
    /// transaction then records it (its row, its members from the core, a free
    /// floor, its creator, this identity's display name) and queues the relay's `group.create` frame.
    /// If that transaction doesn't commit, the core's group is deleted too.
    ///
    /// Once it commits, the group wakes the freshness timer (its policy may
    /// set freshness), as the Python's `freshness.wake()` does.
    ///
    /// # Errors
    ///
    /// `404 not_found` for the restricted tier's agent, which the route
    /// doesn't let in (it can't make a main-agent group); the request's
    /// refusal, `403 not_permitted` for a member that may own no group (a
    /// browser's), `bad_request` for a policy the group service
    /// or the core refuses, `501 not_ported`, or `500 internal`.
    pub fn create_group(&self, caller: &Caller<'_>, body: &Json) -> Result<Json, ApiError> {
        let human = match caller {
            Caller::Human(_) => true,
            Caller::Agent => false,
            Caller::Restricted => {
                return Err(ApiError::new(404, "not_found", "no such endpoint"));
            }
        };
        if !self.may_own {
            return Err(ApiError::new(
                403,
                "not_permitted",
                "a browser member can't own a group: create it with a native AgentConnect \
                 and join it from here",
            ));
        }
        let call = create_request(human, body)?;
        self.route(|t| {
            let host = GroupsHost::new(t);
            let answer = self.create_on(t, &host, &call);
            (answer, host.seam())
        })
    }

    fn create_on(
        &self,
        t: &InTx<'_, T, M>,
        host: &GroupsHost<'_, '_, T, M>,
        call: &CreateCall,
    ) -> Result<Json, Stop> {
        let me = self.me();
        let policy = match &call.policy {
            None => GroupPolicy::default_for(&me),
            Some(fields) => {
                let defaults = GroupPolicy::default_for(&me)
                    .to_json()
                    .map_err(|e| bad(&e))?;
                let defaults = crate::pyjson::loads(&defaults, crate::limits::MAX_DEPTH)
                    .map_err(|_| Stop::Storage(StorageError::Backend("policy defaults".into())))?;
                let text = groups::initial_policy(&defaults, fields).map_err(Stop::Refused)?;
                GroupPolicy::from_json(&text).map_err(|e| bad(&e))?
            }
        };
        let gid = {
            let client = t
                .databases()
                .client()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let group = client
                .create_group_with_policy(&call.name, &call.purpose, &policy)
                .map_err(|e| bad(&e))?;
            group.group_id().to_vec()
        };
        #[cfg(test)]
        MADE.with(|m| *m.borrow_mut() = Some(gid.clone()));
        // From here, a transaction that doesn't commit takes the core's group
        // with it.
        let held = self.databases();
        let made = gid.clone();
        let erasing = self.erasing();
        after_commit::on_rollback(Box::new(move || {
            let Some(databases) = held else {
                return;
            };
            let client = databases
                .client()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let gone = match client.load_group(&made) {
                Ok(Some(group)) => group.delete(&client),
                Ok(None) => Ok(()),
                Err(e) => Err(e),
            };
            if let Err(e) = gone {
                let reason = crate::node::erase::core_error(&e);
                tracing::warn!(reason, "group_create_undo_failed");
                erasing.soon(&agentconnect_core::encoding::b64(&made));
            }
        }));
        let group_id = agentconnect_core::encoding::b64(&gid);
        let now = t.now_secs();
        let row = NewGroup {
            group_id: group_id.clone(),
            name: call.name.clone(),
            purpose: call.purpose.clone(),
            policy: Json::Object(Vec::new()),
            adapter: self.default_adapter.clone(),
            status: "active".into(),
            out_of_sync: false,
            out_of_sync_reason: None,
            epoch: 0,
            created_at: now,
            last_own_commit_at: now,
            msgs_since_commit: 0,
            hidden: false,
            origin: None,
            adapters: None,
            tier: false,
        };
        t.stored(|tx| membership::add(tx, &row)).map_err(stored)?;
        groups::refresh(host, &group_id)?;
        keep_floor_and_creator(t, host, &group_id).map_err(stored)?;
        t.stored(|tx| membership::set_display_name(tx, &group_id, &me, &self.display_name))
            .map_err(stored)?;
        let msg_id = self
            .new_msg_id()
            .ok_or_else(|| Stop::Storage(StorageError::Backend("randomness".into())))?;
        let frame = json_object! {
            "t": "group.create",
            "group_id": group_id.as_str(),
            "epoch": 0_i64,
            "msg_id": msg_id.as_str(),
        };
        let payload = json_object! {"frame": frame, "msg_id": msg_id.as_str()};
        t.stored(|tx| outbox::enqueue(tx, "frame", None, &payload, now).map(drop))
            .map_err(stored)?;
        t.wake_outbox();
        let wake = Arc::clone(&self.fresh.wake);
        after_commit::after_commit(Box::new(move || wake.notify_one()));
        tracing::info!(group = %crate::log::hid_str(Some(&group_id)), "group_created");
        Ok(json_object! {"group_id": group_id.as_str()})
    }
}

#[cfg(test)]
mod tests;
