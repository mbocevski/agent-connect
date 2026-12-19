//! The SAS mismatch's group action on the node (`GroupService.sas_mismatch`,
//! SPEC 11.5): [`crate::groups::sas_mismatch`] run in three steps, so no
//! transaction is held while the owner's last instance waits for the relay
//! to take its ownership hand-over.
//!
//! 1. One transaction: the run is marked (`SasService.mismatch`), the group
//!    checked and the hand-over built in the core
//!    ([`crate::groups::prepare_mismatch`]).
//! 2. No transaction, and the client lock taken only for each call into the
//!    core, never across an await: the hand-over is sent on the link and
//!    waited for, at most [`crate::groups::TRANSFER_TIMEOUT_SECS`] on the
//!    node's clock ([`crate::groups::settle_hand_over`]). As in the Python
//!    runtime it goes straight to the link, not the outbox: a restart during
//!    the wait loses it, and the core discards the unsent commit (SPEC 8.3).
//!    An action dropped mid-wait (its caller gone) discards it, as the
//!    timeout does.
//!    One that landed is written to the store at once ([`groups::refresh`]),
//!    so if the last step fails, the human's next try sees this instance is
//!    no longer the owner and only proposes its leave.
//! 3. One transaction: the leave ([`crate::groups::finish_mismatch`]).
//!
//! One action at a time per group ([`Mismatches`]): a second, while the
//! first is under way, is refused `409 mismatch_in_progress` with nothing
//! changed, since two hand-overs would be two pending commits in one group.
//! The Python runtime has no such guard.

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use agentconnect_core::encoding::b64_decode;
use agentconnect_core::group::Group;
use agentconnect_core::{Client, SqliteStore};

use super::Node;
use super::api::Stop;
use super::apply::run_to_end;
use super::groups::GroupsHost;
use crate::errors::ApiError;
use crate::groups::{self, GroupError, HandOverHost, MismatchPlan, Transfer};
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::{self, Json};
use crate::send::BoxFuture;
use crate::tokens::Human;

/// The groups whose mismatch action is under way on this node.
#[derive(Default)]
pub(super) struct Mismatches(Mutex<BTreeSet<String>>);

impl Mismatches {
    /// `group_id`'s action, if no other is under way: held until the claim
    /// is dropped, however the action ends (an answer, a failure, a panic,
    /// or its future dropped).
    fn claim(&self, group_id: &str) -> Option<Claimed<'_>> {
        let fresh = self.lock().insert(group_id.to_owned());
        fresh.then(|| Claimed {
            set: self,
            group_id: group_id.to_owned(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `group_id`'s action is under way.
    #[cfg(test)]
    fn held(&self, group_id: &str) -> bool {
        self.lock().contains(group_id)
    }
}

/// A group's mismatch action under way.
struct Claimed<'m> {
    set: &'m Mismatches,
    group_id: String,
}

impl Drop for Claimed<'_> {
    fn drop(&mut self) {
        self.set.lock().remove(&self.group_id);
    }
}

/// The hand-over's wait on the node: the link, and the core under the
/// client lock for each call alone.
struct HandOverNode<'n, T: Transport + 'static, M: Timer + 'static> {
    node: &'n Node<T, M>,
}

impl<T: Transport + 'static, M: Timer + 'static> HandOverNode<'_, T, M> {
    /// `f` on the group in the core, the client lock held for it alone;
    /// `None` for a group the core doesn't hold, or a failure.
    fn core<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(&Client<SqliteStore>, &mut Group) -> agentconnect_core::Result<R>,
    ) -> agentconnect_core::Result<R> {
        let gid = b64_decode(group_id, "group_id")?;
        let databases = self
            .node
            .databases()
            .ok_or(agentconnect_core::Error::Internal("stopped"))?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut group = client
            .load_group(&gid)?
            .ok_or(agentconnect_core::Error::Malformed("unknown group id"))?;
        f(&client, &mut group)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> HandOverHost for HandOverNode<'_, T, M> {
    /// The relay's answer to the `send`, or the node's clock reaching
    /// `secs` from now, whichever comes first: a send still waiting is
    /// dropped. Anything but the relay's acceptance (a refusal, no
    /// connection) ends the wait at once, not taken.
    fn send_within<'a>(&'a self, env: &'a Json, msg_id: &'a str, secs: f64) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let frame = Json::Object(vec![
                ("t".into(), Json::String("send".into())),
                ("env".into(), env.clone()),
            ]);
            let until = self.node.clock.now() + Duration::from_secs_f64(secs);
            tokio::select! {
                biased;
                sent = self.node.outbox_request(&frame, msg_id) => matches!(sent, Ok(Ok(()))),
                () = self.node.timer.sleep_until(until) => {
                    tracing::info!("ownership_transfer_timed_out");
                    false
                }
            }
        })
    }

    fn confirm_pending_commit(&self, group_id: &str, msg_id: &str) {
        let _ = self.core(group_id, |c, g| g.confirm_pending_commit(c, msg_id));
    }

    fn discard_pending_commit(&self, group_id: &str) {
        let _ = self.core(group_id, |c, g| g.discard_pending_commit(c));
    }

    fn core_policy(&self, group_id: &str) -> Result<Json, GroupError> {
        let text = self
            .core(group_id, |_, g| g.policy()?.to_json())
            .map_err(|e| GroupError::Failed(format!("core: {}", e.kind().as_str())))?;
        pyjson::loads(&text, crate::limits::MAX_DEPTH)
            .map_err(|_| GroupError::Failed("core: policy".into()))
    }
}

/// A hand-over whose wait hasn't settled it: if the action's future is
/// dropped mid-wait (its caller gone), the core's pending commit is
/// discarded, as the timeout does, so it doesn't stay pending and keep the
/// group's other commits from being built.
struct Unsettled<'h, T: Transport + 'static, M: Timer + 'static> {
    host: &'h HandOverNode<'h, T, M>,
    group_id: &'h str,
    settled: bool,
}

impl<T: Transport + 'static, M: Timer + 'static> Drop for Unsettled<'_, T, M> {
    fn drop(&mut self) {
        if !self.settled {
            tracing::info!("ownership_transfer_abandoned");
            self.host.discard_pending_commit(self.group_id);
        }
    }
}

/// A follow-up the node runs to its end in the transaction.
fn ended<R>(f: Option<Result<R, GroupError>>) -> Result<R, Stop> {
    f.ok_or_else(|| Stop::Storage(StorageError::Backend("suspended".into())))?
        .map_err(Stop::from)
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// The SAS mismatch's group action (`Engine.sas_mismatch`): `"left"`.
    /// See the module documentation.
    ///
    /// # Errors
    ///
    /// `409 mismatch_in_progress` while another is under way for the group;
    /// `404 not_found` for a group that isn't active; `501 not_ported` for
    /// a seam; `500 internal` for a failure. A failure of the last step
    /// leaves the hand-over done.
    pub(super) async fn mismatch_action(
        &self,
        human: &Human<'_>,
        group_id: &str,
        run: Option<&str>,
    ) -> Result<&'static str, ApiError> {
        let Some(_claimed) = self.sas_state.mismatches.claim(group_id) else {
            return Err(ApiError::new(
                409,
                "mismatch_in_progress",
                "this group's mismatch action is already under way",
            ));
        };
        let plan: MismatchPlan = self.route(|t| {
            let host = GroupsHost::new(t);
            let answer = (|| {
                self.with_runs(t, Some(group_id), |h, runs| {
                    crate::sas::run::mismatch(human, h, runs, group_id, run)
                })
                .map_err(|f| Stop::Storage(StorageError::Backend(f.reason)))?;
                Ok(groups::prepare_mismatch(human, &host, group_id)?)
            })();
            (answer, host.seam())
        })?;
        let transfer: Option<Transfer> = match &plan.hand_over {
            Some(hand_over) => {
                let host = HandOverNode { node: self };
                let mut unsettled = Unsettled {
                    host: &host,
                    group_id,
                    settled: false,
                };
                let transfer = groups::settle_hand_over(&host, group_id, hand_over).await;
                unsettled.settled = true;
                if transfer.confirmed {
                    self.hand_over_recorded(group_id);
                }
                Some(transfer)
            }
            None => None,
        };
        self.route(|t| {
            let host = GroupsHost::new(t);
            let answer = ended(run_to_end(groups::finish_mismatch(
                &host,
                &plan,
                transfer.as_ref(),
                run,
            )));
            (answer, host.seam())
        })
    }

    /// A hand-over that landed, written to the store's view of the group
    /// in a transaction of its own (`refresh`). Best effort: a failure is
    /// logged, and the leave goes on.
    fn hand_over_recorded(&self, group_id: &str) {
        let recorded = self.transact(None, |t| {
            let host = GroupsHost::new(t);
            groups::refresh(&host, group_id).map_err(|e| host.failure(group_id, e))
        });
        if let Err(failure) = recorded {
            let group = crate::log::hid_str(Some(group_id));
            tracing::warn!(group = %group, reason = failure.reason, "ownership_transfer_unrecorded");
        }
    }
}

#[cfg(test)]
mod tests;
