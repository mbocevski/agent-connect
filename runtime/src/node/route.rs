//! Routing a delivered envelope on the node, and a group
//! message's way to the core: the hosts of [`receive::handle_env`] and
//! [`receive::on_group_message`] over the typed store and the core client
//! (`Engine._handle_env`, `_handle_env_inner`, `_on_group_message`,
//! `_rejected`).
//!
//! A message is processed in the core journalled, under its journal key
//! and context, with its envelope's sender bound to the MLS sender, all
//! under the client's lock. A panic in the core is a transient failure, as
//! `CoreError` is in the Python.
//!
//! A message whose checks before the core mark its group out of sync (an
//! epoch ahead, a commit labelled as another kind, a malformed commit) is
//! acked and the group marked, in a transaction of its own
//! ([`Node::out_of_sync`]).
//!
//! What the node doesn't run yet fails closed, each naming the port that
//! fills it ([`super::inbound::not_ported`]): a knock (the knocks' port),
//! and a message's effects and its failing alone (the effects' port).
//! Their frames wait unacked. A Welcome is the joiner's side's
//! ([`super::joiner`]). Until
//! the knocks' port says whether a knock waits, a Welcome may always still
//! come, so a message for a group this node doesn't hold is parked,
//! unacked, and follows the Welcome that joins its group; past the
//! parking's bounds it isn't kept, and the relay delivers it again. A
//! pending message's copy stays at the relay (unacked) while its group's
//! pending messages are past their limits, or when they can't be read.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::PoisonError;

use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::group::{MessageHeader, peek_header};
use serde_json::Value;

use super::inbound::{stopped, storage};
use super::{Node, event};
use crate::deliver::{PENDING_MAX_AGE_SECS, PENDING_MAX_BYTES};
use crate::emit::{Scope, Step};
use crate::envelope;
use crate::inbound::{BoxFuture, Failure, Kind};
use crate::journal;
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::Json;
use crate::receive::{
    self, CoreRefusal, Finishing, Grouping, Handling, Lookups, Malforming, core_error,
};
use crate::settle;
use crate::store::{groups, inbox, invites};

fn text<'a>(env: &'a Value, key: &str) -> Option<&'a str> {
    env.get(key).and_then(Value::as_str)
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Act on a delivered envelope (`Engine._handle_env`): a well-formed
    /// one's events take their ids from its journal key.
    pub(super) async fn route_env(&self, env: &Value) -> Result<(), Failure> {
        if envelope::problem(env).is_some() {
            // No message scope: its sender and msg_id are the relay's,
            // unchecked (`_malformed`'s events take causes of their own).
            return receive::handle_env(self, env).await;
        }
        let (sender, msg_id) = (envelope::inbox_sender(env), envelope::msg_id(env));
        let scope = Scope::new(&sender, &msg_id, Step::Env);
        let handled = receive::handle_env(self, env);
        crate::emit::causing_in(&scope, handled).await
    }

    /// Whether a pending join names the group to rejoin.
    fn rejoin_pending(&self, group_id: &str) -> Result<bool, Failure> {
        Ok(self.rejoined_groups()?.iter().any(|g| g == group_id))
    }

    /// The groups the pending joins name to rejoin, and those with a request to
    /// come back that can still be answered.
    pub(super) fn rejoined_groups(&self) -> Result<Vec<String>, Failure> {
        let now = self.now_secs();
        self.tx(|tx| {
            let mut named = crate::store::resyncs::live_groups(tx, now)?;
            for join in invites::pending_joins(tx)? {
                match crate::welcome::rejoin_target(tx, &join.invite_id) {
                    Ok(target) => named.extend(target.map(|t| b64(&t.group_id))),
                    // A target that doesn't read names no group: its own
                    // Welcome fails on it.
                    Err(StorageError::Corrupt(_)) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(named)
        })
    }

    /// [`Lookups::may_join`].
    pub(super) fn may_a_join_come(&self) -> bool {
        Lookups::may_join(self)
    }

    /// The epoch the core holds of a group followed for its leave.
    fn followed_epoch(&self, group_id: &str) -> Result<u64, Failure> {
        let gid = b64_decode(group_id, "group_id").unwrap_or_default();
        self.core_epoch(&gid)
    }

    fn group_row(&self, group_id: &str) -> Result<Option<crate::store::GroupRow>, Failure> {
        self.tx(|tx| groups::get(tx, group_id))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Lookups for Node<T, M> {
    fn inbox_state(&self, sender: &str, msg_id: &str) -> Result<Option<String>, Failure> {
        self.tx(|tx| inbox::state(tx, sender, msg_id))
    }

    fn group_status(&self, group_id: &str) -> Result<Option<String>, Failure> {
        Ok(self.group_row(group_id)?.map(|g| g.status))
    }

    fn rejoins(&self, group_id: &str, epoch: Option<u64>) -> Result<bool, Failure> {
        let (Some(epoch), Some(group)) = (epoch, self.group_row(group_id)?) else {
            return Ok(false);
        };
        if !crate::invites::rejoinable(&group) || !self.rejoin_pending(group_id)? {
            return Ok(false);
        }
        // A group followed for its leave moves on in the core alone.
        let held = if self.follows(group_id)? {
            self.followed_epoch(group_id)?
        } else {
            u64::try_from(group.epoch).unwrap_or(0)
        };
        Ok(epoch > held)
    }

    fn follows(&self, group_id: &str) -> Result<bool, Failure> {
        Ok(self.keeps_for_leave(group_id)? && !self.joined_again(group_id))
    }

    /// A join is pending or a knock waits (`_may_join`). Whatever can't
    /// say (a store that fails, a knocker that didn't start) answers that
    /// one may: a message for a group this node doesn't hold is then parked,
    /// not dropped.
    fn may_join(&self) -> bool {
        let pending = self.tx(|tx| invites::pending_joins(tx));
        if !matches!(&pending, Ok(joins) if joins.is_empty()) {
            return true;
        }
        self.knocks_waiting().unwrap_or(true)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Handling for Node<T, M> {
    fn malformed<'a>(
        &'a self,
        env: &'a Value,
        problem: &'static str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(receive::malformed(self, env, problem))
    }

    fn settle_recorded<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move { settle::settle_recorded(self, env).await.map_err(storage) })
    }

    fn ack_recorded<'a>(&'a self, env: &'a Value, state: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let sender = envelope::inbox_sender(env);
            let msg_id = envelope::msg_id(env);
            receive::ack_recorded(self, &sender, &msg_id, text(env, "group_id"), Some(state)).await;
        })
    }

    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()> {
        self.acked(msg_id)
    }

    /// A knock for one of this node's doors: the door owner's knock
    /// service (`knocks.on_knock`). A node whose service didn't start
    /// leaves the frame unacked, for the relay to deliver again.
    fn knock<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move {
            match self.owner_knocks() {
                Some(knocks) => knocks.on_knock(env).await,
                None => Err(super::inbound::unstarted("knocks")),
            }
        })
    }

    /// A join request for one of this node's invites (`_on_join_request`).
    fn join_request<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(Node::receive_join_request(self, env))
    }

    /// A Welcome (`_on_welcome_env`): a pending invite's join, or one of
    /// this node's knocks (SPEC 6.6.5); the frames parked for the group it
    /// joined follow it. One nothing opened is recorded and acked.
    fn welcome<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move { self.on_welcome_env(env) })
    }

    /// A message of a group left after a mismatch
    /// (`MismatchLeaves.follow`).
    fn follow<'a>(
        &'a self,
        group_id: &'a str,
        env: &'a Value,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let followed = self.follow_for_leave(group_id, env);
        Box::pin(async move { followed })
    }

    /// Held for a Welcome that may come (`_park`), unacked; released when
    /// its group's join completes.
    fn park(&self, group_id: &str, env: &Value) {
        Node::park(self, group_id, env);
    }

    fn hold(&self, group_id: &str, env: &Value, make_room: bool) {
        Node::hold(self, group_id, env, make_room);
        self.note_replaced(group_id, env);
    }

    fn group_message<'a>(
        &'a self,
        group_id: &'a str,
        env: &'a Value,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move {
            // Routed here as active, so the row was there a moment ago; one
            // gone since waits for the next delivery.
            let epoch = self
                .group_row(group_id)?
                .and_then(|g| u64::try_from(g.epoch).ok())
                .ok_or_else(|| storage("the group's row is gone"))?;
            receive::on_group_message(self, group_id, epoch, env).await
        })
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Malforming for Node<T, M> {
    fn group_epoch(&self, group_id: &str) -> Result<Option<u64>, Failure> {
        Ok(self
            .group_row(group_id)?
            .and_then(|g| u64::try_from(g.epoch).ok()))
    }

    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        cause: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let emitted = self.emit_event(Some(group_id), kind, Some(cause), &data);
        Box::pin(async move { emitted })
    }

    fn out_of_sync<'a>(
        &'a self,
        group_id: &'a str,
        reason: &'a str,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let marked = Node::out_of_sync(self, group_id, reason, Some(cause), Vec::new());
        Box::pin(async move { marked })
    }

    /// A malformed join request or Welcome (`_malformed_join`).
    fn malformed_join<'a>(
        &'a self,
        env: &'a Value,
        kind: &'a str,
        problem: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let told = Node::tell_malformed_join(self, env, kind, problem);
        Box::pin(async move { told })
    }

    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()> {
        self.acked(msg_id)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Grouping for Node<T, M> {
    fn malformed<'a>(
        &'a self,
        env: &'a Value,
        problem: &'static str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(receive::malformed(self, env, problem))
    }

    /// `_rejected`: a transient failure is retried; a duplicate's effects
    /// are recorded (its journal entry was consumed), so it is marked done
    /// and acked; any other refusal is acked with no inbox row, its sender
    /// unchecked, and logged by the refusal's kind only.
    fn rejected<'a>(
        &'a self,
        group_id: &'a str,
        env: &'a Value,
        refusal: &'a CoreRefusal,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move {
            let meaning = core_error(refusal.kind.as_deref());
            if meaning == "transient" {
                return Err(Failure {
                    kind: Kind::Transient,
                    group_id: Some(group_id.to_owned()),
                    reason: "CoreError".into(),
                });
            }
            let sender = text(env, "sender").unwrap_or_default();
            let msg_id = envelope::msg_id(env);
            if meaning == "duplicate" {
                let now = self.now_secs();
                self.tx(|tx| {
                    inbox::record(tx, sender, &msg_id, Some(group_id), "done", now, None, None)
                })?;
                self.send_ack(&msg_id);
                return Ok(());
            }
            // A commit for the current (or a later) epoch that this
            // instance can't merge: the group moves on without it.
            // (Replays of older commits are harmless and don't count.) The
            // core's epoch is read strictly: a refused message has no
            // journal entry, so a read that may pass retries it rather than
            // give it up.
            let behind = meaning != "own_commit_lost"
                && text(env, "kind") == Some("commit")
                && match env.get("epoch").and_then(Value::as_u64) {
                    Some(epoch) => {
                        let gid = b64_decode(group_id, "group_id").unwrap_or_default();
                        epoch >= self.core_epoch(&gid)?
                    }
                    None => false,
                };
            let (group, kind) = (
                crate::log::hid_str(Some(group_id)),
                text(env, "kind").unwrap_or(""),
            );
            let error = refusal.kind.as_deref().unwrap_or("other");
            tracing::info!(group = %group, kind, reason = meaning, error, "message_rejected");
            // Once per group and epoch, never per message: the relay
            // chooses msg_id, and can send a refused commit again under new
            // ones. That also makes a retry safe, so all of it comes before the
            // ack: a mark that can't be written leaves the message unacked.
            let epoch = self.group_row(group_id)?.map_or(0, |g| g.epoch);
            if meaning == "own_commit_lost" {
                let cause = format!("out_of_sync/{group_id}/own_commit_lost/{epoch}");
                Node::out_of_sync(self, group_id, meaning, Some(&cause), Vec::new())?;
            }
            if meaning == "unauthorized_commit" {
                let detail = refusal.detail.clone().unwrap_or_default();
                let data = Json::Object(vec![("detail".into(), Json::String(detail))]);
                let cause = format!("unauthorized_commit/{group_id}/{epoch}");
                self.emit_event(Some(group_id), meaning, Some(&cause), &data)?;
            }
            if behind {
                let cause = format!("out_of_sync/{group_id}/commit_rejected/{epoch}");
                let data = vec![("error".into(), Json::String(meaning.into()))];
                Node::out_of_sync(self, group_id, "commit_rejected", Some(&cause), data)?;
            }
            // Refused, so its sender is unchecked: no inbox row takes the
            // key (SPEC 7.1). A redelivery is refused again.
            self.send_ack(&msg_id);
            Ok(())
        })
    }

    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()> {
        self.acked(msg_id)
    }

    fn misbehaving<'a>(
        &'a self,
        group_id: &'a str,
        reason: &'a str,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let data = Json::Object(vec![("reason".into(), Json::String(reason.into()))]);
        let emitted = self.emit_event(Some(group_id), "relay_misbehaviour", Some(cause), &data);
        Box::pin(async move { emitted })
    }

    fn out_of_sync<'a>(
        &'a self,
        group_id: &'a str,
        reason: &'a str,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let marked = Node::out_of_sync(self, group_id, reason, Some(cause), Vec::new());
        Box::pin(async move { marked })
    }

    fn peek(&self, ct: &[u8]) -> Option<MessageHeader> {
        peek_header(ct).ok()
    }

    /// The core's epoch for the group, read strictly: a node that stopped
    /// meanwhile, or a failure that may pass, is retried.
    fn core_epoch(&self, group_id: &[u8]) -> Result<u64, Failure> {
        let databases = self.databases().ok_or_else(stopped)?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        core_epoch_strict(&client, group_id).map_err(|_| Failure {
            kind: Kind::Transient,
            group_id: None,
            reason: "CoreError".into(),
        })
    }

    fn process(
        &self,
        group_id: &[u8],
        ct: &[u8],
        env: &Value,
        sender: &str,
    ) -> Result<Value, CoreRefusal> {
        let transient = || CoreRefusal {
            kind: Some("transient".into()),
            detail: None,
        };
        self.failpoint("receive", "before_core")
            .map_err(|_| transient())?;
        let databases = self.databases().ok_or_else(transient)?;
        let key = envelope::journal_key(sender, &envelope::msg_id(env));
        let context = journal::context(env, true, None, None);
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guarded(|| {
            let mut group = client
                .load_group(group_id)?
                .ok_or(agentconnect_core::Error::Malformed("unknown group id"))?;
            group
                .process_journaled(&client, &key, sender, &context, ct)
                .map(|journaled| event::event_value(&journaled.value, journaled.replayed))
        })
    }

    fn finish<'a>(&'a self, env: &'a Value, event: Value) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move {
            self.failpoint("receive", "after_core")?;
            receive::finish(self, env, &event, true, "receive").await
        })
    }
}

/// Run a call into the core: its event as JSON, or its refusal by kind. A
/// panic in the core is `transient` (`CoreError` in the Python): the
/// message is retried, unacked, never taken as refused.
fn guarded(call: impl FnOnce() -> agentconnect_core::Result<Value>) -> Result<Value, CoreRefusal> {
    match catch_unwind(AssertUnwindSafe(call)) {
        Ok(Ok(event)) => Ok(event),
        Ok(Err(e)) => Err(CoreRefusal {
            kind: Some(e.kind().as_str().to_owned()),
            detail: unauthorized_detail(&e),
        }),
        Err(_) => Err(CoreRefusal {
            kind: Some("transient".into()),
            detail: None,
        }),
    }
}

/// An unauthorized commit's `detail` (`str(e)` in the Python): built from
/// the variant's own rule alone, a `&'static str` of the core's, so it
/// never carries what a peer sent. Never from a formatted or wrapped error.
fn unauthorized_detail(e: &agentconnect_core::Error) -> Option<String> {
    match e {
        agentconnect_core::Error::Unauthorized(rule) => {
            // Stops compiling if the variant ever holds anything but a
            // static text.
            let rule: &'static str = rule;
            Some(format!("unauthorized commit: {rule}"))
        }
        _ => None,
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Finishing for Node<T, M> {
    fn inbox_state(&self, sender: &str, msg_id: &str) -> Result<Option<String>, Failure> {
        Lookups::inbox_state(self, sender, msg_id)
    }

    fn settle_recorded<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move { settle::settle_recorded(self, env).await.map_err(storage) })
    }

    fn group_active(&self, group_id: &str) -> Result<bool, Failure> {
        Ok(self
            .group_row(group_id)?
            .is_some_and(|g| g.status == "active"))
    }

    fn apply_dropped(&self, path: &str, env: &Value) -> Result<String, Failure> {
        Node::apply_dropped(self, path, env)
    }

    fn apply_effects(
        &self,
        path: &str,
        env: &Value,
        event: &Value,
        from_relay: bool,
    ) -> Result<String, Failure> {
        let outages = self.outages();
        Node::apply_effects(self, path, env, event, from_relay)
            .map_err(|failure| self.judged(outages, failure))
    }

    /// The store's view of the group follows the core again, in a
    /// transaction of its own (`Engine._refresh`); a failure is logged and
    /// changes nothing.
    fn refresh(&self, group_id: &str) {
        self.refresh_view(group_id);
    }

    /// A message failing alone, its sender checked by the core
    /// (`_fail_message`).
    fn fail_message<'a>(
        &'a self,
        env: &'a Value,
        event: &'a Value,
        failure: Failure,
    ) -> BoxFuture<'a, Result<String, Failure>> {
        let failed = Node::fail_message(self, env, &failure, Some(event), None, true);
        Box::pin(async move { failed })
    }

    fn consumed(&self, path: &str) -> Result<(), Failure> {
        self.failpoint(path, "after_consume")
    }

    fn consume(&self, env: &Value) -> Result<(), Failure> {
        let key = envelope::journal_key(
            text(env, "sender").unwrap_or_default(),
            &envelope::msg_id(env),
        );
        let group_id = text(env, "group_id").and_then(|g| b64_decode(g, "group_id").ok());
        self.consume_entry(&key, group_id.as_deref())
    }

    fn wake_delivery(&self) {
        settle::Settle::wake_delivery(self);
    }

    /// Whether the group's pending messages are past their limits
    /// (`_pending_over`), read from the inbox's pending index. A store that
    /// can't be read is the strict answer: past them, so the message's copy
    /// stays at the relay, unacked.
    fn pending_over(&self, group_id: &str) -> bool {
        let now = self.now_secs();
        self.tx(|tx| inbox::pending_load(tx, group_id))
            .map_or(true, |(size, oldest)| {
                size > PENDING_MAX_BYTES
                    || oldest.is_some_and(|oldest| now - oldest > PENDING_MAX_AGE_SECS)
            })
    }

    fn mark_unacked(&self, sender: &str, msg_id: &str) {
        let _ = self.tx(|tx| inbox::mark_unacked(tx, sender, msg_id));
    }

    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()> {
        self.acked(msg_id)
    }

    fn pulse(&self) {
        crate::emit::Recording::pulse(self);
    }
}

/// The group's epoch in the core, read strictly (`_core_epoch_strict`): a
/// group the core doesn't hold, or a refusal, reads 0; a failure that may
/// pass (the core's transient kind: a storage, key, randomness or internal
/// failure, or a panic) is the error, so what compares an epoch with it is
/// retried rather than judged against epoch 0.
///
/// # Errors
///
/// The core's failure of the transient kind.
pub(crate) fn core_epoch_strict<S: agentconnect_core::Store>(
    client: &agentconnect_core::Client<S>,
    group_id: &[u8],
) -> Result<u64, agentconnect_core::Error> {
    strict_epoch(|| Ok(client.load_group(group_id)?.map(|g| g.epoch())))
}

/// [`core_epoch_strict`] on what `read` answers: the epoch of the group it
/// holds, if it holds it.
fn strict_epoch(
    read: impl FnOnce() -> agentconnect_core::Result<Option<u64>>,
) -> Result<u64, agentconnect_core::Error> {
    match catch_unwind(AssertUnwindSafe(read)) {
        Ok(Ok(epoch)) => Ok(epoch.unwrap_or(0)),
        Ok(Err(e)) if e.kind() == agentconnect_core::ErrorKind::Transient => Err(e),
        Ok(Err(_)) => Ok(0),
        Err(_) => Err(agentconnect_core::Error::Internal("panicked")),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::envelope::named_id;
    use crate::node::test_support::{Native, node, query};
    use crate::platform::{SqlValue, Storage as _};
    use crate::receive::Dispatching as _;

    /// The group's out-of-sync reason, and its `out_of_sync` events' data.
    fn marked(node: &Native) -> (Vec<Vec<SqlValue>>, Vec<Vec<SqlValue>>) {
        (
            query(node, "SELECT out_of_sync, out_of_sync_reason FROM groups"),
            query(
                node,
                "SELECT data FROM events WHERE type = 'out_of_sync' ORDER BY seq",
            ),
        )
    }

    fn text(v: &str) -> SqlValue {
        SqlValue::Text(v.into())
    }

    /// A peer's mailbox id (SPEC §2), from the run's seed.
    fn mailbox() -> String {
        agentconnect_core::encoding::b64(
            &agentconnect_core::Rng::for_test("route-peer-mailbox")
                .array::<16>()
                .unwrap(),
        )
    }

    /// A `commit` envelope at this instance's epoch whose content is an
    /// application message (`kind_mismatch`): every member drops it, and its
    /// group goes out of sync. It is acked, and the mark is kept.
    #[tokio::test]
    async fn a_commit_that_isnt_one_is_acked_and_marks_its_group() {
        let (_dir, node, group) = node();
        let gid = b64_decode(&group, "group").unwrap();
        // An application message of this instance's, at the group's epoch.
        let inner = json!({"v": 0, "sender": node.me(),
            "instance_id": node.instance().cert().instance_id_hex()});
        let ct = {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let mut g = client.load_group(&gid).unwrap().unwrap();
            g.seal(&client, inner.to_string().as_bytes()).unwrap()
        };
        let env = json!({"v": 0, "kind": "commit", "msg_id": named_id("m-km"), "sender": mailbox(),
            "group_id": group, "epoch": 0, "ct": agentconnect_core::encoding::b64(&ct)});
        let sql = |sql: &str| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| tx.execute(sql, &[]).map(drop))
                .unwrap();
        };
        // The mark comes before the ack (stricter than the Python, which
        // acks first): a mark that can't be written leaves the message
        // unacked, and the relay's next delivery marks it.
        sql(
            "CREATE TRIGGER no_mark BEFORE UPDATE OF out_of_sync ON groups \
             BEGIN SELECT RAISE(ABORT, 'injected'); END",
        );
        assert!(node.handle_env(&env).await.is_err());
        assert_eq!(node.acks_sent(), 0, "unacked while the mark fails");
        assert_eq!(marked(&node).1, Vec::<Vec<SqlValue>>::new());
        sql("DROP TRIGGER no_mark");
        assert_eq!(node.handle_env(&env).await, Ok(()));
        assert_eq!(node.acks_sent(), 1);
        assert_eq!(
            marked(&node),
            (
                vec![vec![SqlValue::Integer(1), text("kind_mismatch")]],
                vec![vec![text(r#"{"reason": "kind_mismatch"}"#)]]
            )
        );
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'relay_misbehaviour'"
            ),
            [vec![SqlValue::Integer(1)]],
            "reported once"
        );
        // Delivered again (an ack lost) and under fresh ids: acked, and
        // neither the alert nor the mark is repeated.
        let mut again = vec![env.clone(), env.clone()];
        for msg_id in ["m-km2", "m-km3"] {
            let mut fresh = env.clone();
            fresh["msg_id"] = json!(named_id(msg_id));
            again.push(fresh);
        }
        for env in &again {
            assert_eq!(node.handle_env(env).await, Ok(()));
        }
        assert_eq!(node.acks_sent(), 5);
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM events \
                 WHERE type IN ('relay_misbehaviour', 'out_of_sync')"
            ),
            [vec![SqlValue::Integer(2)]]
        );
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM inbox"),
            [vec![SqlValue::Integer(0)]],
            "dropped, no inbox row"
        );
    }

    /// A malformed commit of a held group: the relay is reported, the group
    /// goes out of sync (`commit_dropped`), and the envelope is acked.
    #[tokio::test]
    async fn a_malformed_commit_is_acked_and_marks_its_group() {
        let (_dir, node, group) = node();
        let env = json!({"v": 0, "kind": "commit", "msg_id": named_id("m-mc"), "sender": mailbox(),
            "group_id": group, "epoch": "not a number", "ct": "Y3Q"});
        assert_eq!(node.handle_env(&env).await, Ok(()));
        assert_eq!(node.acks_sent(), 1);
        assert_eq!(
            marked(&node),
            (
                vec![vec![SqlValue::Integer(1), text("commit_dropped")]],
                vec![vec![text(r#"{"reason": "commit_dropped"}"#)]]
            )
        );
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'relay_misbehaviour'"
            ),
            [vec![SqlValue::Integer(1)]]
        );
    }

    /// The receive path's mark (`Grouping::out_of_sync`): the group's row
    /// and its event with the mark's cause.
    #[tokio::test]
    async fn the_receive_paths_mark_keeps_its_reason_and_cause() {
        let (_dir, node, group) = node();
        let cause = format!("out_of_sync/{group}/epoch_ahead/0");
        assert_eq!(
            Grouping::out_of_sync(&node, &group, "epoch_ahead", &cause).await,
            Ok(())
        );
        assert_eq!(
            marked(&node),
            (
                vec![vec![SqlValue::Integer(1), text("epoch_ahead")]],
                vec![vec![text(r#"{"reason": "epoch_ahead"}"#)]]
            )
        );
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM events WHERE event_id IS NOT NULL"
            ),
            [vec![SqlValue::Integer(1)]],
            "the event is named by its cause"
        );
    }

    /// A panic in the core is a transient failure, retried; a refusal keeps
    /// its kind.
    #[test]
    fn a_panic_in_the_core_is_transient() {
        let panicked = guarded(|| panic!("in the core"));
        assert_eq!(
            panicked,
            Err(CoreRefusal {
                kind: Some("transient".into()),
                detail: None,
            })
        );
        let refused = guarded(|| Err(agentconnect_core::Error::SenderMismatch));
        assert_eq!(
            refused,
            Err(CoreRefusal {
                kind: Some("sender_mismatch".into()),
                detail: None,
            })
        );
    }

    /// The epoch read strictly: a failure that may pass (the core's
    /// transient kind, or a panic) is the error, so the message is retried;
    /// a refusal, or a group the core doesn't hold, reads 0.
    #[test]
    fn the_strict_epoch_read_fails_only_on_what_may_pass() {
        use agentconnect_core::Error;
        assert_eq!(strict_epoch(|| Ok(Some(7))).unwrap(), 7);
        assert_eq!(strict_epoch(|| Ok(None)).unwrap(), 0);
        assert_eq!(strict_epoch(|| Err(Error::Malformed("x"))).unwrap(), 0);
        for transient in [Error::Storage("x".into()), Error::StorageKey, Error::Rng] {
            assert_eq!(
                strict_epoch(|| Err(transient)).unwrap_err().kind(),
                agentconnect_core::ErrorKind::Transient
            );
        }
        let panicked = strict_epoch(|| panic!("in the core")).unwrap_err();
        assert_eq!(panicked.kind(), agentconnect_core::ErrorKind::Transient);
    }

    /// An unauthorized commit's detail is the core's static rule, as the
    /// Python's `str(e)` reads it; any other refusal has none. Matching on
    /// `Unauthorized(&'static str)` keeps it a static text: were the variant
    /// to hold a `String` (anything a peer could put there), this stops
    /// compiling.
    #[test]
    fn only_an_unauthorized_commits_static_rule_is_its_detail() {
        use agentconnect_core::Error;
        let refused = Error::Unauthorized("committer may not remove members");
        let Error::Unauthorized(rule) = refused else {
            unreachable!()
        };
        let rule: &'static str = rule;
        assert_eq!(
            unauthorized_detail(&refused).as_deref(),
            Some("unauthorized commit: committer may not remove members")
        );
        assert_eq!(unauthorized_detail(&refused), Some(refused.to_string()));
        assert!(unauthorized_detail(&refused).unwrap().ends_with(rule));
        for other in [
            Error::Malformed("x"),
            Error::NotPermitted("x"),
            Error::Storage("x".into()),
        ] {
            assert_eq!(unauthorized_detail(&other), None);
        }
    }

    fn rejected_vectors() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/runtime-group-rejected.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn cell(v: &SqlValue) -> Value {
        match v {
            SqlValue::Null => Value::Null,
            SqlValue::Integer(n) => json!(n),
            SqlValue::Text(s) => json!(s),
            other => panic!("{other:?}"),
        }
    }

    /// The events written after `before`, as the generator records them
    /// (an event id only as `<id>`: the Python draws ids from the OS).
    fn events_after(node: &Native, before: i64) -> Value {
        let events: Vec<Value> = query(
            node,
            &format!(
                "SELECT group_id, type, data, at, event_id FROM events WHERE seq > {before} \
                 ORDER BY seq"
            ),
        )
        .iter()
        .map(|r| {
            let data: Value = match &r[2] {
                SqlValue::Text(s) => serde_json::from_str(s).unwrap(),
                other => panic!("{other:?}"),
            };
            let id = match &r[4] {
                SqlValue::Null => Value::Null,
                _ => json!("<id>"),
            };
            json!([cell(&r[0]), cell(&r[1]), data, cell(&r[3]), id])
        })
        .collect();
        json!(events)
    }

    /// A group message the core refused (`Grouping::rejected`) does what
    /// the Python's `_rejected` recorded, on the same fixture, seed and
    /// clock: a failure that may pass retried unacked, a duplicate recorded
    /// done, an own commit lost marking the group, an unauthorized commit's
    /// event once per group and epoch, and a refused commit at or past the
    /// core's epoch marking the group out of sync. The core's epoch is read
    /// strictly and before the ack: a read that fails as the core's store
    /// does retries the message, acked never and with nothing written.
    #[tokio::test]
    async fn a_refused_message_does_what_the_python_records() {
        use std::sync::Arc;

        use crate::platform::{FakeClock, MemoryKeyStore, TokioTimer};

        let v = rejected_vectors();
        let group = v["group"].as_str().unwrap();
        let messages = &v["messages"];
        for case in v["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let keys = Arc::new(MemoryKeyStore::new());
            let clock = Arc::new(FakeClock::new(std::time::Duration::from_secs(
                v["start"].as_u64().unwrap(),
            )));
            let (dir, node, fixture_group) =
                crate::node::test_support::node_on_keys(clock, Arc::new(TokioTimer), keys.clone());
            assert_eq!(fixture_group, group);
            let store = |sql: &str| {
                node.databases()
                    .unwrap()
                    .store()
                    .transaction(|tx| tx.execute(sql, &[]).map(drop))
                    .unwrap();
            };
            match case["setup"].as_str() {
                None => {}
                Some("out_of_sync") => {
                    store("UPDATE groups SET out_of_sync = 1, out_of_sync_reason = 'earlier'");
                }
                Some("row_epoch_3") => store("UPDATE groups SET epoch = 3"),
                Some(other) => panic!("{other}"),
            }
            match case["read"].as_str() {
                None | Some("ok") => {}
                Some("transient") => {
                    crate::node::test_support::fail_core_store(dir.path(), keys.as_ref());
                }
                Some(other) => panic!("{other}"),
            }
            let before = match &query(&node, "SELECT COALESCE(MAX(seq), 0) FROM events")[0][0] {
                SqlValue::Integer(n) => *n,
                other => panic!("{other:?}"),
            };
            let acks = node.acks_sent();
            let mut raised = Vec::new();
            for call in case["calls"].as_array().unwrap() {
                let kind = call["refusal"].as_str();
                let refusal = CoreRefusal {
                    kind: kind.map(str::to_owned),
                    detail: (kind == Some("unauthorized"))
                        .then(|| messages["unauthorized"].as_str().unwrap().to_owned()),
                };
                raised.push(
                    match Grouping::rejected(&node, group, &call["env"], &refusal).await {
                        Ok(()) => Value::Null,
                        Err(failure) => {
                            assert_eq!(failure.kind, Kind::Transient, "{name}");
                            json!("transient")
                        }
                    },
                );
            }
            let recorded = &case["recorded"];
            assert_eq!(json!(raised), recorded["raised"], "{name}");
            assert_eq!(
                node.acks_sent() - acks,
                recorded["acks"].as_array().unwrap().len() as u64,
                "{name}"
            );
            let rows = |sql: &str| -> Vec<Value> {
                query(&node, sql)
                    .iter()
                    .map(|r| Value::Array(r.iter().map(cell).collect()))
                    .collect()
            };
            assert_eq!(
                json!(rows(
                    "SELECT sender, msg_id, group_id, state, received_at FROM inbox \
                     WHERE msg_id LIKE 'm-%' ORDER BY msg_id"
                )),
                recorded["inbox"],
                "{name}"
            );
            assert_eq!(
                rows("SELECT status, out_of_sync, out_of_sync_reason FROM groups")[0],
                recorded["group"],
                "{name}"
            );
            // Unlike the Python: a group out of sync already isn't told so
            // again for another reason.
            let mut events = recorded["events"].as_array().unwrap().clone();
            if case["setup"] == "out_of_sync" {
                events.retain(|e| e[1] != "out_of_sync");
                assert!(events.len() < recorded["events"].as_array().unwrap().len());
            }
            assert_eq!(events_after(&node, before), json!(events), "{name}");
            node.stop().await;
        }
    }

    /// A group message the core processed that fails alone is recorded as
    /// failed through the node's `fail_message` (`_fail_message`): its
    /// inbox row marked failed, so a redelivery is only acked.
    #[tokio::test(flavor = "current_thread")]
    async fn a_message_failing_alone_is_recorded_failed() {
        let (_dir, node, group) = node();
        let sender = mailbox();
        let env = json!({"v": 0, "kind": "application", "msg_id": named_id("m-alone"),
            "sender": sender, "group_id": group, "epoch": 0, "ct": "Y3Q"});
        let event = json!({"type": "application", "sender": {"identity": "ac:v0:peer"}});
        let failure = Failure {
            kind: Kind::Fails,
            group_id: Some(group.clone()),
            reason: "ValueError".into(),
        };
        Finishing::fail_message(&node, &env, &event, failure)
            .await
            .unwrap();
        assert_eq!(
            query(
                &node,
                &format!(
                    "SELECT state FROM inbox WHERE msg_id = '{}'",
                    named_id("m-alone")
                )
            ),
            [[text("failed")]]
        );
        // While a join is pending a Welcome may still come.
        let now = node.now_secs();
        node.tx(|tx| invites::add_join(tx, "inv", &Json::Null, "Jo", now))
            .unwrap();
        assert!(Lookups::may_join(&node));
        node.stop().await;
    }
}
