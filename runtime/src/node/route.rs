//! Routing a delivered envelope on the node (MAR-389, N3a-3), and a group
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
//! What the node doesn't run yet fails closed, each naming the port that
//! fills it ([`not_ported`]): a knock (the knocks' port), a join request,
//! a Welcome and marking a group out of sync (the joins' and groups' port),
//! and a message's effects and its failing alone (N3b). Their frames wait
//! unacked. Until the knocks' port says whether a knock waits, a Welcome may
//! always still come, so a message for a group this node doesn't hold is
//! parked (unacked, bounded) rather than dropped. Until the delivery
//! decision (N3b) says whether a group's pending messages are over their
//! limits, a pending message's copy stays at the relay (unacked), as it
//! does when they are.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, PoisonError};

use agentconnect_core::encoding::b64_decode;
use agentconnect_core::group::{MessageHeader, peek_header};
use serde_json::Value;

use super::Node;
use super::inbound::{not_ported, storage};
use crate::envelope;
use crate::inbound::{BoxFuture, Failure, Kind};
use crate::journal;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::receive::{
    self, CoreRefusal, Finishing, Grouping, Handling, Lookups, Malforming, core_error,
};
use crate::settle;
use crate::store::{groups, inbox};

/// At most this many groups have messages parked (`MAX_PARKED_GROUPS`).
pub const MAX_PARKED_GROUPS: usize = 8;
/// At most this many messages are parked for a group
/// (`MAX_PARKED_PER_GROUP`).
pub const MAX_PARKED_PER_GROUP: usize = 256;

/// Messages held for groups this node may be about to join (`_parked`).
#[derive(Default)]
pub(super) struct Parked(Mutex<BTreeMap<String, Vec<Value>>>);

fn text<'a>(env: &'a Value, key: &str) -> Option<&'a str> {
    env.get(key).and_then(Value::as_str)
}

fn same_message(a: &Value, b: &Value) -> bool {
    a.get("sender") == b.get("sender") && a.get("msg_id") == b.get("msg_id")
}

impl Parked {
    /// Hold `env` for `group_id` (`_park`): bounded, and once per
    /// `(sender, msg_id)`, so a relay can't grow it without limit.
    fn park(&self, group_id: &str, env: &Value) {
        let mut parked = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !parked.contains_key(group_id) && parked.len() >= MAX_PARKED_GROUPS {
            return;
        }
        let held = parked.entry(group_id.to_owned()).or_default();
        if held.len() < MAX_PARKED_PER_GROUP && !held.iter().any(|e| same_message(e, env)) {
            held.push(env.clone());
        }
    }

    fn count(&self) -> usize {
        let parked = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        parked.values().map(Vec::len).sum()
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// How many messages the node holds for groups it may join.
    #[must_use]
    pub fn parked(&self) -> usize {
        self.parked.count()
    }

    /// Act on a delivered envelope (`Engine._handle_env`): a well-formed
    /// one's events take their ids from its journal key.
    pub(super) async fn route_env(&self, env: &Value) -> Result<(), Failure> {
        if envelope::problem(env).is_some() {
            // No message scope: its sender and msg_id are the relay's,
            // unchecked (`_malformed`'s events take causes of their own).
            return receive::handle_env(self, env).await;
        }
        let scope = envelope::journal_key(&envelope::inbox_sender(env), &envelope::msg_id(env));
        let saved = self.enter_scope(&format!("{scope}/env"));
        let handled = receive::handle_env(self, env).await;
        self.leave_scope(saved);
        handled
    }

    fn group_row(&self, group_id: &str) -> Option<crate::store::GroupRow> {
        self.tx(|tx| groups::get(tx, group_id)).ok().flatten()
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Lookups for Node<T, M> {
    fn inbox_state(&self, sender: &str, msg_id: &str) -> Result<Option<String>, Failure> {
        self.tx(|tx| inbox::state(tx, sender, msg_id))
    }

    fn group_status(&self, group_id: &str) -> Result<Option<String>, Failure> {
        Ok(self.tx(|tx| groups::get(tx, group_id))?.map(|g| g.status))
    }

    /// A join is pending or a knock waits (`_may_join`): until the knocks'
    /// port says whether one waits, one may, so a message for a group this
    /// node doesn't hold is parked, not dropped.
    fn may_join(&self) -> bool {
        true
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

    fn settle_recorded<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, ()> {
        Box::pin(settle::settle_recorded(self, env))
    }

    fn ack_recorded<'a>(&'a self, env: &'a Value, state: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let sender = envelope::inbox_sender(env);
            let msg_id = envelope::msg_id(env);
            receive::ack_recorded(self, &sender, &msg_id, text(env, "group_id"), Some(state)).await;
        })
    }

    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(self.send_ack(msg_id))
    }

    /// A knock for one of this node's doors: the knocks' port.
    fn knock<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async { Err(not_ported("knocks")) })
    }

    /// A join request for one of this node's invites: the joins' port (2c).
    fn join_request<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async { Err(not_ported("2c joins")) })
    }

    /// A Welcome: the joins' port (2c).
    fn welcome<'a>(&'a self, _: &'a Value) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async { Err(not_ported("2c joins")) })
    }

    fn park(&self, group_id: &str, env: &Value) {
        self.parked.park(group_id, env);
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
                .group_row(group_id)
                .and_then(|g| u64::try_from(g.epoch).ok())
                .ok_or_else(|| storage("the group's row is gone"))?;
            receive::on_group_message(self, group_id, epoch, env).await
        })
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Malforming for Node<T, M> {
    fn group_epoch(&self, group_id: &str) -> Option<u64> {
        self.group_row(group_id)
            .and_then(|g| u64::try_from(g.epoch).ok())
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

    /// Marking a group out of sync: the groups' port (2c).
    fn out_of_sync<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async { Err(not_ported("2c groups")) })
    }

    /// A malformed join request or Welcome: the joins' port (2c).
    fn malformed_join<'a>(
        &'a self,
        _: &'a Value,
        _: &'a str,
        _: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async { Err(not_ported("2c joins")) })
    }

    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(self.send_ack(msg_id))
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
                self.send_ack(&msg_id).await;
                return Ok(());
            }
            self.send_ack(&msg_id).await;
            let (group, kind) = (
                crate::log::hid_str(Some(group_id)),
                text(env, "kind").unwrap_or(""),
            );
            let error = refusal.kind.as_deref().unwrap_or("other");
            tracing::info!(group = %group, kind, reason = meaning, error, "message_rejected");
            Ok(())
        })
    }

    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(self.send_ack(msg_id))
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

    /// Marking a group out of sync: the groups' port (2c).
    fn out_of_sync<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async { Err(not_ported("2c groups")) })
    }

    fn peek(&self, ct: &[u8]) -> Option<MessageHeader> {
        peek_header(ct).ok()
    }

    /// The core's epoch for the group; 0 if it can't be read (the checks
    /// then take the message as from an epoch ahead, and it waits).
    fn core_epoch(&self, group_id: &[u8]) -> u64 {
        let Some(databases) = self.databases() else {
            return 0;
        };
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        client
            .load_group(group_id)
            .ok()
            .flatten()
            .map_or(0, |group| group.epoch())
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
        };
        let databases = self.databases().ok_or_else(transient)?;
        let key = envelope::journal_key(sender, &envelope::msg_id(env));
        let context = journal::context(env, true, None, None);
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let processed = catch_unwind(AssertUnwindSafe(|| {
            let mut group = client
                .load_group(group_id)?
                .ok_or(agentconnect_core::Error::Malformed("unknown group id"))?;
            group.process_journaled(&client, &key, sender, &context, ct)
        }));
        match processed {
            Ok(Ok(journaled)) => Ok(serde_json::to_value(&journaled.value).unwrap_or(Value::Null)),
            Ok(Err(e)) => Err(CoreRefusal {
                kind: Some(e.kind().as_str().to_owned()),
            }),
            Err(_) => Err(transient()),
        }
    }

    fn finish<'a>(&'a self, env: &'a Value, _: Value) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(receive::finish(self, env, true, "receive"))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Finishing for Node<T, M> {
    fn inbox_state(&self, sender: &str, msg_id: &str) -> Result<Option<String>, Failure> {
        Lookups::inbox_state(self, sender, msg_id)
    }

    fn settle_recorded<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, ()> {
        Box::pin(settle::settle_recorded(self, env))
    }

    fn group_active(&self, group_id: &str) -> bool {
        self.group_row(group_id)
            .is_some_and(|g| g.status == "active")
    }

    /// Recording a message whose group is no longer active: N3b.
    fn apply_dropped(&self, _: &str, _: &Value) -> Result<String, Failure> {
        Err(not_ported("MAR-389 N3b"))
    }

    /// A message's effects: N3b.
    fn apply_effects(&self, _: &str, _: &Value, _: bool) -> Result<String, Failure> {
        Err(not_ported("MAR-389 N3b"))
    }

    /// The node keeps no view of a group apart from the core and the store.
    fn refresh(&self, _: &str) {}

    /// A message failing alone: N3b.
    fn fail_message<'a>(
        &'a self,
        _: &'a Value,
        _: Failure,
    ) -> BoxFuture<'a, Result<String, Failure>> {
        Box::pin(async { Err(not_ported("MAR-389 N3b")) })
    }

    fn consume(&self, env: &Value) -> Result<(), Failure> {
        let databases = self.databases().ok_or_else(|| storage("stopped"))?;
        let key = envelope::journal_key(
            text(env, "sender").unwrap_or_default(),
            &envelope::msg_id(env),
        );
        let group_id = text(env, "group_id").and_then(|g| b64_decode(g, "group_id").ok());
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        client
            .journal_consume(group_id.as_deref(), &key)
            .map(drop)
            .map_err(storage)
    }

    fn wake_delivery(&self) {
        settle::Settle::wake_delivery(self);
    }

    /// Whether the group's pending messages are over their limits: the
    /// delivery decision (N3b). Until then they are taken to be, so a
    /// pending message's copy stays at the relay, unacked.
    fn pending_over(&self, _: &str) -> bool {
        true
    }

    fn mark_unacked(&self, sender: &str, msg_id: &str) {
        let _ = self.tx(|tx| inbox::mark_unacked(tx, sender, msg_id));
    }

    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(self.send_ack(msg_id))
    }

    fn pulse(&self) {
        crate::emit::Recording::pulse(self);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn env(n: usize) -> Value {
        json!({"sender": "s", "msg_id": format!("m-{n}")})
    }

    /// Parking is bounded: so many groups, so many messages each, and a
    /// message once.
    #[test]
    fn parking_is_bounded() {
        let parked = Parked::default();
        for g in 0..=MAX_PARKED_GROUPS {
            parked.park(&format!("g-{g}"), &env(0));
        }
        assert_eq!(parked.count(), MAX_PARKED_GROUPS, "no group past the bound");
        parked.park("g-0", &env(0));
        assert_eq!(parked.count(), MAX_PARKED_GROUPS, "a message once");
        for n in 1..=MAX_PARKED_PER_GROUP {
            parked.park("g-0", &env(n));
        }
        assert_eq!(
            parked.count(),
            MAX_PARKED_GROUPS - 1 + MAX_PARKED_PER_GROUP,
            "no message past a group's bound"
        );
    }
}
