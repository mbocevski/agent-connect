//! The delivery workers on the node (`Engine._start_deliveries`,
//! `Engine._deliver_group`): the inbox's pending deliveries handed to the
//! host's adapters, one worker per group and adapter, by
//! [`Deliveries`](crate::delivery::Deliveries) over [`deliver`]'s rules.
//! This is the node's side: [`deliver::Host`] over its store, its core and
//! the host's [`Adapters`]; [`Node::start_adapters`] starts it.
//!
//! The readings a received message is decided with are the same ones here
//! (`node::decide`'s `ending`, `trust_of` and `trust_state`), and SPEC
//! §10.4's gate is [`gated`](crate::gated::gated): a policy the core can't
//! read holds the group's deliveries.

use std::collections::BTreeSet;
use std::sync::{Arc, Weak};
use std::time::Duration;

use agentconnect_core::encoding::b64_decode;

use super::adapters::{Adapters, view};
use super::decide;
use super::inbound::stopped;
use super::tx::InTx;
use super::{ClockRef, Node, lock};
use crate::admissions::Instance;
use crate::deliver::{self, Checked, Cursors, Handed, Member, Row};
use crate::inbound::{BoxFuture, Failure};
use crate::limits::MAX_PAYLOAD_DEPTH;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::{self, Json, truthy};
use crate::store::policy::{AuditRow, audit_add};
use crate::store::queue::{self, Audience};
use crate::store::{a2a_context, admissions, groups, inbox, kv, members, membership, tasks};

/// The longest a waiting adapter's check waits for the store
/// ([`Node::deliverable`]): it is called on the host's event loop, so its
/// wait is bounded, as SQLite's busy timeout bounds a wait for another
/// connection.
pub const DELIVERABLE_WAIT: Duration = Duration::from_secs(5);

/// Whether `identity`'s message `msg_id` in `group_id`, from its instance
/// `instance`, may still reach the agent (`Engine._deliverable`): the store
/// still has it pending (not dropped meanwhile), and its sender's
/// connection isn't ending or ended for that instance.
///
/// # Errors
///
/// [`StorageError::Backend`], or a connection row no reader can interpret.
pub fn deliverable_in(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
    instance: &str,
    msg_id: &str,
) -> Result<bool, StorageError> {
    if !inbox::delivery_pending(tx, group_id, identity, msg_id)? {
        return Ok(false);
    }
    Ok(!decide::ending(tx, group_id, identity, instance)?)
}

/// The device `sender` as a member of `group_id`, `None` if its identity isn't
/// one: the one reading for the deliveries and for what the human sees of a
/// held message.
///
/// # Errors
///
/// The store's.
pub(super) fn known_sender(
    tx: &dyn Tx,
    group_id: &str,
    sender: &Instance,
    me: &str,
) -> Result<Option<Member>, StorageError> {
    let known = admissions::load(tx, group_id)?;
    let Some(m) = members::of(tx, group_id)?
        .into_iter()
        .find(|m| m.identity == sender.identity)
    else {
        return Ok(None);
    };
    let verified = known.confirmed(sender);
    let nv = crate::store::names::view(
        tx,
        group_id,
        &sender.identity,
        me,
        m.display_name.as_deref(),
        verified,
    )?;
    Ok(Some(Member {
        verified,
        new_since_verified: known.unconfirmed_beside(sender),
        display_name: m.display_name,
        name_when_verified: nv.name_when_verified,
        verified_name_recorded: nv.verified_name_recorded,
    }))
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// [`deliverable_in`] on the node, for a host adapter that waits before
    /// it hands a delivery to its agent (`bind_deliverable`): tracked, so
    /// the node's stop waits for it, and waiting at most
    /// [`DELIVERABLE_WAIT`] for the store.
    ///
    /// A node that is stopping, or stopped, answers with an error, never
    /// `false`: an adapter takes `false` as dropped and acknowledges the
    /// delivery without handing it over, so a check that raced the stop
    /// would lose a message still due. On an error the adapter tries again
    /// later, and the delivery stays pending for the next start.
    ///
    /// # Errors
    ///
    /// [`deliverable_in`]'s, the store staying busy past the wait, and a
    /// node that is stopping or stopped (all may pass).
    pub fn deliverable(
        self: &Arc<Self>,
        group_id: &str,
        identity: &str,
        instance: &str,
        msg_id: &str,
    ) -> Result<bool, StorageError> {
        self.deliverable_within(DELIVERABLE_WAIT, group_id, identity, instance, msg_id)
    }

    /// [`Node::deliverable`], waiting at most `limit` for the store.
    pub(crate) fn deliverable_within(
        self: &Arc<Self>,
        limit: Duration,
        group_id: &str,
        identity: &str,
        instance: &str,
        msg_id: &str,
    ) -> Result<bool, StorageError> {
        // Tracked first: a stop that hasn't begun waits for it, one that has
        // is answered here, before the databases are read.
        let tracked = self.track();
        let databases = tracked
            .as_ref()
            .and_then(|_| self.databases())
            .ok_or_else(|| StorageError::Backend("the node is stopping".into()))?;
        databases.store().transaction_within(limit, |tx| {
            deliverable_in(&*tx, group_id, identity, instance, msg_id)
        })
    }
}

/// Drop what `identity` (only its `held` instances, when given) sent to
/// `group_id` that the agent may still get, each message audited with
/// `reason`, in the caller's transaction: the pending deliveries (a row
/// whose delivery can't be read goes too, whoever sent it, as
/// `unreadable_delivery`: it is never handed over, and must not keep the
/// human from cutting a sender off), what the registered adapters kept
/// ([`Node::withdraw`]), and the A2A adapter's context, which the node
/// keeps for it. A refusal rolls the whole step back.
pub(super) fn drop_waiting_from<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    held: Option<&BTreeSet<String>>,
    reason: &str,
) -> Result<(), StorageError> {
    let audit =
        |tx: &mut dyn Tx, sender: &str, msg_id: &str, kind: &str, size: i64, reason: &str| {
            let row = AuditRow {
                group_id,
                at: t.now_secs(),
                direction: "in",
                sender,
                msg_id,
                kind,
                size,
                decision: "drop",
                reason,
                names: None,
            };
            audit_add(tx, &row, t.node.kept.audit)
        };
    let chars = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
    let rows: Vec<Row> = inbox::pending(tx, Some(group_id), None, None, 0)?
        .into_iter()
        .map(|r| Row {
            seq: r.seq,
            sender: r.sender,
            msg_id: r.msg_id,
            group_id: r.group_id,
            delivery: r.delivery,
        })
        .collect();
    let sent = deliver::sent_by(&rows, identity, held);
    for gone in sent.dropped {
        inbox::set_state(tx, gone.seq, "dropped")?;
        audit(
            tx,
            identity,
            &gone.msg_id,
            &gone.kind,
            chars(gone.size),
            reason,
        )?;
    }
    for gone in sent.unreadable {
        inbox::set_state(tx, gone.seq, "dropped")?;
        audit(tx, "", &gone.msg_id, "", 0, "unreadable_delivery")?;
    }
    let withdrawn = t
        .node
        .withdraw(tx, group_id, identity, held)
        .map_err(|e| StorageError::Backend(format!("withdraw refused: {e}")))?;
    for gone in withdrawn {
        audit(
            tx,
            identity,
            &gone.msg_id,
            &gone.kind,
            chars(gone.size),
            reason,
        )?;
    }
    for gone in a2a_context::withdraw(tx, group_id, identity, held)? {
        audit(tx, identity, &gone.msg_id, gone.kind, gone.size, reason)?;
    }
    Ok(())
}

/// Drop everything from `group_id` that the agent may still get
/// (`Engine.drop_waiting`), whoever sent it, a former member included, in
/// the caller's transaction: [`drop_waiting_from`] each sender, and then
/// what the store keeps for an adapter that isn't registered now (another
/// start may register it). Called while the group's members are still
/// recorded.
pub(super) fn drop_waiting<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    tx: &mut dyn Tx,
    group_id: &str,
    reason: &str,
) -> Result<(), StorageError> {
    let mut senders = queue::waiting_senders(tx, group_id)?;
    senders.extend(members::of(tx, group_id)?.into_iter().map(|m| m.identity));
    let names = queue::queued_for(tx, group_id)?;
    for sender in &senders {
        drop_waiting_from(t, tx, group_id, sender, None, reason)?;
        let mut left = Vec::new();
        for name in &names {
            left.extend(queue::withdraw(tx, name, group_id, sender, None)?);
        }
        for audience in [Audience::Agent, Audience::Restricted] {
            left.extend(queue::feed_withdraw(tx, audience, group_id, sender, None)?);
        }
        for (_, payload) in left {
            let gone = crate::payloads::withdrawn(&payload);
            let row = AuditRow {
                group_id,
                at: t.now_secs(),
                direction: "in",
                sender,
                msg_id: &gone.msg_id,
                kind: &gone.kind,
                size: i64::try_from(gone.size).unwrap_or(i64::MAX),
                decision: "drop",
                reason,
                names: None,
            };
            audit_add(tx, &row, t.node.kept.audit)?;
        }
    }
    Ok(())
}

/// The delivery workers' host over the node.
pub(super) struct Host<T: Transport, M: Timer> {
    node: Weak<Node<T, M>>,
    adapters: Arc<Adapters<M>>,
    clock: ClockRef,
    me: String,
    cursors: Arc<Cursors>,
}

impl<T: Transport + 'static, M: Timer + 'static> Host<T, M> {
    pub(super) fn new(
        node: Weak<Node<T, M>>,
        adapters: Arc<Adapters<M>>,
        clock: ClockRef,
        me: String,
        cursors: Arc<Cursors>,
    ) -> Self {
        Self {
            node,
            adapters,
            clock,
            me,
            cursors,
        }
    }

    fn node(&self) -> Result<Arc<Node<T, M>>, Failure> {
        self.node.upgrade().ok_or_else(stopped)
    }

    fn tx<R>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>) -> Result<R, Failure> {
        self.node()?.tx(f)
    }

    /// The core's `require_verified` for the group, `None` when the core
    /// can't read its policy (`client.policy` raising, or a policy without
    /// it): the gate then holds.
    fn core_required(&self, group: &str) -> Option<bool> {
        let databases = self.node.upgrade()?.databases()?;
        let gid = b64_decode(group, "group_id").ok()?;
        let text = {
            let client = databases
                .client()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let loaded = client.load_group(&gid).ok()??;
            loaded.policy().ok()?.to_json().ok()?
        };
        required_of(&text)
    }
}

/// `require_verified` of the core's policy `text`, as Python's
/// `bool(json.loads(text)["require_verified"])` reads it; `None` where
/// that raises (text that isn't JSON, no such member).
fn required_of(text: &[u8]) -> Option<bool> {
    let policy = pyjson::loads(text, MAX_PAYLOAD_DEPTH).ok()?;
    policy.get("require_verified").map(truthy)
}

impl<T: Transport + 'static, M: Timer + 'static> deliver::Host for Host<T, M> {
    fn now(&self) -> i64 {
        i64::try_from(self.clock.0.unix_millis() / 1000).unwrap_or(i64::MAX)
    }

    fn me(&self) -> &str {
        &self.me
    }

    fn cursors(&self) -> &Cursors {
        &self.cursors
    }

    fn pending_groups(&self) -> Result<Vec<String>, Failure> {
        self.tx(|tx| inbox::pending_groups(tx))
    }

    fn pending(
        &self,
        group: &str,
        limit: i64,
        adapter: Option<&str>,
        after: i64,
    ) -> Result<Vec<Row>, Failure> {
        let rows = self.tx(|tx| inbox::pending(tx, Some(group), Some(limit), adapter, after))?;
        Ok(rows
            .into_iter()
            .map(|r| Row {
                seq: r.seq,
                sender: r.sender,
                msg_id: r.msg_id,
                group_id: r.group_id,
                delivery: r.delivery,
            })
            .collect())
    }

    fn row_state(&self, seq: i64) -> Result<Option<String>, Failure> {
        self.tx(|tx| inbox::row_state(tx, seq))
    }

    fn pending_load(&self, group: &str) -> Result<(i64, Option<i64>), Failure> {
        self.tx(|tx| inbox::pending_load(tx, group))
    }

    fn delivered_to(&self, seq: i64, adapter: &str) -> Result<bool, Failure> {
        self.tx(|tx| inbox::delivered_to(tx, seq, adapter))
    }

    fn take_unacked(&self, group: &str, pending_too: bool) -> Result<Vec<String>, Failure> {
        self.tx(|tx| inbox::take_unacked(tx, group, pending_too))
    }

    fn settle(&self, group: &str, names: &[String]) -> Result<i64, Failure> {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        self.tx(|tx| inbox::settle(tx, group, &names))
    }

    fn mark_delivered(&self, seq: i64, adapter: &str, names: &[String]) -> Result<bool, Failure> {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        self.node()?.transact(None, |t| {
            let done = t.stored(|tx| inbox::mark_delivered(tx, seq, adapter, &names))?;
            if !done {
                super::holds::taken(t, seq, &names)?;
            }
            Ok(done)
        })
    }

    fn flags(&self, key: &str) -> Result<Option<Json>, Failure> {
        let Some(text) = self.tx(|tx| kv::get(tx, key))? else {
            return Ok(None);
        };
        pyjson::loads(text.as_bytes(), MAX_PAYLOAD_DEPTH)
            .map(Some)
            .map_err(|_| Failure::of_storage(&StorageError::Backend(format!("{key} isn't JSON"))))
    }

    fn set_flags_and_record(
        &self,
        key: &str,
        text: &str,
        group: &str,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, Failure> {
        // The node hands the event to the events worker once it commits.
        self.node()?.transact(None, |t| {
            t.stored(|tx| kv::set(tx, key, text))?;
            t.emit(Some(group), kind, Some(cause), data)?;
            Ok(None)
        })
    }

    fn drop_ending(
        &self,
        seq: i64,
        group: &str,
        sender: &str,
        msg_id: &str,
        kind: &str,
        size: usize,
    ) -> Result<(), Failure> {
        let node = self.node()?;
        let keep = node.kept.audit;
        node.transact(None, |t| {
            let row = AuditRow {
                group_id: group,
                at: t.now_secs(),
                direction: "in",
                sender,
                msg_id,
                kind,
                size: i64::try_from(size).unwrap_or(i64::MAX),
                decision: "drop",
                reason: "connection_ending",
                names: None,
            };
            t.stored(|tx| {
                inbox::set_state(tx, seq, "dropped")?;
                audit_add(tx, &row, keep)
            })
        })
    }

    fn hold_if_gone(&self, group: &str, row: &Row) -> Result<Checked, Failure> {
        let Some(known) = self.tx(|tx| groups::get(tx, group))? else {
            return Ok(Checked::Passes);
        };
        // The core is read outside the transaction, as `gated` reads it. The
        // group may have ended since its row was read, and the core has no
        // policy for it then: that says nothing about what it asked for.
        let core = (known.status == "active").then(|| self.core_required(group));
        if core == Some(None) {
            return Ok(Checked::Waits);
        }
        if !crate::gated::requires_verified(&known, || core.flatten()) {
            return Ok(Checked::Passes);
        }
        self.node()?
            .transact(None, |t| super::holds::hold_gone(t, group, row.seq))
    }

    fn put_card(
        &self,
        group: &str,
        sender: &Instance,
        seq: i64,
        body: &Json,
    ) -> Result<bool, Failure> {
        self.node()?.transact(None, |t| {
            let kept =
                t.stored(|tx| crate::store::cards::keep_named(tx, group, sender, seq, body))?;
            if let Some((old, new)) = kept {
                let cause = format!("card_seq:{seq}");
                super::renames::after_name_change(
                    t,
                    group,
                    &sender.identity,
                    old.as_deref(),
                    new.as_deref(),
                    &cause,
                )?;
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    fn set_display_name(&self, group: &str, identity: &str, name: &str) -> Result<(), Failure> {
        self.tx(|tx| membership::set_display_name(tx, group, identity, name))
    }

    fn adapter_names(&self, group: &str) -> Result<Vec<String>, Failure> {
        self.tx(|tx| self.adapters.adapter_names(tx, Some(group)))
    }

    fn unavailable(&self, group: &str) -> Result<Option<Vec<String>>, Failure> {
        self.tx(|tx| self.adapters.unavailable(tx, Some(group)))
    }

    /// In a group that has ended, nobody can be verified any more: there
    /// [`hold_if_gone`](deliver::Host::hold_if_gone) decides on each message,
    /// and lets only what the human released pass.
    fn gated(&self, group: &str) -> Result<bool, Failure> {
        let row = self.tx(|tx| groups::get(tx, group))?;
        let ended = row.as_ref().is_some_and(|g| g.status != "active");
        crate::gated::gated(
            row.as_ref(),
            || self.core_required(group),
            || {
                if ended {
                    let each = [("self".to_owned(), "verified".into())];
                    return Ok(each.into_iter().collect());
                }
                let state = self.tx(|tx| decide::trust_state(tx, group, &self.me))?;
                match serde_json::Value::from(&state) {
                    serde_json::Value::Object(map) => Ok(map),
                    _ => Ok(serde_json::Map::new()),
                }
            },
        )
    }

    fn ending(&self, group: &str, identity: &str, instance: &str) -> Result<bool, Failure> {
        self.tx(|tx| decide::ending(tx, group, identity, instance))
    }

    fn view(&self, group: &str) -> Result<Option<Json>, Failure> {
        self.tx(|tx| view(tx, group))
    }

    fn member(&self, group: &str, sender: &Instance) -> Result<Option<Member>, Failure> {
        let me = &self.me;
        self.tx(|tx| known_sender(tx, group, sender, me))
    }

    fn trust_of(
        &self,
        group: &str,
        identity: &str,
        verified: bool,
    ) -> Result<(String, Option<String>), Failure> {
        self.tx(|tx| decide::trust_of(tx, group, identity, verified))
    }

    fn trust_state(&self, group: &str) -> Result<Json, Failure> {
        self.tx(|tx| decide::trust_state(tx, group, &self.me))
    }

    fn restricted(&self, group: &str) -> Result<bool, Failure> {
        Ok(self
            .tx(|tx| groups::get(tx, group))?
            .is_some_and(|g| g.tier))
    }

    fn triggered_adapter(&self, group: &str, delivery: &Json) -> Result<Option<String>, Failure> {
        let delivery = serde_json::Value::from(delivery);
        let empty = serde_json::Map::new();
        let inner = delivery["inner"].as_object().unwrap_or(&empty);
        let sender = delivery["sender"]["identity"].as_str().unwrap_or_default();
        self.tx(|tx| {
            let names = self.adapters.adapter_names(tx, Some(group))?;
            crate::triggered::triggered_adapter(
                &names,
                |name| self.adapters.answers(name),
                inner,
                sender,
                |refs, responder, task| tasks::granting_request(tx, group, refs, responder, task),
                |msg_id| tasks::sent_via(tx, group, msg_id),
            )
        })
    }

    fn hand_over<'a>(
        &'a self,
        adapter: &'a str,
        view: &'a Json,
        delivery: &'a Json,
    ) -> BoxFuture<'a, Handed> {
        Box::pin(async move {
            let group = match delivery.get("group_id") {
                Some(Json::String(g)) => g.as_str(),
                _ => "",
            };
            match self.adapters.get(adapter).map(|e| &e.handlers) {
                Some(handlers) => handlers.hand_over(group, view, delivery).await,
                None => Handed::Retry,
            }
        })
    }

    /// The node's one report window per group and sender, shared with the
    /// receive path's failures (`_failed_report`), over the group's
    /// violation window. Settings the store can't read give the default
    /// window: the human still hears of the failure, at most once in it.
    fn failed_report(&self, group: &str, identity: &str) -> Option<i64> {
        let node = self.node.upgrade()?;
        let window = node
            .tx(|tx| {
                node.safety
                    .settings(tx, group)
                    .map_err(|_| StorageError::Backend("settings".into()))
            })
            .map_or(super::failed::DEFAULT_WINDOW, |settings| {
                super::failed::knob(
                    &settings,
                    "violation_window_secs",
                    super::failed::DEFAULT_WINDOW,
                )
            });
        let count = lock(&node.failed).report(group, identity, deliver::Host::now(self), window)?;
        Some(i64::try_from(count).unwrap_or(i64::MAX))
    }

    fn failed_counted(&self, group: &str, identity: &str, reported: bool) {
        if let Some(node) = self.node.upgrade() {
            lock(&node.failed).counted(group, identity, deliver::Host::now(self), reported);
        }
    }

    fn emit<'a>(
        &'a self,
        group: &'a str,
        kind: &'a str,
        cause: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let emitted = self
            .node()
            .and_then(|node| node.emit_event(Some(group), kind, Some(cause), &data));
        Box::pin(std::future::ready(emitted))
    }

    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, Result<(), Failure>> {
        // Not connected: the relay keeps the message, and it is acked when
        // it comes again (`_ack` suppresses `NotConnectedError`).
        let sent = self.node.upgrade().map(|node| node.acked(msg_id));
        Box::pin(async move {
            if let Some(sent) = sent {
                sent.await;
            }
            Ok(())
        })
    }

    fn notify(&self, events: Vec<Json>) {
        // Recorded already, and handed to the events worker once their
        // transaction committed: nothing is left to queue.
        drop(events);
    }

    fn pulse(&self) {
        if let Some(node) = self.node.upgrade() {
            node.pulse_events();
        }
    }

    fn sleep(&self, delay: Duration) -> BoxFuture<'_, ()> {
        match self.node.upgrade() {
            Some(node) => {
                let timer = Arc::clone(&node.timer);
                let at = node.clock.now() + delay;
                Box::pin(async move { timer.sleep_until(at).await })
            }
            None => Box::pin(async {}),
        }
    }
}

#[cfg(test)]
mod tests;
