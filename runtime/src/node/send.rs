//! Queueing a message on the node (MAR-389, N3c; `Engine.queue_message`,
//! `_enqueue`): the store's steps of [`send::queue_message`]'s transaction,
//! over the caller's transaction ([`InTx`], lent whole), so a queued message
//! and what it records commit with the route or the effects that queued it.
//!
//! The outbox is woken once that transaction commits ([`InTx::wake_outbox`]);
//! the outbox worker that seals and sends a queued row runs on the node with
//! N4. Steps whose store isn't ported yet are seams, each naming its port,
//! hit only when the message has work for them: a request's or a task
//! update's task links (the task tables), a group's transcript when it keeps
//! one, a hold when the group requires the human's approval (porter3).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use agentconnect_core::clock::Clock;

use tokio::sync::Notify;

use super::Node;
use super::tx::InTx;
use serde_json::Value;

use super::events::{flags, hidden, restricted};
use super::inbound::{not_ported, storage};
use crate::budget::{self, BudgetHost};
use crate::config::Config;
use crate::emit::{self, Recording};
use crate::errors::ApiError;
use crate::inbound::Failure;
use crate::limits::MAX_PAYLOAD_DEPTH;
use crate::make::REQUEST_KINDS;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::policy::{Decision, Settings, task_of};
use crate::pyjson::{self, Json};
use crate::send::{
    self, Cleared, Message, QueueError, QueueHost, QueueTx, RecordSteps, Safety, Stop,
};
use crate::store::budgets::{self, Item};
use crate::store::{self, GroupRow, inbox, outbox, trust};
use crate::tier;

/// What queueing keeps on the node.
#[derive(Default)]
pub(super) struct SendState {
    /// Wakes the outbox worker (`_outbox_wake`, N4).
    wake: Notify,
    /// The outbox's wake-ups, for the node's own checks.
    wakes: AtomicU64,
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Wake the outbox worker: a row was queued.
    pub(super) fn wake_outbox(&self) {
        self.send.wakes.fetch_add(1, Ordering::SeqCst);
        self.send.wake.notify_one();
    }

    /// How many times the outbox was woken.
    #[must_use]
    pub fn outbox_wakes(&self) -> u64 {
        self.send.wakes.load(Ordering::SeqCst)
    }
}

/// A store failure, as a queue's step reports it.
#[allow(clippy::needless_pass_by_value)] // a `map_err` callback
fn stopped(e: StorageError) -> Stop {
    Stop::Error(e.to_string())
}

/// The steps of a queued message's transaction, over the caller's
/// transaction lent whole.
pub(super) struct Steps<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    tx: &'b mut dyn Tx,
    /// The port a seam hit, if one did: the first one.
    seam: Cell<Option<&'static str>>,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> Steps<'b, 'a, T, M> {
    pub(super) fn new(t: &'b InTx<'a, T, M>, tx: &'b mut dyn Tx) -> Self {
        Self {
            t,
            tx,
            seam: Cell::new(None),
        }
    }

    /// The port a seam hit, if one did.
    pub(super) fn seam(&self) -> Option<&'static str> {
        self.seam.get()
    }

    fn hit(&self, port: &'static str) -> Stop {
        if self.seam.get().is_none() {
            self.seam.set(Some(port));
        }
        Stop::Error(format!("not_ported: {port}"))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> QueueTx for Steps<'_, '_, T, M> {
    fn record_hop(&mut self, group_id: &str, msg_id: &str, hop: i64, now: i64) -> Result<(), Stop> {
        inbox::record_hop(self.tx, group_id, msg_id, hop, now).map_err(stopped)
    }

    /// A request's asked members, a task update's request
    /// (`_record_task_links`). The task tables aren't ported: a message
    /// with such links waits for them; any other (the daemon's own
    /// controls) has none.
    fn record_task_links(
        &mut self,
        _: &GroupRow,
        _: &str,
        kind: &str,
        inner: &Json,
        task_refs: &[String],
    ) -> Result<(), Stop> {
        let task = serde_json::from_str::<Value>(&pyjson::dumps(inner))
            .ok()
            .and_then(|v| v.as_object().map(|m| task_of(m).is_some()))
            .unwrap_or(false);
        if REQUEST_KINDS.contains(&kind) || (task && !task_refs.is_empty()) {
            return Err(self.hit("tasks: the task tables"));
        }
        Ok(())
    }

    /// The audit row: the audit insert's port.
    fn audit(&mut self, _: &str, _: &str, _: &str, _: usize, _: &Decision) -> Result<(), Stop> {
        Err(self.hit("audit: the implementer"))
    }

    /// Holding for the human's approval (`_hold_outbound`): porter3's holds.
    fn hold(&mut self, _: &GroupRow, _: &Json, _: usize, _: &Cleared) -> Result<Vec<Json>, Stop> {
        Err(self.hit("holds: porter3"))
    }

    /// `_enqueue`: the outbox wakes once the transaction commits.
    fn enqueue(
        &mut self,
        kind: &str,
        group_id: &str,
        payload: &Json,
        _: &Cleared,
    ) -> Result<(), Stop> {
        let now = self.t.now_secs();
        outbox::enqueue(self.tx, kind, Some(group_id), payload, now).map_err(stopped)?;
        self.t.wake_outbox();
        Ok(())
    }

    /// Kept if the group keeps a transcript, which its settings say: the
    /// safety policy's reading of them in this transaction (porter2's).
    fn transcribe(&mut self, _: &str, _: &str, _: &Json) -> Result<(), Stop> {
        Err(self.hit("transcript: the safety policy's settings (porter2)"))
    }
}

/// The daemon's safety policy, built once by the node (`SafetyPolicy`):
/// the configured defaults, and the store's readers, each over the
/// caller's transaction.
///
/// - A group's overrides are the store's.
/// - A restricted tier's group's profile is the rule's that connected its
///   stranger, else the defaults (`Engine.tier_limits`); a store that
///   can't be read gives the defaults, never "not a tier".
/// - The held queue always has room: every hold waits for porter3's holds
///   (`QueueTx::hold`, `Effects::hold`), so nothing is held before then.
/// - A tier's daily budgets are taken in the caller's transaction
///   ([`budget::tier_budget`]); used up, the human hears
///   `tier_budget_exhausted`, recorded in it.
pub(super) fn safety(config: &Config, clock: Arc<dyn Clock>) -> Safety {
    let knobs: serde_json::Map<String, Value> = config
        .policy_knobs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect();
    let budget_clock = Arc::clone(&clock);
    Safety::new(
        Settings::default().merged(&knobs),
        clock,
        Box::new(|tx, group_id| store::policy::safety_overrides(tx, group_id).map_err(stopped)),
        Box::new(|tx, group_id| {
            tier_limits(tx, group_id).unwrap_or_else(|_| tier::restricted_limits(None).ok())
        }),
        Box::new(|_, _| None),
        Box::new(move |tx, m| {
            let now = i64::try_from(budget_clock.unix_millis() / 1000).unwrap_or(i64::MAX);
            budget::tier_budget(
                &TxBudget {
                    tx: RefCell::new(tx),
                    now,
                },
                m,
            )
        }),
    )
}

/// A restricted tier's group's profile (`Engine.tier_limits`): the values
/// of the rule that connected its stranger, else the defaults, which are
/// also what a stored value that isn't valid gives; `None` for any other
/// group.
///
/// A tier group has one stranger, so one rule connection. Should it ever
/// have several, the Python takes the first in row order; this takes the
/// most restrictive of their profiles, key by key, so the answer doesn't
/// depend on an order, and logs the anomaly (with no identity).
fn tier_limits(
    tx: &dyn Tx,
    group_id: &str,
) -> Result<Option<BTreeMap<&'static str, i64>>, StorageError> {
    let Some(group) = store::groups::get(tx, group_id)? else {
        return Ok(None);
    };
    if !group.tier {
        return Ok(None);
    }
    let rules = tier_rules(tx, group_id)?;
    let hid = crate::log::hid_str(Some(group_id));
    let mut profile: Option<BTreeMap<&'static str, i64>> = None;
    for name in &rules {
        let rule = trust::rule(tx, name)?;
        let raw = rule.as_ref().and_then(|r| r.caps.get("restricted"));
        let raw = raw.filter(|r| matches!(r, Json::Object(_)));
        let limits = tier::restricted_limits(raw).or_else(|_| {
            tracing::warn!(group = %hid, "tier_limits_invalid");
            tier::restricted_limits(None)
        });
        let Ok(limits) = limits else { continue };
        profile = Some(match profile {
            None => limits,
            Some(mut tighter) => {
                for (key, value) in limits {
                    tighter
                        .entry(key)
                        .and_modify(|v| *v = (*v).min(value))
                        .or_insert(value);
                }
                tighter
            }
        });
    }
    if rules.len() > 1 {
        let rules = rules.len();
        tracing::warn!(group = %hid, rules, "tier_rules_several");
    }
    Ok(profile.or_else(|| tier::restricted_limits(None).ok()))
}

/// The rules whose connections are in a tier group, by name.
fn tier_rules(tx: &dyn Tx, group_id: &str) -> Result<BTreeSet<String>, StorageError> {
    Ok(trust::autos(tx, group_id)?
        .into_values()
        .map(|c| c.rule)
        .collect())
}

/// A tier's budgets over the caller's transaction.
struct TxBudget<'t> {
    tx: RefCell<&'t mut dyn Tx>,
    now: i64,
}

impl TxBudget<'_> {
    fn stored<R>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>) -> Result<R, Stop> {
        let mut tx = self.tx.borrow_mut();
        f(&mut **tx).map_err(stopped)
    }

    fn recorded<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, Failure> {
        let mut tx = self.tx.borrow_mut();
        f(&mut **tx).map_err(|e| Failure {
            kind: crate::inbound::Kind::Transient,
            group_id: None,
            reason: format!("StorageError: {e}"),
        })
    }
}

impl BudgetHost for TxBudget<'_> {
    fn now(&self) -> i64 {
        self.now
    }

    fn tier_limits(&self, group_id: &str) -> Result<Option<BTreeMap<&'static str, i64>>, Stop> {
        self.stored(|tx| tier_limits(tx, group_id))
    }

    /// The rule a tier group's budgets count against (`_tier_rule`): its
    /// stranger's; with several (see [`tier_limits`]), the first by name.
    fn tier_rule(&self, group_id: &str) -> Result<String, Stop> {
        let first = self
            .stored(|tx| tier_rules(tx, group_id))?
            .into_iter()
            .next();
        Ok(first.map_or_else(
            || format!("group/{group_id}"),
            |rule| format!("rule/{rule}"),
        ))
    }

    fn take(&self, items: &[Item], day: i64) -> Result<bool, Stop> {
        self.stored(|tx| budgets::take(tx, items, day))
    }

    fn kv_get(&self, key: &str) -> Result<Option<String>, Stop> {
        self.stored(|tx| store::kv::get(tx, key))
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), Stop> {
        self.stored(|tx| store::kv::set(tx, key, value))
    }

    /// The human's alone, so it is notified as it is recorded: nothing to
    /// wake.
    fn exhausted(&self, group_id: &str, cause: &str, data: &Value) -> Result<(), Stop> {
        let data = pyjson::loads(data.to_string().as_bytes(), MAX_PAYLOAD_DEPTH)
            .map_err(|_| Stop::Error("tier_budget_exhausted data".into()))?;
        // A cause is given, so the id never draws on this randomness.
        let unused = agentconnect_core::rng::Rng::from_u64(0);
        emit::emit(
            self,
            Some(group_id),
            "tier_budget_exhausted",
            Some(cause),
            &data,
            &mut emit::Causes::default(),
            &unused,
            None,
        )
        .map_err(|f| Stop::Error(f.reason))
    }
}

impl Recording for TxBudget<'_> {
    fn now(&self) -> i64 {
        self.now
    }

    fn hidden_from_agent(&self, group_id: Option<&str>) -> Result<bool, Failure> {
        let Some(group_id) = group_id else {
            return Ok(false);
        };
        Ok(hidden(self.recorded(|tx| flags(tx, group_id))?))
    }

    fn visible_to_restricted(&self, group_id: &str) -> Result<bool, Failure> {
        Ok(restricted(self.recorded(|tx| flags(tx, group_id))?))
    }

    fn add_event(
        &self,
        group_id: Option<&str>,
        kind: &str,
        data: &Json,
        now: i64,
        event_id: &str,
        agent: bool,
        restricted: bool,
    ) -> Result<bool, Failure> {
        self.recorded(|tx| {
            store::events::add(tx, group_id, kind, data, now, event_id, agent, restricted)
        })
    }

    fn event_notified(&self, event_id: &str) -> Result<bool, Failure> {
        self.recorded(|tx| store::events::notified(tx, event_id))
    }

    fn agent_visible(&self, event_id: &str) -> Result<bool, Failure> {
        self.recorded(|tx| store::events::agent_visible(tx, event_id))
    }

    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        self.recorded(|tx| store::events::mark_notified(tx, event_id))
    }

    /// A human's event never wakes the events worker.
    fn wake_events(&self) {}

    fn pulse(&self) {}
}

/// What queueing a message on the node answers: queued (its msg id, and
/// `queued` or `held`), refused (the caller's answer), or a failure that
/// rolls the caller's transaction back (a seam's included).
#[derive(Debug)]
pub enum Queued {
    /// Queued or held: the message's id, and which.
    Done(String, &'static str),
    /// Refused: the caller's answer.
    Refused(ApiError),
}

/// [`send::queue_message`]'s host over the caller's transaction.
struct Sender<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    me: String,
    instance: String,
    /// The port a seam hit, if one did: the first one.
    seam: Cell<Option<&'static str>>,
}

impl<T: Transport + 'static, M: Timer + 'static> Sender<'_, '_, T, M> {
    fn hit(&self, port: &'static str) -> Stop {
        if self.seam.get().is_none() {
            self.seam.set(Some(port));
        }
        Stop::Error(format!("not_ported: {port}"))
    }

    fn stored<R>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>) -> Result<R, Stop> {
        self.t.stored(f).map_err(|f| Stop::Error(f.reason))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> QueueHost for Sender<'_, '_, T, M> {
    fn me(&self) -> &str {
        &self.me
    }

    fn instance_id(&self) -> &str {
        &self.instance
    }

    fn now(&self) -> i64 {
        self.t.now_secs()
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, Stop> {
        self.stored(|tx| store::groups::get(tx, group_id))
    }

    /// Whether a connection in the group is ending (`Store.auto_ending`).
    fn auto_ending(&self, group_id: &str) -> Result<bool, Stop> {
        Ok(!self.stored(|tx| trust::ending(tx, group_id))?.is_empty())
    }

    /// An agent's message's references (`_agent_refs`): the task tables.
    fn agent_refs(
        &self,
        _: &str,
        _: &str,
        _: &Json,
        _: Option<&[String]>,
        _: Option<&[String]>,
    ) -> Result<(i64, Vec<String>, Vec<String>), QueueError> {
        Err(QueueError::Stop(self.hit("tasks: the task tables")))
    }

    /// The next per-instance inner `seq` (`Store.next_seq`), in the
    /// caller's transaction.
    fn next_seq(&self) -> Result<i64, Stop> {
        self.stored(|tx| {
            let n = store::kv::get(tx, "inner_seq")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0)
                + 1;
            store::kv::set(tx, "inner_seq", &n.to_string())?;
            Ok(n)
        })
    }

    /// A task update triggering its requester (`_own_trigger`) reads the
    /// task tables; any other message is none.
    fn own_trigger(&self, _: &str, inner: &Json) -> bool {
        let task = serde_json::from_str::<Value>(&pyjson::dumps(inner))
            .ok()
            .and_then(|v| v.as_object().map(|m| task_of(m).is_some()))
            .unwrap_or(false);
        if task {
            let _ = self.hit("tasks: the task tables");
        }
        false
    }

    fn safety(&self) -> &Safety {
        &self.t.node.safety
    }

    /// The audit insert's port.
    fn audit_refused(&self, _: &str, _: &str, _: usize, _: &Decision) -> Result<(), Stop> {
        Err(self.hit("audit: the implementer"))
    }

    fn new_msg_id(&self) -> String {
        self.t.node.new_msg_id()
    }

    /// The steps run on the caller's transaction, lent whole.
    fn record(&self, f: &mut RecordSteps<'_>) -> Result<Vec<Json>, Stop> {
        let mut tx = self.t.lend();
        let mut steps = Steps::new(self.t, &mut **tx);
        let done = f(&mut steps);
        if let Some(port) = steps.seam() {
            let _ = self.hit(port);
        }
        done
    }

    /// Only a hold tells events, and holds wait for porter3's port.
    fn notify_soon(&self, _: Vec<Json>) {}

    /// `Engine._reset_loop_guard`: the groups' port.
    fn reset_loop_guard(&self, _: &str) -> Result<(), Stop> {
        Err(self.hit("groups: porter2"))
    }

    fn wake_outbox(&self) {
        self.t.wake_outbox();
    }

    /// The policy clears the message on the caller's transaction, so its
    /// decision and its budget slot commit with the outbox row.
    fn lend_tx(
        &self,
        clear: &mut dyn FnMut(&mut dyn Tx) -> Result<Cleared, Stop>,
    ) -> Result<Cleared, Stop> {
        let mut tx = self.t.lend();
        clear(&mut **tx)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> InTx<'_, T, M> {
    /// Queue `m` in this transaction (`Engine.queue_message`).
    ///
    /// # Errors
    ///
    /// A store failure, or a step whose port hasn't landed (named): the
    /// transaction rolls back.
    pub(super) fn queue_message(&self, m: &Message) -> Result<Queued, Failure> {
        let sender = Sender {
            t: self,
            me: self.node.me(),
            instance: self.node.instance_id_hex(),
            seam: Cell::new(None),
        };
        let queued = send::queue_message(&sender, m);
        if let Some(port) = sender.seam.get() {
            return Err(not_ported(port));
        }
        match queued {
            Ok((msg_id, state)) => Ok(Queued::Done(msg_id, state)),
            Err(QueueError::Refused(refusal)) => Ok(Queued::Refused(refusal)),
            Err(QueueError::Stop(stop)) => Err(storage(stop_text(&stop))),
        }
    }
}

fn stop_text(stop: &Stop) -> String {
    format!("{stop:?}")
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Queue `m` in a transaction of its own (`Engine.queue_message`); a
    /// route queues in its own transaction (`InTx::queue_message`).
    ///
    /// # Errors
    ///
    /// A store failure, or a step whose port hasn't landed (named): nothing
    /// is queued.
    pub fn queue_message(&self, m: &Message) -> Result<Queued, Failure> {
        self.transact(None, |t| t.queue_message(m))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::node::test_support::{node, query};
    use crate::platform::{SqlValue, Storage as _};

    fn message(group_id: &str, kind: &str, body: &Value) -> Message {
        Message {
            group_id: group_id.into(),
            body: pyjson::loads(body.to_string().as_bytes(), 16).unwrap(),
            to: None,
            kind: kind.into(),
            origin: "agent".into(),
            reply_to: None,
            internal: true,
            addressee: None,
            floor_grant: false,
            daemon_control: true,
            instance: None,
        }
    }

    fn written(node: &crate::node::test_support::Native) -> Vec<Vec<SqlValue>> {
        query(
            node,
            "SELECT (SELECT COUNT(*) FROM outbox), (SELECT COUNT(*) FROM hops), \
             (SELECT COUNT(*) FROM kv WHERE key = 'inner_seq')",
        )
    }

    /// A refusal is the caller's answer, and nothing is written.
    #[tokio::test]
    async fn a_refused_message_writes_nothing() {
        let (_dir, node, _) = node();
        let before = written(&node);
        let queued = node
            .queue_message(&message(
                "no-such-group",
                "control.capabilities",
                &json!({}),
            ))
            .unwrap();
        assert!(
            matches!(&queued, Queued::Refused(e) if e.code == "not_found"),
            "{queued:?}"
        );
        assert_eq!(written(&node), before);
    }

    /// The daemon's own control message goes through the policy and the
    /// queue's steps in one transaction; the audit row waits for its port,
    /// so the whole of it rolls back: no outbox row, no hop, no seq taken,
    /// no wake.
    #[tokio::test]
    async fn a_queued_message_waits_for_its_audit_and_rolls_back_whole() {
        let (_dir, node, group) = node();
        let (before, wakes) = (written(&node), node.outbox_wakes());
        let failed = node
            .queue_message(&message(&group, "control.capabilities", &json!({})))
            .unwrap_err();
        assert_eq!(
            failed.kind,
            crate::inbound::Kind::WaitsUnbounded,
            "{failed:?}"
        );
        assert_eq!(written(&node), before);
        assert_eq!(node.outbox_wakes(), wakes);
    }

    /// The queue's own store steps commit with the caller's transaction,
    /// and the outbox wakes once it commits.
    #[tokio::test]
    async fn a_hop_commits_with_the_caller_and_the_outbox_wakes_after_a_commit() {
        let (_dir, node, group) = node();
        let wakes = node.outbox_wakes();
        node.transact(None, |t| {
            let mut tx = t.lend();
            let mut steps = Steps::new(t, &mut **tx);
            QueueTx::record_hop(&mut steps, &group, "m-1", 2, 7).map_err(|_| storage("hop"))?;
            Ok(())
        })
        .unwrap();
        assert_eq!(node.outbox_wakes(), wakes, "nothing queued, nothing woken");
        // A row queued wakes the outbox once the transaction commits, and
        // not at all if it rolls back.
        node.transact(None, |t| {
            t.wake_outbox();
            Ok(())
        })
        .unwrap();
        assert_eq!(node.outbox_wakes(), wakes + 1);
        let _ = node.transact(None, |t| {
            t.wake_outbox();
            Err::<(), _>(not_ported("test"))
        });
        assert_eq!(node.outbox_wakes(), wakes + 1);
        assert_eq!(
            query(
                &node,
                "SELECT group_id, msg_id, hop, at FROM hops WHERE msg_id = 'm-1'"
            ),
            [vec![
                SqlValue::Text(group.clone()),
                SqlValue::Text("m-1".into()),
                SqlValue::Integer(2),
                SqlValue::Integer(7),
            ]]
        );
    }

    /// A restricted tier's group's profile (`Engine.tier_limits`): none for
    /// a group that isn't one; the defaults for a tier group with no rule.
    #[tokio::test]
    async fn a_tier_groups_profile_is_its_rules_else_the_defaults() {
        let (_dir, node, group) = node();
        let limits = |node: &crate::node::test_support::Native| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| tier_limits(tx, &group))
                .unwrap()
        };
        assert_eq!(limits(&node), None, "not a tier group");
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("UPDATE groups SET tier = 1", &[]).map(drop))
            .unwrap();
        assert_eq!(limits(&node), tier::restricted_limits(None).ok());
    }

    /// A tier group has one rule connection. Should it have several, the
    /// profile doesn't depend on their order: it is the most restrictive of
    /// theirs, key by key, and the budgets count against the first rule by
    /// name.
    #[tokio::test]
    async fn several_rule_connections_take_the_most_restrictive_profile() {
        let (_dir, node, group) = node();
        let store = node.databases().unwrap();
        store
            .store()
            .transaction(|tx| {
                tx.execute("UPDATE groups SET tier = 1", &[])?;
                for (rule, per_connection, per_rule, identity) in [
                    ("rule-b", 9, 5, "ac:v0:one"),
                    ("rule-a", 3, 50, "ac:v0:two"),
                ] {
                    let caps = format!(
                        r#"{{"restricted": {{"connection_messages_per_day": {per_connection}, "rule_messages_per_day": {per_rule}}}}}"#
                    );
                    trust::put_rule(
                        tx,
                        &trust::RuleRow {
                            name: rule.into(),
                            kind: "pinned".into(),
                            enabled: true,
                            created_at: 0,
                            changed_at: 0,
                            caps: pyjson::loads(caps.as_bytes(), 8).unwrap(),
                            profile: "restricted".into(),
                            purpose: None,
                            fields: Json::Object(Vec::new()),
                        },
                    )?;
                    trust::add_auto(
                        tx,
                        &trust::AutoConnection {
                            group_id: group.clone(),
                            identity: identity.into(),
                            rule: rule.into(),
                            anchor: "a".into(),
                            via: "knock".into(),
                            request_id: format!("r-{rule}"),
                            rule_hash: "h".into(),
                            ..trust::AutoConnection::default()
                        },
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let mut expected = tier::restricted_limits(None).unwrap();
        expected.insert("connection_messages_per_day", 3);
        expected.insert("rule_messages_per_day", 5);
        let limits = store
            .store()
            .transaction(|tx| tier_limits(tx, &group))
            .unwrap();
        assert_eq!(limits, Some(expected));
        let rule = store
            .store()
            .transaction(|tx| {
                let budget = TxBudget {
                    tx: RefCell::new(tx),
                    now: 0,
                };
                Ok(BudgetHost::tier_rule(&budget, &group).unwrap())
            })
            .unwrap();
        assert_eq!(rule, "rule/rule-a");
    }
}
