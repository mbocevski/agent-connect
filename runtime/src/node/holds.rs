//! Held messages on the node (ADR-011 phase 2g; the engine's holds): the
//! host of [`crate::held`] over one of the node's transactions, and a
//! received message held for the human ([`hold_inbound`], from the
//! message's effects).
//!
//! What a hold writes (its row, `message_held`) is in that transaction, so
//! it commits or rolls back with the message; the event is handed to the
//! adapters once it commits.
//!
//! The held-items timer ([`Node::held_worker`]) drops what is past its
//! window ([`Node::expire_held`]), traffic or not, so a held message's
//! plaintext doesn't outlive it.
//!
//! The human's routes ([`super::api::held`]) decide a held item in one of
//! these transactions too: an approved message goes back to the adapters'
//! queue, and an approved send to the outbox.

use std::future::ready;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use serde_json::Value;

use super::Node;
use super::inbound::{Stored, storage};
use super::tx::InTx;
use crate::held::{self, Held, HeldRoutes, Holding, ToHold};
use crate::inbound::{BoxFuture, Failure};
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::Json;
use crate::store::held::{self as table, HeldPartial, HeldRow};
use crate::store::policy::{AuditRow, audit_add};
use crate::store::{self, groups, inbox, outbox, tasks};

/// The held messages' host over one of the node's transactions.
pub(super) struct NodeHolds<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> NodeHolds<'b, 'a, T, M> {
    /// Over `t`.
    pub(super) fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self { t }
    }

    fn stored<R>(
        &self,
        f: impl FnOnce(&mut dyn crate::platform::Tx) -> Result<R, StorageError>,
    ) -> Result<R, Failure> {
        self.t.stored(f)
    }
}

/// A step's failure, so a savepoint can report its own as the store's.
struct Step(Failure);

impl From<StorageError> for Step {
    fn from(e: StorageError) -> Self {
        Self(e.failure())
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Holding for NodeHolds<'_, '_, T, M> {
    fn now(&self) -> i64 {
        self.t.now_secs()
    }

    /// A savepoint in the message's transaction.
    fn in_transaction(
        &self,
        body: &mut dyn FnMut() -> Result<Vec<Json>, Failure>,
    ) -> Result<Vec<Json>, Failure> {
        store::borrowed_savepoint(|op| op(&mut **self.t.lend()), || body().map_err(Step))
            .map_err(|Step(f)| f)
    }

    fn held_items(&self) -> Result<Vec<Held>, Failure> {
        let rows = self.stored(|tx| table::held_items(tx, "pending"))?;
        Ok(rows.iter().map(held::held_of).collect())
    }

    fn held_read(&self) -> Result<(Vec<Held>, Vec<HeldPartial>), Failure> {
        let read = self.stored(|tx| table::held_read(tx, "pending"))?;
        Ok((
            read.rows.iter().map(held::held_of).collect(),
            read.unreadable,
        ))
    }

    fn set_held_status(&self, hold_id: &str, status: &str) -> Result<bool, Failure> {
        self.stored(|tx| table::set_held_status(tx, hold_id, status))
    }

    fn inbox_state(&self, seq: i64) -> Result<Option<String>, Failure> {
        self.stored(|tx| inbox::row_state(tx, seq))
    }

    fn set_inbox_state(&self, seq: i64, state: &str) -> Result<(), Failure> {
        self.stored(|tx| inbox::set_state(tx, seq, state))
    }

    fn reject_task(&self, group_id: &str, sender: &str, task_id: &str) -> Result<(), Failure> {
        let now = self.t.now_secs();
        self.stored(|tx| tasks::set_task_state(tx, group_id, sender, task_id, "rejected", now))
    }

    /// `_audit_hold`: a metadata-only row, with no reason.
    fn audit(&self, item: &Held, decision: &str) -> Result<(), Failure> {
        let row = AuditRow {
            group_id: &item.group_id,
            at: self.t.now_secs(),
            direction: &item.direction,
            sender: &item.sender,
            msg_id: &item.msg_id,
            kind: &item.kind,
            size: item.size,
            decision,
            reason: "",
        };
        let keep = self.t.node.kept.audit;
        self.stored(|tx| audit_add(tx, &row, keep))
    }

    /// Recorded in the transaction and handed on once it commits: nothing
    /// is left for the caller to tell.
    fn record(
        &self,
        group_id: Option<&str>,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, Failure> {
        let mut tx = self.t.lend();
        self.t
            .emit_with(&mut **tx, group_id, kind, Some(cause), data)?;
        Ok(None)
    }

    /// Once the transaction commits: a hold rolled back wakes nothing.
    fn wake(&self) {
        let wake = Arc::clone(&self.t.node.held_wake);
        crate::after_commit::after_commit(Box::new(move || wake.notify_one()));
    }

    /// Once the outermost transaction commits (`_checkpoint_decided`): the
    /// decided content doesn't stay in the store's write-ahead log. Best
    /// effort, never waiting for another connection; a failure is logged
    /// by its kind only, and the decision stands.
    fn checkpoint(&self) {
        // The transaction under way holds the databases: they are there.
        let databases = self.t.node.databases();
        crate::after_commit::after_commit(Box::new(move || {
            if databases.is_some_and(|d| d.store().checkpoint().is_err()) {
                tracing::warn!(error = "StorageError", "held_checkpoint_failed");
            }
        }));
    }

    /// Never asked: [`Holding::record`] leaves nothing to tell.
    fn notify<'a>(&'a self, _: &'a Json) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(ready(Ok(())))
    }
}

impl<T: Transport + 'static, M: Timer + 'static> HeldRoutes for NodeHolds<'_, '_, T, M> {
    fn held_row(&self, hold_id: &str) -> Result<Option<HeldRow>, Failure> {
        self.stored(|tx| table::held(tx, hold_id))
    }

    fn held_rows(&self) -> Result<Vec<HeldRow>, Failure> {
        self.stored(|tx| table::held_items(tx, "pending"))
    }

    fn held_status(&self, hold_id: &str) -> Result<Option<String>, Failure> {
        self.stored(|tx| table::held_status(tx, hold_id))
    }

    fn set_aside_rows(&self) -> Result<Vec<HeldPartial>, Failure> {
        self.stored(|tx| table::held_listed(tx, "failed"))
    }

    fn add_held(&self, item: &HeldRow) -> Result<(), Failure> {
        self.stored(|tx| table::add_held(tx, item))
    }

    /// The group's safety settings' `approval_ttl_secs`.
    fn approval_ttl(&self, group_id: &str) -> Result<i64, Failure> {
        let tx = self.t.lend();
        let settings = self
            .t
            .node
            .safety
            .settings(&**tx, group_id)
            .map_err(|_| "settings".failure())?;
        Ok(settings
            .get("approval_ttl_secs")
            .and_then(Value::as_i64)
            .unwrap_or_default())
    }

    fn group_active(&self, group_id: &str) -> Result<bool, Failure> {
        let group = self.stored(|tx| groups::get(tx, group_id))?;
        Ok(group.is_some_and(|g| g.status == "active"))
    }

    fn inbox_inner(&self, seq: i64) -> Result<Option<Json>, Failure> {
        let row = self.stored(|tx| inbox::get(tx, seq))?;
        Ok(row
            .and_then(|r| r.delivery)
            .and_then(|d| d.get("inner").cloned()))
    }

    /// `_release_inbound`: the inbox row still held goes back to the
    /// adapters' queue, before the newer ones they took meanwhile, sets this instance's trigger if it addressed it, as
    /// it would have when it arrived, and goes into the transcript. A row
    /// gone, decided, or without its message is left alone.
    fn release_inbound(&self, item: &HeldRow) -> Result<(), Failure> {
        let row = self.stored(|tx| inbox::get(tx, item.inbox_seq.unwrap_or(0)))?;
        let Some((seq, delivery)) = row
            .filter(|r| r.state == "held")
            .and_then(|r| Some((r.seq, r.delivery?)))
        else {
            return Ok(());
        };
        self.stored(|tx| inbox::set_state(tx, seq, "pending"))?;
        self.t.rewind_delivery(&item.group_id);
        if delivery.get("addressed_to_me") == Some(&Json::Bool(true)) {
            // The delivery's hop, as the decision wrote it: a whole number.
            let hop = Value::from(&delivery)["hop"].as_u64().unwrap_or(0);
            super::decide::triggered(self.t, &item.group_id, hop, &item.msg_id, &item.sender)?;
        }
        let inner = delivery.get("inner").unwrap_or(&Json::Null);
        super::apply::transcribe(
            self.t,
            &item.group_id,
            ("in", &item.sender, &item.msg_id),
            inner,
        )
    }

    /// The approved send back in the outbox (`_enqueue("app")`), with its
    /// transcript row, in the approval's transaction; the outbox wakes once
    /// it commits.
    fn enqueue_send(&self, group_id: &str, payload: &Json) -> Result<(), Failure> {
        let now = self.t.now_secs();
        let text = |k: &str| match payload.get(k) {
            Some(Json::String(v)) => v.clone(),
            _ => String::new(),
        };
        let inner = payload.get("inner").cloned().unwrap_or(Json::Null);
        let mut tx = self.t.lend();
        outbox::enqueue(&mut **tx, "app", Some(group_id), payload, now).map_err(storage)?;
        super::send::transcribe_out(self.t, &mut **tx, group_id, &text("msg_id"), &inner)
            // Its settings or its row: the store's, as the approval's other
            // steps fail.
            .map_err(|_| storage(StorageError::Backend("transcript".into())))?;
        drop(tx);
        self.t.wake_outbox();
        Ok(())
    }

    fn approve_task(&self, group_id: &str, sender: &str, task_id: &str) -> Result<(), Failure> {
        let now = self.t.now_secs();
        self.stored(|tx| tasks::set_task_state(tx, group_id, sender, task_id, "approved", now))
    }

    /// Once the approval commits: the delivery workers for what it
    /// released, and the held-items timer.
    fn released(&self) {
        self.t.wake_delivery();
        self.wake();
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Drop the held items past their approval window (`expire_held`): each
    /// in a transaction of its own, as the Python's `_drop_hold` opens one,
    /// so an item dropped stays dropped whatever happens to the next. The
    /// peer isn't told; the human hears `held_expired`, the agent
    /// `send_failed` for its own send.
    ///
    /// Every item due is tried, whatever happens to another, as
    /// [`held::expire_held`] does: a row that can't be read, and an item
    /// whose drop met a row the store can't read, are set aside
    /// ([`held::set_aside`], each in a transaction of its own); any other
    /// failure (a row the store refuses to change, a lock-order bug) leaves
    /// the item pending, to be tried again on the next pass, and holds up
    /// no other.
    ///
    /// # Errors
    ///
    /// The store's failure to list the items; else the first failure that
    /// may pass, once every item was tried. What was done stays done.
    pub fn expire_held(&self) -> Result<(), Failure> {
        let (items, unreadable) = self.transact(None, |t| NodeHolds::new(t).held_read())?;
        // The pass is the one `held::expire_pass` holds; each of its steps
        // here is a transaction of its own, done before its future is made,
        // so the pass runs to its end without suspending.
        let pass = held::expire_pass(
            self.now_secs(),
            &items,
            &unreadable,
            |item| {
                ready(self.transact(None, |t| {
                    held::drop_hold(&NodeHolds::new(t), item, "expired", "expired").map(drop)
                }))
            },
            |aside, failure| {
                ready(self.transact(None, |t| {
                    held::set_aside(&NodeHolds::new(t), &aside, failure).map(drop)
                }))
            },
        );
        super::apply::run_to_end(pass).unwrap_or_else(|| {
            Err(Failure {
                kind: crate::inbound::Kind::Transient,
                group_id: None,
                reason: "BodySuspendedError".into(),
            })
        })
    }

    /// One pass of the held-items timer (`_held_timer_step`): what is due
    /// dropped, and when the next item is due, if one is held.
    ///
    /// # Errors
    ///
    /// As [`Node::expire_held`].
    pub fn held_step(&self) -> Result<Option<i64>, Failure> {
        self.expire_held()?;
        let items = self.transact(None, |t| NodeHolds::new(t).held_items())?;
        Ok(items.iter().map(|i| i.expires_at).min())
    }

    /// The held-items timer (`_held_timer`): a pass when an item is due or
    /// a hold or decision wakes it, until the node stops. A pass that fails
    /// is logged by its kind only and tried again after a backoff (1 s up
    /// to 300 s); the timer keeps running.
    pub(super) async fn held_worker(&self) {
        let mut backoff = crate::backoff::Backoff::new(
            1.0,
            300.0,
            crate::backoff::Backoff::DEFAULT_FACTOR,
            super::child(&self.backoff_rng),
        )
        .expect("constant settings");
        loop {
            let woken = self.held_wake.notified();
            let due = match self.held_step() {
                Ok(due) => {
                    backoff.reset();
                    due
                }
                Err(failure) => {
                    tracing::warn!(reason = %failure.reason, "held_timer_failed");
                    let until = self.clock.now() + backoff.next_duration();
                    self.timer.sleep_until(until).await;
                    continue;
                }
            };
            match due {
                Some(at) => {
                    let at = UNIX_EPOCH + Duration::from_secs(u64::try_from(at).unwrap_or(0));
                    tokio::select! {
                        () = self.timer.sleep_until(at) => {}
                        () = woken => {}
                    }
                }
                None => woken.await,
            }
        }
    }
}

/// Hold a received message for the human (`_hold_inbound`), in its
/// effects' transaction, after its inbox row was recorded `held`: the row
/// keeps the message, and this records the held item and `message_held`.
/// `mailbox` and `msg_id` are the envelope's, which key its inbox row.
///
/// # Errors
///
/// The store's failure, or a stored hold of another message under its id.
pub(super) fn hold_inbound<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    (mailbox, msg_id): (&str, &str),
    delivery: &Json,
    size: usize,
) -> Result<(), Failure> {
    let host = NodeHolds::new(t);
    let inbox_seq = host.stored(|tx| inbox::seq(tx, mailbox, msg_id))?;
    let sender = delivery.get("sender");
    let text = |k: &str| match sender.and_then(|s| s.get(k)) {
        Some(Json::String(v)) => v.as_str(),
        _ => "",
    };
    let inner = delivery.get("inner").cloned().unwrap_or(Json::Null);
    let m = ToHold {
        group_id,
        direction: "in",
        inner: &inner,
        sender: text("identity"),
        instance: text("instance_id"),
        msg_id,
        size: i64::try_from(size).unwrap_or(i64::MAX),
        inbox_seq,
        payload: None,
    };
    held::hold(&host, &m).map(drop)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::inbound::Kind;
    use crate::node::test_support::{Native, node};
    use crate::platform::{SqlValue, Storage as _};

    /// A store error inside a hold's savepoint is reported as the store's
    /// failure: a row that can't be read fails alone, anything else may
    /// pass.
    #[test]
    fn a_steps_store_error_is_the_stores_failure() {
        let Step(corrupt) = StorageError::Corrupt("held.body".into()).into();
        assert_eq!(corrupt.kind, Kind::Fails);
        let Step(backend) = StorageError::Backend("busy".into()).into();
        assert_eq!(backend.kind, Kind::Transient);
    }

    fn count<M: Timer + 'static>(
        node: &Node<crate::platform::NativeTransport, M>,
        sql: &str,
    ) -> SqlValue {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query(sql, &[]))
            .unwrap()
            .remove(0)
            .remove(0)
    }

    /// A received message's delivery, as the decision makes it.
    fn delivery() -> Json {
        Json::from(&json!({
            "msg_id": "m-1",
            "sender": {"identity": "ac:v0:peer", "instance_id": "00000000000000aa"},
            "inner": {"kind": "a2a.message", "body": {"parts": [{"text": "hi"}]}},
        }))
    }

    /// The host's own answers over the fixture's group: the held rows, the
    /// inbox rows, the task decisions, the audit row and the event, all in
    /// the transaction; an approved send's queueing, a seam that fails.
    #[tokio::test]
    async fn the_host_answers_for_the_node() {
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            let host = NodeHolds::new(t);
            let now = host.now();
            t.stored(|tx| {
                inbox::record(
                    tx,
                    "mb-peer",
                    "m-1",
                    Some(&group),
                    "held",
                    now,
                    Some(&delivery()),
                    None,
                )
            })?;
            let seq = host.stored(|tx| inbox::seq(tx, "mb-peer", "m-1"))?.unwrap();
            assert_eq!(host.inbox_state(seq)?.as_deref(), Some("held"));
            assert_eq!(host.inbox_inner(seq)?, delivery().get("inner").cloned());
            host.set_inbox_state(seq, "dropped")?;
            assert_eq!(host.inbox_state(seq)?.as_deref(), Some("dropped"));
            assert_eq!(host.inbox_inner(seq + 1000)?, None);
            assert_eq!(host.approval_ttl(&group)?, 3600);
            assert!(host.group_active(&group)?);
            assert!(!host.group_active("nobody")?);
            let row = HeldRow {
                hold_id: "h-1".into(),
                group_id: group.clone(),
                direction: "in".into(),
                sender: "ac:v0:peer".into(),
                instance: "00000000000000aa".into(),
                msg_id: "m-1".into(),
                kind: "a2a.message".into(),
                size: 10,
                task_id: None,
                inbox_seq: Some(seq),
                payload: None,
                created_at: now,
                expires_at: now + 3600,
                status: "pending".into(),
            };
            host.add_held(&row)?;
            assert_eq!(host.held_row("h-1")?.map(|r| r.msg_id), Some("m-1".into()));
            assert_eq!(host.held_rows()?.len(), 1);
            let items = host.held_items()?;
            assert_eq!(items.len(), 1);
            host.audit(&items[0], "expired")?;
            assert!(host.set_held_status("h-1", "expired")?);
            assert!(!host.set_held_status("h-1", "expired")?);
            host.reject_task(&group, "ac:v0:peer", "t-1")?;
            host.approve_task(&group, "ac:v0:peer", "t-2")?;
            let data = Json::Object(Vec::new());
            assert_eq!(
                host.record(Some(&group), "held_expired", "hold=h-1", &data)?,
                None
            );
            host.wake();
            host.released();
            // Queued for after the commit: best effort, never waiting.
            host.checkpoint();
            // Its inbox row was dropped above: nothing to release.
            host.release_inbound(&row)?;
            host.enqueue_send(&group, &Json::Null)?;
            assert!(t.outbox_woken(), "the outbox wakes once it commits");
            Ok(())
        })
        .unwrap();
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM audit WHERE decision = 'expired'"
            ),
            SqlValue::Integer(1)
        );
        assert_eq!(
            count(&node, "SELECT group_concat(state) FROM task_decisions"),
            SqlValue::Text("rejected,approved".into())
        );
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'held_expired'"
            ),
            SqlValue::Integer(1)
        );
    }

    /// A step runs in a savepoint of the message's transaction: kept when it
    /// succeeds, gone when it fails, whatever the transaction then does.
    /// So a hold whose event can't be recorded keeps no held row.
    #[tokio::test]
    async fn a_hold_is_all_or_nothing_in_its_savepoint() {
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            let host = NodeHolds::new(t);
            let rows = |host: &NodeHolds<'_, '_, _, _>| host.held_rows().map(|r| r.len());
            let kept = host.in_transaction(&mut || Ok(vec![Json::Null]))?;
            assert_eq!(kept, vec![Json::Null]);
            t.stored(|tx| tx.execute("DROP TABLE events", &[]).map(drop))?;
            let failed = hold_inbound(t, &group, ("mb-peer", "m-1"), &delivery(), 10);
            assert!(failed.is_err());
            assert_eq!(rows(&host)?, 0, "no held row without its event");
            Ok(())
        })
        .unwrap();
        // Never asked on the node (its events go with the transaction), and
        // it answers at once.
        assert!(notified_is_ready(&node));
    }

    fn notified_is_ready(node: &Native) -> bool {
        node.transact(None, |t| {
            let host = NodeHolds::new(t);
            let mut told = host.notify(&Json::Null);
            let waker = std::task::Waker::noop();
            let ready = told
                .as_mut()
                .poll(&mut std::task::Context::from_waker(waker))
                .is_ready();
            Ok(ready)
        })
        .unwrap()
    }

    /// A step is a store step and an after-commit step at once: one rolled
    /// back drops what it left for after the commit and runs its own undos,
    /// while the outer transaction still commits; one kept leaves both to
    /// the outer transaction.
    #[tokio::test]
    async fn a_step_rolled_back_drops_its_after_commit_actions_and_runs_its_undos() {
        use std::sync::{Arc, Mutex};
        let (_dir, node, _group) = node();
        let ran: Arc<Mutex<Vec<&str>>> = Arc::default();
        let leave = |what: &'static str| {
            let ran = Arc::clone(&ran);
            crate::after_commit::after_commit(Box::new(move || ran.lock().unwrap().push(what)));
        };
        let undo = |what: &'static str| {
            let ran = Arc::clone(&ran);
            crate::after_commit::on_rollback(Box::new(move || ran.lock().unwrap().push(what)));
        };
        node.transact(None, |t| {
            let host = NodeHolds::new(t);
            let failed = host.in_transaction(&mut || {
                leave("rolled back");
                undo("undone");
                Err("stopped".failure())
            });
            assert!(failed.is_err());
            assert_eq!(*ran.lock().unwrap(), vec!["undone"], "its undo ran at once");
            host.in_transaction(&mut || {
                leave("kept");
                undo("never");
                Ok(Vec::new())
            })?;
            Ok(())
        })
        .unwrap();
        assert_eq!(*ran.lock().unwrap(), vec!["undone", "kept"]);
    }

    /// A delivery whose sender isn't text is held under an empty sender, as
    /// nothing the Python's typed delivery could carry; and a group whose
    /// stored safety overrides can't be read has no approval window to give.
    #[tokio::test]
    async fn a_delivery_without_its_sender_and_unreadable_overrides() {
        let (_dir, node, group) = node();
        let bare = Json::from(&json!({"inner": {"kind": "a2a.message"}}));
        node.transact(None, |t| {
            hold_inbound(t, &group, ("mb-peer", "m-bare"), &bare, 1)
        })
        .unwrap();
        assert_eq!(
            count(&node, "SELECT sender || '|' || instance FROM held"),
            SqlValue::Text("|".into())
        );
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "INSERT OR REPLACE INTO group_safety (group_id, settings) VALUES (?, 'not json')",
                    &[SqlValue::Text(group.clone())],
                )
                .map(drop)
            })
            .unwrap();
        node.transact(None, |t| {
            assert!(NodeHolds::new(t).approval_ttl(&group).is_err());
            Ok(())
        })
        .unwrap();
    }

    /// Settings without the task window read it as no window: an approved
    /// task's next update is held again, never let through for good.
    #[tokio::test]
    async fn a_missing_task_window_never_lets_an_approved_task_through() {
        use crate::policy::{HoldRequest, Settings};
        let (_dir, node, group) = node();
        let settings =
            Settings::default().replaced("task_approval_window_secs", serde_json::Value::Null);
        let inner = json!({"kind": "a2a.task_status",
            "body": {"taskId": "t-1", "status": {"state": "w"}}});
        let got = node.transact(None, |t| {
            let now = t.now_secs();
            t.stored(|tx| {
                tasks::set_task_state(tx, &group, "ac:v0:peer", "t-1", "approved", now)?;
                let request = HoldRequest {
                    group_id: &group,
                    sender: "ac:v0:peer",
                    instance: "00000000000000aa",
                    inner: inner.as_object().unwrap(),
                    size: 10,
                    settings: &settings,
                    trigger: false,
                    direction: "in",
                };
                held::hold_for_approval(tx, now, &request)
            })
        });
        assert_eq!(
            got.unwrap().map(|d| d.reason),
            Some("require_approval".into())
        );
    }

    /// An approval stored while the clock was ahead has ended once it is
    /// right again: the human is asked, and the window counts from then. One
    /// stored in the past still holds for its window.
    #[tokio::test]
    async fn a_task_approved_in_the_future_is_held_again() {
        use crate::policy::{HoldRequest, Settings};
        let (_dir, node, group) = node();
        let settings = Settings::default();
        let inner = json!({"kind": "a2a.task_status",
            "body": {"taskId": "t-1", "status": {"state": "w"}}});
        let update = |approved_after: i64| {
            node.transact(None, |t| {
                let now = t.now_secs();
                t.stored(|tx| {
                    let at = now + approved_after;
                    tasks::set_task_state(tx, &group, "ac:v0:peer", "t-1", "approved", at)?;
                    let request = HoldRequest {
                        group_id: &group,
                        sender: "ac:v0:peer",
                        instance: "00000000000000aa",
                        inner: inner.as_object().unwrap(),
                        size: 10,
                        settings: &settings,
                        trigger: false,
                        direction: "in",
                    };
                    let held = held::hold_for_approval(tx, now, &request)?.map(|d| d.reason);
                    let (state, at) =
                        tasks::task_decision(&*tx, &group, "ac:v0:peer", "t-1")?.unwrap();
                    Ok((held, state, at - now))
                })
            })
            .unwrap()
        };
        assert_eq!(update(0), (None, "approved".into(), 0));
        assert_eq!(update(-599), (None, "approved".into(), -599));
        let asked = (Some("require_approval".into()), "pending".into(), 0);
        for ahead in [1, 600, 86_400] {
            assert_eq!(update(ahead), asked, "{ahead} s ahead");
        }
    }

    /// Hold `msg_id` from the peer in `group`, as a received message is:
    /// its inbox row recorded held, then the hold.
    fn hold_one<M: Timer + 'static>(
        node: &Node<crate::platform::NativeTransport, M>,
        group: &str,
        msg_id: &str,
    ) {
        node.transact(None, |t| {
            let now = t.now_secs();
            let delivery = delivery();
            t.stored(|tx| {
                inbox::record(
                    tx,
                    "mb-peer",
                    msg_id,
                    Some(group),
                    "held",
                    now,
                    Some(&delivery),
                    None,
                )
            })?;
            hold_inbound(t, group, ("mb-peer", msg_id), &delivery, 10)
        })
        .unwrap();
    }

    /// Held items past their window are dropped, each in a transaction of
    /// its own, and the human hears `held_expired`; one still in its window
    /// stays. The peer isn't told: nothing goes out.
    #[tokio::test]
    async fn the_items_past_their_window_expire() {
        use crate::platform::FakeClock;
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (dir, node, group) = crate::node::test_support::node_on(
            Arc::clone(&clock),
            Arc::new(crate::platform::TokioTimer),
        );
        hold_one(&node, &group, "m-1");
        clock.advance(Duration::from_mins(30));
        hold_one(&node, &group, "m-2");
        assert_eq!(
            node.held_step().unwrap(),
            Some(node.now_secs() + 1800),
            "m-1 is due next"
        );
        clock.advance(Duration::from_mins(30));
        assert_eq!(
            node.held_step().unwrap(),
            Some(node.now_secs() + 1800),
            "m-2 is next"
        );
        // What was dropped doesn't stay in the write-ahead log: the log is
        // emptied after the drop, and holds only what was written since (a
        // few pages at most, where the whole test's writes are many more).
        let wal = dir
            .path()
            .join(format!("{}-wal", crate::data_dir::DAEMON_DB));
        let logged = std::fs::metadata(wal).unwrap().len();
        assert!(logged < 4 * 4_096, "{logged} bytes left in the log");
        assert_eq!(
            count(
                &node,
                "SELECT group_concat(msg_id || ':' || status) FROM held"
            ),
            SqlValue::Text("m-1:expired,m-2:pending".into())
        );
        assert_eq!(
            count(&node, "SELECT state FROM inbox WHERE msg_id = 'm-1'"),
            SqlValue::Text("dropped".into())
        );
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'held_expired'"
            ),
            SqlValue::Integer(1)
        );
        clock.advance(Duration::from_mins(30));
        assert_eq!(node.held_step().unwrap(), None, "nothing left held");
    }

    /// One item whose drop fails every time (here a trigger that refuses its
    /// update) stops no other: every item due is tried, each in its own
    /// transaction, and the first failure is still answered, so the timer
    /// tries the failing one again.
    #[tokio::test]
    async fn an_item_that_cant_expire_holds_up_no_other() {
        use crate::platform::FakeClock;
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (_dir, node, group) = crate::node::test_support::node_on(
            Arc::clone(&clock),
            Arc::new(crate::platform::TokioTimer),
        );
        hold_one(&node, &group, "m-1");
        hold_one(&node, &group, "m-2");
        clock.advance(Duration::from_hours(2));
        // The item the pass reaches first is the one that can't expire.
        let items = node
            .transact(None, |t| NodeHolds::new(t).held_items())
            .unwrap();
        let (first, other) = (items[0].msg_id.clone(), items[1].msg_id.clone());
        let stuck = format!(
            "CREATE TRIGGER stuck BEFORE UPDATE ON held WHEN old.msg_id = '{first}' \
             BEGIN SELECT RAISE(ABORT, 'stuck'); END"
        );
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(&stuck, &[]).map(drop))
            .unwrap();
        assert!(node.expire_held().is_err(), "the first failure is answered");
        let status = |msg_id: &str| {
            count(
                &node,
                &format!("SELECT status FROM held WHERE msg_id = '{msg_id}'"),
            )
        };
        assert_eq!(status(&first), SqlValue::Text("pending".into()));
        assert_eq!(
            status(&other),
            SqlValue::Text("expired".into()),
            "tried all the same"
        );
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("DROP TRIGGER stuck", &[]).map(drop))
            .unwrap();
        node.expire_held().unwrap();
        assert_eq!(status(&first), SqlValue::Text("expired".into()));
    }

    /// The human's listing, and the code `hold_id`'s view is refused with.
    fn listing_and_view<M: Timer + 'static>(
        node: &Node<crate::platform::NativeTransport, M>,
        hold_id: &str,
    ) -> (Vec<Json>, String) {
        let digest = crate::tokens::HumanDigest::for_tests("human token");
        let human = digest.admit("human token").unwrap();
        node.transact(None, |t| {
            let host = NodeHolds::new(t);
            let listed = held::held_messages(&host, &human, None).map_err(|_| "list".failure())?;
            let refused = match held::held_message(&host, &human, hold_id) {
                Err(held::RouteError::Refused(e)) => e.code,
                other => panic!("{other:?}"),
            };
            Ok((listed, refused))
        })
        .unwrap()
    }

    /// One held row that can't be read (its size isn't a number), among
    /// good ones past their window: the good ones expire, the unreadable one
    /// is set aside (status `failed`, its inbox row dropped) and the human
    /// hears `held_set_aside`, metadata only; the pass doesn't fail, the
    /// next due ignores the item set aside, and a second pass changes
    /// nothing. One whose drop meets a row the store can't read (its inbox
    /// row's state) is set aside the same way.
    #[tokio::test]
    async fn a_held_row_that_cant_be_read_is_set_aside_and_every_other_expires() {
        use crate::platform::FakeClock;
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (_dir, node, group) = crate::node::test_support::node_on(
            Arc::clone(&clock),
            Arc::new(crate::platform::TokioTimer),
        );
        for msg_id in ["m-1", "m-2", "m-3", "m-4"] {
            hold_one(&node, &group, msg_id);
        }
        clock.advance(Duration::from_mins(30));
        hold_one(&node, &group, "m-5");
        let sql = |q: &str| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| tx.execute(q, &[]).map(drop))
                .unwrap();
        };
        sql("UPDATE held SET size = 'big' WHERE msg_id = 'm-2'");
        // The drop reads m-4's inbox row's state, which isn't text.
        sql("UPDATE inbox SET state = X'00' WHERE msg_id = 'm-4'");
        clock.advance(Duration::from_mins(30));
        assert_eq!(
            node.held_step().unwrap(),
            Some(node.now_secs() + 1800),
            "m-5 is next, the items set aside aren't"
        );
        assert_eq!(
            count(
                &node,
                "SELECT group_concat(msg_id || ':' || status || ':' || (payload IS NULL), ',') \
                 FROM (SELECT * FROM held ORDER BY msg_id)"
            ),
            SqlValue::Text(
                "m-1:expired:1,m-2:failed:1,m-3:expired:1,m-4:failed:1,m-5:pending:1".into()
            )
        );
        assert_eq!(
            count(&node, "SELECT state FROM inbox WHERE msg_id = 'm-2'"),
            SqlValue::Text("dropped".into()),
            "its message goes with it"
        );
        let hold = |msg_id: &str| {
            count(
                &node,
                &format!("SELECT hold_id FROM held WHERE msg_id = '{msg_id}'"),
            )
        };
        let SqlValue::Text(m2) = hold("m-2") else {
            panic!("no hold id")
        };
        let SqlValue::Text(m4) = hold("m-4") else {
            panic!("no hold id")
        };
        let set_aside = || {
            count(
                &node,
                "SELECT group_concat(group_id || '|' || data, ',') FROM \
                 (SELECT * FROM events WHERE type = 'held_set_aside' ORDER BY seq)",
            )
        };
        let want = format!(
            "{group}|{{\"hold_id\": \"{m2}\", \"group_id\": \"{group}\", \"direction\": \"in\", \
             \"failure\": \"unreadable\"}},{group}|{{\"hold_id\": \"{m4}\", \"group_id\": \
             \"{group}\", \"direction\": \"in\", \"failure\": \"fails\"}}"
        );
        assert_eq!(set_aside(), SqlValue::Text(want.clone()));
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'held_expired'"
            ),
            SqlValue::Integer(2)
        );
        node.expire_held().unwrap();
        assert_eq!(set_aside(), SqlValue::Text(want), "set aside once");
        // The human's listing shows them, not approvable; reading one is
        // refused.
        let (listed, refused) = listing_and_view(&node, &m2);
        assert_eq!(refused, "set_aside");
        let approvable: Vec<_> = listed
            .iter()
            .map(|m| m.get("approvable").cloned())
            .collect();
        assert_eq!(
            approvable,
            [None, Some(Json::Bool(false)), Some(Json::Bool(false))]
        );
        assert!(
            listed[1].get("size").is_none(),
            "what couldn't be read is left out"
        );
    }

    /// The timer sleeps until the next item is due, or until a hold wakes
    /// it once its transaction commits; a pass that fails is tried again
    /// after a backoff, and the timer goes on.
    #[tokio::test]
    async fn the_timer_expires_what_is_due_and_wakes_on_a_new_hold() {
        use crate::platform::{FakeClock, ManualTimer};
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) =
            crate::node::test_support::node_on(Arc::clone(&clock), Arc::clone(&timer));
        let node = Arc::new(node);
        let worker = tokio::spawn({
            let node = Arc::clone(&node);
            async move { node.held_worker().await }
        });
        let pending =
            |node: &Node<_, _>| count(node, "SELECT COUNT(*) FROM held WHERE status = 'pending'");
        // Nothing held: it waits to be woken, not on the timer.
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert_eq!(timer.waiting(), 0);
        // A hold wakes it, and it sleeps until the hold's window ends.
        hold_one(&*node, &group, "m-1");
        for _ in 0..10_000 {
            if timer.waiting() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(timer.waiting(), 1, "asleep until m-1 is due");
        timer.advance(Duration::from_hours(1));
        for _ in 0..10_000 {
            if pending(&*node) == SqlValue::Integer(0) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(pending(&*node), SqlValue::Integer(0), "expired");
        // A pass that fails (the held table gone) backs off and goes on.
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("DROP TABLE held", &[]).map(drop))
            .unwrap();
        node.held_wake.notify_one();
        for _ in 0..10_000 {
            if timer.waiting() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(timer.waiting(), 1, "backing off");
        timer.advance(Duration::from_mins(5));
        for _ in 0..1_000 {
            tokio::task::yield_now().await;
        }
        assert!(!worker.is_finished(), "still running");
        worker.abort();
    }

    /// A hold wakes the timer only once its transaction commits: one rolled
    /// back wakes nothing.
    #[tokio::test]
    async fn a_hold_rolled_back_wakes_nothing() {
        let (_dir, node, group) = node();
        let rolled_back = node.transact(None, |t| {
            let now = t.now_secs();
            let delivery = delivery();
            t.stored(|tx| {
                inbox::record(
                    tx,
                    "mb-peer",
                    "m-1",
                    Some(&group),
                    "held",
                    now,
                    Some(&delivery),
                    None,
                )
            })?;
            hold_inbound(t, &group, ("mb-peer", "m-1"), &delivery, 10)?;
            Err::<(), _>("stopped".failure())
        });
        assert!(rolled_back.is_err());
        let woken = node.held_wake.notified();
        tokio::pin!(woken);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        assert!(woken.as_mut().poll(&mut cx).is_pending(), "not woken");
        hold_one(&node, &group, "m-2");
        assert!(
            woken.as_mut().poll(&mut cx).is_ready(),
            "woken once it committed"
        );
    }
}
