//! Held messages on the node (ADR-011 phase 2g; the engine's holds): the
//! host of [`crate::held`] over one of the node's transactions, and a
//! received message held for the human ([`hold_inbound`], from the
//! message's effects).
//!
//! What a hold writes (its row, `message_held`) is in that transaction, so
//! it commits or rolls back with the message; the event is handed to the
//! adapters once it commits.
//!
//! What isn't on the node yet is a seam: an approved message's release to
//! the delivery workers and an approved send's queueing (the human's
//! routes), which fail with their port. The held-items timer isn't on the
//! node yet either, so waking it does nothing until its port lands.

use std::future::ready;

use serde_json::Value;

use super::inbound::{Stored, not_ported};
use super::tx::InTx;
use crate::held::{self, Held, HeldRoutes, Holding, ToHold};
use crate::inbound::{BoxFuture, Failure};
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::Json;
use crate::store::held::{self as table, HeldRow};
use crate::store::policy::{AuditRow, audit_add};
use crate::store::{self, groups, inbox, tasks};

/// An approved message's release to the delivery workers, and an approved
/// send's queueing: the human's held routes.
const RELEASE: &str = "holds";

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
        group_id: &str,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, Failure> {
        let mut tx = self.t.lend();
        self.t
            .emit_with(&mut **tx, Some(group_id), kind, Some(cause), data)?;
        Ok(None)
    }

    /// The held-items timer isn't on the node yet.
    fn wake(&self) {}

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

    /// The release to the delivery workers: its port.
    fn release_inbound(&self, _: &HeldRow) -> Result<(), Failure> {
        Err(not_ported(RELEASE))
    }

    /// The approved send's queueing: its port.
    fn enqueue_send(&self, _: &str, _: &Json) -> Result<(), Failure> {
        Err(not_ported(RELEASE))
    }

    fn approve_task(&self, group_id: &str, sender: &str, task_id: &str) -> Result<(), Failure> {
        let now = self.t.now_secs();
        self.stored(|tx| tasks::set_task_state(tx, group_id, sender, task_id, "approved", now))
    }

    /// The delivery workers' and the held-items timer's wake: the held
    /// routes' port.
    fn released(&self) {}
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

    fn count(node: &Native, sql: &str) -> SqlValue {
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
    /// the transaction; the release and the queueing seams that fail.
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
                host.record(&group, "held_expired", "hold=h-1", &data)?,
                None
            );
            host.wake();
            host.released();
            // Queued for after the commit: best effort, never waiting.
            host.checkpoint();
            for seam in [
                host.release_inbound(&row),
                host.enqueue_send(&group, &Json::Null),
            ] {
                let failed = seam.unwrap_err();
                assert_eq!(failed.kind, Kind::WaitsUnbounded, "{failed:?}");
            }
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
}
