//! The human's routes for held messages (SPEC §10.2), as `ApiServer` serves
//! them from the engine's `held_messages`, `held_message`,
//! `approve_message` and `reject_message`: the human's only. Each first
//! drops what is past its window (`expire_held`), as the Python's routes
//! do, so nothing expired is shown or decided.
//!
//! A decision runs in one node transaction over the held messages' host
//! (the node's one route helper): what it writes (the held row, the inbox row released
//! or dropped, the task's decision, the audit row, the events) commits
//! together, and the delivery workers and the held-items timer are woken
//! only once it has. A refusal or a seam rolls it back.

use crate::errors::ApiError;
use crate::held::{self, RouteError};
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::Json;
use crate::tokens::Human;

use super::super::Node;
use super::super::holds::NodeHolds;
use super::Stop;

/// A held route's stop as a route's: a refusal for the human, or a failure
/// by its reason (the reason, never an error's text, stays in the log).
fn stopped(e: RouteError) -> Stop {
    match e {
        RouteError::Refused(refusal) => Stop::Refused(refusal),
        RouteError::Failed(failure) => Stop::Storage(StorageError::Backend(failure.reason)),
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Run `held_route` over the held messages' host ([`Node::route`]),
    /// after dropping what is past its window. An item that can't be
    /// dropped is logged and the route goes on: one bad item locks the
    /// human out of no other, and an item past its window still can't be
    /// approved (`expired`).
    pub(super) fn held_route<R>(
        &self,
        held_route: impl FnOnce(&NodeHolds<'_, '_, T, M>) -> Result<R, RouteError>,
    ) -> Result<R, ApiError> {
        // A lost note of how old an item is, is made again and kept.
        self.count_running();
        if let Err(failure) = self.expire_held() {
            // The kind only: a store failure's reason may carry its text.
            tracing::warn!(kind = ?failure.kind, "held_expiry_failed");
        }
        self.route(|t| {
            let host = NodeHolds::new(t);
            let answer = held_route(&host).map_err(stopped);
            (answer, None)
        })
    }

    /// The held messages, metadata only, for `GET /v0/approvals`'s
    /// `messages`; with `direction` (`in` or `out`), those only
    /// (`held_messages`).
    ///
    /// # Errors
    ///
    /// `500 internal`.
    pub fn held_messages(
        &self,
        human: &Human<'_>,
        direction: Option<&str>,
    ) -> Result<Json, ApiError> {
        self.held_route(|h| {
            let mut shown = held::held_messages(h, human, direction)?;
            h.marked(&mut shown)?;
            Ok(shown)
        })
        .map(Json::Array)
    }

    /// `GET /v0/approvals/messages/{hid}` (`held_message`): one held
    /// message with its content, a peer's marked untrusted.
    ///
    /// # Errors
    ///
    /// `404 not_found`, `409 expired`, or `500 internal`.
    pub fn held_message(&self, human: &Human<'_>, hold_id: &str) -> Result<Json, ApiError> {
        self.held_route(|h| {
            let mut shown = [held::held_message(h, human, hold_id)?];
            h.marked(&mut shown)?;
            let [shown] = shown;
            Ok(shown)
        })
    }

    /// `POST /v0/approvals/messages/{hid}/approve` (`approve_message`): an
    /// inbound message goes to the adapters, triggering the agent if it
    /// would have when it arrived; a task's first update approves the task
    /// and releases the updates held behind it.
    ///
    /// # Errors
    ///
    /// `404 not_found`, `409 expired` or `already_decided`, `501
    /// not_ported` for an approved send until the send path's outbox is on
    /// the node, or `500 internal`.
    pub fn approve_message(&self, human: &Human<'_>, hold_id: &str) -> Result<Json, ApiError> {
        self.held_route(|h| held::approve_message(h, human, hold_id))
            .map(|approved| approved.answer)
    }

    /// An adapter takes back its held send by its hold's id (`withdraw_send`,
    /// `SendReceipt.withdraw`): dropped as `cancelled` if it is still a
    /// pending send, nothing otherwise. Taken while the node stops, as
    /// the send is ([`Node::adapter_send`]).
    ///
    /// # Errors
    ///
    /// `503 busy` once the node has stopped, or `500 internal`.
    pub fn withdraw_send(self: &std::sync::Arc<Self>, hold_id: &str) -> Result<(), ApiError> {
        self.adapter_call(|| {
            self.held_route(|h| held::withdraw_send(h, hold_id).map_err(RouteError::from))
                .map(drop)
        })
    }

    /// `POST /v0/approvals/messages/{hid}/reject` (`reject_message`): the
    /// held message is dropped, and the peer isn't told; a rejected send
    /// raises `send_failed`.
    ///
    /// # Errors
    ///
    /// `404 not_found`, `409 expired` or `already_decided`, or `500
    /// internal`.
    pub fn reject_message(&self, human: &Human<'_>, hold_id: &str) -> Result<Json, ApiError> {
        self.held_route(|h| held::reject_message(h, human, hold_id))
            .map(|rejected| rejected.answer)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::{Value, json};

    use super::*;
    use crate::node::api::Caller;
    use crate::node::holds::{NodeHolds, hold_inbound};
    use crate::node::test_support::{Native, node_on, query};
    use crate::platform::{FakeClock, SqlValue, Storage as _, TokioTimer};
    use crate::store::{held as table, inbox, policy};
    use crate::tokens::HumanDigest;

    const TOKEN: &str = "human token";

    fn fixture() -> (tempfile::TempDir, Native, String, Arc<FakeClock>) {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let (dir, node, group) = node_on(Arc::clone(&clock), Arc::new(TokioTimer));
        node.believe_clock();
        let overrides = json!({"transcript": true});
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                policy::set_safety_overrides(tx, &group, overrides.as_object().unwrap())
            })
            .unwrap();
        (dir, node, group, clock)
    }

    /// Hold `msg_id` from the peer, addressed to this instance, as a
    /// received message is: its inbox row recorded held, then the hold.
    fn hold(node: &Native, group: &str, msg_id: &str) -> String {
        hold_addressed(node, group, msg_id, true)
    }

    /// [`hold`], `addressed` to this instance or not.
    fn hold_addressed(node: &Native, group: &str, msg_id: &str, addressed: bool) -> String {
        let delivery = Json::from(&json!({
            "msg_id": msg_id,
            "hop": 2,
            "addressed_to_me": addressed,
            "sender": {"identity": "ac:v0:peer", "instance_id": "00000000000000aa"},
            "inner": {"kind": "a2a.message", "to": ["me"], "body": {"parts": [{"text": "hi"}]}},
        }));
        node.transact(None, |t| {
            let now = t.now_secs();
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
        crate::held::hold_id(group, "in", msg_id)
    }

    /// The agent's own held send `h-out` (`o-1`).
    fn hold_send(node: &Native, group: &str) {
        let payload = Json::from(&json!({"msg_id": "o-1", "inner": {"kind": "a2a.message"}}));
        node.transact(None, |t| {
            let now = t.now_secs();
            let row = table::HeldRow {
                hold_id: "h-out".into(),
                group_id: group.into(),
                direction: "out".into(),
                sender: node.me(),
                instance: "00".into(),
                msg_id: "o-1".into(),
                kind: "a2a.message".into(),
                size: 10,
                task_id: None,
                inbox_seq: None,
                payload: Some(payload),
                created_at: now,
                expires_at: now + 3600,
                status: "pending".into(),
            };
            t.stored(|tx| table::add_held(tx, &row))
        })
        .unwrap();
    }

    fn one(node: &Native, sql: &str) -> SqlValue {
        query(node, sql).remove(0).remove(0)
    }

    /// What waits of its peers' messages is the human's to know: the
    /// agent's status and list count and show its own held sends only.
    #[tokio::test]
    async fn the_agent_sees_only_its_own_held_sends() {
        let (_dir, node, group, _) = fixture();
        let digest = HumanDigest::for_tests(TOKEN);
        let human = Caller::Human(digest.admit(TOKEN).unwrap());
        hold(&node, &group, "m-1");
        hold_send(&node, &group);
        let held = |caller: &Caller<'_>| {
            Value::from(&node.status(caller).unwrap())["held_messages"].clone()
        };
        assert_eq!((held(&Caller::Agent), held(&human)), (json!(1), json!(2)));
        let listed = Value::from(&node.approvals_list(&Caller::Agent).unwrap());
        assert_eq!(listed["approvals"], json!([]));
        let ids: Vec<_> = listed["messages"].as_array().unwrap().iter().collect();
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0]["msg_id"], "o-1");
    }

    /// An adapter takes back only a send of its own: a peer's held message
    /// named by its hold's id still waits for the human.
    #[tokio::test]
    async fn an_adapter_cant_withdraw_a_peers_held_message() {
        let (_dir, node, group, _) = fixture();
        let peers = hold(&node, &group, "m-1");
        hold_send(&node, &group);
        let node = Arc::new(node);
        node.withdraw_send(&peers).unwrap();
        node.withdraw_send("h-out").unwrap();
        let status = |id: &str| {
            let sql = format!("SELECT status FROM held WHERE hold_id = '{id}'");
            one(&node, &sql)
        };
        assert_eq!(status(&peers), SqlValue::Text("pending".into()));
        assert_eq!(status("h-out"), SqlValue::Text("cancelled".into()));
    }

    /// The human lists a held message without its content, reads it whole
    /// (a peer's, untrusted), and approves it: it goes back to the
    /// adapters' queue, sets this instance's trigger as it would have when
    /// it arrived, enters the transcript, and the delivery workers are
    /// woken once it commits. Deciding it again is refused.
    #[tokio::test]
    async fn the_human_reads_and_approves_a_held_message() {
        let (_dir, node, group, _) = fixture();
        let hid = hold(&node, &group, "m-1");
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        let listed = Value::from(&node.held_messages(&human, Some("in")).unwrap());
        assert_eq!(listed[0]["hold_id"], hid);
        assert!(listed[0].get("body").is_none(), "{listed}");
        assert_eq!(
            node.held_messages(&human, Some("out")).unwrap(),
            Json::Array(Vec::new())
        );
        let read = Value::from(&node.held_message(&human, &hid).unwrap());
        assert_eq!(
            (&read["untrusted"], &read["to"]),
            (&json!(true), &json!(["me"]))
        );
        assert_eq!(read["body"], json!({"parts": [{"text": "hi"}]}));
        let wakes = node.delivery_wakes();
        let approved = Value::from(&node.approve_message(&human, &hid).unwrap());
        assert_eq!(
            approved,
            json!({"hold_id": hid, "group_id": group, "status": "approved"})
        );
        assert_eq!(
            one(&node, "SELECT state FROM inbox WHERE msg_id = 'm-1'"),
            SqlValue::Text("pending".into())
        );
        assert_eq!(
            one(
                &node,
                &format!("SELECT value FROM kv WHERE key = 'trigger_from/{group}/ac:v0:peer'")
            ),
            SqlValue::Text("m-1".into())
        );
        assert_eq!(
            one(
                &node,
                &format!("SELECT value FROM kv WHERE key = 'trigger_hop/{group}'")
            ),
            SqlValue::Text("2".into())
        );
        assert_eq!(
            one(
                &node,
                "SELECT COUNT(*) FROM transcript WHERE msg_id = 'm-1' AND direction = 'in'"
            ),
            SqlValue::Integer(1)
        );
        assert_eq!(node.delivery_wakes(), wakes + 1, "woken once it committed");
        let again = node.approve_message(&human, &hid).unwrap_err();
        assert_eq!(again.status, 404, "{again:?}");
    }

    /// A message that was held when a person resumed the group is from before
    /// the resume: released, it triggers the agent, and its hop counts no more.
    #[tokio::test]
    async fn a_message_held_across_a_resume_counts_as_from_before_it() {
        for (resumed, hop) in [(false, "9"), (true, "0")] {
            let (_dir, node, group, _) = fixture();
            let hid = hold(&node, &group, "m-1");
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| {
                    tx.execute("DELETE FROM hops WHERE msg_id = 'm-1'", &[])?;
                    crate::store::inbox::record_hop(tx, &group, "m-1", 9, 0)?;
                    tx.execute(
                        "UPDATE inbox SET delivery = json_set(delivery, '$.hop', 9) \
                         WHERE msg_id = 'm-1'",
                        &[],
                    )?;
                    if resumed {
                        crate::groups::reset_loop_guard(tx, &group, &[])?;
                    }
                    Ok(())
                })
                .unwrap();
            let digest = HumanDigest::for_tests(TOKEN);
            let human = digest.admit(TOKEN).unwrap();
            node.approve_message(&human, &hid).unwrap();
            assert_eq!(
                one(
                    &node,
                    &format!("SELECT value FROM kv WHERE key = 'trigger_hop/{group}'")
                ),
                SqlValue::Text(hop.into()),
                "{resumed}"
            );
        }
    }

    /// The size of the store's write-ahead log.
    fn wal(dir: &tempfile::TempDir) -> u64 {
        let log = format!("{}-wal", crate::data_dir::DAEMON_DB);
        std::fs::metadata(dir.path().join(log)).unwrap().len()
    }

    /// A log of one page: its header, the page's and the page.
    const ONE_PAGE: u64 = 32 + 24 + 4096;

    /// A decided message's content leaves the write-ahead log at the
    /// decision, whoever made it: nothing else may write, or run a
    /// retention pass, for a long time. Only once its transaction has
    /// committed, or the log would keep it.
    #[tokio::test]
    async fn every_decision_on_a_hold_empties_the_log() {
        let (dir, node, group, clock) = fixture();
        let node = Arc::new(node);
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();

        let hid = hold(&node, &group, "m-1");
        assert!(wal(&dir) > 0, "the hold is in the log");
        node.approve_message(&human, &hid).unwrap();
        assert_eq!(wal(&dir), 0, "approved");

        let hid = hold(&node, &group, "m-2");
        assert!(wal(&dir) > 0);
        node.reject_message(&human, &hid).unwrap();
        assert_eq!(wal(&dir), 0, "rejected");

        hold_send(&node, &group);
        assert!(wal(&dir) > 0);
        node.withdraw_send("h-out").unwrap();
        assert_eq!(wal(&dir), 0, "withdrawn");

        hold(&node, &group, "m-3");
        assert!(wal(&dir) > ONE_PAGE);
        clock.advance(Duration::from_hours(1));
        node.expire_held().unwrap();
        // `held_expired`, metadata only, is marked handed on after that:
        // one page.
        assert!(wal(&dir) <= ONE_PAGE, "expired");

        node.tx(|tx| tx.execute("DELETE FROM held", &[])).unwrap();
        hold_send(&node, &group);
        node.transact(None, |t| {
            crate::held::drop_group_holds(&NodeHolds::new(t), &group)?;
            assert!(wal(&dir) > 0, "its transaction hasn't committed");
            Ok(())
        })
        .unwrap();
        assert_eq!(wal(&dir), 0, "the group ended");
    }

    /// Emptying the log is best effort: when it fails, the human's decision
    /// stands and is answered as ever.
    #[tokio::test]
    async fn a_log_that_cant_be_emptied_never_undoes_the_decision() {
        use crate::platform::storage::checkpoint_fault;
        let (_dir, node, group, _) = fixture();
        let hid = hold(&node, &group, "m-1");
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        checkpoint_fault::arm();
        let approved = Value::from(&node.approve_message(&human, &hid).unwrap());
        assert!(!checkpoint_fault::armed(), "the checkpoint failed");
        assert_eq!(approved["status"], "approved");
        assert_eq!(
            one(&node, "SELECT status FROM held WHERE msg_id = 'm-1'"),
            SqlValue::Text("approved".into())
        );
        assert_eq!(
            one(&node, "SELECT state FROM inbox WHERE msg_id = 'm-1'"),
            SqlValue::Text("pending".into()),
            "it goes to the adapters"
        );
    }

    /// A rejected message is dropped: the peer isn't told, its inbox row is
    /// dropped, and nothing is delivered.
    #[tokio::test]
    async fn the_human_rejects_a_held_message() {
        let (_dir, node, group, _) = fixture();
        let hid = hold(&node, &group, "m-1");
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        let wakes = node.delivery_wakes();
        let rejected = Value::from(&node.reject_message(&human, &hid).unwrap());
        assert_eq!(rejected["status"], "rejected");
        assert_eq!(
            one(&node, "SELECT state FROM inbox WHERE msg_id = 'm-1'"),
            SqlValue::Text("dropped".into())
        );
        assert_eq!(
            one(&node, "SELECT status FROM held"),
            SqlValue::Text("rejected".into())
        );
        assert_eq!(node.delivery_wakes(), wakes, "nothing delivered");
    }

    /// Each route drops what is past its window first, so an expired
    /// message is neither shown nor decided.
    #[tokio::test]
    async fn an_expired_message_is_gone_before_the_route_runs() {
        let (_dir, node, group, clock) = fixture();
        let hid = hold(&node, &group, "m-1");
        clock.advance(Duration::from_hours(2));
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        assert_eq!(node.held_message(&human, &hid).unwrap_err().status, 404);
        assert_eq!(
            one(&node, "SELECT status FROM held"),
            SqlValue::Text("expired".into())
        );
    }

    /// A held item whose expiry fails every time (a trigger refuses its
    /// update) locks the human out of nothing: the routes go on, the other
    /// items are listed, read and decided, and the stuck one, past its
    /// window, still can't be approved.
    #[tokio::test]
    async fn an_item_that_cant_expire_doesnt_lock_the_human_out() {
        let (_dir, node, group, clock) = fixture();
        let stuck = hold(&node, &group, "m-1");
        clock.advance(Duration::from_hours(2));
        let fresh = hold(&node, &group, "m-2");
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "CREATE TRIGGER stuck BEFORE UPDATE ON held WHEN old.msg_id = 'm-1' \
                     BEGIN SELECT RAISE(ABORT, 'stuck'); END",
                    &[],
                )
                .map(drop)
            })
            .unwrap();
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        assert!(node.held_messages(&human, None).is_ok(), "the list answers");
        assert!(node.held_message(&human, &fresh).is_ok());
        assert_eq!(
            node.approve_message(&human, &stuck).unwrap_err().code,
            "expired"
        );
        node.reject_message(&human, &fresh).unwrap();
        assert_eq!(
            one(&node, "SELECT status FROM held WHERE msg_id = 'm-2'"),
            SqlValue::Text("rejected".into())
        );
    }

    /// The agent's approvals run expiry first too: a pass that fails is
    /// only logged, and its own held sends are still listed.
    #[tokio::test]
    async fn the_agents_approvals_answer_when_expiry_fails() {
        let (_dir, node, group, clock) = fixture();
        hold(&node, &group, "m-1");
        clock.advance(Duration::from_hours(2));
        let until = node.now_secs() + 3600;
        node.tx(|tx| {
            tx.execute(
                "CREATE TRIGGER stuck BEFORE UPDATE ON held WHEN old.msg_id = 'm-1' \
                 BEGIN SELECT RAISE(ABORT, 'stuck'); END",
                &[],
            )?;
            tx.execute(
                &format!(
                    "INSERT INTO held (hold_id, group_id, direction, sender, msg_id, kind, \
                     size, payload, created_at, expires_at) VALUES ('h-out', '{group}', 'out', \
                     'me', 'm-out', 'a2a.message', 2, '{{}}', 0, {until})"
                ),
                &[],
            )
            .map(drop)
        })
        .unwrap();
        assert!(node.expire_held().is_err(), "the pass does fail");
        let listed = Value::from(&node.approvals_list(&Caller::Agent).unwrap());
        let ids: Vec<&Value> = listed["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| &m["hold_id"])
            .collect();
        assert_eq!(ids, [&json!("h-out")]);
    }

    /// A task's other update that is past its window, but whose drop
    /// failed, isn't released when the human approves the task: it stays
    /// held until it can be dropped.
    #[tokio::test]
    async fn an_update_past_its_window_isnt_released_with_its_task() {
        let (_dir, node, group, clock) = fixture();
        hold(&node, &group, "m-1");
        clock.advance(Duration::from_hours(2));
        let fresh = hold(&node, &group, "m-2");
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute("UPDATE held SET task_id = 't-1'", &[])?;
                tx.execute(
                    "CREATE TRIGGER stuck BEFORE UPDATE ON held \
                     WHEN old.msg_id = 'm-1' AND new.status = 'expired' \
                     BEGIN SELECT RAISE(ABORT, 'stuck'); END",
                    &[],
                )
                .map(drop)
            })
            .unwrap();
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        node.approve_message(&human, &fresh).unwrap();
        assert_eq!(
            one(&node, "SELECT state FROM inbox WHERE msg_id = 'm-1'"),
            SqlValue::Text("held".into()),
            "not released"
        );
        assert_eq!(
            one(&node, "SELECT status FROM held WHERE msg_id = 'm-1'"),
            SqlValue::Text("pending".into())
        );
    }

    /// A task's update set aside (its row couldn't be read) is never
    /// released with its task: approving the task's other update leaves it
    /// `failed`, without its payload, and its inbox row not pending.
    #[tokio::test]
    async fn a_set_aside_update_isnt_released_with_its_task() {
        let (_dir, node, group, _) = fixture();
        hold(&node, &group, "m-1");
        let other = hold(&node, &group, "m-2");
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute("UPDATE held SET task_id = 't-1'", &[])?;
                tx.execute(
                    "UPDATE held SET status = 'failed', payload = NULL WHERE msg_id = 'm-1'",
                    &[],
                )
                .map(drop)
            })
            .unwrap();
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        node.approve_message(&human, &other).unwrap();
        assert_eq!(
            query(
                &node,
                "SELECT status, payload IS NULL FROM held WHERE msg_id = 'm-1'"
            ),
            [[SqlValue::Text("failed".into()), SqlValue::Integer(1)]]
        );
        assert_ne!(
            one(&node, "SELECT state FROM inbox WHERE msg_id = 'm-1'"),
            SqlValue::Text("pending".into()),
            "not released"
        );
        assert_eq!(
            one(&node, "SELECT state FROM inbox WHERE msg_id = 'm-2'"),
            SqlValue::Text("pending".into()),
            "the approved one is"
        );
    }

    /// An approved send goes back to the outbox in the approval's
    /// transaction (`approve_message`): one `app` row with the held payload,
    /// `send_approved` for the agent's adapter, and the outbox woken once
    /// it commits. Approved again, it is no longer pending (`not_found`)
    /// and queues nothing more. A store that fails answers `500 internal`.
    #[tokio::test]
    async fn an_approved_send_is_queued_once_and_a_failing_store_is_answered() {
        let (_dir, node, group, _) = fixture();
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        hold_send(&node, &group);
        let wakes = node.outbox_wakes();
        let approved = node.approve_message(&human, "h-out").unwrap();
        assert_eq!(
            Value::from(&approved),
            json!({"hold_id": "h-out", "group_id": group, "status": "approved"})
        );
        assert_eq!(
            one(&node, "SELECT status FROM held"),
            SqlValue::Text("approved".into())
        );
        let queued = || {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| {
                    tx.query(
                        "SELECT kind, group_id, payload FROM outbox \
                         WHERE json_extract(payload, '$.msg_id') = 'o-1'",
                        &[],
                    )
                })
                .unwrap()
        };
        assert_eq!(
            query(
                &node,
                "SELECT json_extract(payload, '$.inner.kind') FROM outbox \
                 WHERE json_extract(payload, '$.msg_id') = 'o-1'"
            ),
            [vec![SqlValue::Text("a2a.message".into())]],
            "the held payload, as it was"
        );
        assert_eq!(queued().len(), 1);
        assert_eq!(
            (&queued()[0][0], &queued()[0][1]),
            (
                &SqlValue::Text("app".into()),
                &SqlValue::Text(group.clone())
            )
        );
        assert_eq!(
            one(
                &node,
                "SELECT json_extract(data, '$.msg_id') FROM events WHERE type = 'send_approved'"
            ),
            SqlValue::Text("o-1".into())
        );
        assert_eq!(node.outbox_wakes(), wakes + 1, "woken once it committed");
        let again = node.approve_message(&human, "h-out").unwrap_err();
        assert_eq!((again.status, again.code.as_str()), (404, "not_found"));
        assert_eq!(queued().len(), 1, "queued once");
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("DROP TABLE held", &[]).map(drop))
            .unwrap();
        let failed = node.held_messages(&human, None).unwrap_err();
        assert_eq!((failed.status, failed.code.as_str()), (500, "internal"));
    }

    /// A released message that didn't address this instance sets no
    /// trigger, and an inbox row no longer held (decided meanwhile) is left
    /// as it is: the approval still records the human's decision.
    #[tokio::test]
    async fn a_release_triggers_only_what_addressed_this_instance() {
        let (_dir, node, group, _) = fixture();
        let digest = HumanDigest::for_tests(TOKEN);
        let human = digest.admit(TOKEN).unwrap();
        let quiet = hold_addressed(&node, &group, "m-1", false);
        node.approve_message(&human, &quiet).unwrap();
        assert_eq!(
            one(&node, "SELECT COUNT(*) FROM kv WHERE key LIKE 'trigger_%'"),
            SqlValue::Integer(0)
        );
        assert_eq!(
            one(&node, "SELECT state FROM inbox WHERE msg_id = 'm-1'"),
            SqlValue::Text("pending".into())
        );
        let gone = hold(&node, &group, "m-2");
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE inbox SET state = 'dropped' WHERE msg_id = 'm-2'",
                    &[],
                )
                .map(drop)
            })
            .unwrap();
        node.approve_message(&human, &gone).unwrap();
        assert_eq!(
            one(&node, "SELECT state FROM inbox WHERE msg_id = 'm-2'"),
            SqlValue::Text("dropped".into())
        );
        assert_eq!(
            one(
                &node,
                "SELECT COUNT(*) FROM transcript WHERE msg_id = 'm-2'"
            ),
            SqlValue::Integer(0)
        );
    }
}
