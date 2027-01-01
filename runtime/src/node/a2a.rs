//! The A2A adapter's context on the node (ADR-011, its 2026-12-21
//! amendment): kept and read here for the adapter, which still decides
//! what to keep, and withdrawn by the node itself in the step that ends a
//! sender's connection (`drop_pending_from`). Each adapter reads only what it
//! kept itself ([`crate::store::a2a_context`]).
//!
//! The adapter calls these on the host's event loop, so each waits at most
//! [`DELIVERABLE_WAIT`] for the store, and is answered while the node stops,
//! until the stop takes the databases ([`Node::host_tx`]).

use std::sync::Arc;

use super::Node;
use super::deliveries::{DELIVERABLE_WAIT, deliverable_in};
use crate::platform::{Storage as _, StorageError, Timer, Transport};
use crate::store::a2a::{self, Task};
use crate::store::membership::SenderNow;
use crate::store::{a2a_context, membership, tasks};

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Keep `entry`, the JSON text the A2A adapter `adapter`'s `_remember` made of
    /// `sender`'s message `msg_id` from its instance `instance`, as
    /// `group_id`'s context, which keeps its newest `cap` entries; `false`,
    /// keeping nothing, once that message may no longer reach the agent
    /// ([`deliverable_in`]): its sender's connection is ending or ended, or the
    /// message was dropped. One transaction, so a revoke that commits
    /// before it is seen, and one after it withdraws what it kept.
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    #[allow(clippy::too_many_arguments)]
    pub fn a2a_context_keep(
        self: &Arc<Self>,
        adapter: &str,
        group_id: &str,
        sender: &str,
        instance: &str,
        msg_id: &str,
        entry: &str,
        cap: usize,
    ) -> Result<bool, StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| {
            if !deliverable_in(&*tx, group_id, sender, instance, msg_id)? {
                return Ok(false);
            }
            a2a_context::keep(tx, adapter, group_id, sender, instance, msg_id, entry, cap)?;
            Ok(true)
        })
    }

    /// What `adapter` keeps of `group_id`, each entry's JSON text, oldest
    /// first: what the A2A adapter shows its local agent alongside the next message.
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_context(
        self: &Arc<Self>,
        adapter: &str,
        group_id: &str,
    ) -> Result<Vec<String>, StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| {
            a2a_context::entries(&*tx, adapter, group_id)
        })
    }

    /// `adapter`'s local agent took the message hashed to `h` in `group_id`,
    /// with the context kept for it: the message is seen, numbered `n`
    /// ([`Node::a2a_seen_add`]), and the context forgotten, in one
    /// transaction. One that fails does neither: the message is handed over
    /// again, with its context, never without it.
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_told(
        self: &Arc<Self>,
        adapter: &str,
        group_id: &str,
        h: &str,
        n: i64,
    ) -> Result<(), StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| {
            a2a::seen_add(tx, h, n)?;
            a2a_context::forget(tx, adapter, group_id)
        })
    }

    /// Forget what `adapter` keeps of `group_id`: the group ended.
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_context_forget(
        self: &Arc<Self>,
        adapter: &str,
        group_id: &str,
    ) -> Result<(), StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| {
            a2a_context::forget(tx, adapter, group_id)
        })
    }

    /// The A2A adapter's task `task_id` (`Store.a2a_task`), if it is kept.
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_task(self: &Arc<Self>, task_id: &str) -> Result<Option<Task>, StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| a2a::task(&*tx, task_id))
    }

    /// Keep the A2A adapter's task `task_id` (`Store.a2a_task_put`): see
    /// [`a2a::task_put`].
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    #[allow(clippy::too_many_arguments)]
    pub fn a2a_task_put(
        self: &Arc<Self>,
        task_id: &str,
        group_id: &str,
        requester: &str,
        instance: &str,
        msg_id: &str,
        now: i64,
        keep: i64,
    ) -> Result<(), StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| {
            a2a::task_put(
                tx, task_id, group_id, requester, instance, msg_id, now, keep,
            )
        })
    }

    /// Whether the A2A adapter handled the key hashed to `h` already
    /// (`Store.a2a_seen_has`).
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_seen_has(self: &Arc<Self>, h: &str) -> Result<bool, StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| a2a::seen_has(&*tx, h))
    }

    /// The A2A adapter's newest seen entry's number (`Store.a2a_seen_last`).
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_seen_last(self: &Arc<Self>) -> Result<i64, StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| a2a::seen_last(&*tx))
    }

    /// Keep `h` as seen by the A2A adapter, numbered `n`
    /// (`Store.a2a_seen_add`).
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_seen_add(self: &Arc<Self>, h: &str, n: i64) -> Result<(), StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| a2a::seen_add(tx, h, n))
    }

    /// Forget the A2A adapter's seen entries numbered `upto` or lower
    /// (`Store.a2a_seen_prune`).
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_seen_prune(self: &Arc<Self>, upto: i64) -> Result<(), StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| a2a::seen_prune(tx, upto))
    }

    /// Whether the request `request` this instance sent in `group_id` asked
    /// `identity`'s instance `instance` (`Store.request_asks`, SPEC 9.3):
    /// the A2A adapter's facade takes a reply only from a member it asked.
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_request_asks(
        self: &Arc<Self>,
        group_id: &str,
        request: &str,
        identity: &str,
        instance: &str,
    ) -> Result<bool, StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| {
            tasks::request_asks(&*tx, group_id, request, identity, instance)
        })
    }

    /// What `identity` is to `group_id` now, seen from its message `msg_id`:
    /// the A2A adapter keeps nothing open of one that is gone, or that was
    /// gone since it sent the message.
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_sender_now(
        self: &Arc<Self>,
        group_id: &str,
        identity: &str,
        msg_id: &str,
    ) -> Result<SenderNow, StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| {
            membership::sender_now(&*tx, group_id, identity, msg_id)
        })
    }

    /// Whether a new facade call in `group_id` must be refused before
    /// sending (its own hop would exceed `max_agent_turns`), with the
    /// runtime's turn-limit message.
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_facade_pause(
        self: &Arc<Self>,
        group_id: &str,
    ) -> Result<Option<String>, StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| {
            let Some(group) = crate::store::groups::get(&*tx, group_id)? else {
                return Ok(None);
            };
            if group.status != "active" {
                return Ok(None);
            }
            let max_turns = super::decide::max_turns(&*tx, &group);
            let (hop, _) = super::send::reply_hop(&*tx, group_id, &[])
                .map_err(|s| StorageError::Backend(format!("{s:?}")))?;
            Ok((u64::try_from(hop).unwrap_or(u64::MAX) > max_turns)
                .then(|| crate::groups::turn_limit_message(max_turns, &group.group_id)))
        })
    }

    /// Format a `control.pause` message for `group_id` with the group's
    /// stored `max_agent_turns`.
    ///
    /// # Errors
    ///
    /// [`StorageError`] from the store, or for a node that is stopped.
    pub fn a2a_pause_text(
        self: &Arc<Self>,
        group_id: &str,
        reason: &str,
    ) -> Result<String, StorageError> {
        self.host_tx(DELIVERABLE_WAIT, |tx| {
            let turns = crate::store::groups::get(&*tx, group_id)?
                .map(|g| super::decide::max_turns(&*tx, &g));
            Ok(crate::groups::pause_message(reason, turns, group_id))
        })
    }

    /// Forget every group's context, as a restart forgets the Python
    /// adapter's: at the node's start, before anything is delivered.
    pub(super) fn clear_a2a_context(&self) -> Result<(), StorageError> {
        let databases = self.databases().ok_or(StorageError::Stopped)?;
        databases.store().transaction(a2a_context::clear)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use crate::json_object;
    use crate::node::DELIVERABLE_WAIT;
    use crate::node::test_support::{node, open_at};
    use crate::platform::{FakeClock, TokioSpawn, TokioTimer};
    use crate::pyjson::Json;
    use crate::store::membership::{self, SenderNow};
    use crate::store::{a2a_context, inbox};

    /// The adapter's task map, seen set and request check reach the node's
    /// store, each in its own transaction.
    #[test]
    fn the_adapters_tables_are_the_nodes() {
        let (_dir, node, _) = node();
        let node = Arc::new(node);
        assert_eq!(node.a2a_task("t1").unwrap(), None);
        node.a2a_task_put("t1", "g", "ac:v0:a", "i1", "m1", 5, 2)
            .unwrap();
        assert_eq!(
            node.a2a_task("t1").unwrap(),
            Some(("g".into(), "ac:v0:a".into(), "i1".into(), "m1".into()))
        );
        assert_eq!(node.a2a_seen_last().unwrap(), 0);
        node.a2a_seen_add("h1", 1).unwrap();
        assert!(node.a2a_seen_has("h1").unwrap());
        assert_eq!(node.a2a_seen_last().unwrap(), 1);
        node.a2a_seen_prune(1).unwrap();
        assert!(!node.a2a_seen_has("h1").unwrap());
        assert!(!node.a2a_request_asks("g", "m1", "ac:v0:a", "i1").unwrap());
        node.clear_a2a_context().unwrap();
        assert_eq!(node.a2a_context("a2a", "g").unwrap(), Vec::<String>::new());
    }

    /// A sender is gone once it is no member, or this node isn't; not in a
    /// group the node doesn't have.
    #[test]
    fn a_sender_is_gone_with_its_membership_or_this_nodes() {
        let (_dir, node, group) = node();
        let node = Arc::new(node);
        let gone =
            |group: &str, who| node.a2a_sender_now(group, who, "m").unwrap() == SenderNow::Gone;
        let set = |sql: &str| {
            node.host_tx(DELIVERABLE_WAIT, |tx| tx.execute(sql, &[]).map(drop))
                .unwrap();
        };
        assert!(gone(&group, "ac:v0:a"));
        assert!(!gone("another", "ac:v0:a"));
        set("INSERT INTO members (group_id, identity, instances) \
             SELECT group_id, 'ac:v0:a', '[]' FROM groups");
        assert!(!gone(&group, "ac:v0:a"));
        assert!(gone(&group, "ac:v0:b"));
        for (status, ended) in [("left", true), ("active", false), ("removed", true)] {
            set(&format!("UPDATE groups SET status = '{status}'"));
            assert_eq!(gone(&group, "ac:v0:a"), ended, "{status}");
        }
    }

    /// What waits of a member that is in the group again is of its earlier
    /// membership, also what the human still holds; what it sends from then on
    /// isn't, nor is anyone else's.
    #[test]
    fn a_message_belongs_to_the_membership_it_was_sent_in() {
        const A: &str = "ac:v0:a";
        const B: &str = "ac:v0:b";
        let (_dir, node, group) = node();
        let node = Arc::new(node);
        let members = |who: &[&str]| {
            let instances = Json::Array(Vec::new());
            let who: Vec<_> = who.iter().map(|i| (*i, "member", &instances)).collect();
            node.host_tx(DELIVERABLE_WAIT, |tx| {
                membership::set_members(tx, &group, &who).map(drop)
            })
            .unwrap();
        };
        let came = |sender: &str, msg_id: &str, state: &str| {
            // As the node files one: under the mailbox it came from.
            let body = json_object! {"sender": json_object! {"identity": sender}};
            let sender = "mailbox";
            node.host_tx(DELIVERABLE_WAIT, |tx| {
                inbox::record(
                    tx,
                    sender,
                    msg_id,
                    Some(&group),
                    state,
                    0,
                    Some(&body),
                    None,
                )
            })
            .unwrap();
        };
        let now = |sender: &str, msg_id: &str| node.a2a_sender_now(&group, sender, msg_id).unwrap();
        members(&[A, B]);
        came(A, "a1", "pending");
        came(A, "a2", "held");
        came(B, "b1", "pending");
        assert_eq!(now(A, "a1"), SenderNow::Member);
        members(&[B]);
        assert_eq!(now(A, "a1"), SenderNow::Gone);
        members(&[A, B]);
        came(A, "a3", "pending");
        // The human lets the held one through.
        node.host_tx(DELIVERABLE_WAIT, |tx| {
            tx.execute("UPDATE inbox SET state = 'pending'", &[])
                .map(drop)
        })
        .unwrap();
        for (sender, msg_id, what) in [
            (A, "a1", SenderNow::Returned),
            (A, "a2", SenderNow::Returned),
            (A, "a3", SenderNow::Member),
            (B, "b1", SenderNow::Member),
            (B, "a1", SenderNow::Member),
        ] {
            assert_eq!(now(sender, msg_id), what, "{sender} {msg_id}");
        }
        // Another commit changes nothing for those that stay, also one that
        // removes an identity's only leaf and adds it again, or replaces it:
        // the identity was in every epoch.
        let leaf = |id: &str| {
            Json::Array(vec![
                json_object! {"instance_id": id, "mailbox_id": format!("mb-{id}")},
            ])
        };
        for id in ["01", "02"] {
            node.host_tx(DELIVERABLE_WAIT, |tx| {
                let (a, b) = (leaf(id), leaf("0b"));
                let who = [(A, "member", &a), (B, "member", &b)];
                let (joined, gone) = membership::set_members(tx, &group, &who)?;
                assert_eq!((joined.len(), gone.len()), (0, 0));
                Ok(())
            })
            .unwrap();
            assert_eq!(now(A, "a3"), SenderNow::Member);
        }

        // This node was gone: everyone's from before is of an earlier one.
        node.host_tx(DELIVERABLE_WAIT, |tx| membership::delete_data(tx, &group))
            .unwrap();
        members(&[A, B]);
        came(B, "b2", "pending");
        assert_eq!(now(A, "a3"), SenderNow::Returned);
        assert_eq!(now(B, "b1"), SenderNow::Returned);
        assert_eq!(now(B, "b2"), SenderNow::Member);

        // Nothing is kept of a return with nothing waiting.
        let marks = || {
            node.host_tx(DELIVERABLE_WAIT, |tx| {
                tx.query("SELECT 1 FROM kv WHERE key LIKE 'before-return/%'", &[])
            })
            .unwrap()
            .len()
        };
        assert_eq!(marks(), 2);
        node.host_tx(DELIVERABLE_WAIT, |tx| {
            tx.execute("UPDATE inbox SET state = 'done'", &[]).map(drop)
        })
        .unwrap();
        members(&[]);
        members(&[A, B]);
        assert_eq!(marks(), 0);
    }

    const MAIN: &str = "a2a";
    const RESTRICTED: &str = "restricted-a2a";

    /// Rows as `a2a_context_keep` writes them, for messages of no inbox row.
    fn kept(node: &Arc<crate::node::test_support::Native>, rows: &[(&str, &str, &str)]) {
        node.host_tx(DELIVERABLE_WAIT, |tx| {
            for (adapter, group, msg_id) in rows {
                a2a_context::keep(tx, adapter, group, "ac:v0:a", "i1", msg_id, msg_id, 5)?;
            }
            Ok(())
        })
        .unwrap();
    }

    /// Once the agent has a group's context the message is seen and the
    /// context gone: that group's, and that adapter's, alone.
    #[test]
    fn a_told_agents_context_is_forgotten_with_its_message_seen() {
        let (_dir, node, _) = node();
        let node = Arc::new(node);
        kept(
            &node,
            &[
                (MAIN, "g", "m1"),
                (MAIN, "g", "m2"),
                (MAIN, "other", "m3"),
                (RESTRICTED, "g", "m4"),
            ],
        );
        node.a2a_told(MAIN, "g", "h1", 1).unwrap();
        assert!(node.a2a_seen_has("h1").unwrap());
        assert_eq!(node.a2a_context(MAIN, "g").unwrap(), Vec::<String>::new());
        assert_eq!(node.a2a_context(MAIN, "other").unwrap(), ["m3"]);
        assert_eq!(node.a2a_context(RESTRICTED, "g").unwrap(), ["m4"]);
        node.a2a_context_forget(MAIN, "other").unwrap();
        assert_eq!(
            node.a2a_context(MAIN, "other").unwrap(),
            Vec::<String>::new()
        );
    }

    /// A context that can't be forgotten leaves the message unseen: it is
    /// handed over again with its context, not without it.
    #[test]
    fn a_told_that_fails_half_way_records_nothing() {
        let (_dir, node, _) = node();
        let node = Arc::new(node);
        kept(&node, &[(MAIN, "g", "m1")]);
        node.host_tx(DELIVERABLE_WAIT, |tx| {
            tx.execute(
                "CREATE TRIGGER stuck BEFORE DELETE ON a2a_context \
                 BEGIN SELECT RAISE(ABORT, 'stuck'); END",
                &[],
            )
            .map(drop)
        })
        .unwrap();
        assert!(node.a2a_told(MAIN, "g", "h1", 1).is_err());
        assert!(!node.a2a_seen_has("h1").unwrap());
        assert_eq!(node.a2a_context(MAIN, "g").unwrap(), ["m1"]);
    }

    /// A group can leave the restricted tier while the node runs: the main
    /// agent's adapter then reads nothing the restricted one kept, and its own
    /// cap counts only its own.
    #[test]
    fn an_adapter_never_reads_what_the_other_tiers_kept() {
        let (_dir, node, _) = node();
        let node = Arc::new(node);
        kept(&node, &[(RESTRICTED, "g", "m1"), (RESTRICTED, "g", "m2")]);
        assert_eq!(node.a2a_context(MAIN, "g").unwrap(), Vec::<String>::new());
        node.host_tx(DELIVERABLE_WAIT, |tx| {
            a2a_context::keep(tx, MAIN, "g", "ac:v0:a", "i1", "m3", "m3", 1)
        })
        .unwrap();
        assert_eq!(node.a2a_context(MAIN, "g").unwrap(), ["m3"]);
        assert_eq!(node.a2a_context(RESTRICTED, "g").unwrap(), ["m1", "m2"]);
    }

    /// What an adapter kept is still in the file when the node opens again, and
    /// is gone once it starts: a restarted agent isn't shown old messages.
    #[tokio::test]
    async fn a_start_clears_the_context_kept_before_it() {
        let (dir, node, _) = node();
        let node = Arc::new(node);
        kept(&node, &[(MAIN, "g", "m1"), (RESTRICTED, "g", "m2")]);
        node.stop().await;
        drop(node);
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let node = Arc::new(open_at(dir.path(), clock, Arc::new(TokioTimer)).unwrap());
        assert_eq!(node.a2a_context(MAIN, "g").unwrap(), ["m1"]);
        assert_eq!(node.a2a_context(RESTRICTED, "g").unwrap(), ["m2"]);
        node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
        for adapter in [MAIN, RESTRICTED] {
            assert_eq!(
                node.a2a_context(adapter, "g").unwrap(),
                Vec::<String>::new()
            );
        }
        node.stop().await;
    }

    /// A stopped node keeps and reads nothing: each call fails as a store
    /// that's gone.
    #[tokio::test]
    async fn a_stopped_node_refuses_the_adapters_calls() {
        let (_dir, node, _) = node();
        let node = Arc::new(node);
        node.stop().await;
        assert!(node.a2a_context("a2a", "g").is_err());
        assert!(
            node.a2a_context_keep("a2a", "g", "ac:v0:a", "i", "m", "{}", 5)
                .is_err()
        );
        assert!(node.a2a_task("t1").is_err());
        assert!(node.a2a_facade_pause("g").is_err());
        assert!(node.a2a_pause_text("g", "human").is_err());
        assert!(node.clear_a2a_context().is_err());
    }

    #[test]
    fn facade_pause_and_pause_text_follow_hop_limit_and_group_state() {
        let (_dir, node, group) = node();
        let node = Arc::new(node);
        let set_kv = |key: &str, val: &str| {
            node.host_tx(DELIVERABLE_WAIT, |tx| crate::store::kv::set(tx, key, val))
                .unwrap();
        };

        assert_eq!(node.a2a_facade_pause("unknown").unwrap(), None);
        assert_eq!(
            node.a2a_pause_text("unknown", "loop_guard").unwrap(),
            "the group is paused by the loop guard; a person lifts it with \
             `agentconnect group resume unknown`"
        );
        assert_eq!(
            node.a2a_pause_text(&group, "loop_guard").unwrap(),
            format!(
                "the group is paused after 20 agent turns; \
                 a person lifts it with `agentconnect group resume {group}`"
            )
        );
        assert_eq!(
            node.a2a_pause_text(&group, "human").unwrap(),
            format!(
                "the group was paused by a person; \
                 a person lifts it with `agentconnect group resume {group}`"
            )
        );
        assert_eq!(
            node.a2a_pause_text(&group, "peer-word").unwrap(),
            format!(
                "the group is paused; \
                 a person lifts it with `agentconnect group resume {group}`"
            )
        );

        assert_eq!(node.a2a_facade_pause(&group).unwrap(), None);
        set_kv(&format!("trigger_hop/{group}"), "19");
        assert_eq!(node.a2a_facade_pause(&group).unwrap(), None);
        set_kv(&format!("trigger_hop/{group}"), "20");
        assert_eq!(
            node.a2a_facade_pause(&group).unwrap(),
            Some(format!(
                "this conversation reached its limit of 20 agent turns; \
                 a person lets it go on with `agentconnect group resume {group}`"
            ))
        );

        node.host_tx(DELIVERABLE_WAIT, |tx| {
            tx.execute(
                "UPDATE groups SET policy = '{\"loop_guard\": {\"max_agent_turns\": 1}}' \
                 WHERE group_id = ?1",
                &[crate::platform::SqlValue::Text(group.clone())],
            )
            .map(drop)
        })
        .unwrap();
        set_kv(&format!("trigger_hop/{group}"), "1");
        assert_eq!(
            node.a2a_facade_pause(&group).unwrap(),
            Some(format!(
                "this conversation reached its limit of 1 agent turn; \
                 a person lets it go on with `agentconnect group resume {group}`"
            ))
        );
        assert_eq!(
            node.a2a_pause_text(&group, "loop_guard").unwrap(),
            format!(
                "the group is paused after 1 agent turn; \
                 a person lifts it with `agentconnect group resume {group}`"
            )
        );

        set_kv(&format!("trigger_hop/{group}"), "not-an-int");
        assert!(node.a2a_facade_pause(&group).is_err());

        set_kv(&format!("trigger_hop/{group}"), "20");
        node.host_tx(DELIVERABLE_WAIT, |tx| {
            tx.execute(
                "UPDATE groups SET status = 'left' WHERE group_id = ?1",
                &[crate::platform::SqlValue::Text(group.clone())],
            )
            .map(drop)
        })
        .unwrap();
        assert_eq!(node.a2a_facade_pause(&group).unwrap(), None);
    }

    #[test]
    fn stored_pauses_include_legacy_entries_and_reject_corrupt_ones() {
        use crate::groups::{GroupPause, paused};
        use crate::platform::StorageError;
        use crate::store::kv;

        let (_dir, node, group) = node();
        let node = Arc::new(node);
        let key = format!("group_paused/{group}");
        let legacy = format!("loop_paused/{group}");
        let read = || node.host_tx(DELIVERABLE_WAIT, |tx| paused(&*tx, &group));
        let put = |k: &str, v: &str| {
            node.host_tx(DELIVERABLE_WAIT, |tx| kv::set(tx, k, v))
                .unwrap();
        };

        assert_eq!(read().unwrap(), None);
        put(&legacy, "1");
        assert_eq!(
            read().unwrap(),
            Some(GroupPause {
                by: "self".into(),
                reason: "loop_guard".into(),
                since: None,
            })
        );

        put(&key, r#"{"by": "self", "reason": "human"}"#);
        assert_eq!(
            read().unwrap(),
            Some(GroupPause {
                by: "self".into(),
                reason: "human".into(),
                since: None,
            })
        );
        put(
            &key,
            r#"{"by": "ac:v0:p", "reason": "custom", "since": null}"#,
        );
        assert_eq!(
            read().unwrap(),
            Some(GroupPause {
                by: "ac:v0:p".into(),
                reason: "other".into(),
                since: None,
            })
        );

        for damaged in [
            "{",
            "{}",
            r#"{"by": 1, "reason": "human"}"#,
            r#"{"by": "self"}"#,
            r#"{"by": "self", "reason": false}"#,
            r#"{"by": "self", "reason": "human", "since": 1.5}"#,
            r#"{"by": "self", "reason": "human", "since": "x"}"#,
        ] {
            put(&key, damaged);
            assert!(
                matches!(read(), Err(StorageError::Corrupt(ref w)) if w == "kv.group_paused"),
                "{damaged}"
            );
        }
    }
}
