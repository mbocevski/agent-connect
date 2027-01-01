//! What a crash left half done, settled at the start (`Engine._recover`),
//! before the node connects, sends or builds anything: a commit the core
//! built and the outbox never held, the core's state of a group that ended,
//! and the secrets of joins that ended. The removals that wait are noted in the
//! core too once, in case it kept no notes when they were queued.

use std::collections::BTreeSet;

use agentconnect_core::encoding::b64_decode;
use agentconnect_core::journal::JournalEntry;

use super::Node;
use crate::commit::CommitHost as _;
use crate::platform::{Timer, Transport};
use crate::store::{GroupRow, groups, outbox};

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// After a restart (`_recover`), before any worker runs. Each part that
    /// fails is logged by its kind and leaves its state for the next start:
    /// the node starts either way.
    pub(super) fn recover(&self) {
        self.confirm_own_instances();
        self.note_queued_removals();
        if let Err(failure) = self.tx(crate::last_heard::begin_missing) {
            tracing::warn!(reason = %failure.reason, "last_heard_recover_failed");
        }
        match self.tx(|tx| groups::all(tx)) {
            Ok(all) => {
                let (active, ended): (Vec<_>, Vec<_>) =
                    all.into_iter().partition(|g| g.status == "active");
                self.discard_unsent_commits(&active);
                self.delete_ended_groups(&ended);
            }
            Err(failure) => tracing::warn!(reason = %failure.reason, "groups_recover_failed"),
        }
        // A succession commit that failed, and a crash before its next try
        // was set.
        if let Err(failure) = self.tx(crate::succession::recover) {
            tracing::warn!(reason = %failure.reason, "succession_recover_failed");
        }
        if let Err(failure) = self.recover_taken() {
            tracing::warn!(reason = %failure.reason, "taken_messages_recover_failed");
        }
        // A join recorded as ended whose secret a crash left in the keystore.
        if let Err(failure) = self.forget_join_secrets() {
            tracing::warn!(reason = %failure.reason, "join_secrets_sweep_failed");
        }
    }

    /// Discard each commit built and not in the outbox: its row is written
    /// before it is sent, so one no row holds was never sent (SPEC §8.3),
    /// and the group can't seal or commit while the core waits for it. An
    /// outbox that can't be read tells nothing of what was sent, so then
    /// none is discarded: another member may have applied it.
    fn discard_unsent_commits(&self, active: &[GroupRow]) {
        let kept = match self.tx(|tx| outbox::groups_with_a_commit(tx)) {
            Ok(kept) => kept,
            Err(failure) => {
                tracing::warn!(reason = %failure.reason, "unsent_commits_unknown");
                return;
            }
        };
        for group in active {
            let id = &group.group_id;
            if !kept.contains(id) && self.has_built_commit(id) {
                self.discard_unsent(id);
            }
        }
    }

    /// The same for one group while the node runs: a write that failed once
    /// after a commit was built leaves the commit in the core. Only in a group
    /// this instance is in, as at the start: the hand-over commit of a
    /// mismatch (SPEC 11.5) has no row and may be on its way, and its group is
    /// marked left before it is built. All in one transaction, so that no such
    /// mark comes in between.
    pub(super) fn discard_unsent_commit(&self, group_id: &str) {
        if !self.has_built_commit(group_id) {
            return;
        }
        let looked = self.tx(|tx| {
            let active = groups::get(tx, group_id)?.is_some_and(|g| g.status == "active");
            if active
                && !outbox::groups_with_a_commit(tx)?.contains(group_id)
                && self.has_built_commit(group_id)
            {
                self.discard_unsent(group_id);
            }
            Ok(())
        });
        if let Err(failure) = looked {
            tracing::warn!(reason = %failure.reason, "unsent_commits_unknown");
        }
    }

    fn has_built_commit(&self, group_id: &str) -> bool {
        matches!(
            super::commits::Committer::new(self).has_pending_commit(group_id),
            Ok(true)
        )
    }

    fn discard_unsent(&self, group_id: &str) {
        super::commits::Committer::new(self).discard_pending_commit(group_id);
        tracing::info!(group = %crate::log::hid_str(Some(group_id)), "discarded_unsent_commit");
    }

    /// Delete the core's state of each group left or removed from: it goes
    /// after the record of the end, so a crash in between leaves it, epoch
    /// secrets and all. One that can't be deleted now, or that the core may
    /// have joined again, is for [`Node::erase_timer`].
    fn delete_ended_groups(&self, ended: &[GroupRow]) {
        for group in ended {
            // A leave after a mismatch goes on, until its limit (SPEC 11.5).
            // What can't be read is kept for the next start.
            if !self.keeps_for_leave(&group.group_id).unwrap_or(true) {
                self.erase_group(&group.group_id);
            }
        }
    }

    /// The groups the core has joined whose record a crash held back
    /// (`_joined_unrecorded`). None if the journal can't be read, or an entry
    /// of it can't: that may be such a join.
    fn joined_unrecorded(&self) -> Option<BTreeSet<Vec<u8>>> {
        match self.journal_pending() {
            Ok(entries) if entries.iter().any(JournalEntry::is_damaged) => {
                tracing::warn!("rejoined_groups_unknown");
                None
            }
            Ok(entries) => Some(
                entries
                    .into_iter()
                    .filter(|e| e.welcome)
                    .map(|e| e.group_id)
                    .collect(),
            ),
            Err(why) => {
                tracing::warn!(%why, "rejoined_groups_unknown");
                None
            }
        }
    }

    /// Whether the core has joined `group_id` again and the store doesn't
    /// say so yet (`Engine.joined_again`); true if the journal can't be
    /// read, so that nothing of a new membership is deleted.
    pub(super) fn joined_again(&self, group_id: &str) -> bool {
        self.joined_unrecorded().is_none_or(|rejoined| {
            b64_decode(group_id, "group_id").is_ok_and(|gid| rejoined.contains(&gid))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use agentconnect_core::encoding::b64_decode;
    use agentconnect_core::provider::DbKey;
    use serde_json::json;

    use super::*;
    use crate::data_dir::{DB_KEY, MLS_DB};
    use crate::node::outbox::tests::{Memory, connected, next, query, say, step, write};
    use crate::node::test_support::{node_on, open_at};
    use crate::platform::{
        FakeClock, ManualTimer, SqlCipherStorage, SqlValue, Storage as _, TokioSpawn,
    };
    use crate::pyjson;
    use crate::store::outbox;

    /// Whether the core holds the group, and if so a pending commit in it.
    fn pending<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
    ) -> Option<bool> {
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let gid = b64_decode(group, "group_id").unwrap();
        client
            .load_group(&gid)
            .unwrap()
            .map(|g| g.has_pending_commit())
    }

    /// An Update built in the core and recorded nowhere: where a crash
    /// between the build and the outbox's row leaves a node.
    fn build_unsent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>, group: &str) {
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let gid = b64_decode(group, "group_id").unwrap();
        let mut g = client.load_group(&gid).unwrap().unwrap();
        g.update(&client).unwrap();
    }

    fn queue_update(node: &Memory, group: &str) -> i64 {
        let payload = pyjson::loads(br#"{"intent": {"type": "update"}}"#, 8).unwrap();
        node.tx(|tx| outbox::enqueue(tx, "commit", Some(group), &payload, 0))
            .unwrap()
    }

    fn state(node: &Memory, seq: i64) -> SqlValue {
        query(node, &format!("SELECT state FROM outbox WHERE seq = {seq}"))
            .remove(0)
            .remove(0)
    }

    /// A commit no row holds was never sent: it is discarded, and the
    /// group's next commit is built, sent and done.
    #[tokio::test]
    async fn an_unsent_commit_is_discarded_and_the_group_commits_again() {
        let (_dir, node, group, mut peer) = connected().await;
        build_unsent(&node, &group);
        node.recover();
        assert_eq!(pending(&node, &group), Some(false));
        let seq = queue_update(&node, &group);
        let ((), ()) = tokio::join!(step(&node), async {
            let frame = next(&mut peer).await;
            assert_eq!(frame["env"]["kind"], "commit");
            say(
                &peer,
                &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}),
            );
        });
        assert_eq!(state(&node, seq), SqlValue::Text("done".into()));
    }

    /// A commit its row holds may have reached the relay: it is kept, and
    /// the same bytes are sent again.
    #[tokio::test]
    async fn a_commit_in_the_outbox_is_kept_and_sent_again() {
        let (_dir, node, group, mut peer) = connected().await;
        let seq = queue_update(&node, &group);
        // Sent, and cut short before the relay's answer.
        let first = tokio::select! {
            () = step(&node) => panic!("nobody answered it"),
            frame = next(&mut peer) => frame,
        };
        assert_eq!(pending(&node, &group), Some(true));
        node.recover();
        assert_eq!(pending(&node, &group), Some(true), "kept");
        let ((), ()) = tokio::join!(step(&node), async {
            let again = next(&mut peer).await;
            assert_eq!(again["env"]["ct"], first["env"]["ct"]);
            say(
                &peer,
                &json!({"t": "accepted", "msg_id": again["env"]["msg_id"]}),
            );
        });
        assert_eq!(state(&node, seq), SqlValue::Text("done".into()));
    }

    /// A row that holds no commit yet (its build never got that far) keeps
    /// nothing back; one that doesn't read might hold the commit, so the
    /// group's stays.
    #[tokio::test]
    async fn only_a_row_that_may_hold_the_commit_keeps_it() {
        for (payload, kept) in [
            (r#"{"intent": {"type": "update"}}"#, false),
            ("{\"env\": ", true),
            ("[]", true),
        ] {
            let (_dir, node, group, _peer) = connected().await;
            build_unsent(&node, &group);
            write(
                &node,
                &format!(
                    "INSERT INTO outbox (kind, group_id, payload, created_at) \
                     VALUES ('commit', '{group}', '{payload}', 0)"
                ),
            );
            node.recover();
            assert_eq!(pending(&node, &group), Some(kept), "{payload}");
        }
    }

    /// An outbox that can't be read says nothing about what was sent: no
    /// commit is discarded.
    #[tokio::test]
    async fn an_unreadable_outbox_discards_nothing() {
        let (_dir, node, group, _peer) = connected().await;
        build_unsent(&node, &group);
        write(&node, "DROP TABLE outbox");
        node.recover();
        assert_eq!(pending(&node, &group), Some(true));
    }

    /// The core's state of a group left or removed from goes, keys and all;
    /// the secret of a join that ended goes; an active group and a pending
    /// join keep theirs.
    #[tokio::test]
    async fn a_left_groups_keys_and_an_ended_joins_secret_go() {
        for ended in ["left", "removed"] {
            let (_dir, node, group, _peer) = connected().await;
            for (invite, status) in [("done", "joined"), ("waits", "pending")] {
                write(
                    &node,
                    &format!(
                        "INSERT INTO joins (invite_id, meta, display_name, created_at, status) \
                         VALUES ('{invite}', '{{}}', 'n', 0, '{status}')"
                    ),
                );
                let secret = node.event_rng().array::<32>().unwrap();
                node.keys.put(&format!("join/{invite}"), &secret).unwrap();
            }
            node.recover();
            assert_eq!(pending(&node, &group), Some(false), "active: kept");
            write(&node, &format!("UPDATE groups SET status = '{ended}'"));
            node.recover();
            assert_eq!(pending(&node, &group), None, "{ended}");
            let held = |name: &str| node.keys.get(name).unwrap().is_some();
            assert!(!held("join/done"));
            assert!(held("join/waits"));
        }
    }

    /// A journal that can't be read (one bad entry is enough) can't say
    /// which of the ended groups the node rejoined: none is deleted, and
    /// the next start that reads it does it.
    #[tokio::test]
    async fn an_unreadable_journal_deletes_no_group() {
        let (dir, node, group, _peer) = connected().await;
        write(&node, "UPDATE groups SET status = 'removed'");
        let key = DbKey::from_bytes(&node.keys.get(DB_KEY).unwrap().unwrap()).unwrap();
        let core = SqlCipherStorage::open(&dir.path().join(MLS_DB), &key).unwrap();
        let run = |sql: &str| {
            core.transaction(|tx| tx.execute(sql, &[]).map(drop))
                .unwrap();
        };
        run(
            "INSERT INTO agentconnect_journal (scope, key, group_id, hash, at, result) \
             VALUES (x'00', 'k', x'00', 'h', 0, x'00')",
        );
        node.recover();
        assert_eq!(pending(&node, &group), Some(false), "kept");
        assert!(node.joined_again(&group), "it may be");
        run("DELETE FROM agentconnect_journal");
        assert!(!node.joined_again(&group));
        node.recover();
        assert_eq!(pending(&node, &group), None);
    }

    /// Groups that can't be read stop nothing else: no group is touched,
    /// and an ended join's secret still goes.
    #[tokio::test]
    async fn unreadable_groups_are_left_and_the_rest_goes_on() {
        let (_dir, node, group, _peer) = connected().await;
        build_unsent(&node, &group);
        write(
            &node,
            "INSERT INTO joins (invite_id, meta, display_name, created_at, status) \
             VALUES ('done', '{}', 'n', 0, 'joined')",
        );
        let secret = node.event_rng().array::<32>().unwrap();
        node.keys.put("join/done", &secret).unwrap();
        write(&node, "ALTER TABLE groups RENAME TO groups_away");
        node.recover();
        assert_eq!(pending(&node, &group), Some(true), "untouched");
        assert!(node.keys.get("join/done").unwrap().is_none());
        write(&node, "ALTER TABLE groups_away RENAME TO groups");
        node.recover();
        assert_eq!(pending(&node, &group), Some(false), "the next start");
    }

    /// Joins that can't be read keep their secrets for the next start, and
    /// the groups are settled all the same.
    #[tokio::test]
    async fn unreadable_joins_keep_their_secrets_for_the_next_start() {
        let (_dir, node, group, _peer) = connected().await;
        write(
            &node,
            "INSERT INTO joins (invite_id, meta, display_name, created_at, status) \
             VALUES ('done', '{}', 'n', 0, 'joined')",
        );
        let secret = node.event_rng().array::<32>().unwrap();
        node.keys.put("join/done", &secret).unwrap();
        write(&node, "UPDATE groups SET status = 'left'");
        write(&node, "ALTER TABLE joins RENAME TO joins_away");
        node.recover();
        assert_eq!(pending(&node, &group), None, "the group's keys are gone");
        assert!(node.keys.get("join/done").unwrap().is_some());
        write(&node, "ALTER TABLE joins_away RENAME TO joins");
        node.recover();
        assert!(node.keys.get("join/done").unwrap().is_none());
    }

    /// A commit row that names no group holds back no group's commit.
    #[tokio::test]
    async fn a_commit_row_without_a_group_keeps_nothing_back() {
        let (_dir, node, group, _peer) = connected().await;
        build_unsent(&node, &group);
        write(
            &node,
            "INSERT INTO outbox (kind, group_id, payload, created_at) \
             VALUES ('commit', NULL, '{\"env\": {}}', 0)",
        );
        node.recover();
        assert_eq!(pending(&node, &group), Some(false));
    }

    /// A left group whose deletion fails in the core keeps its state whole,
    /// and the next start deletes it.
    #[tokio::test]
    async fn a_group_the_core_cant_delete_goes_at_the_next_start() {
        let (dir, node, group, _peer) = connected().await;
        write(&node, "UPDATE groups SET status = 'left'");
        let key = DbKey::from_bytes(&node.keys.get(DB_KEY).unwrap().unwrap()).unwrap();
        let core = SqlCipherStorage::open(&dir.path().join(MLS_DB), &key).unwrap();
        let run = |sql: &str| {
            core.transaction(|tx| tx.execute(sql, &[]).map(drop))
                .unwrap();
        };
        run(
            "CREATE TRIGGER delete_fails BEFORE DELETE ON openmls_group_data \
             BEGIN SELECT RAISE(ABORT, 'the test fails it'); END",
        );
        node.recover();
        assert_eq!(pending(&node, &group), Some(false), "kept whole");
        run("DROP TRIGGER delete_fails");
        node.recover();
        assert_eq!(pending(&node, &group), None);
    }

    /// Have the core join another member's group by a journalled Welcome,
    /// and the store hold that group as `left` still: where a crash between
    /// a rejoin and its record leaves a node. The group's id.
    fn join_unrecorded(node: &Memory) -> String {
        use agentconnect_core::encoding::b64;
        use agentconnect_core::rng::Rng;
        use agentconnect_core::{Client, Identity, Invite, InviteMeta, MemoryStore};

        let databases = node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        let rng = Rng::for_test("node/recover inviter");
        let instance = Identity::generate(&rng)
            .unwrap()
            .create_instance(&rng, core.clock())
            .unwrap();
        let inviter = Client::new(
            MemoryStore::new(),
            Rng::for_test("node/recover inviter client"),
            instance,
            Arc::new(FakeClock::new(Duration::from_hours(482_136))),
        )
        .unwrap();
        let mut group = inviter.create_group("Trip", "Plan").unwrap();
        let invite = Invite::create(
            inviter.rng(),
            inviter.clock(),
            "relay.example.org",
            Duration::from_hours(1),
        )
        .unwrap();
        let request = core.create_join_request(invite.secret(), "node").unwrap();
        let verified = inviter
            .verify_join_request(&request, &invite, &request.mailbox_id)
            .unwrap();
        let out = group
            .add_member(&inviter, &verified, &invite, true)
            .unwrap();
        core.join_journaled(
            invite.secret(),
            &InviteMeta::expected(invite.secret().id(), "Trip", "Plan"),
            out.welcome.as_ref().unwrap(),
            "welcome",
            b"{}",
        )
        .unwrap();
        drop(core);
        let id = b64(group.group_id());
        write(
            node,
            &format!("UPDATE groups SET group_id = '{id}', status = 'left'"),
        );
        id
    }

    /// A group the core joined again, its record still the ended one, keeps
    /// the new membership's keys.
    #[tokio::test]
    async fn a_group_joined_again_and_not_recorded_yet_is_kept() {
        let (_dir, node, _, _peer) = connected().await;
        let group = join_unrecorded(&node);
        node.recover();
        assert_eq!(pending(&node, &group), Some(false), "kept");
    }

    /// A mismatch's end that comes between a rejoin and its record tells
    /// the human, and neither deletes the new membership's keys nor leaves
    /// it, though the hand-over was confirmed.
    #[tokio::test]
    async fn the_end_of_a_mismatch_keeps_a_group_joined_again_and_not_recorded_yet() {
        let (_dir, node, _, _peer) = connected().await;
        let group = join_unrecorded(&node);
        write(
            &node,
            &format!(
                "INSERT INTO kv (key, value) VALUES ('sas_mismatch/{group}', '{}')",
                json!({"epoch": 1, "transfer": {"new_owner": "ac:v0:them", "confirmed": true}})
            ),
        );
        node.finish_mismatches();
        let told = query(&node, "SELECT type FROM events WHERE type = 'sas_mismatch'");
        assert_eq!(told.len(), 1);
        assert_eq!(query(&node, "SELECT seq FROM outbox").len(), 0, "no leave");
        assert_eq!(pending(&node, &group), Some(false), "kept");
    }

    /// The node recovers as it starts, before any of its workers runs: over
    /// a data directory a crash left with an unsent commit, and then with a
    /// left group's keys.
    #[tokio::test]
    async fn a_restarted_node_has_recovered_once_it_starts() {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (dir, node, group) = node_on(Arc::clone(&clock), Arc::clone(&timer));
        build_unsent(&node, &group);
        drop(node);
        for (status, want) in [("active", Some(false)), ("left", None)] {
            let node = open_at(dir.path(), Arc::clone(&clock), Arc::clone(&timer)).unwrap();
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| {
                    tx.execute(
                        "UPDATE groups SET status = ?",
                        &[SqlValue::Text(status.into())],
                    )
                    .map(drop)
                })
                .unwrap();
            let node = Arc::new(node);
            node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
            // No await since: no worker has run.
            assert_eq!(pending(&*node, &group), want, "{status}");
            node.stop().await;
        }
    }

    /// A round marked as having its succession commit queued is free after a
    /// restart when no queued row is one: another commit of its group, or a
    /// succession's that ended, isn't. A row that can't be read might be one.
    #[tokio::test]
    async fn a_succession_mark_without_its_commit_goes_at_the_start() {
        use crate::store::kv;
        for (payload, state, kept) in [
            (r#"{"intent": {"type": "succession"}}"#, "queued", true),
            (r#"{"intent": {"type": "succession"}}"#, "failed", false),
            (r#"{"intent": {"type": "update"}}"#, "queued", false),
            ("not JSON", "queued", true),
        ] {
            let (_dir, node, group) = crate::node::test_support::node();
            let mark = format!("succession/queued/{group}");
            node.tx(|tx| {
                kv::set(tx, &mark, r#"{"round": 1}"#)?;
                kv::set(tx, "succession/due/other", "{}")?;
                let row = [&group, payload, state].map(|s| SqlValue::Text(s.to_owned()));
                tx.execute(
                    "INSERT INTO outbox (kind, group_id, payload, state, created_at) \
                     VALUES ('commit', ?, ?, ?, 0)",
                    &row,
                )
            })
            .unwrap();
            node.recover();
            let left = |key: &str| node.tx(|tx| kv::get(tx, key)).unwrap().is_some();
            assert_eq!(left(&mark), kept, "{payload} {state}");
            assert!(left("succession/due/other"), "only marks go");
        }
    }
}
