//! The succession's host on the node (ADR-008, SPEC §7.3): what a received
//! `control.succession_vote` needs, over the transaction of the message's
//! effects.
//!
//! The receive side is the node's: the group's policy read from the core,
//! the vote kept, its event recorded and its audit row written through the
//! transaction, and a quorum wakes the group timer once it commits. So is
//! a succession's commit: queued in the transaction it was lent, and built
//! from the votes at its quorum when the commit host runs it
//! ([`commit_votes`]). What isn't ported yet is a seam: what the
//! succession sends itself (its votes, the send path). A seam records which port it hit
//! ([`SuccessionNode::seam`]) and fails, so the transaction rolls back and
//! the message waits for that port.

use std::cell::Cell;
use std::sync::{Arc, PoisonError};

use agentconnect_core::encoding::b64_decode;

use super::Databases;
use super::inbound::{not_ported, storage};
use super::tx::InTx;
use crate::errors::ApiError;
use crate::inbound::Failure;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::outbox;
use crate::store::policy::{AuditRow, audit_add};
use crate::succession::{KIND, Sender, SuccessionHost};

/// The port of what the succession sends: its routes' votes and commits.
const SENDING: &str = "send path";

/// The succession's host over a message's transaction.
pub(super) struct SuccessionNode<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    seam: Cell<Option<&'static str>>,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> SuccessionNode<'b, 'a, T, M> {
    pub(super) fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self {
            t,
            seam: Cell::new(None),
        }
    }

    /// The port a seam hit, if one did: the first one.
    pub(super) fn seam(&self) -> Option<&'static str> {
        self.seam.get()
    }

    fn hit(&self, port: &'static str) -> StorageError {
        if self.seam.get().is_none() {
            self.seam.set(Some(port));
        }
        StorageError::NotPorted(port)
    }

    fn refused(&self, port: &'static str) -> ApiError {
        let _ = self.hit(port);
        ApiError::new(501, "not_ported", port)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> SuccessionHost for SuccessionNode<'_, '_, T, M> {
    fn now(&self) -> i64 {
        self.t.now_secs()
    }

    fn me(&self) -> String {
        self.t.node.me()
    }

    fn instance_id_hex(&self) -> String {
        format!("{:016x}", self.t.node.instance().instance_id())
    }

    /// The group's policy as the core holds it, as its JCS
    /// (`Client.policy`). A failure says only what failed, never the
    /// core's text.
    fn policy(&self, group_id: &str) -> Result<Vec<u8>, StorageError> {
        let gid = b64_decode(group_id, "group_id")
            .map_err(|_| StorageError::Backend("policy: group id".into()))?;
        core_policy(self.t.node.databases(), &gid)
    }

    fn only_in_browsers(&self, group_id: &str, identity: &str) -> Result<bool, StorageError> {
        let gid = b64_decode(group_id, "group_id")
            .map_err(|_| StorageError::Backend("policy: group id".into()))?;
        in_core(self.t.node.databases(), &gid, |group| {
            group.only_in_browsers(identity)
        })
    }

    /// The vote's audit row (`SafetyPolicy.audit`), with its trims, in the
    /// message's transaction.
    fn audit(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        sender: &str,
        decision: &str,
        reason: &str,
    ) -> Result<(), StorageError> {
        let row = AuditRow {
            group_id,
            at: self.t.now_secs(),
            direction: "in",
            sender,
            msg_id: "",
            kind: KIND,
            size: 0,
            decision,
            reason,
            names: None,
        };
        audit_add(tx, &row, self.t.node.kept.audit)
    }

    /// Recorded in the transaction and handed on once it commits: nothing
    /// is left for `notify_soon`.
    fn told(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, StorageError> {
        self.t
            .emit_with(tx, Some(group_id), kind, Some(cause), data)
            .map_err(|f| StorageError::Backend(f.reason))?;
        Ok(None)
    }

    fn notify_soon(&self, _: Vec<Json>) {}

    fn emit(&self, group_id: &str, kind: &str, data: &Json) -> Result<(), StorageError> {
        self.t
            .emit(Some(group_id), kind, None, data)
            .map_err(|f| StorageError::Backend(f.reason))
    }

    /// `Groups.wake`: the group timer, which commits a quorum's
    /// succession after its delay, woken once the vote's transaction
    /// commits.
    fn wake_groups(&self) {
        self.t.node.wake_groups();
    }

    /// The succession's commit row (`Engine._enqueue`), queued in the
    /// transaction it was lent; the outbox is woken once that commits.
    fn enqueue_commit(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        intent: &Json,
    ) -> Result<(), StorageError> {
        let payload = Json::Object(vec![("intent".into(), intent.clone())]);
        outbox::enqueue(tx, "commit", Some(group_id), &payload, self.t.now_secs())?;
        self.t.wake_outbox();
        Ok(())
    }

    fn enqueue_app(&self, _: &mut dyn Tx, _: &str, _: &Json, _: &str) -> Result<(), StorageError> {
        Err(self.hit(SENDING))
    }

    fn msg_id(&self) -> String {
        let _ = self.hit(SENDING);
        String::new()
    }

    fn inner(&self, _: &str, _: &Json, _: &[String], _: &str, _: i64) -> Json {
        let _ = self.hit(SENDING);
        Json::Null
    }

    fn refuse_if_ending(&self, _: &str) -> Result<(), ApiError> {
        Err(self.refused(SENDING))
    }

    fn group_or_raise(&self, _: &str) -> Result<(), ApiError> {
        Err(self.refused(SENDING))
    }

    fn sign_vote(&self, _: &[u8], _: &[u8], _: &str, _: u64, _: u64) -> Result<Vec<u8>, String> {
        let _ = self.hit(SENDING);
        Err(format!("not_ported: {SENDING}"))
    }

    /// One step of the caller's transaction ([`crate::store::savepoint`]):
    /// all or nothing even when the caller goes on and commits.
    fn transaction(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        let mut tx = self.t.lend();
        crate::store::savepoint(&mut **tx, |tx| f(tx))
    }
}

/// The core's policy of group `gid` as its JCS, from the node's
/// databases (none once it stopped).
fn core_policy(databases: Option<Arc<Databases>>, gid: &[u8]) -> Result<Vec<u8>, StorageError> {
    in_core(databases, gid, |group| {
        group.policy().and_then(|p| p.to_json())
    })
}

/// `f` on the core's group `gid`.
fn in_core<R>(
    databases: Option<Arc<Databases>>,
    gid: &[u8],
    f: impl FnOnce(&agentconnect_core::Group) -> agentconnect_core::Result<R>,
) -> Result<R, StorageError> {
    let databases = databases.ok_or_else(|| StorageError::Backend("stopped".into()))?;
    let client = databases
        .client()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let group = client
        .load_group(gid)
        .map_err(core_failure)?
        .ok_or_else(|| StorageError::Backend("policy: no such group".into()))?;
    f(&group).map_err(core_failure)
}

/// A core failure reading the policy, by its kind only, never its text.
#[allow(clippy::needless_pass_by_value)] // a `map_err` callback
fn core_failure(e: agentconnect_core::Error) -> StorageError {
    StorageError::Backend(format!("policy: {}", e.kind().as_str()))
}

/// Why the succession's part of a commit's follow-up stopped.
#[derive(Debug)]
pub(super) enum Stop {
    /// It reached a port the node doesn't hold yet.
    Seam(&'static str),
    /// The store failed.
    Store(StorageError),
}

/// A merged commit's follow-up (`Succession.after_commit`), over the
/// commit's transaction: a succession is told to the human with the voters
/// it carried, and kept votes that no longer pass go. A seam it hit stops
/// it whatever it answered.
pub(super) fn after_commit_on<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    summary: &Json,
) -> Result<(), Stop> {
    let host = SuccessionNode::new(t);
    let done = crate::succession::after_commit(&host, group_id, &serde_json::Value::from(summary));
    stopped(done, host.seam())
}

/// [`crate::succession::after_return`], over the return's transaction.
pub(super) fn after_return_on<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    old_owner: Option<&str>,
) -> Result<(), Stop> {
    let host = SuccessionNode::new(t);
    let done = crate::succession::after_return(&host, group_id, old_owner);
    stopped(done, host.seam())
}

/// What the succession answered, unless a seam was hit: then that port,
/// whatever the answer.
fn stopped(done: Result<(), StorageError>, seam: Option<&'static str>) -> Result<(), Stop> {
    match (done, seam) {
        (_, Some(port)) => Err(Stop::Seam(port)),
        (Ok(()), None) => Ok(()),
        (Err(e), None) => Err(Stop::Store(e)),
    }
}

/// A received `control.succession_vote` (`Succession.on_message`), over the
/// message's transaction: its sender as MLS authenticated it. A seam the
/// succession hit rolls the message back whatever it answered.
pub(super) fn on_vote<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    identity: &str,
    inner: &Json,
) -> Result<(), Failure> {
    let host = SuccessionNode::new(t);
    let sender = Sender {
        identity: identity.to_owned(),
    };
    let (handled, taken) = {
        let mut tx = t.lend();
        let mut succession = t.node.succession();
        let handled = succession.on_message(&host, &mut **tx, group_id, &sender, inner);
        (handled, succession.taken())
    };
    // What it counted is the message's transaction's: given back unless
    // that commits (a seam rolled it back, it failed, it panicked), so a
    // vote the relay delivers again never spends its sender's rate twice.
    // A rate-limit drop commits: it counted nothing.
    if !taken.is_empty() {
        let state = t.node.succession_state();
        crate::after_commit::on_rollback(Box::new(move || {
            // A memory left poisoned isn't counted in again.
            let _ = state.lock().map(|mut s| s.give_back(&taken));
        }));
    }
    settled(handled, host.seam())
}

/// The votes of the pair a succession intent was queued for, if they make
/// the quorum now (`Succession.build_commit`), read in a transaction of
/// their own: votes that no longer pass go, and with no quorum the round's
/// marker goes and the group timer is woken once that commits, so the pair
/// at the quorum now is queued after its own delay.
///
/// # Errors
///
/// The store's, or the port a seam waits for.
pub(super) fn commit_votes<T: Transport + 'static, M: Timer + 'static>(
    node: &super::Node<T, M>,
    group_id: &str,
    intent: &Json,
) -> Result<Option<Vec<Vec<u8>>>, Failure> {
    node.transact(None, |t| {
        let host = SuccessionNode::new(t);
        let votes = {
            let mut tx = t.lend();
            crate::succession::commit_votes(&host, &mut **tx, group_id, intent)
        };
        settled(votes, host.seam())
    })
}

/// A succession commit that failed for good (`Engine._succession_failed`),
/// over the transaction it is given: it is tried again while its round
/// lasts. Whether the human is to hear of it; always in a group that is no
/// longer active, where nothing is tried again.
///
/// # Errors
///
/// The store's, or the port a seam waits for.
pub(super) fn commit_failed<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    intent: &Json,
) -> Result<bool, Failure> {
    let host = SuccessionNode::new(t);
    let heard = {
        let mut tx = t.lend();
        match crate::store::groups::get(&**tx, group_id) {
            Ok(Some(group)) if group.status == "active" => {
                crate::succession::commit_failed(&host, &mut **tx, group_id, intent)
            }
            Ok(_) => Ok(true),
            Err(e) => Err(e),
        }
    };
    settled(heard, host.seam())
}

/// The group timer's check of `group_id` (`Succession.check`), over the
/// transaction it is given: a pair at the quorum whose delay is
/// over has its commit queued, and the outbox is woken once that commits.
/// When the next check is due (unix seconds), if one is.
///
/// # Errors
///
/// The store's, or the port a seam waits for: the transaction then keeps
/// nothing of it.
pub(super) fn check<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<Option<i64>, Failure> {
    let host = SuccessionNode::new(t);
    let due = {
        let mut tx = t.lend();
        crate::succession::check(&host, &mut **tx, group_id)
    };
    settled(due, host.seam())
}

/// What the succession answered, unless a seam was hit: then the port it
/// waits for, whatever the answer (a value-returning stub lets it carry on,
/// on a placeholder).
fn settled<R>(handled: Result<R, StorageError>, seam: Option<&'static str>) -> Result<R, Failure> {
    match (handled, seam) {
        (_, Some(port)) => Err(not_ported(port)),
        (Ok(answer), None) => Ok(answer),
        (Err(e), None) => Err(storage(e)),
    }
}

#[cfg(test)]
mod tests {
    use agentconnect_core::policy::Succession as Quorum;
    use agentconnect_core::succession::SuccessionVote;
    use agentconnect_core::{Identity, Rng};
    use serde_json::{Value, json};

    use super::*;
    use crate::inbound::Kind;
    use crate::node::test_support::{Native, node, query};
    use crate::platform::SqlValue;
    use crate::receive;
    use crate::store::kv;

    const PEER: &str = "ac:v0:peer";

    fn env(group: &str, msg_id: &str) -> Value {
        json!({"group_id": group, "sender": "mb-peer", "msg_id": msg_id, "epoch": 0})
    }

    /// An application event from `sender`, its inner message `inner`.
    fn event_of(sender: &str, inner: &Value) -> Value {
        let plaintext = serde_json::to_vec(inner).unwrap();
        json!({"type": "application", "epoch": 0, "replayed": false,
            "sender": {"identity": sender, "instance_id_hex": "00", "mailbox_id": "mb-peer"},
            "plaintext": agentconnect_core::encoding::b64(&plaintext)})
    }

    fn vote_of(sender: &str, body: &Value) -> Value {
        json!({"v": 0, "seq": 1, "sender": sender, "instance_id": "00", "to": ["*"],
            "hop": 0, "origin": "daemon", "kind": "control.succession_vote", "body": body})
    }

    async fn receive(node: &Native, group: &str, msg_id: &str, sender: &str, body: &Value) {
        let event = event_of(sender, &vote_of(sender, body));
        receive::finish(node, &env(group, msg_id), &event, true, "receive")
            .await
            .unwrap();
    }

    fn audited(node: &Native) -> Vec<Vec<SqlValue>> {
        query(
            node,
            "SELECT sender, msg_id, kind, decision, reason FROM audit \
             WHERE kind = 'control.succession_vote' ORDER BY seq",
        )
    }

    fn row(sender: &str, decision: &str, reason: &str) -> Vec<SqlValue> {
        [sender, "", "control.succession_vote", decision, reason]
            .map(|s| SqlValue::Text(s.into()))
            .to_vec()
    }

    fn count(node: &Native, sql: &str) -> SqlValue {
        query(node, sql).remove(0).remove(0)
    }

    /// A received vote goes to the succession, in the message's
    /// transaction: one that isn't a vote, or whose voter isn't its sender,
    /// is dropped with its audit row, and the message is the daemon's,
    /// handled and never delivered.
    #[tokio::test]
    async fn a_received_vote_that_fails_its_checks_is_dropped_and_audited() {
        let (_dir, node, group) = node();
        receive(&node, &group, "v-1", PEER, &json!({})).await;
        let elsewhere = json!({"vote": {"voter": "ac:v0:someone-else"}});
        receive(&node, &group, "v-2", PEER, &elsewhere).await;
        assert_eq!(
            audited(&node),
            [
                row(PEER, "drop", "succession:malformed"),
                row(PEER, "drop", "succession:voter")
            ]
        );
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM inbox WHERE delivery IS NOT NULL"
            ),
            SqlValue::Integer(0)
        );
        assert_eq!(
            count(&node, "SELECT COUNT(*) FROM succession_votes"),
            SqlValue::Integer(0)
        );
    }

    /// The owner names `voter` an admin and turns succession on: a commit
    /// of its own, merged in its core. The policy after it.
    fn with_admin(node: &Native, group: &str, voter: &str) -> agentconnect_core::GroupPolicy {
        let gid = b64_decode(group, "group_id").unwrap();
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let mut core = client.load_group(&gid).unwrap().unwrap();
        let mut policy = core.policy().unwrap();
        policy.admins = vec![voter.to_owned()];
        policy.succession = Some(Quorum { quorum: 2 });
        let out = core.set_policy(&client, &policy).unwrap();
        core.confirm_pending_commit(&client, &out.msg_id).unwrap();
        core.policy().unwrap()
    }

    /// An admin's vote, signed and from its own identity, is kept, told to
    /// the human and audited through the message's transaction. The owner's
    /// daemon isn't an admin, so it wakes nothing whatever the votes.
    #[tokio::test]
    async fn an_admins_vote_is_kept_told_and_audited() {
        let (_dir, node, group) = node();
        let voter = Identity::generate(&Rng::for_test("node-succession-voter")).unwrap();
        let policy = with_admin(&node, &group, &voter.id());
        let gid: [u8; 16] = b64_decode(&group, "group_id").unwrap().try_into().unwrap();
        let now = u64::try_from(node.now_secs()).unwrap();
        let vote = SuccessionVote::sign(&voter, &policy, &gid, &voter.id(), now, 3600).unwrap();
        let vote: Value = serde_json::from_slice(&vote.to_json()).unwrap();
        receive(&node, &group, "v-1", &voter.id(), &json!({"vote": vote})).await;
        let reason = format!("for={}", voter.id());
        assert_eq!(
            audited(&node),
            [row(&voter.id(), "succession_vote", &reason)]
        );
        assert_eq!(
            query(&node, "SELECT voter, new_owner FROM succession_votes"),
            [vec![SqlValue::Text(voter.id()), SqlValue::Text(voter.id())]]
        );
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'succession_vote'"
            ),
            SqlValue::Integer(1)
        );
    }

    /// The host reads and writes over the lent transaction, reads the
    /// group's policy from the core, and names a seam for what isn't
    /// ported: the first one hit stays.
    #[tokio::test]
    async fn the_host_works_over_the_transaction_and_names_its_seams() {
        let (_dir, node, group) = node();
        let _ = node.transact(None, |t| {
            let h = SuccessionNode::new(t);
            assert_eq!(h.now(), t.now_secs());
            assert_eq!(h.me(), node.me());
            assert_eq!(h.instance_id_hex().len(), 16);
            let policy: Value = serde_json::from_slice(&h.policy(&group).unwrap()).unwrap();
            assert_eq!(policy["owner"], json!(node.me()));
            for (bad, why) in [
                ("not base64!", "policy: group id"),
                ("AAAA", "policy: no such group"),
            ] {
                assert_eq!(h.policy(bad), Err(StorageError::Backend(why.into())));
            }
            {
                let mut tx = t.lend();
                h.audit(&mut **tx, &group, PEER, "drop", "why").unwrap();
                assert_eq!(
                    h.told(&mut **tx, &group, "succession_vote", "c", &Json::Null),
                    Ok(None)
                );
            }
            h.notify_soon(vec![Json::Null]);
            h.emit(&group, "owner_succeeded", &Json::Null).unwrap();
            // One step: kept when it answers, gone when it fails.
            h.transaction(&mut |tx| kv::set(tx, "kept", "1")).unwrap();
            let failed = h.transaction(&mut |tx| {
                kv::set(tx, "gone", "1")?;
                Err(StorageError::Backend("injected".into()))
            });
            assert_eq!(failed, Err(StorageError::Backend("injected".into())));
            {
                let tx = t.lend();
                assert_eq!(kv::get(&**tx, "kept").unwrap().as_deref(), Some("1"));
                assert_eq!(kv::get(&**tx, "gone").unwrap(), None);
            }
            assert_eq!(h.seam(), None);
            h.wake_groups();
            assert_eq!(h.seam(), None, "the group timer is the node's");
            let mut tx = t.lend();
            // The succession's commit is queued here; the rest is the
            // send path's.
            h.enqueue_commit(&mut **tx, &group, &Json::Null).unwrap();
            assert_eq!(h.seam(), None, "a commit is the node's to queue");
            assert!(h.enqueue_app(&mut **tx, &group, &Json::Null, "m").is_err());
            drop(tx);
            assert_eq!(h.msg_id(), "");
            assert_eq!(h.inner("k", &Json::Null, &[], "agent", 0), Json::Null);
            assert_eq!(h.refuse_if_ending(&group).unwrap_err().code, "not_ported");
            assert_eq!(h.group_or_raise(&group).unwrap_err().code, "not_ported");
            assert!(h.sign_vote(&[], &[], "o", 0, 1).is_err());
            assert_eq!(h.seam(), Some(SENDING), "the first stays");
            Err::<(), _>(not_ported("test roll back"))
        });
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM events \
                 WHERE type IN ('succession_vote', 'owner_succeeded')"
            ),
            SqlValue::Integer(0),
            "rolled back"
        );
        assert_eq!(
            count(&node, "SELECT COUNT(*) FROM kv WHERE key = 'kept'"),
            SqlValue::Integer(0)
        );
    }

    /// `voter`'s vote for itself as the owner, signed on `policy`
    /// `issued_ago` seconds ago with `lifetime` seconds to run, kept as a
    /// received one is: its bytes.
    fn keep_vote(
        node: &Native,
        group: &str,
        voter: &Identity,
        policy: &agentconnect_core::GroupPolicy,
        issued_ago: u64,
        lifetime: u64,
    ) -> Vec<u8> {
        let gid: [u8; 16] = b64_decode(group, "group_id").unwrap().try_into().unwrap();
        let now = u64::try_from(node.now_secs()).unwrap() - issued_ago;
        let vote = SuccessionVote::sign(voter, policy, &gid, &voter.id(), now, lifetime).unwrap();
        let int = |n: u64| i64::try_from(n).unwrap();
        let row = crate::store::succession::VoteRow {
            group_id: group.to_owned(),
            voter: vote.voter.clone(),
            old_owner: vote.old_owner.clone(),
            new_owner: vote.new_owner.clone(),
            round: int(vote.round),
            seq: int(vote.seq),
            expires_at: int(vote.expires_at),
            vote: vote.to_json(),
            received_at: node.now_secs(),
        };
        node.tx(|tx| crate::store::succession::put(tx, &row))
            .unwrap();
        vote.to_json()
    }

    /// A succession commit that failed for good in a group that ended is told
    /// and leaves nothing to try again; in an active one it is tried again.
    #[tokio::test]
    async fn a_failed_succession_is_tried_again_only_in_an_active_group() {
        let (_dir, node, group) = node();
        let intent = crate::pyjson::loads(
            br#"{"type": "succession", "old_owner": "o", "new_owner": "n", "round": 0}"#,
            4,
        )
        .unwrap();
        let failed = || node.transact(None, |t| commit_failed(t, &group, &intent));
        let due = || {
            let key = format!("succession/due/{group}");
            node.tx(|tx| kv::get(tx, &key)).unwrap()
        };
        node.tx(|tx| tx.execute("UPDATE groups SET status = 'left'", &[]))
            .unwrap();
        assert_eq!(failed(), Ok(true));
        assert_eq!(due(), None);
        node.tx(|tx| tx.execute("UPDATE groups SET status = 'active'", &[]))
            .unwrap();
        assert_eq!(failed(), Ok(true), "the first in the round");
        assert!(due().is_some());
        assert!(woken(&node), "the timer is woken");
        assert_eq!(failed(), Ok(false), "a later one");
        // A group that can't be read isn't taken for one that ended.
        let before = due();
        node.tx(|tx| tx.execute("ALTER TABLE groups RENAME TO gone", &[]))
            .unwrap();
        assert!(failed().is_err());
        assert_eq!(due(), before);
    }

    fn woken(node: &Native) -> bool {
        std::pin::pin!(node.group_wake.notified())
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            .is_ready()
    }

    /// A succession's commit takes the votes of the pair its intent names
    /// that make the quorum when it is built (`Succession.build_commit`),
    /// and only that pair's. A pair below the quorum then (too few votes,
    /// or another pair's), or an intent with no pair, gives nothing: the
    /// round's marker goes, and the group timer is woken once that commits,
    /// to queue the pair at the quorum now after its own delay.
    #[tokio::test]
    async fn a_successions_commit_takes_the_votes_that_make_the_quorum_when_built() {
        let (_dir, node, group) = node();
        let rng = Rng::for_test("node-succession-commit");
        let (a, b) = (
            Identity::generate(&rng).unwrap(),
            Identity::generate(&rng).unwrap(),
        );
        let policy = with_admin(&node, &group, &a.id());
        let marker = format!("succession/queued/{group}");
        let pair = |new: &str| {
            crate::pyjson::loads(
                json!({"type": "succession", "old_owner": policy.owner, "new_owner": new})
                    .to_string()
                    .as_bytes(),
                4,
            )
            .unwrap()
        };
        let queued = || {
            node.tx(|tx| kv::set(tx, &marker, r#"{"round": 0}"#))
                .unwrap();
        };
        let kept_marker = || node.tx(|tx| kv::get(tx, &marker)).unwrap();
        // One vote of the two the quorum needs.
        keep_vote(&node, &group, &a, &policy, 0, 3600);
        for intent in [
            pair(&a.id()),
            pair(&b.id()),
            crate::pyjson::loads(br#"{"type": "succession"}"#, 4).unwrap(),
        ] {
            queued();
            assert_eq!(commit_votes(&node, &group, &intent), Ok(None), "{intent:?}");
            assert_eq!(kept_marker(), None, "the round's marker goes");
            assert!(woken(&node), "the timer is woken");
        }
        // A quorum of one, which starts a round: the vote of this round is
        // the pair's commit, and the marker stays.
        let gid = b64_decode(&group, "group_id").unwrap();
        let one = {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let mut core = client.load_group(&gid).unwrap().unwrap();
            let mut one = core.policy().unwrap();
            one.succession = Some(Quorum { quorum: 1 });
            let out = core.set_policy(&client, &one).unwrap();
            core.confirm_pending_commit(&client, &out.msg_id).unwrap();
            core.policy().unwrap()
        };
        let vote = keep_vote(&node, &group, &a, &one, 0, 3600);
        queued();
        assert_eq!(
            commit_votes(&node, &group, &pair(&a.id())),
            Ok(Some(vec![vote]))
        );
        assert!(kept_marker().is_some(), "kept: the commit is the pair's");
        assert!(!woken(&node), "nothing to look at again");
        assert_eq!(
            commit_votes(&node, &group, &pair(&b.id())),
            Ok(None),
            "another pair's"
        );
    }

    /// Votes for a member that is only in browsers, as an older version lets
    /// an admin give, make no commit, and nothing is queued again and again
    /// for them. They count once that member has a native instance.
    #[tokio::test]
    async fn votes_for_a_browser_make_no_commit() {
        let (_dir, node, group) = node();
        let a = Identity::generate(&Rng::for_test("node-succession-browser")).unwrap();
        crate::node::test_support::join_core(&node, &group, &a, "succession-browser-1", true);
        let mut policy = with_admin(&node, &group, &a.id());
        let gid = b64_decode(&group, "group_id").unwrap();
        {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let mut core = client.load_group(&gid).unwrap().unwrap();
            policy.succession = Some(Quorum { quorum: 1 });
            let out = core.set_policy(&client, &policy).unwrap();
            core.confirm_pending_commit(&client, &out.msg_id).unwrap();
            policy = core.policy().unwrap();
        }
        keep_vote(&node, &group, &a, &policy, 0, 3600);
        let reached = || {
            node.transact(None, |t| {
                let h = SuccessionNode::new(t);
                let mut tx = t.lend();
                Ok(crate::succession::quorums(&h, &mut **tx, &group)
                    .unwrap()
                    .len())
            })
            .unwrap()
        };
        assert_eq!(reached(), 0);
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM succession_votes"),
            [vec![SqlValue::Integer(1)]],
            "the vote stays"
        );
        crate::node::test_support::join_core(&node, &group, &a, "succession-browser-2", false);
        // This owner's commit ended the round: the vote is given again.
        let policy = {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            client.load_group(&gid).unwrap().unwrap().policy().unwrap()
        };
        let vote = keep_vote(&node, &group, &a, &policy, 0, 3600);
        assert_eq!(reached(), 1);
        let intent = crate::pyjson::loads(
            json!({"type": "succession", "old_owner": policy.owner, "new_owner": a.id()})
                .to_string()
                .as_bytes(),
            4,
        )
        .unwrap();
        assert_eq!(commit_votes(&node, &group, &intent), Ok(Some(vec![vote])));
    }

    /// A vote that has lapsed when the commit is built doesn't count: it
    /// goes, and the pair it made the quorum for gives nothing.
    #[tokio::test]
    async fn a_vote_that_lapsed_before_the_build_counts_for_nothing() {
        let (_dir, node, group) = node();
        let a = Identity::generate(&Rng::for_test("node-succession-lapse")).unwrap();
        let gid = b64_decode(&group, "group_id").unwrap();
        let mut policy = with_admin(&node, &group, &a.id());
        {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let mut core = client.load_group(&gid).unwrap().unwrap();
            policy.succession = Some(Quorum { quorum: 1 });
            let out = core.set_policy(&client, &policy).unwrap();
            core.confirm_pending_commit(&client, &out.msg_id).unwrap();
            policy = core.policy().unwrap();
        }
        // Issued two minutes ago, for one.
        keep_vote(&node, &group, &a, &policy, 120, 60);
        let intent = crate::pyjson::loads(
            json!({"type": "succession", "old_owner": policy.owner, "new_owner": a.id()})
                .to_string()
                .as_bytes(),
            4,
        )
        .unwrap();
        assert_eq!(commit_votes(&node, &group, &intent), Ok(None));
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM succession_votes"),
            [vec![SqlValue::Integer(0)]],
            "the lapsed vote goes"
        );
    }

    /// The succession's commit row is queued in the transaction it was
    /// lent, with its intent, and the outbox is woken once that commits;
    /// one that rolls back keeps no row and wakes nothing.
    #[tokio::test]
    async fn a_successions_commit_is_queued_in_the_transaction_and_wakes_the_outbox_once_committed()
    {
        let (_dir, node, group) = node();
        let intent = crate::pyjson::loads(
            br#"{"type": "succession", "old_owner": "ac:v0:old", "new_owner": "ac:v0:new"}"#,
            4,
        )
        .unwrap();
        let rows = |node: &Native| {
            query(
                node,
                "SELECT kind, group_id, json_extract(payload, '$.intent.new_owner') FROM outbox \
                 WHERE kind = 'commit'",
            )
        };
        let wakes = node.outbox_wakes();
        let queue = |t: &InTx<'_, _, _>| {
            let h = SuccessionNode::new(t);
            h.enqueue_commit(&mut **t.lend(), &group, &intent)
                .map_err(storage)?;
            assert_eq!(node.outbox_wakes(), wakes, "not before the commit");
            Ok::<(), Failure>(())
        };
        let rolled = node.transact(None, |t| {
            queue(t)?;
            Err::<(), _>(not_ported("roll back"))
        });
        assert!(rolled.is_err());
        assert_eq!(
            rows(&node),
            Vec::<Vec<SqlValue>>::new(),
            "rolled back: no row"
        );
        assert_eq!(node.outbox_wakes(), wakes, "rolled back: not woken");
        node.transact(None, queue).unwrap();
        assert_eq!(
            rows(&node),
            [vec![
                SqlValue::Text("commit".into()),
                SqlValue::Text(group.clone()),
                SqlValue::Text("ac:v0:new".into()),
            ]]
        );
        assert_eq!(node.outbox_wakes(), wakes + 1, "woken once committed");
    }

    /// A quorum wakes the group timer once the vote's transaction commits,
    /// and not when it rolls back: a pass before the commit would find
    /// nothing to do.
    #[tokio::test]
    async fn a_quorum_wakes_the_group_timer_once_it_commits() {
        let (_dir, node, _group) = node();
        let woken = |node: &Native| {
            std::pin::pin!(node.group_wake.notified())
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_ready()
        };
        let _ = node.transact(None, |t| {
            SuccessionNode::new(t).wake_groups();
            Err::<(), _>(not_ported("test roll back"))
        });
        assert!(!woken(&node), "rolled back: not woken");
        node.transact(None, |t| {
            SuccessionNode::new(t).wake_groups();
            assert!(!woken(&node), "not before the commit");
            Ok(())
        })
        .unwrap();
        assert!(woken(&node), "woken once it committed");
    }

    /// An event that can't be recorded, the core's policy unreadable, or
    /// the databases gone: each is the store's failure, by what failed.
    #[tokio::test]
    async fn what_the_host_cant_reach_is_the_stores_failure() {
        let (_dir, node, group) = node();
        let _ = node.transact(None, |t| {
            let h = SuccessionNode::new(t);
            t.lend().execute("DROP TABLE events", &[]).unwrap();
            let mut tx = t.lend();
            let told = h.told(&mut **tx, &group, "succession_vote", "c", &Json::Null);
            assert!(matches!(told, Err(StorageError::Backend(_))), "{told:?}");
            drop(tx);
            let emitted = h.emit(&group, "owner_succeeded", &Json::Null);
            assert!(
                matches!(emitted, Err(StorageError::Backend(_))),
                "{emitted:?}"
            );
            Err::<(), _>(not_ported("test roll back"))
        });
        assert_eq!(
            core_policy(None, &[0; 16]),
            Err(StorageError::Backend("stopped".into()))
        );
        assert_eq!(
            core_failure(agentconnect_core::Error::Malformed("x")),
            StorageError::Backend("policy: malformed".into())
        );
    }

    /// The votes a sender spent in a transaction that rolled back (a seam,
    /// a failure) are given back: its message is redelivered, and must not
    /// spend the sender's rate every time. Kept ones stay spent.
    #[tokio::test]
    async fn a_vote_rolled_back_gives_its_rate_back() {
        use crate::succession::VOTES_PER_MINUTE;
        let (_dir, node, group) = node();
        let malformed: Json = Json::from(&vote_of(PEER, &json!({})));
        for _ in 0..=VOTES_PER_MINUTE {
            let _ = node.transact(None, |t| {
                on_vote(t, &group, PEER, &malformed)?;
                Err::<(), _>(not_ported("test roll back"))
            });
        }
        receive(&node, &group, "v-1", PEER, &json!({})).await;
        assert_eq!(audited(&node), [row(PEER, "drop", "succession:malformed")]);
        for i in 2..=VOTES_PER_MINUTE {
            receive(&node, &group, &format!("v-{i}"), PEER, &json!({})).await;
        }
        receive(&node, &group, "v-over", PEER, &json!({})).await;
        assert_eq!(
            audited(&node).pop().unwrap(),
            row(PEER, "drop", "succession:rate_limited"),
            "committed votes stay spent"
        );
    }

    /// An admin's genuine signed vote relayed by another member is that
    /// member's message: the voter must be the sender MLS authenticated
    /// (SPEC §7.3 check 2), never the sender the inner message names. It is
    /// dropped, and nothing is kept or told.
    #[tokio::test]
    async fn an_admins_vote_relayed_by_another_member_is_dropped() {
        let (_dir, node, group) = node();
        let voter = Identity::generate(&Rng::for_test("node-succession-relayed")).unwrap();
        let policy = with_admin(&node, &group, &voter.id());
        let gid: [u8; 16] = b64_decode(&group, "group_id").unwrap().try_into().unwrap();
        let now = u64::try_from(node.now_secs()).unwrap();
        let vote = SuccessionVote::sign(&voter, &policy, &gid, &voter.id(), now, 3600).unwrap();
        let vote: Value = serde_json::from_slice(&vote.to_json()).unwrap();
        // The inner message names the voter as its sender; MLS says PEER.
        let inner = vote_of(&voter.id(), &json!({"vote": vote}));
        let event = event_of(PEER, &inner);
        receive::finish(&node, &env(&group, "v-relayed"), &event, true, "receive")
            .await
            .unwrap();
        assert_eq!(audited(&node), [row(PEER, "drop", "succession:voter")]);
        assert_eq!(
            count(&node, "SELECT COUNT(*) FROM succession_votes"),
            SqlValue::Integer(0)
        );
        assert_eq!(
            count(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'succession_vote'"
            ),
            SqlValue::Integer(0)
        );
    }

    /// A vote whose first attempt rolled back (a transient failure, a seam)
    /// comes back from the core's journal as replayed. It has no inbox row
    /// (that row is written with the handling), so it was never handled: it
    /// is handled now, once, like a first delivery, never taken as done.
    #[tokio::test]
    async fn a_vote_whose_first_attempt_rolled_back_is_handled_on_its_replay() {
        let (_dir, node, group) = node();
        let inner = vote_of(PEER, &json!({}));
        let rolled_back = node.transact(None, |t| {
            on_vote(t, &group, PEER, &Json::from(&inner))?;
            Err::<(), _>(not_ported("test a transient failure"))
        });
        assert!(rolled_back.is_err());
        assert_eq!(audited(&node), Vec::<Vec<SqlValue>>::new(), "rolled back");
        let mut replayed = event_of(PEER, &inner);
        replayed["replayed"] = json!(true);
        receive::finish(&node, &env(&group, "v-again"), &replayed, true, "receive")
            .await
            .unwrap();
        assert_eq!(audited(&node), [row(PEER, "drop", "succession:malformed")]);
        assert_eq!(
            query(&node, "SELECT state FROM inbox WHERE msg_id = 'v-again'"),
            [vec![SqlValue::Text("done".into())]]
        );
    }

    /// A merged commit's summary: no policy change unless `policy` says.
    fn summary(policy: Option<(&str, &str)>, committer: &str) -> Json {
        let mut s = json!({"epoch": 5, "committer": {"identity": committer},
            "policy_changed": policy.is_some()});
        if let Some((previous, now)) = policy {
            s["previous_policy"] = json!(previous);
            s["policy"] = json!(now);
        }
        Json::from(&s)
    }

    /// After a commit, a kept vote that no longer passes goes
    /// (`Succession.after_commit`): its voter stopped being an admin.
    #[tokio::test]
    async fn a_commit_lets_the_kept_votes_that_no_longer_pass_go() {
        let (_dir, node, group) = node();
        let voter = Identity::generate(&Rng::for_test("node-succession-after")).unwrap();
        let policy = with_admin(&node, &group, &voter.id());
        let gid: [u8; 16] = b64_decode(&group, "group_id").unwrap().try_into().unwrap();
        let now = u64::try_from(node.now_secs()).unwrap();
        let vote = SuccessionVote::sign(&voter, &policy, &gid, &voter.id(), now, 3600).unwrap();
        let vote: Value = serde_json::from_slice(&vote.to_json()).unwrap();
        receive(&node, &group, "v-1", &voter.id(), &json!({"vote": vote})).await;
        let kept = || count(&node, "SELECT COUNT(*) FROM succession_votes");
        assert_eq!(kept(), SqlValue::Integer(1));
        // Still an admin: the vote stays.
        node.transact(None, |t| {
            after_commit_on(t, &group, &summary(None, PEER)).unwrap();
            Ok::<(), Failure>(())
        })
        .unwrap();
        assert_eq!(kept(), SqlValue::Integer(1));
        let other = Identity::generate(&Rng::for_test("node-succession-other")).unwrap();
        with_admin(&node, &group, &other.id());
        node.transact(None, |t| {
            after_commit_on(t, &group, &summary(None, PEER)).unwrap();
            Ok::<(), Failure>(())
        })
        .unwrap();
        assert_eq!(kept(), SqlValue::Integer(0));
    }

    /// A commit that replaced the owner by succession (the round raised,
    /// the owner changed, by another than the old owner) is told to the
    /// human, with the voters it carried, in the commit's transaction.
    #[tokio::test]
    async fn a_succession_commit_is_told_to_the_human() {
        let (_dir, node, group) = node();
        let previous = r#"{"owner": "ac:v0:old"}"#;
        let now = r#"{"owner": "ac:v0:new", "succession_round": 1}"#;
        node.transact(None, |t| {
            after_commit_on(t, &group, &summary(Some((previous, now)), "ac:v0:new")).unwrap();
            Ok::<(), Failure>(())
        })
        .unwrap();
        assert_eq!(
            query(&node, "SELECT data FROM events WHERE type = 'owner_succeeded'"),
            [vec![SqlValue::Text(
                r#"{"old_owner": "ac:v0:old", "new_owner": "ac:v0:new", "by": "ac:v0:new", "voters": [], "epoch": 5}"#.into()
            )]]
        );
        // The old owner's own commit is no succession.
        let (_dir2, other, group) = super::super::test_support::node();
        other
            .transact(None, |t| {
                after_commit_on(t, &group, &summary(Some((previous, now)), "ac:v0:old")).unwrap();
                Ok::<(), Failure>(())
            })
            .unwrap();
        assert_eq!(
            count(
                &other,
                "SELECT COUNT(*) FROM events WHERE type = 'owner_succeeded'"
            ),
            SqlValue::Integer(0)
        );
    }

    /// The human hears once that a vote of this identity's no longer counts
    /// if the owner's commit ended its round, whichever change it made, and
    /// whatever looks at the votes before the commit's follow-up. Of nobody
    /// else's vote, and not if a succession ended the round.
    #[tokio::test]
    async fn the_human_is_told_that_the_owner_voided_their_vote() {
        let round = |owner: &str, n: u32| {
            format!(
                r#"{{"owner": "{owner}", "succession": {{"quorum": 2}}, "succession_round": {n}}}"#
            )
        };
        for (name, new_owner, by, told) in [
            ("the owner's commit", "ac:v0:old", "ac:v0:old", 1),
            (
                "the owner hands the group over",
                "ac:v0:new",
                "ac:v0:old",
                1,
            ),
            ("a succession", "ac:v0:new", "ac:v0:admin", 0),
        ] {
            let (_dir, node, group) = node();
            let other = Identity::generate(&Rng::for_test("node-succession-void")).unwrap();
            let policy = with_admin(&node, &group, &other.id());
            keep_vote(&node, &group, &other, &policy, 0, 3600);
            let mine = "UPDATE succession_votes SET voter = ?";
            node.tx(|tx| tx.execute(mine, &[SqlValue::Text(node.me())]))
                .unwrap();
            keep_vote(&node, &group, &other, &policy, 0, 3600);
            // The next round, in the core before the commit's follow-up runs.
            with_admin(&node, &group, &other.id());
            node.transact(None, |t| check(t, &group)).unwrap();
            let events = || {
                query(
                    &node,
                    "SELECT json_extract(data, '$.new_owner') FROM events \
                     WHERE type = 'succession_vote_void'",
                )
            };
            assert!(events().is_empty(), "{name}");
            let (before, after) = (round("ac:v0:old", 1), round(new_owner, 2));
            for _ in 0..2 {
                node.transact(None, |t| {
                    after_commit_on(t, &group, &summary(Some((&before, &after)), by)).unwrap();
                    Ok::<(), Failure>(())
                })
                .unwrap();
            }
            assert_eq!(
                events(),
                vec![vec![SqlValue::Text(other.id())]; told],
                "{name}"
            );
            let kept = "SELECT COUNT(*) FROM succession_votes";
            assert_eq!(count(&node, kept), SqlValue::Integer(0), "{name}");
        }
    }

    /// The store's failure is the store's; a seam stops it whatever it
    /// answered.
    #[tokio::test]
    async fn a_commits_follow_up_stops_on_the_store_or_a_seam() {
        let (_dir, node, group) = node();
        let _ = node.transact(None, |t| {
            t.lend()
                .execute("DROP TABLE succession_votes", &[])
                .unwrap();
            let stopped = after_commit_on(t, &group, &summary(None, PEER));
            assert!(matches!(stopped, Err(Stop::Store(_))), "{stopped:?}");
            Err::<(), _>(not_ported("roll back"))
        });
        for done in [Ok(()), Err(StorageError::Backend("disk".into()))] {
            assert!(matches!(
                stopped(done, Some(SENDING)),
                Err(Stop::Seam(SENDING))
            ));
        }
        assert!(matches!(stopped(Ok(()), None), Ok(())));
    }

    /// A seam wins over whatever the succession answered; without one, its
    /// answer stands, a store failure as the store's.
    #[test]
    fn a_seam_waits_for_its_port_whatever_the_answer() {
        let failed = || Err(StorageError::Backend("disk".into()));
        for answer in [Ok(()), failed()] {
            let waits = settled(answer, Some(SENDING)).unwrap_err();
            assert_eq!(waits.kind, Kind::NotServed);
            assert_eq!(waits.reason, format!("not_ported:{SENDING}"));
        }
        assert_eq!(settled(Ok(()), None), Ok(()));
        assert_eq!(settled(failed(), None).unwrap_err().kind, Kind::Transient);
    }

    /// Runs no worker.
    struct NoWorkers;

    impl crate::platform::Spawn for NoWorkers {
        fn spawn(&self, _worker: crate::platform::Task) {}
    }

    /// The start notes the round of a vote that a version without the note
    /// kept, before any worker can purge it: a clock that is ahead at the
    /// first start after an upgrade doesn't hide the vote.
    #[tokio::test]
    async fn a_start_notes_the_votes_before_any_worker_runs() {
        let (_dir, node, group) = node();
        let other = Identity::generate(&Rng::for_test("voted-before-the-start")).unwrap();
        let policy = with_admin(&node, &group, &other.id());
        // By the clock, it expired an hour ago.
        keep_vote(&node, &group, &other, &policy, 7200, 3600);
        let node = std::sync::Arc::new(node);
        let key = format!("vote-came/{group}");
        let noted = || node.tx(|tx| crate::store::kv::get(tx, &key)).unwrap();
        assert_eq!(noted(), None);
        node.start(&NoWorkers);
        let round = noted();
        assert!(round.is_some());
        node.tx(|tx| crate::succession::purge(tx, i64::MAX))
            .unwrap();
        let votes = count(&node, "SELECT COUNT(*) FROM succession_votes");
        assert_eq!((votes, noted()), (SqlValue::Integer(0), round));
    }
}
