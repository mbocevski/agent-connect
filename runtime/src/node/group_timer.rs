//! The node's group timer (`GroupService.run`): each pass first drops the
//! secrets of the invites a commit closed and revokes them at the relay
//! ([`crate::groups::revoke_closed_invites`]), then the per-group checks:
//! the pending leaves' ([`crate::groups::check_leaves`]), this instance's
//! own leave's timeout ([`crate::groups::leave_timeout`]), the
//! succession's ([`crate::succession::check`]), the added instances that
//! sent nothing ([`crate::silent`]), this instance's own key
//! ([`super::renewal`]), own changes nobody is seen to follow
//! ([`super::unseen`]), a way back that waits for the owner's next change
//! ([`super::resync_waits`]) and a loop guard's trip that isn't told yet
//! ([`super::guard`]).
//!
//! The pass runs outside any transaction: each store call is its own short
//! one, the keystore is asked outside them, and the relay's answer is never
//! awaited inside one. A commit that closes invites wakes the timer once it
//! commits ([`Node::wake_groups`]); so do a message that brings the daily key
//! updates back ([`super::renewal::heard`]), the reconnect drain's end and a
//! change of the link.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::tx::InTx;
use super::{Node, child};
use crate::after_commit;
use crate::backoff::Backoff;
use crate::expire::KEPT_SECRETS;
use crate::groups::{
    Delay, GroupError, InviteHost, InviteRevokeHost, LeaveTimeoutHost as _, RevokeFailure, Revoked,
};
use crate::inbound::Failure;
use crate::platform::{KeyStoreError, Storage as _, StorageError, Timer, Transport, Tx};
use crate::pyjson::{self, Json};
use crate::relay::RelayError;
use crate::silent;
use crate::store::invites::{self, InviteRow};
use crate::store::{GroupRow, groups, kv, membership};

/// The timer's backoff after a failed pass, and the revocations' after a
/// relay that refused for now (`Backoff(base=1.0, cap=300.0)`).
const BASE_SECS: f64 = 1.0;
const CAP_SECS: f64 = 300.0;
/// How long until what may only be told on a current view (a silent instance,
/// own changes nobody followed) is looked at again while the view isn't.
pub(super) const AGAIN_SECS: i64 = 60;

/// A group's check that failed: the others' go on.
fn timer_failed(group_id: &str, failure: &Failure) {
    tracing::warn!(
        group = %crate::log::hid_str(Some(group_id)),
        reason = ?failure.kind,
        "group_timer_failed"
    );
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Wake the group timer once the transaction open on this thread
    /// commits, or now if none is: a pass that ran before the commit would
    /// find nothing to do and sleep through it.
    pub(super) fn wake_groups(&self) {
        let wake = Arc::clone(&self.group_wake);
        after_commit::after_commit(Box::new(move || wake.notify_one()));
    }

    /// The group timer: a pass, then a wait for a wake, the link to change
    /// or the pass's next due time. A pass that fails is logged by its
    /// kind, never its text, and tried again after a backoff.
    pub(super) async fn group_timer(&self) {
        let mut failed = self.timer_backoff();
        let mut revoke = self.timer_backoff();
        let mut link = self.link.connected_changes();
        loop {
            let due = match self.group_timer_step(&mut revoke).await {
                Ok(due) => {
                    failed.reset();
                    due
                }
                Err(e) => {
                    tracing::warn!(error = kind(&e), "group_timer_failed");
                    #[allow(clippy::cast_precision_loss)] // unix seconds
                    Some(self.now_secs() as f64 + failed.next())
                }
            };
            let sleep = async {
                match due {
                    Some(at) => self.timer.sleep_until(unix(at)).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = self.group_wake.notified() => {}
                // The link lives as long as the node: it never ends.
                Ok(()) = link.changed() => {}
                () = sleep => {}
            }
        }
    }

    /// One pass of the group timer (`Groups.step`); when the next is due
    /// (unix seconds). The invites a commit closed are revoked first; then
    /// the succession's lapsed votes go and the next to lapse is a time to
    /// come back; then each active group whose view is in sync is checked
    /// (its pending leaves, this instance's own leave's timeout, then its
    /// succession), each check in a transaction of its own, so a failure
    /// keeps nothing of that check, is logged and skips the rest of that
    /// group's pass, never another group's.
    ///
    /// # Errors
    ///
    /// The store's, the keystore's list of kept secrets, or a revocation's.
    #[allow(clippy::cast_precision_loss)] // unix seconds
    pub(super) async fn group_timer_step(
        &self,
        revoke: &mut (dyn Delay + Send),
    ) -> Result<Option<f64>, GroupError> {
        // The leaves' timeouts go by it.
        self.count_running();
        let revoke_again = crate::groups::revoke_closed_invites(
            &NodeInvites {
                node: self,
                agent_cap: false,
            },
            revoke,
        )
        .await?;
        let mut times: Vec<f64> = revoke_again.into_iter().collect();
        let now = self.now_secs();
        let expiry = self.stored(|tx| {
            crate::succession::purge(tx, now)?;
            crate::succession::next_expiry(tx)
        })?;
        times.extend(expiry.map(|at| at as f64));
        for group in self.stored(|tx| groups::all(tx))? {
            if group.status != "active" || group.out_of_sync {
                let due_key = crate::capabilities::name_due_key(&group.group_id);
                let forgotten = self.stored(|tx| {
                    if kv::get(tx, &due_key)?.is_some() {
                        kv::delete(tx, &due_key)?;
                    }
                    Ok(())
                });
                if let Err(e) = forgotten {
                    tracing::warn!(error = kind(&e), "group_timer_failed");
                }
            }
            if group.status != "active" {
                continue;
            }
            let gid = group.group_id.as_str();
            let guard = self.transact(None, |t| t.tell_waiting_loop_guard(gid, group.out_of_sync));
            match guard {
                Ok(due) => times.extend(due.map(|at| at as f64)),
                Err(failure) => timer_failed(gid, &failure),
            }
            if group.out_of_sync {
                continue; // an out-of-sync view decides nothing else
            }
            // `check_leaves`, the leave's timeout, then the succession's,
            // each in a transaction of its own, as the Python's store keeps
            // each write: what one did stays whatever a later one meets, and
            // one that failed skips the rest of the group's pass.
            let checked = self
                .transact(None, |t| {
                    let groups = super::groups::GroupsHost::new(t);
                    crate::groups::check_leaves(&groups, gid).map_err(|e| groups.failure(gid, e))
                })
                .and_then(|leaves| {
                    let timeout = self.transact(None, |t| {
                        let groups = super::groups::GroupsHost::new(t);
                        let due =
                            super::apply::run_to_end(crate::groups::leave_timeout(&groups, gid))
                                .unwrap_or_else(|| Err(GroupError::Failed("suspended".into())))
                                .map_err(|e| groups.failure(gid, e))?;
                        t.leave_timeout_failpoints(gid)?;
                        Ok(due)
                    })?;
                    let succession = self.transact(None, |t| super::succession::check(t, gid))?;
                    let silent = self.transact(None, |t| name_silent(t, gid))?;
                    let renewal = self.transact(None, |t| super::renewal::check(t, gid))?;
                    let unseen = self.transact(None, |t| super::unseen::tell(t, gid))?;
                    let waits = self.transact(None, |t| super::resync_waits::tell(t, gid))?;
                    let named =
                        self.transact(None, |t| super::capabilities::step_name_due(t, gid))?;
                    let renames = self.transact(None, |t| super::renames::step_due(t, gid))?;
                    Ok([
                        leaves, timeout, succession, silent, renewal, unseen, waits, named, renames,
                    ])
                });
            match checked {
                Ok(due) => times.extend(due.into_iter().flatten().map(|at| at as f64)),
                // One group's must not stop the others'.
                Err(failure) => timer_failed(gid, &failure),
            }
        }
        Ok(times.into_iter().reduce(f64::min))
    }

    pub(super) fn timer_backoff(&self) -> Backoff {
        Backoff::new(
            BASE_SECS,
            CAP_SECS,
            Backoff::DEFAULT_FACTOR,
            child(&self.backoff_rng),
        )
        .expect("constant settings")
    }

    /// Delete a secret whose invite or join ended (`_forget_secret`). One
    /// the keystore can't delete now (locked, unavailable, a failing disk:
    /// every keystore error) is kept for a later housekeeping pass, in
    /// `secrets/kept`. A join's secret stays while its invite, accepted
    /// again meanwhile, has a pending join ([`Node::delete_ended`]). The log
    /// has the error's kind, never the name.
    ///
    /// # Errors
    ///
    /// The store's, or a kept list that isn't a list of names.
    pub(super) fn forget_secret(&self, name: &str) -> Result<(), GroupError> {
        let deleted = self
            .delete_ended(name)
            .map_err(|f| GroupError::Failed(f.reason))?;
        let Err(why) = deleted else {
            return Ok(());
        };
        self.stored(|tx| {
            let text = kv::get(tx, KEPT_SECRETS)?.unwrap_or_default();
            let text = if text.is_empty() { "[]" } else { text.as_str() };
            let mut names: Vec<String> = serde_json::from_str(text)
                .map_err(|_| StorageError::Corrupt(format!("kv.{KEPT_SECRETS}")))?;
            names.push(name.to_owned());
            names.sort();
            names.dedup();
            let list = Json::Array(names.into_iter().map(Json::String).collect());
            kv::set(tx, KEPT_SECRETS, &pyjson::dumps(&list))
        })?;
        // A later pass that finds it still there does warn.
        if why == KeyStoreError::Unwritten {
            tracing::info!("secret_kept_until_written");
        } else {
            tracing::warn!(error = "KeyStoreError", "secret_kept");
        }
        Ok(())
    }

    /// `f` in one short transaction of the runtime database.
    pub(super) fn stored<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, GroupError> {
        let databases = self
            .databases()
            .ok_or_else(|| GroupError::Failed("stopped".into()))?;
        Ok(databases.store().transaction(f)?)
    }
}

/// Name the instances this one added that have sent nothing since
/// ([`silent`]), and when the next one's time is up. Nothing is decided
/// while the relay, or a journal entry not applied yet, may still hold
/// what they sent. The time is kept meanwhile: the pass that the Add
/// itself wakes can come before its journal entry is consumed.
fn name_silent<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<Option<i64>, Failure> {
    let now = t.now_secs();
    if !super::groups::GroupsHost::new(t).caught_up() {
        let next = t.stored(|tx| silent::next(tx, group_id))?;
        return Ok(next.map(|at| at.max(now + AGAIN_SECS)));
    }
    let (notices, next) = t.stored(|tx| silent::due(tx, group_id, now))?;
    for notice in notices {
        t.emit(
            Some(group_id),
            silent::EVENT,
            Some(&notice.cause),
            &notice.data,
        )?;
    }
    Ok(next)
}

/// A unix time in seconds as the timer's deadline.
fn unix(at: f64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs_f64(at.max(0.0))
}

/// How a revocation's failure reads to the pass: the relay's answer by its
/// code, as the Python's `RelayError`; what never reached the relay (a `ts`
/// that couldn't be stored, a request that couldn't be signed: the
/// Python's store error and `CoreError`; a link that was down, a request
/// still pending, which the REST client doesn't answer today) a failure
/// that fails the pass, to be tried again, never a code the pass would
/// take as revoked.
fn revoke_failure(e: RelayError) -> RevokeFailure {
    match e {
        RelayError::TsNotKept(why)
        | RelayError::NotSigned(why)
        | RelayError::NotConnected(why)
        | RelayError::BadUrl(why)
        | RelayError::Pending(why) => RevokeFailure::Other(why),
        // The relay's own answer, by its code.
        RelayError::Refused { code, .. } => RevokeFailure::Relay(code),
    }
}

/// A failure's kind, for the log: its text may carry a relay's detail.
fn kind(e: &GroupError) -> &'static str {
    match e {
        GroupError::Refused(_) => "Refused",
        GroupError::Failed(_) => "Failed",
        GroupError::Corrupt(_) => "Corrupt",
        GroupError::Locked => "Locked",
    }
}

/// The invites as the timer and the invite routes see them: outside any
/// transaction.
pub(super) struct NodeInvites<'n, T: Transport, M: Timer> {
    pub(super) node: &'n Node<T, M>,
    /// The agent's accept: a join is added only while the agent's pending
    /// joins' bound allows ([`crate::invites::MAX_AGENT_PENDING_JOINS`]).
    pub(super) agent_cap: bool,
}

impl<T: Transport + 'static, M: Timer + 'static> InviteHost for NodeInvites<'_, T, M> {
    fn now(&self) -> i64 {
        self.node.now_secs()
    }

    fn invites(&self, status: &str) -> Result<Vec<InviteRow>, GroupError> {
        self.node.stored(|tx| invites::invites(tx, status))
    }

    fn set_invite_status(&self, invite_id: &str, status: &str) -> Result<(), GroupError> {
        self.node
            .stored(|tx| invites::set_invite_status(tx, invite_id, status))
    }

    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, GroupError> {
        self.node.stored(|tx| groups::get(tx, group_id))
    }

    fn wake(&self) {
        self.node.wake_groups();
    }
}

impl<T: Transport + 'static, M: Timer + 'static> InviteRevokeHost for NodeInvites<'_, T, M> {
    fn forget_secret(&self, name: &str) -> Result<(), GroupError> {
        self.node.forget_secret(name)
    }

    /// The store's rows, then the ledger in memory, which is read again.
    fn forget_invite_requests(&self, invite_id: &str) -> Result<(), GroupError> {
        let forgotten = self
            .node
            .stored(|tx| invites::join_ledger_forget(tx, invite_id).map(drop));
        self.node.joins.reload();
        forgotten
    }

    fn forget_ended_invite(&self, invite_id: &str) -> Result<(), GroupError> {
        self.node
            .stored(|tx| membership::forget_ended_invite(tx, invite_id))
    }

    fn connected(&self) -> bool {
        self.node.link_connected()
    }

    fn registering(&self, invite_id: &str) -> bool {
        super::lock(&self.node.invites.registering).contains(invite_id)
    }

    fn revoke_invite<'r>(&'r self, invite_id: &'r str) -> Revoked<'r> {
        Box::pin(async move {
            self.node
                .rest()
                .revoke_invite(invite_id)
                .await
                .map_err(revoke_failure)
        })
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::pin::pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll, Waker};

    use agentconnect_core::clock::FakeClock;
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    use super::*;
    use crate::node::groups::GroupsHost;
    use crate::node::test_support::{node, node_on, node_on_keys, open_at};
    use crate::platform::{KeyStore, ManualTimer, MemoryKeyStore, NativeTransport, SqlValue};

    /// A keystore whose deletions fail while `failing` is set, as a locked
    /// one's do.
    #[derive(Default)]
    struct Locked {
        keys: MemoryKeyStore,
        failing: AtomicBool,
        /// Then as one that writes behind and hasn't yet.
        behind: AtomicBool,
    }

    impl KeyStore for Locked {
        fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
            self.keys.get(name)
        }
        fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
            self.keys.put(name, secret)
        }
        fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool, KeyStoreError> {
            self.keys.put_new(name, secret)
        }
        fn delete(&self, name: &str) -> Result<bool, KeyStoreError> {
            if self.failing.load(Ordering::SeqCst) {
                return Err(if self.behind.load(Ordering::SeqCst) {
                    KeyStoreError::Unwritten
                } else {
                    KeyStoreError::Backend("locked".into())
                });
            }
            self.keys.delete(name)
        }
    }

    /// A keystore that fails is a warning; one that hasn't written a deletion
    /// yet is none, until a later pass finds the secret still there. Either
    /// way the secret stays on the list.
    #[tokio::test(flavor = "current_thread")]
    async fn only_a_deletion_that_failed_is_a_warning() {
        for (behind, first) in [(false, "secret_kept"), (true, "secret_kept_until_written")] {
            let keys = Arc::new(Locked::default());
            keys.failing.store(true, Ordering::SeqCst);
            keys.behind.store(behind, Ordering::SeqCst);
            let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
            let (_dir, node, _) = node_on_keys(
                Arc::clone(&clock),
                Arc::new(ManualTimer::new(clock)),
                Arc::clone(&keys) as Arc<dyn KeyStore>,
            );
            let records = Arc::new(std::sync::Mutex::new(Vec::new()));
            let sink = Arc::clone(&records);
            let _guard = tracing::subscriber::set_default(crate::log::Collector::new(
                tracing::Level::INFO,
                move |r| sink.lock().unwrap().push((r.level, r.event)),
            ));
            node.forget_secret("invite/one").unwrap();
            assert_eq!(kept(&node).unwrap(), r#"["invite/one"]"#);
            let level = if behind {
                tracing::Level::INFO
            } else {
                tracing::Level::WARN
            };
            let said = std::mem::take(&mut *records.lock().unwrap());
            assert_eq!(said, [(level, first.to_owned())]);
        }
    }

    fn poll<F: std::future::Future>(f: std::pin::Pin<&mut F>) -> Poll<F::Output> {
        f.poll(&mut Context::from_waker(Waker::noop()))
    }

    /// Whether the timer was woken (taking the wake).
    fn woken<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) -> bool {
        poll(pin!(node.group_wake.notified())).is_ready()
    }

    fn sql<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        f: impl FnOnce(&mut dyn Tx) -> Result<Vec<Vec<SqlValue>>, StorageError>,
    ) -> Vec<Vec<SqlValue>> {
        node.databases().unwrap().store().transaction(f).unwrap()
    }

    /// A closed invite of `group`, expiring at `expires_at`, with its secret
    /// in `keys` and a join request in the ledger.
    fn closed<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        keys: &dyn KeyStore,
        invite_id: &str,
        group: &str,
        expires_at: i64,
    ) {
        let now = node.now_secs();
        node.stored(|tx| {
            invites::add_invite(
                tx,
                &invites::NewInvite {
                    invite_id,
                    group_id: group,
                    expires_at,
                    max_uses: 1,
                    status: "revoking",
                    replica: false,
                    instance: None,
                    pinned_only: false,
                    no_fallback: false,
                    or_introduced: false,
                },
                now,
            )?;
            invites::ledger_add(
                tx,
                &format!("r-{invite_id}"),
                "kp",
                now + 60,
                Some(invite_id),
            )
        })
        .unwrap();
        let secret = Sha256::digest(invite_id.as_bytes());
        keys.put(&format!("invite/{invite_id}"), &secret).unwrap();
    }

    fn status<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        invite_id: &str,
    ) -> Option<String> {
        node.stored(|tx| invites::invite(tx, invite_id))
            .unwrap()
            .map(|i| i.status)
    }

    fn kept<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) -> Option<String> {
        node.stored(|tx| kv::get(tx, KEPT_SECRETS)).unwrap()
    }

    /// A wake asked for in a transaction (a commit that closed invites)
    /// reaches the timer only once it commits, never if it rolls back; one
    /// asked for outside a transaction (the reconnect drain's end) at once.
    #[tokio::test(flavor = "current_thread")]
    async fn the_timer_is_woken_only_once_its_transaction_commits() {
        let (_dir, node, _) = node();
        let rolled = node.transact(None, |t| {
            InviteHost::wake(&GroupsHost::new(t));
            Err::<(), _>(crate::node::inbound::storage("rolled back"))
        });
        assert!(rolled.is_err());
        assert!(!woken(&node), "rolled back: no wake");
        node.transact(None, |t| {
            InviteHost::wake(&GroupsHost::new(t));
            assert!(!woken(&node), "not before the commit");
            Ok(())
        })
        .unwrap();
        assert!(woken(&node), "committed");
        assert!(!woken(&node), "taken once");
        crate::receive::Dispatching::wake_groups(&node);
        assert!(woken(&node), "outside a transaction: at once");
        InviteHost::wake(&NodeInvites {
            node: &node,
            agent_cap: false,
        });
        assert!(woken(&node), "the timer's own host");
        node.stop().await;
    }

    /// A commit that closes this instance's invites only marks them
    /// `revoking` and wakes the timer once it commits: inside its
    /// transaction nothing is deleted and nothing is sent (its host has no
    /// way to: it has `InviteHost`, never `InviteRevokeHost`). The timer's
    /// pass then drops each one's secret and join requests, outside any
    /// transaction.
    #[tokio::test(flavor = "current_thread")]
    async fn a_commit_closes_invites_and_the_timer_then_revokes_them() {
        let keys = Arc::new(MemoryKeyStore::new());
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) =
            node_on_keys(clock, timer, Arc::clone(&keys) as Arc<dyn KeyStore>);
        let now = node.now_secs();
        closed(&node, keys.as_ref(), "inv-c", &group, now + 60);
        node.stored(|tx| invites::set_invite_status(tx, "inv-c", "open"))
            .unwrap();
        node.transact(None, |t| {
            crate::groups::close_invites(&GroupsHost::new(t), &group, false).unwrap();
            assert!(!woken(&node), "not before the commit");
            Ok(())
        })
        .unwrap();
        assert_eq!(status(&node, "inv-c").as_deref(), Some("revoking"));
        assert!(
            keys.get("invite/inv-c").unwrap().is_some(),
            "kept until the pass"
        );
        assert!(woken(&node), "woken once it committed");
        let mut revoke = node.timer_backoff();
        assert_eq!(node.group_timer_step(&mut revoke).await, Ok(None));
        assert_eq!(keys.get("invite/inv-c").unwrap(), None);
        let ledger = sql(&node, |tx| {
            tx.query("SELECT COUNT(*) FROM join_ledger", &[])
        });
        assert_eq!(ledger, vec![vec![SqlValue::Integer(0)]]);
        node.stop().await;
    }

    /// A peer that joins the group's core through an invite of this
    /// instance's: its identity.
    pub(in crate::node) fn core_peer<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
    ) -> String {
        let rng = agentconnect_core::Rng::for_test("node/timer peer identity");
        core_instance(
            node,
            group,
            &agentconnect_core::Identity::generate(&rng).unwrap(),
        )
    }

    /// [`core_peer`], as a new instance of `id`.
    pub(in crate::node) fn core_instance<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        id: &agentconnect_core::Identity,
    ) -> String {
        let (joiner, _) = core_member(node, group, id);
        joiner.instance().identity().to_owned()
    }

    /// [`core_instance`]: its own client, and the group as it joined it.
    pub(in crate::node) fn core_member<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        id: &agentconnect_core::Identity,
    ) -> (
        agentconnect_core::Client<agentconnect_core::MemoryStore>,
        agentconnect_core::Group,
    ) {
        use agentconnect_core::group::Client;
        use agentconnect_core::{Invite, InviteMeta, MemoryStore, Rng};

        let gid = agentconnect_core::encoding::b64_decode(group, "group_id").unwrap();
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        // A key of its own for each: no two members may sign with the same one.
        let rng = Rng::for_test(&format!("node/timer peer {}", id.id()));
        let instance = id.create_instance(&rng, client.clock()).unwrap();
        let mut joiner = Client::new(
            MemoryStore::new(),
            Rng::for_test(&format!("node/timer peer client {}", id.id())),
            instance,
            Arc::new(FakeClock::new(Duration::from_millis(
                client.clock().unix_millis(),
            ))),
        )
        .unwrap();
        // Or the node, told to, would keep no old key of its leaf.
        joiner.list_resync_for_testing();
        let invite = Invite::create(
            client.rng(),
            client.clock(),
            "relay.example.org",
            Duration::from_secs(60),
        )
        .unwrap();
        let request = joiner.create_join_request(invite.secret(), "j").unwrap();
        let verified = client
            .verify_join_request(&request, &invite, &request.mailbox_id)
            .unwrap();
        let mut g = client.load_group(&gid).unwrap().unwrap();
        let out = g.add_member(&client, &verified, &invite, true).unwrap();
        g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        let meta = g.meta().unwrap();
        let expected = InviteMeta::expected(invite.secret().id(), &meta.name, &meta.purpose);
        let welcome = out.welcome.unwrap();
        let theirs = joiner
            .join_from_wrapped_welcome(invite.secret(), &expected, &welcome)
            .unwrap();
        (joiner, theirs)
    }

    /// A peer that joins the group's core through an invite of this
    /// instance's, then proposes its leave, which this instance's core
    /// takes: the leave is pending.
    pub(in crate::node) fn peer_leaving<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
    ) {
        take_leave(node, group, &peer_about_to_leave(node, group));
    }

    /// This instance's core takes `leave`, a peer's proposal.
    pub(in crate::node) fn take_leave<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        leave: &[u8],
    ) {
        let gid = agentconnect_core::encoding::b64_decode(group, "group_id").unwrap();
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let mut g = client.load_group(&gid).unwrap().unwrap();
        g.process(&client, leave).unwrap();
        assert!(g.has_pending_proposals());
    }

    /// A peer that joins the group's core through an invite of this
    /// instance's, then proposes its leave: the proposal, for
    /// [`take_leave`] in the same epoch.
    pub(in crate::node) fn peer_about_to_leave<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
    ) -> Vec<u8> {
        use agentconnect_core::group::Client;
        use agentconnect_core::invite::InviteMeta;
        use agentconnect_core::{Identity, Invite, MemoryStore, Rng};

        let gid = agentconnect_core::encoding::b64_decode(group, "group_id").unwrap();
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let mut g = client.load_group(&gid).unwrap().unwrap();
        // Another one in each epoch: several can leave one after the other.
        let label = format!("node/timer leaver {}", g.epoch());
        let rng = Rng::for_test(&label);
        let id = Identity::generate(&rng).unwrap();
        let mut joiner = Client::new(
            MemoryStore::new(),
            Rng::for_test(&format!("{label} client")),
            id.create_instance(&rng, client.clock()).unwrap(),
            Arc::new(FakeClock::new(Duration::from_hours(482_136))),
        )
        .unwrap();
        joiner.list_resync_for_testing();
        let invite = Invite::create(
            client.rng(),
            client.clock(),
            "relay.example.org",
            Duration::from_secs(60),
        )
        .unwrap();
        let request = joiner.create_join_request(invite.secret(), "j").unwrap();
        let verified = client
            .verify_join_request(&request, &invite, &request.mailbox_id)
            .unwrap();
        let out = g.add_member(&client, &verified, &invite, true).unwrap();
        g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        let meta = g.meta().unwrap();
        let expected = InviteMeta::expected(invite.secret().id(), &meta.name, &meta.purpose);
        let mut theirs = joiner
            .join_from_wrapped_welcome(invite.secret(), &expected, out.welcome.as_ref().unwrap())
            .unwrap();
        theirs.propose_leave(&joiner).unwrap()
    }

    /// The pass commits another member's pending leave once this instance
    /// is the one to (`check_leaves`): the lowest leaf not leaving, at once,
    /// so a proposals commit is queued, the outbox woken once that commits,
    /// and the pass due again after the grace; then nothing more is queued
    /// until the grace is over.
    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::cast_precision_loss)] // unix seconds
    async fn a_pending_leave_is_committed_by_the_instance_whose_turn_it_is() {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) =
            node_on_keys(Arc::clone(&clock), timer, Arc::new(MemoryKeyStore::new()));
        peer_leaving(&node, &group);
        let proposals = |node: &Node<NativeTransport, ManualTimer>| {
            sql(node, |tx| {
                tx.query(
                    "SELECT group_id FROM outbox WHERE kind = 'commit' \
                     AND json_extract(payload, '$.intent.type') = 'proposals'",
                    &[],
                )
            })
        };
        let wakes = node.outbox_wakes();
        let mut revoke = node.timer_backoff();
        let now = node.now_secs();
        assert_eq!(
            node.group_timer_step(&mut revoke).await,
            Ok(Some((now + crate::groups::LEAVE_COMMIT_GRACE_SECS) as f64))
        );
        assert_eq!(proposals(&node), [vec![SqlValue::Text(group.clone())]]);
        assert_eq!(node.outbox_wakes(), wakes + 1, "woken once it committed");
        // Queued already: the next pass queues nothing more.
        node.group_timer_step(&mut revoke).await.unwrap();
        assert_eq!(proposals(&node).len(), 1);
        node.stop().await;
    }

    /// The one with the lowest leaf doesn't commit at once with 64 keys, but
    /// after everyone's turn: here its own is the only one.
    #[tokio::test(flavor = "current_thread")]
    async fn the_lowest_leaf_with_64_keys_doesnt_commit_a_leave_at_once() {
        for (old, first) in [(62, 1), (63, 0)] {
            let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
            let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
            let keys = Arc::new(MemoryKeyStore::new());
            let (_dir, node, group) = node_on_keys(clock, Arc::clone(&timer), keys);
            peer_leaving(&node, &group);
            crate::node::commits::renewal_tests::keeps_in(&node, &group, old);
            let mut revoke = node.timer_backoff();
            for queued in [first, 1] {
                node.group_timer_step(&mut revoke).await.unwrap();
                let rows = sql(&node, |tx| {
                    tx.query(
                        "SELECT 1 FROM outbox WHERE kind = 'commit' \
                         AND json_extract(payload, '$.intent.type') = 'proposals'",
                        &[],
                    )
                });
                assert_eq!(rows.len(), queued, "{old} old keys");
                timer.advance(Duration::from_mins(1));
            }
            node.stop().await;
        }
    }

    /// This instance leaving, past its leave's timeout, which it has been running,
    /// with `owner` the core's owner of the group (another member joined
    /// first, if it isn't this instance).
    fn leaving_overdue<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        owner_is_me: bool,
    ) -> i64 {
        if !owner_is_me {
            let peer = core_peer(node, group);
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let gid = agentconnect_core::encoding::b64_decode(group, "group_id").unwrap();
            let mut g = client.load_group(&gid).unwrap().unwrap();
            let mut policy = g.policy().unwrap();
            policy.owner = peer;
            let out = g.set_policy(&client, &policy).unwrap();
            g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        }
        let since = node.now_secs() - node.leave_timeout_secs - 1;
        node.stored(|tx| {
            kv::set(tx, &format!("leaving/{group}"), "1")?;
            let timeout = node.leave_timeout_secs;
            crate::store::leaves::set_for_test(tx, group, &since.to_string(), timeout);
            kv::set(tx, &format!("leaving_since/{group}"), &since.to_string())
        })
        .unwrap();
        since
    }

    fn group_status<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
    ) -> String {
        node.stored(|tx| groups::get(tx, group))
            .unwrap()
            .map_or_else(String::new, |g| g.status)
    }

    pub(in crate::node) fn told<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        kind: &str,
    ) -> Vec<Vec<SqlValue>> {
        sql(node, |tx| {
            tx.query(
                "SELECT data FROM events WHERE type = ?",
                &[SqlValue::Text(kind.into())],
            )
        })
    }

    /// A leave no commit completed ends at its timeout on a pass
    /// (`_leave_timeout`): once this instance's view is current (connected,
    /// the drain handled, the journal replayed) and it isn't the owner, the
    /// group is left, unconfirmed.
    #[tokio::test(flavor = "current_thread")]
    async fn a_leave_no_commit_completes_ends_at_its_timeout_once_caught_up() {
        let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
        // The reconnect's drain handled, with nothing given up.
        crate::receive::Dispatching::caught_up(&node, node.link.connections());
        assert!(node.link_drained());
        leaving_overdue(&node, &group, false);
        let mut revoke = node.timer_backoff();
        node.group_timer_step(&mut revoke).await.unwrap();
        assert_eq!(group_status(&node, &group), "left");
        assert_eq!(
            told(&node, "left"),
            [vec![SqlValue::Text(r#"{"confirmed": false}"#.into())]]
        );
        node.stop().await;
    }

    /// The human ends this instance's leave of `group`: its status or code.
    fn end<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>, group: &str) -> String {
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let answer = node.end_own_leave(&proof.admit("human token").unwrap(), group);
        match answer {
            Ok(answer) => serde_json::Value::from(&answer)["status"]
                .as_str()
                .unwrap()
                .into(),
            Err(refused) => {
                assert_eq!(
                    refused.status,
                    if refused.code == "not_found" {
                        404
                    } else {
                        409
                    }
                );
                refused.code
            }
        }
    }

    /// A node connected and up to date, its leave begun just now, its proposal
    /// queued; the relay's end.
    async fn leave_queued() -> (
        tempfile::TempDir,
        crate::node::outbox::tests::Memory,
        String,
        crate::platform::Peer,
    ) {
        let (dir, node, group, peer) = crate::node::outbox::tests::connected().await;
        crate::receive::Dispatching::caught_up(&node, node.link.connections());
        leaving_overdue(&node, &group, false);
        let now = node.now_secs().to_string();
        node.stored(|tx| {
            kv::delete(tx, "leaves-ran")?;
            kv::set(tx, &format!("leaving_since/{group}"), &now)
        })
        .unwrap();
        propose(&node, &group);
        (dir, node, group, peer)
    }

    fn propose(node: &crate::node::outbox::tests::Memory, group: &str) {
        node.transact(None, |t| {
            let empty = Json::Object(Vec::new());
            crate::groups::FollowupHost::enqueue(
                &GroupsHost::new(t),
                "proposal",
                Some(group),
                &empty,
            )
            .map_err(|e| GroupsHost::new(t).failure(group, e))
        })
        .unwrap();
    }

    /// The queued proposal is sent, and the relay takes it or refuses it.
    async fn relay_answers(
        node: &crate::node::outbox::tests::Memory,
        peer: &mut crate::platform::Peer,
        taken: bool,
    ) {
        use crate::node::outbox::tests::{next, say, step};
        use serde_json::json;
        let relay = async {
            let env = next(peer).await["env"].clone();
            assert_eq!(env["kind"], "proposal");
            let id = &env["msg_id"];
            say(
                peer,
                &if taken {
                    json!({"t": "accepted", "msg_id": id})
                } else {
                    json!({"t": "error", "msg_id": id, "code": "bad_request", "detail": ""})
                },
            );
        };
        tokio::join!(step(node), relay);
    }

    /// The human ends a leave nobody commits, long before its timeout, once the
    /// relay has taken it: the group is left as at the timeout, once.
    #[tokio::test(flavor = "current_thread")]
    async fn the_human_ends_a_leave_that_nobody_commits() {
        let (_dir, node, group, mut peer) = leave_queued().await;
        assert_eq!(end(&node, &group), "leave_not_ended", "not sent yet");
        relay_answers(&node, &mut peer, true).await;
        // Its row stays as long as the leave does, however old it gets.
        let later = node.now_secs() + 400 * 86_400;
        node.stored(|tx| crate::store::settled::purge(tx, later))
            .unwrap();
        assert_eq!(end(&node, &group), "left");
        assert_eq!(group_status(&node, &group), "left");
        let once = [vec![SqlValue::Text(r#"{"confirmed": false}"#.into())]];
        assert_eq!(told(&node, "left"), once);
        assert_eq!(end(&node, &group), "not_found", "a second time");
        assert_eq!(told(&node, "left"), once);
        node.stored(|tx| crate::store::settled::purge(tx, later))
            .unwrap();
        let rows = crate::node::outbox::tests::query(&node, "SELECT * FROM outbox");
        assert!(rows.is_empty(), "it goes with the leave");
        node.stop().await;
    }

    /// Nothing ends that the others may not know of: a proposal the relay
    /// refused, one that waits again after a commit, or one of an earlier epoch.
    #[tokio::test(flavor = "current_thread")]
    async fn a_leave_the_relay_has_not_taken_does_not_end() {
        let (_dir, node, group, mut peer) = leave_queued().await;
        relay_answers(&node, &mut peer, false).await;
        assert_eq!(end(&node, &group), "leave_not_ended", "refused");
        node.stop().await;

        let (_dir, node, group, mut peer) = leave_queued().await;
        relay_answers(&node, &mut peer, true).await;
        propose(&node, &group);
        assert_eq!(end(&node, &group), "leave_not_ended", "one waits again");
        node.stored(|tx| {
            tx.execute("DELETE FROM outbox WHERE state = 'queued'", &[])?;
            tx.execute(
                "UPDATE outbox SET payload = json_set(payload, '$.epoch', \
                 json_extract(payload, '$.epoch') - 1)",
                &[],
            )
            .map(drop)
        })
        .unwrap();
        assert_eq!(end(&node, &group), "leave_not_ended", "of an old epoch");
        assert_eq!(group_status(&node, &group), "active");
        node.stop().await;
    }

    /// Nothing ends on a view that may be old, for an instance of the owner,
    /// without a leave, or while a commit of its own is with the relay.
    #[tokio::test(flavor = "current_thread")]
    async fn a_leave_the_human_may_not_end_keeps_its_group() {
        let sql = |node: &crate::node::outbox::tests::Memory, text: &str| {
            node.stored(|tx| tx.execute(text, &[]).map(drop)).unwrap();
        };
        for (what, want) in [
            ("nothing", "left"),
            ("behind", "leave_not_ended"),
            ("out of sync", "leave_not_ended"),
            ("own commit", "leave_not_ended"),
            ("not leaving", "not_leaving"),
        ] {
            let (_dir, node, group, mut peer) = leave_queued().await;
            relay_answers(&node, &mut peer, true).await;
            match what {
                "behind" => crate::receive::Dispatching::caught_up(&node, 0),
                "out of sync" => sql(&node, "UPDATE groups SET out_of_sync = 1"),
                "own commit" => sql(
                    &node,
                    "INSERT INTO outbox (kind, group_id, payload, state, created_at) \
                     SELECT 'commit', group_id, '{\"intent\": {}, \"env\": {}}', 'queued', 0 \
                     FROM groups",
                ),
                "not leaving" => sql(&node, "DELETE FROM kv WHERE key LIKE 'leaving/%'"),
                _ => {}
            }
            assert_eq!(end(&node, &group), want, "{what}");
            let status = if want == "left" { "left" } else { "active" };
            assert_eq!(group_status(&node, &group), status, "{what}");
            node.stop().await;
        }
        let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
        crate::receive::Dispatching::caught_up(&node, node.link.connections());
        leaving_overdue(&node, &group, true);
        assert_eq!(end(&node, &group), "leave_not_ended", "the owner");
        assert_eq!(group_status(&node, &group), "active");
        assert_eq!(told(&node, "left").len(), 0);
        node.stop().await;
    }

    /// The timeout itself ends no out-of-sync group, whoever calls it.
    #[tokio::test(flavor = "current_thread")]
    async fn the_timeout_ends_no_group_that_is_out_of_sync() {
        let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
        crate::receive::Dispatching::caught_up(&node, node.link.connections());
        leaving_overdue(&node, &group, false);
        let timeout = |node: &crate::node::outbox::tests::Memory| {
            node.transact(None, |t| {
                let groups = GroupsHost::new(t);
                crate::node::apply::run_to_end(crate::groups::leave_timeout(&groups, &group))
                    .unwrap()
                    .map_err(|e| groups.failure(&group, e))
            })
            .unwrap();
            group_status(node, &group)
        };
        let set = |n: i64| {
            node.stored(|tx| {
                tx.execute("UPDATE groups SET out_of_sync = ?", &[SqlValue::Integer(n)])
                    .map(drop)
            })
            .unwrap();
        };
        set(1);
        assert_eq!(timeout(&node), "active");
        set(0);
        assert_eq!(timeout(&node), "left");
        node.stop().await;
    }

    /// Only the running time ends a leave, whatever the clock does: ahead, back,
    /// or ahead already when the leave began. One from before anything was
    /// counted, overdue by the clock, begins at zero.
    #[tokio::test(flavor = "current_thread")]
    async fn a_leave_ends_by_the_running_time_alone() {
        const DAY: i64 = 86_400;
        for (began, jump) in [
            (0, 400 * DAY),
            (0, -400 * DAY),
            (400 * DAY, 0),
            (-400 * DAY, 0),
        ] {
            let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
            crate::receive::Dispatching::caught_up(&node, node.link.connections());
            leaving_overdue(&node, &group, false);
            let since = node.now_secs() + began;
            node.stored(|tx| {
                kv::delete(tx, "leaves-ran")?;
                kv::set(tx, &format!("leaving_since/{group}"), &since.to_string())
            })
            .unwrap();
            let mut revoke = node.timer_backoff();
            let mut step = async || node.group_timer_step(&mut revoke).await.unwrap();
            #[allow(clippy::cast_precision_loss)]
            let at = |secs: i64| Some((node.now_secs() + secs) as f64);
            let timeout = node.leave_timeout_secs;
            assert_eq!(step().await, at(timeout), "the count begins");
            let to = i64::try_from(
                node.timer
                    .now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            );
            let to = u64::try_from(to.unwrap() + jump).unwrap();
            node.timer.set_clock(UNIX_EPOCH + Duration::from_secs(to));
            assert_eq!(step().await, at(timeout));
            for _ in 0..timeout / DAY - 1 {
                node.timer.advance(Duration::from_hours(24));
                step().await;
            }
            node.timer.advance(Duration::from_secs(86_399));
            assert_eq!(step().await, at(1));
            assert_eq!(group_status(&node, &group), "active", "{began} {jump}");
            node.timer.advance(Duration::from_secs(1));
            step().await;
            assert_eq!(group_status(&node, &group), "left", "{began} {jump}");
            node.count_running();
            assert!(counted(&node).is_empty(), "it goes with the leave");
            node.stop().await;
        }
    }

    fn counted<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
    ) -> Vec<Vec<SqlValue>> {
        sql(node, |tx| {
            tx.query("SELECT value FROM kv WHERE key = 'leaves-ran'", &[])
        })
    }

    /// What is counted is kept over a restart, and the time in between, in which
    /// the runtime was off, isn't counted.
    #[test]
    fn what_a_leave_ran_is_kept_over_a_restart() {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (dir, node, group) = node_on(Arc::clone(&clock), Arc::clone(&timer));
        let since = node.now_secs().to_string();
        node.stored(|tx| {
            kv::set(tx, &format!("leaving/{group}"), "1")?;
            kv::set(tx, &format!("leaving_since/{group}"), &since)
        })
        .unwrap();
        node.count_running();
        timer.advance(Duration::from_secs(600));
        node.count_running();
        drop(node);
        timer.advance(Duration::from_hours(24 * 30));
        let node = open_at(dir.path(), clock, Arc::clone(&timer)).unwrap();
        let ran = || {
            node.stored(|tx| crate::store::leaves::ran(tx, &group, &since))
                .unwrap()
        };
        node.count_running();
        assert_eq!(ran(), 600);
        timer.advance(Duration::from_secs(60));
        node.count_running();
        assert_eq!(ran(), 660);
    }

    /// What is counted begins again with a leave that does, and also if it can't
    /// be read, which holds up no other count.
    #[tokio::test(flavor = "current_thread")]
    async fn what_a_leave_ran_is_its_own() {
        let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
        let since = leaving_overdue(&node, &group, false).to_string();
        let ran = |since: &str| {
            node.stored(|tx| crate::store::leaves::ran(tx, &group, since))
                .unwrap()
        };
        let timeout = node.leave_timeout_secs;
        node.count_running();
        node.timer.advance(Duration::from_secs(600));
        node.count_running();
        assert_eq!(ran(&since), timeout + 600);
        assert_eq!(ran("1"), 0, "of another leave");
        for spoil in ["'x'", "x'ff'"] {
            let set = format!("UPDATE kv SET value = {spoil} WHERE key = 'leaves-ran'");
            node.stored(|tx| tx.execute(&set, &[])).unwrap();
            node.timer.advance(Duration::from_secs(600));
            node.count_running();
            assert_eq!(ran(&since), 0, "{spoil}");
            node.timer.advance(Duration::from_secs(60));
            node.count_running();
            assert_eq!(ran(&since), 60, "{spoil}");
        }
        // A beginning that can't be read isn't counted, and holds up no count.
        let spoilt = "INSERT OR REPLACE INTO kv (key, value) \
                      VALUES ('leaving/g2', '1'), ('leaving_since/g2', x'ff'), \
                      ('leaving/g3', '1'), ('leaving_since/g3', CAST(x'ff' AS TEXT)), \
                      (CAST(x'6c656176696e672fff' AS TEXT), '1'), \
                      (CAST(x'6c656176696e675f73696e63652fff' AS TEXT), '7')";
        node.stored(|tx| tx.execute(spoilt, &[])).unwrap();
        node.timer.advance(Duration::from_secs(60));
        node.count_running();
        assert_eq!(ran(&since), 120);
        node.stored(|tx| kv::set(tx, &format!("leaving_since/{group}"), "5"))
            .unwrap();
        node.count_running();
        assert_eq!((ran(&since), ran("5")), (0, 0));
        node.stored(|tx| kv::set(tx, &format!("leaving/{group}"), ""))
            .unwrap();
        node.count_running();
        assert!(counted(&node).is_empty(), "the leave was taken back");
        node.stop().await;
    }

    /// An instance this one added that has sent nothing for a day is named to
    /// the human once, on a pass with a current view; one heard meanwhile, by
    /// a message or its own leave proposal, isn't.
    #[tokio::test(flavor = "current_thread")]
    async fn an_added_instance_that_sent_nothing_is_named_once_caught_up() {
        let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
        let member = |name: &str| {
            serde_json::json!({
                "identity": format!("id-{name}"), "mailbox_id": format!("mb-{name}"),
                "instance_id_hex": "00", "leaf_index": 1,
            })
        };
        let added = node.now_secs() - silent::AFTER_SECS;
        let summary = serde_json::json!({
            "epoch": 2, "committer": member("me"), "removed": [],
            "added": [member("b"), member("c"), member("d")],
        });
        node.stored(|tx| silent::after_commit(tx, &group, &summary, true, added))
            .unwrap();
        node.apply_for_test(&group, "m-1", |a| {
            let heard = crate::node::apply::run_to_end(crate::effects::Effects::heard(
                a, "mb-c", 2, false,
            ))?;
            let leaving = serde_json::json!({"type": "leave_proposed", "member": member("d")});
            let left = crate::node::apply::run_to_end(crate::effects::Effects::leave_proposed(
                a, &leaving,
            ))?;
            Some(heard.and(left).map(|()| "done".into()))
        })
        .unwrap();
        let mut revoke = node.timer_backoff();
        node.group_timer_step(&mut revoke).await.unwrap();
        assert_eq!(told(&node, silent::EVENT).len(), 0, "not caught up yet");
        // Its time isn't lost: overdue, it is looked at again soon.
        let again = node.transact(None, |t| name_silent(t, &group)).unwrap();
        assert_eq!(again, Some(node.now_secs() + AGAIN_SECS));
        crate::receive::Dispatching::caught_up(&node, node.link.connections());
        for _ in 0..2 {
            node.group_timer_step(&mut revoke).await.unwrap();
        }
        assert_eq!(
            told(&node, silent::EVENT),
            [vec![SqlValue::Text(format!(
                r#"{{"identity": "id-b", "instance_id": "00", "mailbox_id": "mb-b", "added_at": {added}}}"#
            ))]]
        );
        node.stop().await;
    }

    /// What an added instance sent can have been processed by the core and not
    /// be applied yet when its day is up. It isn't named then, nor once the
    /// message is applied.
    #[tokio::test(flavor = "current_thread")]
    async fn an_added_instance_isnt_named_while_its_message_waits_to_be_applied() {
        use agentconnect_core::encoding::b64;

        let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
        let rng = agentconnect_core::Rng::for_test("node/timer silent");
        let id = agentconnect_core::Identity::generate(&rng).unwrap();
        let (client, mut theirs) = core_member(&node, &group, &id);
        let instance = client.instance();
        let member = serde_json::json!({
            "identity": instance.identity(), "mailbox_id": instance.mailbox_id(),
            "instance_id_hex": instance.cert().instance_id_hex(), "leaf_index": 1,
        });
        let added = node.now_secs() - silent::AFTER_SECS;
        let summary = serde_json::json!({
            "epoch": theirs.epoch(), "committer": {"mailbox_id": node.mailbox()},
            "added": [member], "removed": [],
        });
        let now = node.now_secs();
        node.stored(|tx| {
            tx.execute(
                "UPDATE groups SET epoch = ?",
                &[SqlValue::Integer(i64::try_from(theirs.epoch()).unwrap())],
            )?;
            silent::after_commit(tx, &group, &summary, true, added)
        })
        .unwrap();
        crate::receive::Dispatching::caught_up(&node, node.link.connections());

        let inner = serde_json::json!({
            "v": 0, "seq": 1, "sender": instance.identity(),
            "instance_id": instance.cert().instance_id_hex(), "to": ["*"], "hop": 0,
            "origin": "agent", "kind": "a2a.message", "body": {"parts": [{"text": "hi"}]},
        });
        let ct = theirs.seal(&client, inner.to_string().as_bytes()).unwrap();
        let env = serde_json::json!({
            "v": 0, "kind": "application", "msg_id": b64(&[1; 16]), "group_id": group,
            "sender": instance.mailbox_id(), "epoch": theirs.epoch(), "ct": b64(&ct),
        });
        let points = node.failpoints_for_tests();
        points
            .arm("receive.after_core", crate::platform::Action::Error, 1)
            .unwrap();
        node.route_env(&env).await.unwrap_err();
        assert_eq!(node.journal_pending().unwrap().len(), 1);

        let next = node.transact(None, |t| name_silent(t, &group)).unwrap();
        assert_eq!(next, Some(now + AGAIN_SECS), "looked at again");
        assert_eq!(told(&node, silent::EVENT).len(), 0);
        crate::receive::Dispatching::replay_journal(&node)
            .await
            .unwrap();
        assert_eq!(node.journal_pending().unwrap().len(), 0);
        let next = node.transact(None, |t| name_silent(t, &group)).unwrap();
        assert_eq!(next, None, "heard");
        assert_eq!(told(&node, silent::EVENT).len(), 0);
        node.stop().await;
    }

    /// Not caught up (here, never connected), the overdue leave waits: the
    /// group stays and nothing is told; catching up wakes the timer.
    #[tokio::test(flavor = "current_thread")]
    async fn an_overdue_leave_waits_until_the_view_is_current() {
        let (_dir, node, group) = node();
        leaving_overdue(&node, &group, false);
        let mut revoke = node.timer_backoff();
        node.group_timer_step(&mut revoke).await.unwrap();
        assert_eq!(group_status(&node, &group), "active");
        assert_eq!(told(&node, "left"), Vec::<Vec<SqlValue>>::new());
        node.stop().await;
    }

    /// A frame given up may be the commit that hands this instance the
    /// group: its view isn't current again until a later connection's drain
    /// is handled, so the overdue leave waits, whether the frame was given
    /// up during the drain or after it.
    #[tokio::test(flavor = "current_thread")]
    async fn an_overdue_leave_waits_after_a_frame_was_given_up() {
        use crate::inbound::Frames;

        let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
        let now = node.link.connections();
        let drained = |connection: u64| serde_json::json!({"t": crate::relay::CAUGHT_UP, "connection": connection});
        let failure = crate::node::inbound::storage("StorageError");
        leaving_overdue(&node, &group, false);
        let mut revoke = node.timer_backoff();
        // Live: the drain was handled before it.
        Frames::dispatch(&node, &drained(now)).await.unwrap();
        assert!(node.link_drained());
        Frames::gave_up(&node, &failure).await;
        node.group_timer_step(&mut revoke).await.unwrap();
        assert_eq!(group_status(&node, &group), "active");
        // During the drain: its end doesn't make up for the frame.
        Frames::dispatch(&node, &drained(now)).await.unwrap();
        node.group_timer_step(&mut revoke).await.unwrap();
        assert_eq!(group_status(&node, &group), "active");
        assert_eq!(told(&node, "left"), Vec::<Vec<SqlValue>>::new());
        node.stop().await;
    }

    /// An instance of the owner never times out on its own, caught up or
    /// not: the human is told once more that the leave waits (timed out,
    /// `owner_must_transfer`, the owner's last instance here), and the
    /// group stays.
    #[tokio::test(flavor = "current_thread")]
    async fn an_owners_overdue_leave_is_told_once_and_never_ends_the_group() {
        let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
        leaving_overdue(&node, &group, true);
        let mut revoke = node.timer_backoff();
        node.group_timer_step(&mut revoke).await.unwrap();
        node.group_timer_step(&mut revoke).await.unwrap();
        assert_eq!(group_status(&node, &group), "active");
        let blocked = told(&node, "leave_blocked");
        assert_eq!(blocked.len(), 1, "told once: {blocked:?}");
        let SqlValue::Text(data) = &blocked[0][0] else {
            panic!("{blocked:?}")
        };
        let data: serde_json::Value = serde_json::from_str(data).unwrap();
        assert_eq!(
            (&data["reason"], &data["timed_out"]),
            (
                &serde_json::json!("owner_must_transfer"),
                &serde_json::json!(true)
            )
        );
        node.stop().await;
    }

    /// The pass checks each active group for a succession on its own: a
    /// group whose check fails (one the core doesn't hold, first in the
    /// list) is logged and the pass goes on, so another group whose pair
    /// is at the quorum has its commit queued once that pair's delay is
    /// over, and the outbox woken. Until then the delay's end is when the
    /// pass is due again.
    #[allow(clippy::cast_precision_loss)] // unix seconds
    #[tokio::test(flavor = "current_thread")]
    async fn one_groups_failed_check_never_stops_another_groups_succession() {
        use agentconnect_core::policy::Succession as Quorum;
        use agentconnect_core::succession::SuccessionVote;

        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) =
            node_on_keys(Arc::clone(&clock), timer, Arc::new(MemoryKeyStore::new()));
        // This instance an admin, the peer the owner, a quorum of one.
        let owner = core_peer(&node, &group);
        let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
        let policy = {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let mut g = client.load_group(&gid).unwrap().unwrap();
            let mut policy = g.policy().unwrap();
            policy.owner.clone_from(&owner);
            policy.admins = vec![node.me()];
            policy.succession = Some(Quorum { quorum: 1 });
            let out = g.set_policy(&client, &policy).unwrap();
            g.confirm_pending_commit(&client, &out.msg_id).unwrap();
            g.policy().unwrap()
        };
        // This instance's own vote for itself makes the quorum.
        let gid16: [u8; 16] = gid.try_into().unwrap();
        let now = u64::try_from(node.now_secs()).unwrap();
        let vote =
            SuccessionVote::sign(&node.identity, &policy, &gid16, &node.me(), now, 86_400).unwrap();
        let int = |n: u64| i64::try_from(n).unwrap();
        let row = crate::store::succession::VoteRow {
            group_id: group.clone(),
            voter: vote.voter.clone(),
            old_owner: vote.old_owner.clone(),
            new_owner: vote.new_owner.clone(),
            round: int(vote.round),
            seq: int(vote.seq),
            expires_at: int(vote.expires_at),
            vote: vote.to_json(),
            received_at: node.now_secs(),
        };
        node.stored(|tx| crate::store::succession::put(tx, &row))
            .unwrap();
        // A group the core doesn't hold, ahead of it in the list.
        node.stored(|tx| {
            tx.execute(
                "INSERT INTO groups (group_id, name, purpose, adapter, created_at, \
                 last_own_commit_at) VALUES ('AAAAAAAAAAAAAAAAAAAAAA', 'x', 'p', 'a2a', 0, 0)",
                &[],
            )
            .map(drop)
        })
        .unwrap();
        let commits = |node: &Node<NativeTransport, ManualTimer>| {
            sql(node, |tx| {
                tx.query(
                    "SELECT group_id, json_extract(payload, '$.intent.new_owner') \
                     FROM outbox WHERE kind = 'commit'",
                    &[],
                )
            })
        };
        let records = crate::node::test_support::log_records();
        let failed = || {
            let other = crate::log::hid_str(Some("AAAAAAAAAAAAAAAAAAAAAA"));
            records
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .filter(|r| r.event == "group_timer_failed")
                .filter(|r| {
                    r.fields
                        .iter()
                        .any(|(k, v)| k == "group" && v.as_str() == Some(&other))
                })
                .count()
        };
        let mut revoke = node.timer_backoff();
        // The quorum is seen: its delay starts, and nothing is queued yet.
        let due = node.group_timer_step(&mut revoke).await.unwrap().unwrap();
        assert!(due > node.now_secs() as f64, "{due}");
        assert_eq!(commits(&node), Vec::<Vec<SqlValue>>::new());
        // Past the delay: the commit is queued, whatever the other group.
        clock.set(UNIX_EPOCH + Duration::from_secs_f64(due + 1.0));
        let wakes = node.outbox_wakes();
        // Due again when this instance's key is, before the vote lapses.
        let again = node.group_timer_step(&mut revoke).await;
        let renewal = node.stored(|tx| super::super::renewal::load(tx, &group));
        let renewal = renewal.unwrap().unwrap().due();
        assert!(renewal < int(vote.expires_at));
        assert_eq!(again, Ok(Some(renewal as f64)));
        assert_eq!(
            commits(&node),
            [vec![
                SqlValue::Text(group.clone()),
                SqlValue::Text(node.me())
            ]]
        );
        assert_eq!(node.outbox_wakes(), wakes + 1, "woken once it committed");
        assert_eq!(failed(), 2, "the other group failed on each pass, logged");
        node.stop().await;
    }

    /// Offline, a pass drops a closed invite's secret and its join requests
    /// and leaves it `revoking` for the reconnect; an invite of a group this
    /// instance left goes once it expired, without the relay.
    #[tokio::test(flavor = "current_thread")]
    async fn a_pass_offline_forgets_what_it_can_and_waits_for_the_relay() {
        let keys = Arc::new(MemoryKeyStore::new());
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) =
            node_on_keys(clock, timer, Arc::clone(&keys) as Arc<dyn KeyStore>);
        let now = node.now_secs();
        closed(&node, keys.as_ref(), "open-group", &group, now + 60);
        closed(&node, keys.as_ref(), "left-group", "gone", now - 1);
        let mut revoke = node.timer_backoff();
        assert_eq!(node.group_timer_step(&mut revoke).await, Ok(None));
        for invite_id in ["open-group", "left-group"] {
            assert_eq!(keys.get(&format!("invite/{invite_id}")).unwrap(), None);
        }
        let ledger = sql(&node, |tx| {
            tx.query("SELECT COUNT(*) FROM join_ledger", &[])
        });
        assert_eq!(ledger, vec![vec![SqlValue::Integer(0)]]);
        assert_eq!(
            status(&node, "open-group").as_deref(),
            Some("revoking"),
            "waits for the link"
        );
        assert_eq!(status(&node, "left-group"), None, "forgotten");
        node.stop().await;
    }

    /// A group this instance left keeps none of its invites: with the link
    /// up, an open one is revoked at the relay with its secret already gone
    /// and its row still there, and once the relay took it the row goes and
    /// its join requests leave the store and the ledger held in memory.
    #[tokio::test(flavor = "current_thread")]
    async fn a_gone_groups_invite_is_revoked_then_forgotten() {
        use crate::node::outbox::tests::{next, say};
        use crate::platform::{HttpRequest, HttpResponse, MemoryTransport};

        let keys = Arc::new(MemoryKeyStore::new());
        let seen: Arc<std::sync::Mutex<Vec<(String, bool)>>> = Arc::default();
        let (transport, mut incoming) = {
            let (keys, seen) = (Arc::clone(&keys), Arc::clone(&seen));
            MemoryTransport::new(move |r: &HttpRequest| {
                let gone = keys.get("invite/inv-g").unwrap().is_none();
                seen.lock()
                    .unwrap()
                    .push((format!("{} {}", r.method, r.url), gone));
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: b"{}".to_vec(),
                })
            })
        };
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, _group) = crate::node::test_support::node_over(
            clock,
            timer,
            Arc::clone(&keys) as Arc<dyn KeyStore>,
            Arc::new(transport),
        );
        let now = node.now_secs();
        closed(&node, keys.as_ref(), "inv-g", "gone", now + 600);
        // A KeyPackage reference the ledger in memory can read.
        let kp = agentconnect_core::encoding::b64(&Sha256::digest(b"inv-g"));
        node.stored(|tx| {
            tx.execute(
                "UPDATE join_ledger SET kp_ref = ?",
                &[SqlValue::Text(kp.clone())],
            )
            .map(drop)
        })
        .unwrap();
        node.joins.reload();
        let held = || {
            node.stored(|tx| Ok(node.joins.with_ledger(tx, |l| l.len())))
                .unwrap()
                .unwrap()
        };
        assert_eq!(held(), 1);
        let link = Arc::clone(&node.link);
        tokio::spawn(async move { link.run().await });
        let (_, mut peer) = incoming.recv().await.unwrap();
        let nonce = agentconnect_core::Rng::for_test("gone-group-relay")
            .array::<{ crate::relay::NONCE_LEN }>()
            .unwrap();
        say(
            &peer,
            &serde_json::json!({"t": "challenge", "nonce": agentconnect_core::encoding::b64(&nonce)}),
        );
        assert_eq!(next(&mut peer).await["t"], "auth");
        say(
            &peer,
            &serde_json::json!({"t": "ready", "mailbox_id": node.mailbox()}),
        );
        node.link.wait_connected().await;
        let mut revoke = node.timer_backoff();
        assert_eq!(node.group_timer_step(&mut revoke).await, Ok(None));
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert!(seen[0].0.starts_with("DELETE ") && seen[0].0.ends_with("/invites/inv-g"));
        assert!(seen[0].1, "its secret went before the relay was asked");
        assert_eq!(
            status(&node, "inv-g"),
            None,
            "forgotten once the relay took it"
        );
        let ledger = sql(&node, |tx| {
            tx.query("SELECT COUNT(*) FROM join_ledger", &[])
        });
        assert_eq!(ledger, vec![vec![SqlValue::Integer(0)]]);
        assert_eq!(held(), 0, "and from the ledger in memory");
        node.stop().await;
    }

    /// A secret the keystore can't delete now is kept for later, with the
    /// names kept before, sorted and once each, as the Python's json.dumps
    /// writes them; a kept list that isn't one fails the pass, and the
    /// invite stays closed for the next.
    #[tokio::test(flavor = "current_thread")]
    async fn a_secret_the_keystore_cant_delete_is_kept_for_later() {
        let keys = Arc::new(Locked::default());
        keys.failing.store(true, Ordering::SeqCst);
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) =
            node_on_keys(clock, timer, Arc::clone(&keys) as Arc<dyn KeyStore>);
        let now = node.now_secs();
        node.stored(|tx| kv::set(tx, KEPT_SECRETS, r#"["z", "invite/i1"]"#))
            .unwrap();
        closed(&node, keys.as_ref(), "i1", &group, now + 60);
        let mut revoke = node.timer_backoff();
        assert_eq!(node.group_timer_step(&mut revoke).await, Ok(None));
        assert_eq!(kept(&node).as_deref(), Some(r#"["invite/i1", "z"]"#));
        assert!(keys.get("invite/i1").unwrap().is_some(), "still there");

        node.stored(|tx| kv::set(tx, KEPT_SECRETS, "{")).unwrap();
        assert_eq!(
            node.group_timer_step(&mut revoke).await,
            Err(GroupError::Corrupt(format!("kv.{KEPT_SECRETS}")))
        );
        assert_eq!(status(&node, "i1").as_deref(), Some("revoking"));
        // An empty entry is an empty list.
        node.stored(|tx| kv::set(tx, KEPT_SECRETS, "")).unwrap();
        assert_eq!(node.group_timer_step(&mut revoke).await, Ok(None));
        assert_eq!(kept(&node).as_deref(), Some(r#"["invite/i1"]"#));
        node.stop().await;
    }

    /// The timer runs a pass, then waits for a wake or the pass's due time;
    /// a pass that fails is tried again after its backoff.
    #[tokio::test(flavor = "current_thread")]
    async fn the_timer_runs_a_pass_on_a_wake_and_after_a_failure() {
        let keys = Arc::new(Locked::default());
        keys.failing.store(true, Ordering::SeqCst);
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) = node_on_keys(
            Arc::clone(&clock),
            Arc::clone(&timer),
            Arc::clone(&keys) as Arc<dyn KeyStore>,
        );
        let now = node.now_secs();
        node.stored(|tx| kv::set(tx, KEPT_SECRETS, "{")).unwrap();
        closed(&node, keys.as_ref(), "i1", &group, now + 60);
        let mut run = pin!(node.group_timer());
        assert!(poll(run.as_mut()).is_pending());
        assert_eq!(timer.waiting(), 1, "the failed pass waits out its backoff");
        assert_eq!(kept(&node).as_deref(), Some("{"));
        node.stored(|tx| kv::set(tx, KEPT_SECRETS, "[]")).unwrap();
        timer.advance(Duration::from_secs(301));
        assert!(poll(run.as_mut()).is_pending());
        assert_eq!(kept(&node).as_deref(), Some(r#"["invite/i1"]"#));
        assert_eq!(timer.waiting(), 0, "nothing due: only a wake");

        keys.failing.store(false, Ordering::SeqCst);
        closed(&node, keys.as_ref(), "i2", &group, now + 60);
        assert!(poll(run.as_mut()).is_pending(), "not woken yet");
        assert!(keys.get("invite/i2").unwrap().is_some());
        node.wake_groups();
        assert!(poll(run.as_mut()).is_pending());
        assert_eq!(keys.get("invite/i2").unwrap(), None, "the woken pass");
        node.stop().await;
    }

    /// What never reached the relay fails the pass, to be tried again; the
    /// relay's answers go by their code (a pass takes one outside the retry
    /// codes as revoked).
    #[test]
    fn a_revocation_the_relay_never_saw_fails_the_pass() {
        for local in [
            RelayError::TsNotKept("disk full".into()),
            RelayError::NotSigned("bad host".into()),
            RelayError::NotConnected("down".into()),
            RelayError::Pending("m-1".into()),
        ] {
            assert!(matches!(revoke_failure(local), RevokeFailure::Other(_)));
        }
        assert_eq!(
            revoke_failure(RelayError::Refused {
                code: "invite_not_open".into(),
                why: None,
                current_epoch: None,
                retry_after: None,
            }),
            RevokeFailure::Relay("invite_not_open".into())
        );
    }

    /// A stopped node's pass fails, and is logged by its kind alone.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stopped_nodes_pass_fails() {
        let (_dir, node, _) = node();
        node.stop().await;
        let mut revoke = node.timer_backoff();
        assert_eq!(
            node.group_timer_step(&mut revoke).await,
            Err(GroupError::Failed("stopped".into()))
        );
        // A revocation whose `ts` can't be stored never reaches the relay:
        // a failure that stops the pass, never a relay's code (which a
        // pass would take as revoked).
        let revoked = NodeInvites {
            node: &node,
            agent_cap: false,
        }
        .revoke_invite("i")
        .await;
        assert_eq!(revoked, Err(RevokeFailure::Other("stopped".into())));
        assert_eq!(kind(&GroupError::Failed("x".into())), "Failed");
        assert_eq!(kind(&GroupError::Corrupt("x".into())), "Corrupt");
        let refused = crate::errors::ApiError::new(400, "bad_request", "x");
        assert_eq!(kind(&GroupError::Refused(refused)), "Refused");
        assert_eq!(unix(-1.0), UNIX_EPOCH);
    }
}
