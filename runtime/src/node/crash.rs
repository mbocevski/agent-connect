//! The node's failpoints (ADR-004): where a test makes a step of a received
//! message or an own commit fail, or cuts the node off as a crash there
//! would. The Python engine's names (`agentconnect.failpoints`). A native
//! build has none of it: [`Node::failpoint`] does nothing there.

use super::Node;
use super::tx::InTx;
use crate::inbound::Failure;
#[cfg(any(test, feature = "testing"))]
use crate::inbound::Kind;
#[cfg(any(test, feature = "testing"))]
use crate::invites::AFTER_REGISTER;
#[cfg(any(test, feature = "testing"))]
use crate::platform::Failpoints as _;
use crate::platform::{FailpointError, Timer, Transport};

/// The node's failpoints. [`Node::hit`] takes no other name, so one added to
/// the code is added here.
#[cfg(any(test, feature = "testing"))]
pub(super) const POINTS: &[&str] = &[
    "receive.before_core",
    "receive.after_core",
    "receive.in_tx",
    "receive.after_tx",
    "receive.after_consume",
    "confirm.waiting",
    "confirm.before_core",
    "confirm.after_core",
    "confirm.in_tx",
    "confirm.after_tx",
    "confirm.after_consume",
    "welcome.before_core",
    "welcome.after_core",
    "welcome.in_tx",
    "welcome.after_tx",
    "welcome.after_consume",
    "leave_timeout.in_tx",
    "leave_timeout.after_tx",
    "revoke.in_tx",
    "revoke.after_tx",
    "erase.before_core",
    AFTER_REGISTER,
    "door.after_register",
    "listing.after_sign",
    "listing.after_post",
    "listing.in_tx",
    "listing.after_tx",
    "withdraw.after_close",
    "join_end.in_tx",
    "join_end.after_tx",
    "outbox_end.in_tx",
    "outbox_end.after_tx",
    "knock.in_tx",
    "knock.after_tx",
    "knock_send.after_core",
    "knock_approve.after_group",
    "knock_add.after_welcome",
    "knock_welcome.waiting",
    "knock_welcome.replay_waiting",
    "knock_lapse.waiting",
    "knock_welcome.before_core",
    "knock_welcome.after_core",
    "knock_welcome.in_tx",
    "knock_welcome.after_tx",
    "knock_welcome.after_consume",
    "event.after_record",
    "event.after_notify",
];

/// A crash at a failpoint is the whole node's, as a killed process's is: its
/// other workers find the databases gone and write nothing more, instead of
/// going on until the test stops the node.
#[cfg(any(test, feature = "testing"))]
struct CutOff<'a, T: Transport + 'static, M: Timer + 'static>(&'a Node<T, M>);

#[cfg(any(test, feature = "testing"))]
impl<T: Transport + 'static, M: Timer + 'static> Drop for CutOff<'_, T, M> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // Another task may hold them open for a while yet.
            if let Some(databases) = super::lock(&self.0.databases).take() {
                databases.store().cut_off_for_tests();
            }
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// **Tests only**: the node's failpoints, to arm.
    #[cfg(any(test, feature = "testing"))]
    pub fn failpoints_for_tests(&self) -> &crate::platform::ArmedFailpoints {
        &self.failpoints
    }

    /// **Tests only**: arm a failpoint of the core ([`agentconnect_core::failpoint`])
    /// for one pass: its transaction fails with a storage error, or panics.
    ///
    /// # Errors
    ///
    /// The core has no failpoint of that name; the node is stopped.
    #[cfg(any(test, feature = "testing"))]
    pub fn arm_core_for_tests(
        &self,
        name: &str,
        action: agentconnect_core::failpoint::Action,
    ) -> Result<(), String> {
        let databases = self.databases().ok_or("stopped")?;
        databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .failpoints()
            .arm(name, action, 1)
            .map_err(|e| e.to_string())
    }

    /// **Tests only**: the failpoints that fired, in order: the node's, then
    /// its core's as `core.<point>` (none once the node is cut off).
    #[cfg(any(test, feature = "testing"))]
    pub fn fired_for_tests(&self) -> Vec<String> {
        let mut fired = self.failpoints.fired();
        if let Some(databases) = self.databases() {
            let core = databases
                .client()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .failpoints()
                .fired();
            fired.extend(core.into_iter().map(|p| format!("core.{p}")));
        }
        fired
    }

    /// Pass the failpoint `name`.
    ///
    /// # Errors
    ///
    /// In a test that armed it to fail.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn hit(&self, name: &str) -> Result<(), FailpointError> {
        let _cut = CutOff(self);
        self.failpoints.hit(name)
    }

    /// No failpoints: a native build.
    #[cfg(not(any(test, feature = "testing")))]
    #[inline]
    #[allow(clippy::unnecessary_wraps, clippy::unused_self)]
    pub(super) fn hit(&self, _name: &str) -> Result<(), FailpointError> {
        Ok(())
    }

    /// Pass the failpoint `<path>.<step>`.
    ///
    /// # Errors
    ///
    /// In a test that armed it to fail: a transient failure.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn failpoint(&self, path: &str, step: &str) -> Result<(), Failure> {
        self.hit(&format!("{path}.{step}")).map_err(|_| Failure {
            kind: Kind::Transient,
            group_id: None,
            reason: "FailpointError".into(),
        })
    }

    /// No failpoints: a native build.
    #[cfg(not(any(test, feature = "testing")))]
    #[inline]
    #[allow(clippy::unnecessary_wraps, clippy::unused_self)]
    pub(super) fn failpoint(&self, _path: &str, _step: &str) -> Result<(), Failure> {
        Ok(())
    }
}

impl<T: Transport + 'static, M: Timer + 'static> InTx<'_, T, M> {
    /// The failpoints around the transaction's commit: `<path>.in_tx` now,
    /// at the end of its body, and `<path>.after_tx` right after the commit:
    /// a crash there comes before anything that follows the commit, a
    /// failure is answered once that has run ([`Node::transact`]).
    ///
    /// # Errors
    ///
    /// As [`Node::failpoint`].
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn failpoints(&self, path: &str) -> Result<(), Failure> {
        self.node.failpoint(path, "in_tx")?;
        self.after_tx.replace(Some(path.to_owned()));
        Ok(())
    }

    /// [`InTx::failpoints`] of `leave_timeout`, if the group's leave timed
    /// out in this transaction: its row, active before, is `left`.
    ///
    /// # Errors
    ///
    /// As [`Node::failpoint`]; the row's read failed.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn leave_timeout_failpoints(&self, group_id: &str) -> Result<(), Failure> {
        let group = self.stored(|tx| crate::store::groups::get(tx, group_id))?;
        if group.is_some_and(|g| g.status == "left") {
            self.failpoints("leave_timeout")?;
        }
        Ok(())
    }

    /// No failpoints: a native build.
    #[cfg(not(any(test, feature = "testing")))]
    #[inline]
    #[allow(clippy::unnecessary_wraps, clippy::unused_self)]
    pub(super) fn failpoints(&self, _path: &str) -> Result<(), Failure> {
        Ok(())
    }

    /// No failpoints: a native build, which doesn't read the row either.
    #[cfg(not(any(test, feature = "testing")))]
    #[inline]
    #[allow(clippy::unnecessary_wraps, clippy::unused_self)]
    pub(super) fn leave_timeout_failpoints(&self, _group_id: &str) -> Result<(), Failure> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use crate::node::Task;
    use crate::node::test_support::{node, node_on};
    use crate::platform::{Action, FakeClock, ManualTimer, TokioSpawn};

    /// A crash cuts the whole node off, not only the worker it hits: no
    /// other writes after it. A failure doesn't.
    #[tokio::test(flavor = "current_thread")]
    async fn a_crash_leaves_the_other_workers_no_databases() {
        let (_dir, node, _) = node();
        let points = node.failpoints_for_tests();
        points.arm("receive.after_tx", Action::Error, 1).unwrap();
        assert!(node.failpoint("receive", "after_tx").is_err());
        assert!(node.databases().is_some());
        points.arm("receive.after_tx", Action::Crash, 1).unwrap();
        assert!(node.failpoint("receive", "after_core").is_ok());
        assert!(node.databases().is_some());
        let crashed = catch_unwind(AssertUnwindSafe(|| node.failpoint("receive", "after_tx")));
        assert!(crashed.is_err());
        assert!(node.databases().is_none());
        assert_eq!(points.fired(), ["receive.after_tx", "receive.after_tx"]);
    }

    /// Nor does a worker write while another still holds the databases open.
    #[tokio::test(flavor = "current_thread")]
    async fn a_crash_ends_the_store_whoever_still_holds_it() {
        use crate::node::storage::NodeStorage;
        use crate::platform::Storage as _;
        let (_dir, node, _) = node();
        let held = node.databases().unwrap();
        let worker = NodeStorage::new(&held);
        assert!(worker.transaction(|_| Ok(())).is_ok());
        node.failpoints_for_tests()
            .arm("receive.after_tx", Action::Crash, 1)
            .unwrap();
        let crashed = catch_unwind(AssertUnwindSafe(|| node.failpoint("receive", "after_tx")));
        assert!(crashed.is_err());
        let mut ran = false;
        let write = worker.transaction(|_| {
            ran = true;
            Ok(())
        });
        assert!(write.is_err());
        assert!(held.store().transaction(|_| Ok(())).is_err());
        assert!(!ran);
    }

    /// An armed failpoint of the core fires once, in the core's own
    /// transaction, and is listed after the node's. A name the core doesn't
    /// have arms nothing, and a stopped node has no core to arm.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failpoint_of_the_core_fires_once_and_is_listed_as_the_cores() {
        use agentconnect_core::failpoint::Action as CoreAction;
        const POINT: &str = "confirm.after_merge";
        let (_dir, node, group) = node();
        assert!(
            node.arm_core_for_tests("receive.after_tx", CoreAction::Error)
                .is_err(),
            "the node's name, not the core's"
        );
        node.arm_core_for_tests(POINT, CoreAction::Error).unwrap();
        let points = node.failpoints_for_tests();
        points.arm("receive.after_tx", Action::Error, 1).unwrap();
        {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            let gid = agentconnect_core::encoding::b64_decode(&group, "group_id").unwrap();
            let mut g = client.load_group(&gid).unwrap().unwrap();
            let out = g.update(&client).unwrap();
            assert!(g.confirm_pending_commit(&client, &out.msg_id).is_err());
            let mut g = client.load_group(&gid).unwrap().unwrap();
            assert!(g.has_pending_commit(), "rolled back");
            g.confirm_pending_commit(&client, &out.msg_id).unwrap();
        }
        assert!(node.failpoint("receive", "after_tx").is_err());
        assert_eq!(
            node.fired_for_tests(),
            ["receive.after_tx", "core.confirm.after_merge"]
        );
        node.stop().await;
        assert_eq!(
            node.arm_core_for_tests(POINT, CoreAction::Error),
            Err("stopped".into())
        );
        assert_eq!(node.fired_for_tests(), ["receive.after_tx"]);
    }

    /// The invite's failpoint fails its creation where it is armed.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failure_armed_after_the_invite_is_registered_is_the_creations() {
        use crate::invites::{AFTER_REGISTER, InviteApiHost as _};
        let (_dir, node, _) = node();
        node.failpoints_for_tests()
            .arm(AFTER_REGISTER, Action::Error, 1)
            .unwrap();
        let host = node.invites_host();
        assert!(host.hit(AFTER_REGISTER).is_err());
        assert!(host.hit(AFTER_REGISTER).is_ok());
    }

    /// The node starts a crashed worker again by itself only once its clock
    /// has moved: a scenario that leaves the clock alone restarts the node
    /// first.
    #[tokio::test(flavor = "current_thread")]
    async fn a_crashed_worker_isnt_started_again_while_the_clock_stands_still() {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, _) = node_on(clock, Arc::clone(&timer));
        let node = Arc::new(node);
        node.failpoints_for_tests()
            .arm("receive.after_core", Action::Crash, 1)
            .unwrap();
        let starts = Arc::new(AtomicUsize::new(0));
        let (counted, crashing) = (Arc::clone(&starts), Arc::clone(&node));
        node.spawn_worker(
            &TokioSpawn::new(tokio::runtime::Handle::current()),
            "inbound",
            move || -> Task {
                counted.fetch_add(1, Ordering::SeqCst);
                let node = Arc::clone(&crashing);
                Box::pin(async move {
                    let _ = node.failpoint("receive", "after_core");
                    std::future::pending::<()>().await;
                })
            },
        );
        let turns = async || {
            for _ in 0..1_000 {
                tokio::task::yield_now().await;
            }
        };
        turns().await;
        assert_eq!(node.failpoints_for_tests().fired(), ["receive.after_core"]);
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        timer.advance(Duration::from_secs(61));
        turns().await;
        assert_eq!(starts.load(Ordering::SeqCst), 2);
        node.stop().await;
    }
}
