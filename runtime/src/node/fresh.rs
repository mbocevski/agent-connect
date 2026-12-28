//! Freshness's reads on the node (SPEC 9.5, ADR-009): whether a group is
//! stale for this instance now, and whether the outbox holds a row while it
//! is, over the store as a transaction sees it. The local API's routes (the
//! human's introduce route asks before sending) and the outbox ask here.
//!
//! The freshness timer runs here too ([`Node::fresh_worker`]): each pass is
//! one transaction, over [`FreshTx`], the host the commit hooks
//! ([`freshness::after_commit`], [`freshness::entered_epoch`]) take as
//! well. A beacon is queued through the node's send path as the daemon's
//! own message, and the timer's and the outbox's wakes run only once the
//! pass commits.
//!
//! An answer the store can't give is stale, or held: never fresh. A store
//! that fails, or a stored state or policy this runtime wouldn't write,
//! holds the group's content back rather than letting it out.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agentconnect_core::clock::Clock;
use agentconnect_core::identity::Instance;
use tokio::sync::Notify;

use super::Node;
use super::apply::run_to_end;
use super::inbound::storage;
use super::send::Queued;
use super::tx::InTx;
use crate::after_commit;
use crate::backoff::Backoff;
use crate::freshness::{self, BEACON, FreshHost, FreshRead, SendError, TimerHost};
use crate::inbound::{BoxFuture, Failure};
use crate::platform::{Storage as _, StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::send::Message;
use crate::store::outbox::{self, OutboxRow};
use crate::store::{GroupRow, MemberRow, groups, kv, members, membership};

/// Freshness's view of the store, through a transaction.
pub(super) struct View<'t> {
    tx: &'t dyn Tx,
    me: String,
    instance_id_hex: String,
    unix_millis: u64,
}

impl<'t> View<'t> {
    fn new(tx: &'t dyn Tx, me: String, instance: &Instance, clock: &dyn Clock) -> Self {
        Self {
            tx,
            me,
            instance_id_hex: instance.cert().instance_id_hex(),
            unix_millis: clock.unix_millis(),
        }
    }
}

impl FreshRead for View<'_> {
    fn kv_get(&self, key: &str) -> Result<Option<String>, StorageError> {
        kv::get(self.tx, key)
    }
    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, StorageError> {
        groups::get(self.tx, group_id)
    }
    fn groups(&self) -> Result<Vec<GroupRow>, StorageError> {
        groups::all(self.tx)
    }
    fn members(&self, group_id: &str) -> Result<Vec<MemberRow>, StorageError> {
        members::of(self.tx, group_id)
    }
    fn me(&self) -> String {
        self.me.clone()
    }
    fn instance_id_hex(&self) -> String {
        self.instance_id_hex.clone()
    }
    #[allow(clippy::cast_precision_loss)] // milliseconds since 1970
    fn now(&self) -> f64 {
        self.unix_millis as f64 / 1000.0
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Freshness's view of the store through `tx`, at the node's time now.
    pub(super) fn fresh_view<'t>(&self, tx: &'t dyn Tx) -> View<'t> {
        View::new(tx, self.me(), &self.instance, &*self.clock)
    }

    /// Whether the group is stale for this instance now (SPEC 9.5,
    /// `Freshness.is_stale`), read in a transaction of its own: what the
    /// human's introduce route asks before sending. Fails closed: a group
    /// this instance doesn't hold, a store that fails or can't be read, and a
    /// stopped node are stale. So a route checks that the group is known
    /// before it asks, and refuses an unknown one as unknown.
    #[must_use]
    pub fn is_stale(&self, group_id: &str) -> bool {
        let Some(databases) = self.databases() else {
            return true;
        };
        strict(
            databases
                .store()
                .transaction(|tx| Ok(self.is_stale_in(&*tx, group_id))),
        )
    }

    /// [`Self::is_stale`] in the caller's transaction `tx`.
    #[must_use]
    pub fn is_stale_in(&self, tx: &dyn Tx, group_id: &str) -> bool {
        let view = self.fresh_view(tx);
        match view.group(group_id) {
            Ok(None) | Err(_) => true,
            Ok(Some(group)) => freshness::is_stale(&view, &group).unwrap_or(true),
        }
    }

    /// Whether the outbox holds `row` of `group` back while the group isn't
    /// confirmed ([`crate::resync::goes_unconfirmed`]) or is
    /// stale (`Freshness.holds`), in the caller's transaction `tx`, judged
    /// by the group as `tx` reads it, never the row the caller read before
    /// (`freshness` may have been turned on since). Fails closed: a group this
    /// instance doesn't hold (gone since `group` was read), or an answer the
    /// store can't give, holds it.
    #[must_use]
    pub fn holds_in(&self, tx: &dyn Tx, row: &OutboxRow, group: &GroupRow) -> bool {
        if membership::is_unconfirmed(tx, &group.group_id).unwrap_or(true)
            && !crate::resync::goes_unconfirmed(row)
        {
            return true;
        }
        let view = self.fresh_view(tx);
        match view.group(&group.group_id) {
            Ok(Some(now)) => freshness::holds(&view, row, &now).unwrap_or(true),
            Ok(None) | Err(_) => true,
        }
    }
}

/// What the freshness timer keeps on the node: its plan, and its wake.
#[derive(Default)]
pub(super) struct FreshState {
    /// This instance's own beacons (`FreshnessService`'s timer): shared
    /// with a pass's rollback, which puts its plan back.
    timer: Arc<freshness::Timer>,
    /// Wakes the timer ([`Node::fresh_worker`]).
    pub(super) wake: Arc<Notify>,
}

/// Freshness's host over one of the node's transactions ([`TimerHost`]):
/// what it reads and writes is the transaction's, its events are told and
/// its wakes (the timer's, the outbox's) run only once it commits. Each
/// call borrows the transaction for itself only, so a beacon is queued
/// through the node's own send path on the same transaction.
pub(super) struct FreshTx<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    me: String,
    instance_id_hex: String,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> FreshTx<'b, 'a, T, M> {
    pub(super) fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self {
            t,
            me: t.node.me(),
            instance_id_hex: t.node.instance.cert().instance_id_hex(),
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> FreshRead for FreshTx<'_, '_, T, M> {
    fn kv_get(&self, key: &str) -> Result<Option<String>, StorageError> {
        kv::get(&**self.t.lend(), key)
    }
    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, StorageError> {
        groups::get(&**self.t.lend(), group_id)
    }
    fn groups(&self) -> Result<Vec<GroupRow>, StorageError> {
        groups::all(&**self.t.lend())
    }
    fn members(&self, group_id: &str) -> Result<Vec<MemberRow>, StorageError> {
        members::of(&**self.t.lend(), group_id)
    }
    fn me(&self) -> String {
        self.me.clone()
    }
    fn instance_id_hex(&self) -> String {
        self.instance_id_hex.clone()
    }
    #[allow(clippy::cast_precision_loss)] // milliseconds since 1970
    fn now(&self) -> f64 {
        self.t.node.clock.unix_millis() as f64 / 1000.0
    }
}

impl<T: Transport + 'static, M: Timer + 'static> FreshHost for FreshTx<'_, '_, T, M> {
    fn kv_set(&self, key: &str, value: &str) -> Result<(), StorageError> {
        kv::set(&mut **self.t.lend(), key, value)
    }

    /// Recorded in the transaction, told once it commits.
    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        cause: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let emitted = self.t.emit(Some(group_id), kind, Some(cause), &data);
        Box::pin(async move { emitted })
    }

    /// Once the transaction commits.
    fn wake_outbox(&self) {
        self.t.wake_outbox();
    }
}

impl<T: Transport + 'static, M: Timer + 'static> FreshTx<'_, '_, T, M> {
    /// The group is confirmed: this instance says so with a beacon, which others
    /// who came back may be waiting for, whether or not the policy sets
    /// `freshness`. Queued in the transaction that confirms, so it isn't lost.
    /// One that waits already does.
    pub(super) fn owe_beacon(&self, group_id: &str) -> Result<(), Failure> {
        if self.t.stored(|tx| outbox::beacon_waits(tx, group_id))? {
            return Ok(());
        }
        match self.send_internal(group_id, BEACON, &freshness::unsealed_beacon()) {
            Ok(_) => Ok(()),
            Err(SendError::Refused(code)) => {
                tracing::info!(code = %code, "beacon_not_sent");
                Ok(())
            }
            Err(SendError::Failed(failure)) => Err(failure),
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> TimerHost for FreshTx<'_, '_, T, M> {
    /// Once the transaction commits: one rolled back wakes nothing.
    fn wake(&self) {
        let wake = Arc::clone(&self.t.node.fresh.wake);
        after_commit::after_commit(Box::new(move || wake.notify_one()));
    }

    fn anchor_seen(&self, group_id: &str) -> Result<(), Failure> {
        super::way_back::settle_unconfirmed(self.t, group_id)
    }

    fn outbox_state_of(&self, msg_id: &str) -> Result<Option<String>, StorageError> {
        outbox::state_of(&**self.t.lend(), msg_id)
    }

    /// The node's send path, on this transaction, as the daemon's own
    /// message (`send_message(..., internal=True)`): the policy clears it
    /// as it does any internal message. A refusal is its code; anything
    /// else fails the group's step. No beacon goes to a group that this
    /// instance came back to and that isn't confirmed.
    fn send_internal(&self, group_id: &str, kind: &str, body: &Json) -> Result<String, SendError> {
        let unconfirmed = self.t.stored(|tx| membership::is_unconfirmed(tx, group_id));
        if kind == BEACON && unconfirmed.map_err(SendError::Failed)? {
            return Err(SendError::Refused("resync_unconfirmed".to_owned()));
        }
        let m = Message {
            group_id: group_id.to_owned(),
            body: body.clone(),
            to: None,
            kind: kind.to_owned(),
            origin: "agent".to_owned(),
            reply_to: None,
            internal: true,
            addressee: None,
            floor_grant: false,
            daemon_control: false,
            instance: None,
        };
        match self.t.queue_message(&m) {
            Ok(Queued::Done(msg_id, _)) => Ok(msg_id),
            Ok(Queued::Refused(refusal)) => Err(SendError::Refused(refusal.code)),
            Err(failure) => Err(SendError::Failed(failure)),
        }
    }

    /// From the node's backoff randomness, as the Python draws from
    /// `Options.backoff_rng`.
    fn uniform(&self, low: f64, high: f64) -> f64 {
        low + (high - low) * super::outbox::unit(&self.t.node.backoff_rng)
    }
}

/// The time `due` (unix seconds) names, if it is one the clock can read.
fn due_at(due: f64) -> Option<SystemTime> {
    let since = Duration::try_from_secs_f64(due.max(0.0)).ok()?;
    UNIX_EPOCH.checked_add(since)
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// One pass of the freshness timer ([`freshness::Timer::step`]) in a
    /// transaction of its own: the beacons that are due queued, each
    /// group's freshness settled as credits lapse; when to come back.
    ///
    /// # Errors
    ///
    /// The store's, reading the groups, or committing: nothing of the pass
    /// is kept, and nothing it woke is woken.
    pub(super) fn fresh_step(&self) -> Result<Option<f64>, Failure> {
        self.transact(None, |t| self.fresh_pass(t))
    }

    /// [`Node::fresh_step`] in the caller's transaction `t`: if it doesn't
    /// commit, the timer's plan goes back to where it was before the pass,
    /// so a beacon the pass queued and lost is due again at once, not an
    /// interval later.
    pub(super) fn fresh_pass(&self, t: &InTx<'_, T, M>) -> Result<Option<f64>, Failure> {
        let (timer, mark) = (Arc::clone(&self.fresh.timer), self.fresh.timer.mark());
        after_commit::on_rollback(Box::new(move || timer.back_to(mark)));
        let host = FreshTx::new(t);
        run_to_end(self.fresh.timer.step(&host)).unwrap_or_else(|| Err(storage("suspended")))
    }

    /// The freshness timer (`FreshnessService.run`): a pass, then a sleep
    /// until the time it returned or a wake, whichever comes first (only a
    /// wake when it returned none), until the node stops. A pass that fails
    /// is logged by its kind only and tried again after a backoff (1 s up
    /// to 300 s), or at a wake before then.
    pub(super) async fn fresh_worker(&self) {
        let mut backoff = Backoff::new(
            1.0,
            300.0,
            Backoff::DEFAULT_FACTOR,
            super::child(&self.backoff_rng),
        )
        .expect("constant settings");
        loop {
            let woken = self.fresh.wake.notified();
            let due = match self.fresh_step() {
                Ok(due) => {
                    backoff.reset();
                    due.and_then(due_at)
                }
                Err(failure) => {
                    tracing::warn!(kind = ?failure.kind, "freshness_timer_failed");
                    Some(self.clock.now() + backoff.next_duration())
                }
            };
            match due {
                Some(at) => {
                    tokio::select! {
                        () = woken => {}
                        () = self.timer.sleep_until(at) => {}
                    }
                }
                None => woken.await,
            }
        }
    }
}

/// A freshness answer the store couldn't give is the strict one: stale,
/// or held.
fn strict(answer: Result<bool, StorageError>) -> bool {
    answer.unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::Value;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::config::Config;
    use crate::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
    use crate::identity::Seeded;
    use crate::node::Options;
    use crate::platform::{
        FakeClock, KeyStore, MemoryKeyStore, NativeTransport, SqlValue, TokioTimer,
    };
    use crate::pyjson::{self, Json};

    type Native = Node<NativeTransport, TokioTimer>;

    /// The clock's time, in seconds.
    const NOW: u64 = 482_136 * 3_600;

    /// A node over a copy of the Python runtime's data directory; its
    /// group's id.
    fn node() -> (tempfile::TempDir, Native, String) {
        let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata");
        let expected: Value =
            serde_json::from_str(&std::fs::read_to_string(testdata.join("data-dir.json")).unwrap())
                .unwrap();
        let dir = tempfile::tempdir().unwrap();
        for name in [MLS_DB, DAEMON_DB] {
            std::fs::copy(testdata.join("data-dir").join(name), dir.path().join(name)).unwrap();
        }
        let keys = Arc::new(MemoryKeyStore::new());
        keys.put(
            DB_KEY,
            &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
        )
        .unwrap();
        let mut cfg = Config::from_tables(
            &serde_json::Map::new(),
            false,
            Path::new("/c/config.toml"),
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
        cfg.data_dir = dir.path().to_owned();
        cfg.relay_url = "ws://127.0.0.1:9".into();
        cfg.relay_host = "relay.test".into();
        let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Duration::from_secs(NOW)));
        let node = Node::open(
            &cfg,
            Arc::clone(&keys) as Arc<dyn KeyStore>,
            clock,
            Arc::new(TokioTimer),
            Arc::new(NativeTransport::new().unwrap()),
            Options {
                testing: Some(Seeded::new(expected["seed"].as_u64().unwrap())),
                ..Options::default()
            },
        )
        .unwrap();
        (dir, node, expected["group_id"].as_str().unwrap().to_owned())
    }

    fn execute<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        sql: &str,
        params: &[SqlValue],
    ) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(sql, params))
            .unwrap();
    }

    fn text(s: &str) -> SqlValue {
        SqlValue::Text(s.to_owned())
    }

    /// The group's `freshness`, as stored.
    fn freshness<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        fresh: &str,
    ) {
        execute(
            node,
            "UPDATE groups SET policy = json_set(policy, '$.freshness', json(?)) WHERE group_id = ?",
            &[text(fresh), text(group)],
        );
    }

    /// A peer in the group, heard until `until`: `stale` as stored.
    fn heard<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        until: u64,
        stale: bool,
    ) {
        execute(
            node,
            "INSERT INTO members (group_id, identity, role, instances) VALUES (?, 'ac:v0:peer', 'member', '[]')",
            &[text(group)],
        );
        credit(node, group, until, stale, 1);
    }

    /// The peer's credit, until `until`: `stale` and `turns` as stored.
    fn credit<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        until: u64,
        stale: bool,
        turns: i64,
    ) {
        let stored = format!(
            r#"{{"ahead": [], "countable": ["ac:v0:peer"], "credits": {{"ac:v0:peer": {until}.0}}, "entered": null, "members": ["ac:v0:peer"], "newcomers": {{}}, "stale": {stale}, "turns": {turns}}}"#
        );
        execute(
            node,
            "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
            &[text(&format!("freshness/{group}")), text(&stored)],
        );
    }

    fn group_row(node: &Native, group: &str) -> GroupRow {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| groups::get(tx, group))
            .unwrap()
            .unwrap()
    }

    fn app_row(group: &str) -> OutboxRow {
        let inner = Json::Object(vec![("kind".into(), Json::String("a2a.message".into()))]);
        OutboxRow {
            seq: 1,
            kind: "app".into(),
            group_id: Some(group.into()),
            payload: Json::Object(vec![("inner".into(), inner)]),
            state: "queued".into(),
        }
    }

    fn holds(node: &Native, group: &str) -> bool {
        let row = group_row(node, group);
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| Ok(node.holds_in(&*tx, &app_row(group), &row)))
            .unwrap()
    }

    /// Without `freshness`: not stale, and nothing held.
    #[tokio::test]
    async fn a_group_without_freshness_is_not_stale() {
        let (_dir, node, group) = node();
        assert!(!node.is_stale(&group));
        assert!(!holds(&node, &group));
    }

    /// With `freshness`: stale until heard (its content held), fresh while
    /// a credit runs, stale again once it lapses.
    #[tokio::test]
    async fn a_group_is_stale_until_heard_and_once_its_credit_lapses() {
        let (_dir, node, group) = node();
        freshness(&node, &group, r#"{"interval": 60, "identities": 1}"#);
        assert!(node.is_stale(&group), "stale from the start");
        assert!(holds(&node, &group));
        heard(&node, &group, NOW + 30, false);
        assert!(!node.is_stale(&group), "heard");
        assert!(!holds(&node, &group));
        let (_dir, node, group) = self::node();
        freshness(&node, &group, r#"{"interval": 60, "identities": 1}"#);
        heard(&node, &group, NOW - 1, false);
        assert!(node.is_stale(&group), "its credit lapsed");
    }

    /// What the store can't answer is stale, and held: a stored policy or
    /// state this runtime wouldn't write, or a stopped node.
    #[tokio::test]
    async fn what_cant_be_read_is_stale_and_held() {
        let (_dir, node, group) = node();
        freshness(&node, &group, r#"{"interval": 60}"#);
        assert!(node.is_stale(&group), "a policy without its identities");
        assert!(holds(&node, &group));
        let (_dir, node, group) = self::node();
        freshness(&node, &group, r#"{"interval": 60, "identities": 1}"#);
        execute(
            &node,
            "INSERT OR REPLACE INTO kv (key, value) VALUES (?, 'not json')",
            &[text(&format!("freshness/{group}"))],
        );
        assert!(node.is_stale(&group), "a state that isn't one");
        assert!(holds(&node, &group));
        node.stop().await;
        assert!(node.is_stale(&group), "a stopped node");
    }

    /// A group this instance doesn't hold is stale, and held: unknown, or
    /// gone since its row was read.
    #[tokio::test]
    async fn a_group_this_instance_doesnt_hold_is_stale_and_held() {
        let (_dir, node, group) = node();
        assert!(node.is_stale("no such group"));
        let row = group_row(&node, &group);
        execute(
            &node,
            "DELETE FROM groups WHERE group_id = ?",
            &[text(&group)],
        );
        let store = node.databases().unwrap();
        let held = store
            .store()
            .transaction(|tx| {
                Ok((
                    node.is_stale_in(&*tx, &group),
                    node.holds_in(&*tx, &app_row(&group), &row),
                ))
            })
            .unwrap();
        assert_eq!(held, (true, true));
    }

    /// A group row read before `freshness` was turned on doesn't let content
    /// out: the hold reads the group as its own transaction sees it.
    #[tokio::test]
    async fn a_group_row_read_before_freshness_doesnt_let_content_out() {
        let (_dir, node, group) = node();
        let before = group_row(&node, &group);
        freshness(&node, &group, r#"{"interval": 60, "identities": 1}"#);
        let store = node.databases().unwrap();
        let held = store
            .store()
            .transaction(|tx| Ok(node.holds_in(&*tx, &app_row(&group), &before)))
            .unwrap();
        assert!(
            held,
            "stale now, so held, whatever the row read before says"
        );
    }

    /// A store transaction that fails (to begin, or to commit) answers stale,
    /// never fresh.
    #[test]
    fn a_failed_transaction_is_stale() {
        assert!(strict(Err(StorageError::Backend("begin failed".into()))));
        assert!(!strict(Ok(false)));
        assert!(strict(Ok(true)));
    }

    /// The view reads what the transaction holds: the node's groups, and
    /// this instance's id as its certificate names it.
    #[tokio::test]
    async fn the_view_lists_the_groups_and_names_this_instance() {
        let (_dir, node, group) = node();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                let view = node.fresh_view(&*tx);
                let ids: Vec<String> = view.groups()?.into_iter().map(|g| g.group_id).collect();
                assert_eq!(ids, std::slice::from_ref(&group));
                assert_eq!(
                    view.instance_id_hex(),
                    node.instance.cert().instance_id_hex()
                );
                Ok(())
            })
            .unwrap();
    }

    // -- the timer -----------------------------------------------------------

    use crate::freshness::State;
    use crate::node::test_support::node_on;
    use crate::platform::{ManualTimer, TokioSpawn};

    /// `freshness = {interval: 60, identities: 1}`.
    const ON: &str = r#"{"interval": 60, "identities": 1}"#;

    fn rows<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        sql: &str,
        params: &[SqlValue],
    ) -> Vec<Vec<SqlValue>> {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query(sql, params))
            .unwrap()
    }

    /// The beacons queued, oldest first: each one's id, state and body.
    fn beacons<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
    ) -> Vec<(String, String, Value)> {
        rows(
            node,
            "SELECT json_extract(payload, '$.msg_id'), state, \
             json_extract(payload, '$.inner.body') FROM outbox \
             WHERE json_extract(payload, '$.inner.kind') = ? ORDER BY seq",
            &[text(BEACON)],
        )
        .into_iter()
        .map(|row| match &row[..] {
            [
                SqlValue::Text(id),
                SqlValue::Text(state),
                SqlValue::Text(body),
            ] => (
                id.clone(),
                state.clone(),
                serde_json::from_str(body).unwrap(),
            ),
            other => panic!("not a beacon: {other:?}"),
        })
        .collect()
    }

    /// The group's events of `kind`, oldest first: their data.
    fn told<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        kind: &str,
    ) -> Vec<Value> {
        rows(
            node,
            "SELECT data FROM events WHERE group_id = ? AND type = ? ORDER BY seq",
            &[text(group), text(kind)],
        )
        .into_iter()
        .map(|row| match &row[..] {
            [SqlValue::Text(data)] => serde_json::from_str(data).unwrap(),
            other => panic!("no data: {other:?}"),
        })
        .collect()
    }

    /// The group's stored freshness.
    fn state<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>, group: &str) -> State {
        match &rows(
            node,
            "SELECT value FROM kv WHERE key = ?",
            &[text(&format!("freshness/{group}"))],
        )[..]
        {
            [row] => match &row[..] {
                [SqlValue::Text(raw)] => State::from_json(raw).unwrap(),
                other => panic!("not a state: {other:?}"),
            },
            other => panic!("no state: {other:?}"),
        }
    }

    #[allow(clippy::cast_precision_loss)] // milliseconds since 1970
    fn secs(clock: &FakeClock) -> f64 {
        clock.unix_millis() as f64 / 1000.0
    }

    /// Move `clock` on to `due` (unix seconds), to the millisecond.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // ahead
    fn to(clock: &FakeClock, due: f64) {
        let ms = ((due - secs(clock)) * 1000.0).ceil();
        assert!(ms >= 0.0, "{due} is past");
        clock.advance(Duration::from_millis(ms as u64));
    }

    /// A node with the group's `freshness` on, on `clock`.
    fn on(clock: &Arc<FakeClock>) -> (tempfile::TempDir, Native, String) {
        let (dir, node, group) = node_on(Arc::clone(clock), Arc::new(TokioTimer));
        freshness(&node, &group, ON);
        (dir, node, group)
    }

    fn clock() -> Arc<FakeClock> {
        Arc::new(FakeClock::new(Duration::from_secs(NOW)))
    }

    /// A group with `freshness` gets its first beacon soon after the start
    /// (within a quarter of the interval) and none before; it is queued as
    /// the daemon's own `control.beacon` (the send path refuses any other),
    /// its body filled only as it is sealed.
    #[tokio::test]
    async fn a_beacon_is_queued_at_its_due_time_and_none_before() {
        let clock = clock();
        let (_dir, node, group) = on(&clock);
        let start = secs(&clock);
        let due = node.fresh_step().unwrap().unwrap();
        assert!(start < due && due <= start + 15.0, "{due}");
        assert_eq!(node.fresh.timer.next_beacon(&group), Some(due));
        assert_eq!(beacons(&node).len(), 0, "none before its time");
        to(&clock, due - 0.001);
        assert_eq!(node.fresh_step().unwrap(), Some(due), "still not due");
        assert_eq!(beacons(&node).len(), 0);
        to(&clock, due);
        node.fresh_step().unwrap();
        let queued = beacons(&node);
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].1, "queued");
        assert_eq!(queued[0].2, serde_json::json!({"epoch": 0, "at": 0}));
    }

    /// Each next beacon is planned at a random point between half the
    /// interval and the interval after the last; one still queued isn't
    /// queued again, and once it went the next one is.
    #[tokio::test]
    async fn the_next_beacon_is_within_the_interval_and_one_waits_at_a_time() {
        let clock = clock();
        let (_dir, node, group) = on(&clock);
        let due = node.fresh_step().unwrap().unwrap();
        to(&clock, due);
        node.fresh_step().unwrap();
        let mut planned = Vec::new();
        for _ in 0..3 {
            let now = secs(&clock);
            let next = node.fresh.timer.next_beacon(&group).unwrap();
            assert!(
                now + 30.0 <= next && next <= now + 60.0,
                "{next} after {now}"
            );
            planned.push(next - now);
            to(&clock, next);
            node.fresh_step().unwrap();
            assert_eq!(beacons(&node).len(), 1, "the first still waits");
        }
        assert!(
            planned.windows(2).any(|w| (w[0] - w[1]).abs() > 1e-9),
            "random points"
        );
        execute(&node, "UPDATE outbox SET state = 'done'", &[]);
        to(&clock, node.fresh.timer.next_beacon(&group).unwrap());
        node.fresh_step().unwrap();
        let queued = beacons(&node);
        assert_eq!(queued.len(), 2, "the next one, once the first went");
        assert_ne!(queued[0].0, queued[1].0);
    }

    /// Stale from the start (told), fresh while a peer's credit runs, stale
    /// again once it lapses (told, as the Python tells it: the reason, how
    /// many were heard and how many are needed), and fresh again once heard
    /// (told, and the outbox woken to send what it held).
    #[tokio::test]
    #[allow(clippy::cast_precision_loss)] // seconds
    async fn a_group_turns_stale_as_its_credits_lapse_and_fresh_once_heard() {
        let clock = clock();
        let (_dir, node, group) = on(&clock);
        node.fresh_step().unwrap();
        assert_eq!(
            told(&node, &group, "group_stale"),
            [serde_json::json!({"reason": "too_few_identities", "heard": 0, "needed": 1})]
        );
        assert_eq!(state(&node, &group).turns, 1);
        // A peer heard until 30 s from now: fresh, and the credit's end is
        // a time to come back.
        let (_dir, node, group) = on(&clock);
        let start = clock.unix_millis() / 1000;
        heard(&node, &group, start + 30, false);
        let due = node.fresh_step().unwrap().unwrap();
        assert!(due <= (start + 30) as f64);
        assert!(!state(&node, &group).stale);
        assert_eq!(told(&node, &group, "group_stale").len(), 0);
        to(&clock, (start + 31) as f64);
        node.fresh_step().unwrap();
        let lapsed = state(&node, &group);
        assert!(lapsed.stale, "its credit lapsed");
        assert_eq!(lapsed.turns, 2);
        assert_eq!(
            told(&node, &group, "group_stale"),
            [serde_json::json!({"reason": "too_few_heard", "heard": 0, "needed": 1})]
        );
        // Heard again.
        let wakes = node.outbox_wakes();
        credit(&node, &group, start + 300, true, 2);
        node.fresh_step().unwrap();
        assert!(!state(&node, &group).stale);
        assert_eq!(
            told(&node, &group, "group_fresh"),
            [serde_json::json!({"reason": "heard"})]
        );
        assert!(node.outbox_wakes() > wakes, "the outbox sends what it held");
    }

    /// One group whose step fails (a stored state this runtime wouldn't
    /// write) stops none of the others; it is tried again after
    /// `RETRY_SECS`.
    #[tokio::test]
    async fn a_failed_group_is_tried_again_and_the_others_still_step() {
        let clock = clock();
        let (_dir, node, group) = on(&clock);
        execute(
            &node,
            "INSERT INTO groups (group_id, name, purpose, policy, adapter, created_at, \
             last_own_commit_at) VALUES ('g-2', '', '', json_object('freshness', json(?)), '', 0, 0)",
            &[text(ON)],
        );
        execute(
            &node,
            "INSERT INTO kv (key, value) VALUES ('freshness/g-2', 'not json')",
            &[],
        );
        let start = secs(&clock);
        let due = node.fresh_step().unwrap().unwrap();
        assert!(due <= start + freshness::RETRY_SECS);
        assert_eq!(told(&node, &group, "group_stale").len(), 1, "stepped");
        assert!(node.fresh.timer.next_beacon(&group).is_some());
        assert_eq!(told(&node, "g-2", "group_stale").len(), 0);
        assert_eq!(node.fresh.timer.next_beacon("g-2"), None);
        execute(&node, "DELETE FROM kv WHERE key = 'freshness/g-2'", &[]);
        to(&clock, start + freshness::RETRY_SECS);
        node.fresh_step().unwrap();
        assert_eq!(told(&node, "g-2", "group_stale").len(), 1, "tried again");
    }

    /// A pass that queued a beacon but didn't commit leaves no beacon and
    /// puts the plan back: the very next pass queues it at once, not half
    /// to a whole interval later.
    #[tokio::test]
    async fn a_pass_rolled_back_leaves_the_beacon_due() {
        let clock = clock();
        let (_dir, node, group) = on(&clock);
        let due = node.fresh_step().unwrap().unwrap();
        to(&clock, due);
        let rolled_back = node.transact(None, |t| {
            node.fresh_pass(t)?;
            t.stored(|tx| {
                tx.poison();
                Ok(())
            })
        });
        assert!(rolled_back.is_err());
        assert_eq!(beacons(&node).len(), 0, "nothing kept");
        assert_eq!(node.fresh.timer.next_beacon(&group), Some(due), "as before");
        node.fresh_step().unwrap();
        assert_eq!(beacons(&node).len(), 1, "queued at once");
    }

    /// Yield to the worker until `done`, or fail.
    async fn until(what: &str, done: impl Fn() -> bool) {
        for _ in 0..10_000 {
            if done() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("never: {what}");
    }

    /// The worker sleeps on the node's timer until the time its pass
    /// returned, then queues the beacon due; a wake from a transaction that
    /// committed makes it step again at once.
    #[tokio::test]
    async fn the_worker_steps_when_due_and_when_woken() {
        let clock = clock();
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) = node_on(Arc::clone(&clock), Arc::clone(&timer));
        freshness(&node, &group, ON);
        let node = Arc::new(node);
        let worker = tokio::spawn({
            let node = Arc::clone(&node);
            async move { node.fresh_worker().await }
        });
        until("the first pass", || {
            timer.waiting() == 1 && !told(&*node, &group, "group_stale").is_empty()
        })
        .await;
        assert_eq!(beacons(&*node).len(), 0);
        timer.advance(Duration::from_secs(15));
        until("the beacon", || beacons(&*node).len() == 1).await;
        // Heard: a committed transaction wakes the timer, which settles the
        // group fresh at once, before any time passes.
        heard(&*node, &group, NOW + 300, true);
        node.transact(None, |t| {
            FreshTx::new(t).wake();
            Ok(())
        })
        .unwrap();
        until("fresh", || !told(&*node, &group, "group_fresh").is_empty()).await;
        assert!(!worker.is_finished());
        worker.abort();
    }

    /// A pass that fails (the store can't list the groups) is tried again
    /// after a backoff on the node's timer, and the timer goes on.
    #[tokio::test]
    async fn a_failed_pass_is_tried_again_after_a_backoff() {
        let clock = clock();
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) = node_on(Arc::clone(&clock), Arc::clone(&timer));
        let node = Arc::new(node);
        let worker = tokio::spawn({
            let node = Arc::clone(&node);
            async move { node.fresh_worker().await }
        });
        // No group with `freshness`: it waits to be woken, not on the timer.
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert_eq!(timer.waiting(), 0);
        execute(&*node, "ALTER TABLE groups RENAME TO groups_away", &[]);
        node.fresh.wake.notify_one();
        until("backing off", || timer.waiting() == 1).await;
        execute(&*node, "ALTER TABLE groups_away RENAME TO groups", &[]);
        freshness(&*node, &group, ON);
        assert_eq!(told(&*node, &group, "group_stale").len(), 0);
        timer.advance(Duration::from_secs(300));
        until("tried again", || {
            !told(&*node, &group, "group_stale").is_empty() && timer.waiting() == 1
        })
        .await;
        assert!(!worker.is_finished());
        worker.abort();
    }

    /// The node runs the timer from its start, and stops it with the rest.
    #[tokio::test]
    async fn the_node_runs_the_timer_until_it_stops() {
        let clock = clock();
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) = node_on(Arc::clone(&clock), Arc::clone(&timer));
        freshness(&node, &group, ON);
        let node = Arc::new(node);
        node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
        until("the first pass", || {
            !told(&*node, &group, "group_stale").is_empty()
        })
        .await;
        tokio::time::timeout(Duration::from_secs(10), node.stop())
            .await
            .expect("stopped with the node");
        assert_eq!(*node.running.borrow(), 0);
    }

    /// A transaction that rolls back wakes neither the timer nor the
    /// outbox, and keeps no beacon; one that commits wakes both.
    #[tokio::test]
    async fn a_rolled_back_transaction_wakes_nothing() {
        let (_dir, node, group) = node();
        let wakes = node.outbox_wakes();
        let body = pyjson::loads(br#"{"epoch": 0, "at": 0}"#, 4).unwrap();
        let rolled_back = node.transact(None, |t| {
            let host = FreshTx::new(t);
            host.wake();
            host.wake_outbox();
            let msg_id = host.send_internal(&group, BEACON, &body).unwrap();
            assert_eq!(
                host.outbox_state_of(&msg_id).unwrap().as_deref(),
                Some("queued")
            );
            Err::<(), _>(storage("rolled back"))
        });
        assert!(rolled_back.is_err());
        let noop = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(noop);
        let woken = node.fresh.wake.notified();
        tokio::pin!(woken);
        assert!(woken.as_mut().poll(&mut cx).is_pending(), "not woken");
        assert_eq!(node.outbox_wakes(), wakes);
        assert_eq!(beacons(&node).len(), 0);
        node.transact(None, |t| {
            let host = FreshTx::new(t);
            host.wake();
            host.wake_outbox();
            Ok(())
        })
        .unwrap();
        assert!(woken.as_mut().poll(&mut cx).is_ready(), "woken");
        assert_eq!(node.outbox_wakes(), wakes + 1);
    }

    /// A beacon the send path refuses is its code; one it can't queue is a
    /// failure (the group's step fails on it); a draw is within its bounds.
    #[tokio::test]
    async fn a_refused_or_failed_send_and_the_draws() {
        let (_dir, node, group) = node();
        let body = pyjson::loads(br#"{"epoch": 0, "at": 0}"#, 4).unwrap();
        node.transact(None, |t| {
            let host = FreshTx::new(t);
            assert!(matches!(
                host.send_internal("no such group", BEACON, &body),
                Err(SendError::Refused(code)) if code == "not_found"
            ));
            for _ in 0..100 {
                let drawn = host.uniform(2.0, 4.0);
                assert!((2.0..=4.0).contains(&drawn), "{drawn}");
            }
            assert_eq!(
                host.instance_id_hex(),
                node.instance.cert().instance_id_hex()
            );
            Ok(())
        })
        .unwrap();
        execute(&node, "DROP TABLE outbox", &[]);
        let failed = node.transact(None, |t| {
            Ok(matches!(
                FreshTx::new(t).send_internal(&group, BEACON, &body),
                Err(SendError::Failed(_))
            ))
        });
        assert_eq!(failed.ok(), Some(true));
    }

    /// A due time the clock can't read sleeps until woken.
    #[test]
    fn a_due_time_is_one_the_clock_can_read() {
        assert_eq!(due_at(-5.0), Some(UNIX_EPOCH));
        assert_eq!(due_at(1.5), Some(UNIX_EPOCH + Duration::from_millis(1_500)));
        assert_eq!(due_at(f64::MAX), None);
    }
}
