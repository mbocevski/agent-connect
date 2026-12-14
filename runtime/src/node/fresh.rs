//! Freshness's reads on the node (SPEC 9.5, ADR-009): whether a group is
//! stale for this instance now, and whether the outbox holds a row while it
//! is, over the store as a transaction sees it. The local API's routes (the
//! human's introduce route asks before sending) and the outbox ask here.
//!
//! An answer the store can't give is stale, or held: never fresh. A store
//! that fails, or a stored state or policy this runtime wouldn't write,
//! holds the group's content back rather than letting it out.

use agentconnect_core::clock::Clock;
use agentconnect_core::identity::Instance;

use super::Node;
use crate::freshness::{self, FreshRead};
use crate::platform::{Storage as _, StorageError, Timer, Transport, Tx};
use crate::store::outbox::OutboxRow;
use crate::store::{GroupRow, MemberRow, groups, kv, members};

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

    /// Whether the outbox holds `row` of `group` back while the group is
    /// stale (`Freshness.holds`), in the caller's transaction `tx`, judged
    /// by the group as `tx` reads it, never the row the caller read before
    /// (`freshness` may have been turned on since). Fails closed: a group this
    /// instance doesn't hold (gone since `group` was read), or an answer the
    /// store can't give, holds it.
    #[must_use]
    pub fn holds_in(&self, tx: &dyn Tx, row: &OutboxRow, group: &GroupRow) -> bool {
        let view = self.fresh_view(tx);
        match view.group(&group.group_id) {
            Ok(Some(now)) => freshness::holds(&view, row, &now).unwrap_or(true),
            Ok(None) | Err(_) => true,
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
    use crate::pyjson::Json;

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

    fn execute(node: &Native, sql: &str, params: &[SqlValue]) {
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
    fn freshness(node: &Native, group: &str, fresh: &str) {
        execute(
            node,
            "UPDATE groups SET policy = json_set(policy, '$.freshness', json(?)) WHERE group_id = ?",
            &[text(fresh), text(group)],
        );
    }

    /// A peer in the group, heard until `until`: `stale` as stored.
    fn heard(node: &Native, group: &str, until: u64, stale: bool) {
        execute(
            node,
            "INSERT INTO members (group_id, identity, role, instances) VALUES (?, 'ac:v0:peer', 'member', '[]')",
            &[text(group)],
        );
        let stored = format!(
            r#"{{"ahead": [], "countable": ["ac:v0:peer"], "credits": {{"ac:v0:peer": {until}.0}}, "entered": null, "members": ["ac:v0:peer"], "newcomers": {{}}, "stale": {stale}, "turns": 1}}"#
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
}
