//! The door owner's knock service on the node (`KnockService`): the host
//! its approved knocks' Add runs over, and the hooks the node's commit
//! worker calls for a `knock_add` intent ([`build_add`], [`add_failed`],
//! [`after_add`]).
//!
//! Each hook runs over a host made for the call ([`NodeKnockHost`]): the
//! Add needs none of the receiving side's state (its rate windows and
//! replay ledger), which is the knock worker's. Its store work runs in short
//! transactions of its own, and what waits for a commit (the core's delete
//! of a group, the events' notice) runs once the hook's transaction
//! committed, never on a rollback. A relay request is never awaited inside a
//! transaction.
//!
//! Receiving and approving a knock aren't wired on the node yet (the knock
//! worker and the approvals route): their host methods are seams that fail
//! closed, an unknown door and nothing admitted. A standing rule's knock
//! waits, its row postponed with no Add built and nothing removed, until
//! the rules' connections and introductions are reachable on the node:
//! adding its knocker only to remove it again would be a commit the peer
//! sees. Showing a group to the agent (`reveal_to_agent`) isn't ported: it
//! postpones the row ([`Stop::Transient`]).

use std::sync::{Arc, Mutex, PoisonError};

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::b64;
use agentconnect_core::knock::VerifiedKnock;
use agentconnect_core::rng::Rng;
use serde_json::Value;

use super::{Databases, Node, lock};
use crate::after_commit;
use crate::commit::{Built, NotBuilt, Refusal};
use crate::emit::{self, Event, Recording};
use crate::evaluation;
use crate::inbound::Failure;
use crate::knocks::owner::{self, BuildError, KnockAudit, KnockOwnerHost, OwnerLimits};
use crate::owner_domains::Rule;
use crate::platform::{FailpointError, Storage, StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::relay::RelayError;
use crate::rules::connections;
use crate::send::{BoxFuture, Stop};
use crate::store::policy::{AuditRow, audit_add};
use crate::store::{GroupRow, Store, trust};
use crate::trust::{Introduced, Request};

/// The node's runtime database, as a [`Storage`] a host can own.
pub(super) struct NodeStorage(Arc<Databases>);

impl Storage for NodeStorage {
    fn transaction<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        self.0.store().transaction(f)
    }
}

/// What waits for the hook's transaction to commit.
enum Pending {
    /// The core's delete of a group nobody else was ever in.
    Delete(Vec<u8>),
    /// Events to tell the adapters of.
    Notify(Vec<Event>),
}

/// A seam's failure: the port it waits for.
fn not_ported(port: &str) -> StorageError {
    StorageError::Backend(format!("not_ported: {port}"))
}

/// The knock service's host over the node, for one hook's call.
pub(super) struct NodeKnockHost<'n, T: Transport + 'static, M: Timer + 'static> {
    node: &'n Node<T, M>,
    store: Store<NodeStorage>,
    /// What the hook's transactions left for after their commit, in order.
    pending: Arc<Mutex<Vec<Pending>>>,
}

impl<'n, T: Transport + 'static, M: Timer + 'static> NodeKnockHost<'n, T, M> {
    /// The host over `node`, `None` once it has stopped.
    pub(super) fn new(node: &'n Node<T, M>) -> Option<Self> {
        Some(Self {
            node,
            store: Store::new(NodeStorage(node.databases()?)),
            pending: Arc::default(),
        })
    }

    /// Leave `action` for after the transaction under way commits.
    fn after_commit(&self, action: Pending) {
        let pending = Arc::clone(&self.pending);
        after_commit::after_commit(Box::new(move || {
            pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(action);
        }));
    }

    /// Carry out what committed: the core's deletes, then the notices.
    pub(super) fn flush(&self) {
        let pending: Vec<Pending> =
            std::mem::take(&mut *self.pending.lock().unwrap_or_else(PoisonError::into_inner));
        for action in pending {
            match action {
                Pending::Delete(group_id) => KnockOwnerHost::delete_group(self, &group_id),
                Pending::Notify(events) => {
                    for event in &events {
                        if emit::queue(self.node, event).is_err() {
                            tracing::warn!("knock_notice_failed");
                        }
                    }
                }
            }
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> KnockOwnerHost for NodeKnockHost<'_, T, M> {
    type Storage = NodeStorage;
    type Opened = ();
    type Verified = VerifiedKnock;

    fn store(&self) -> &Store<NodeStorage> {
        &self.store
    }
    fn now(&self) -> i64 {
        self.node.now_secs()
    }
    fn me(&self) -> String {
        self.node.me()
    }
    /// Receiving knocks isn't wired on the node: nothing is admitted.
    fn limits(&self) -> OwnerLimits {
        OwnerLimits {
            failures_per_hour: 0,
            opened_per_minute: 0,
            max_pending: 0,
            ledger_capacity: 0,
        }
    }
    /// The node keeps no door keys yet (the listing manager's): no door.
    fn has_door(&self, _: &str) -> bool {
        false
    }
    fn open_knock(&self, _: &str, _: &[u8], _: i64) -> Option<Result<(), CoreError>> {
        None
    }
    fn verify_knock(&self, (): ()) -> Result<VerifiedKnock, CoreError> {
        Err(CoreError::Malformed("no door on the node"))
    }
    fn audit_knock(&self, tx: &mut dyn Tx, a: &KnockAudit<'_>) -> Result<(), StorageError> {
        // `audit_knock`: one metadata-only row, no group yet.
        audit_add(
            tx,
            &AuditRow {
                group_id: "",
                at: self.now(),
                direction: "in",
                sender: a.sender,
                msg_id: a.msg_id,
                kind: "knock",
                size: i64::try_from(a.size).unwrap_or(i64::MAX),
                decision: a.decision,
                reason: a.reason,
            },
            self.node.audit_keep(),
        )
    }
    /// The node arms no failpoints.
    fn failpoint(&self, _: &str) -> Result<(), FailpointError> {
        Ok(())
    }
    fn events(&self) -> &dyn Recording {
        self.node
    }
    fn rng(&self) -> &Rng {
        self.node.event_rng()
    }
    fn notify_soon(&self, events: Vec<Event>) {
        if !events.is_empty() {
            self.after_commit(Pending::Notify(events));
        }
    }
    fn ack(&self, _: &str) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
    fn wake(&self) {}
    fn tell_capped(&self, _: &[(String, &'static str)]) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
    fn approve_soon(&self, _: &str) {}
    /// Until the node holds the start-up isolation check's answer, the
    /// standing rules count for nothing.
    fn rules_active(&self) -> bool {
        false
    }
    fn owner_domain_rules(&self, _: &dyn Tx) -> Result<Vec<Rule>, StorageError> {
        Err(not_ported("knock worker"))
    }
    fn decide(
        &self,
        _: &mut dyn Tx,
        _: &Request,
        _: i64,
    ) -> Result<evaluation::Decision, StorageError> {
        Err(not_ported("knock worker"))
    }
    fn still_approves(
        &self,
        tx: &dyn Tx,
        request: &Request,
        rule: &str,
        digest: &str,
    ) -> Result<bool, StorageError> {
        evaluation::still_approves(tx, request, rule, digest, self.rules_active(), false)
    }
    fn add_rule_use(&self, _: &mut dyn Tx, _: &str, _: i64) -> Result<(), StorageError> {
        Err(not_ported("knock worker"))
    }
    fn add_open_identity(
        &self,
        _: &mut dyn Tx,
        _: &str,
        _: &str,
        _: i64,
    ) -> Result<(), StorageError> {
        Err(not_ported("knock worker"))
    }
    fn introductions(
        &self,
        _: &dyn Tx,
        _: &str,
        _: i64,
        _: i64,
    ) -> Result<Vec<Introduced>, StorageError> {
        Err(not_ported("knock worker"))
    }
    fn pick_introduction(
        &self,
        _: &dyn Tx,
        _: &str,
        _: &[Introduced],
    ) -> Result<Option<Introduced>, StorageError> {
        Err(not_ported("knock worker"))
    }
    fn use_introduction(
        &self,
        _: &mut dyn Tx,
        _: &Introduced,
        _: &str,
    ) -> Result<String, StorageError> {
        Err(not_ported("knock worker"))
    }
    /// With the rules counting for nothing, no rule approves whatever the
    /// introduction (`still_approves` answers no): it isn't read. Once they
    /// count, it is the introductions' port.
    fn introductions_used_by(
        &self,
        _: &dyn Tx,
        _: Option<&str>,
    ) -> Result<Vec<Introduced>, StorageError> {
        if self.rules_active() {
            return Err(not_ported("introductions"));
        }
        Ok(Vec::new())
    }
    fn auto_connection_end(
        &self,
        tx: &dyn Tx,
        group_id: &str,
        identity: &str,
    ) -> Result<Option<(Option<i64>, Option<i64>)>, StorageError> {
        let Some(c) = trust::autos(tx, group_id)?.remove(identity) else {
            return Ok(None);
        };
        // The tier's lifetime, read one way, as the trust routes read it.
        let tier = super::tier::tier_profile(tx, group_id)?
            .and_then(|profile| profile.get("lifetime_secs").copied());
        Ok(Some((c.ended_at, connections::ends_at_with(tx, &c, tier)?)))
    }
    fn create_group(&self, _: &str, _: &str) -> Result<Vec<u8>, CoreError> {
        Err(CoreError::Malformed(
            "approving a knock isn't wired on the node",
        ))
    }
    fn delete_group(&self, group_id: &[u8]) {
        let Some(databases) = self.node.databases() else {
            return;
        };
        let client = lock(databases.client());
        let deleted = match client.load_group(group_id) {
            Ok(Some(group)) => group.delete(&client),
            Ok(None) => Ok(()),
            Err(e) => Err(e),
        };
        if deleted.is_err() {
            // `contextlib.suppress`: its rows are gone either way.
            tracing::warn!("knock_group_delete_failed");
        }
    }
    fn delete_group_soon(&self, group_id: &[u8]) {
        self.after_commit(Pending::Delete(group_id.to_vec()));
    }
    fn refresh(&self, _: &mut dyn Tx, _: &str) -> Result<(), StorageError> {
        Err(not_ported("knock approvals"))
    }
    fn default_adapter(&self) -> String {
        String::new()
    }
    fn display_name(&self) -> String {
        String::new()
    }
    fn new_msg_id(&self) -> String {
        // `new_msg_id`: 16 random bytes; an empty id (a random source that
        // failed) is refused by the relay as malformed, never sent twice.
        self.node
            .event_rng()
            .array::<16>()
            .map_or_else(|_| String::new(), |id| b64(&id))
    }
    /// The outbox worker isn't on the node yet: nothing to wake.
    fn wake_outbox(&self) {}
    /// The invites' timer isn't on the node yet: nothing to wake.
    fn wake_invites(&self) {}
    fn rule_approved(&self, _: &mut dyn Tx, _: &str, _: &str) -> Result<Vec<Event>, StorageError> {
        Err(not_ported("knock approvals"))
    }
    fn add_knock(&self, group_id: &[u8], secret: &[u8]) -> Result<Built, CoreError> {
        let databases = self
            .node
            .databases()
            .ok_or(CoreError::Malformed("the node has stopped"))?;
        let client = lock(databases.client());
        let verified = client.restore_knock(secret)?;
        let mut group = client
            .load_group(group_id)?
            .ok_or(CoreError::Malformed("the knock's group"))?;
        Ok(Built::from(group.add_knocker(&client, &verified)?))
    }
    fn mailbox(&self) -> String {
        self.node.mailbox()
    }
    fn request<'a>(
        &'a self,
        frame: Json,
        msg_id: &'a str,
    ) -> BoxFuture<'a, Result<Result<(), Refusal>, Stop>> {
        let link = Arc::clone(self.node.link());
        Box::pin(async move {
            match link.request(&Value::from(&frame), msg_id, || {}).await {
                Ok(_) => Ok(Ok(())),
                Err(RelayError::Refused {
                    code,
                    current_epoch,
                    ..
                }) => Ok(Err(Refusal {
                    code,
                    current_epoch,
                })),
                Err(RelayError::NotConnected(_)) => Err(Stop::NotConnected),
                // Another request with this id is waiting: not now.
                Err(_) => Err(Stop::Transient),
            }
        })
    }
    /// Showing a group to the agent (`release_agent_events`) isn't ported:
    /// the row waits for it.
    fn reveal_to_agent(&self, _: &mut dyn Tx, _: &str) -> Result<Vec<Event>, StorageError> {
        Err(not_ported("reveal to the agent"))
    }
}

/// The port a rule's knock waits for on the node.
const RULES: &str = "rule connections";

/// Whether the knock `request_id` was decided by a standing rule: its Add
/// waits on the node until the rules' connections and introductions are
/// reachable there (R4: postponed, never failed). Adding the knocker only to
/// remove it again would be a commit the peer sees; waiting isn't.
fn rule_knock<H: KnockOwnerHost + ?Sized>(
    host: &H,
    request_id: &str,
) -> Result<bool, StorageError> {
    host.store().transaction(|tx| {
        Ok(crate::store::knocks::get(tx, request_id)?.is_some_and(|r| r.rule.is_some()))
    })
}

/// Python's `str()` of an intent's request id.
fn request_id_of(intent: &Json) -> String {
    match intent.get("request_id") {
        Some(Json::String(s)) => s.clone(),
        None | Some(Json::Null) => "None".into(),
        Some(other) => crate::pyjson::dumps(other),
    }
}

/// A store failure, as the outbox reads it (`owner::add::stop`): one that may
/// pass is tried again, any other (a row the store can't read) fails the
/// row rather than coming back on every pass.
fn stored(e: StorageError) -> Stop {
    owner::add::stop(crate::emit::stored(e))
}

/// A failure the build met, as the commit worker reads it: one that may
/// pass postpones the row, any other fails the intent (`not_built`).
fn not_built(f: Failure) -> NotBuilt {
    match owner::add::stop(f) {
        Stop::Error(_) => NotBuilt::Other,
        stop => NotBuilt::Retry(stop),
    }
}

/// The node's `build` for a `knock_add` intent (`_build`'s knock branch):
/// a knock no longer to add, or one the core refuses, fails the intent
/// (`not_built`); a store that can't answer now postpones the row.
///
/// # Errors
///
/// [`NotBuilt`].
pub(super) fn build_add<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    gid: &[u8],
    intent: &Json,
) -> Result<Built, NotBuilt> {
    let Some(host) = NodeKnockHost::new(node) else {
        return Err(NotBuilt::Retry(Stop::Transient));
    };
    match rule_knock(&host, &request_id_of(intent)) {
        Ok(false) => {}
        Ok(true) => {
            tracing::info!(port = RULES, "not_ported");
            return Err(NotBuilt::Retry(Stop::Transient));
        }
        Err(e) => return Err(not_built(crate::emit::stored(e))),
    }
    match owner::build_add(&host, gid, intent) {
        Ok(built) => Ok(built),
        Err(BuildError::Gone(_) | BuildError::Core(_)) => Err(NotBuilt::Other),
        Err(BuildError::Failed(f)) => Err(not_built(f)),
    }
}

/// The node's `knock_add_failed`: [`owner::add_failed`] in a transaction of
/// its own; what it leaves for after the commit runs once it committed.
///
/// # Errors
///
/// The store's, as [`stored`] reads it.
pub(super) fn add_failed<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    request_id: &str,
    code: &str,
) -> Result<(), Stop> {
    let host = NodeKnockHost::new(node).ok_or(Stop::Transient)?;
    after_commit::transaction(|| {
        host.store
            .transaction(|tx| owner::add_failed(&host, tx, request_id, code))
    })
    .map_err(stored)?;
    host.flush();
    Ok(())
}

/// The node's `knock_after_add`: [`owner::after_add`], then what its
/// transactions left for after their commit. `payload` is the row's as
/// stored once it returns.
///
/// # Errors
///
/// As [`owner::after_add`].
pub(super) fn after_add<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    seq: i64,
    group: &'a GroupRow,
    intent: &'a Json,
    payload: &'a mut Json,
) -> BoxFuture<'a, Result<(), Stop>> {
    Box::pin(async move {
        let host = NodeKnockHost::new(node).ok_or(Stop::Transient)?;
        // A rule's knock is never added on the node yet (see `build_add`);
        // one added elsewhere waits here rather than being removed again.
        if rule_knock(&host, &request_id_of(intent)).map_err(stored)? {
            tracing::info!(port = RULES, "not_ported");
            return Err(Stop::Transient);
        }
        let done = owner::after_add(&host, seq, group, intent, payload).await;
        host.flush();
        // The row as the hook left it in the store.
        if let Ok(Some(row)) = host
            .store
            .transaction(|tx| crate::store::outbox::get(tx, seq))
        {
            *payload = row.payload;
        }
        done
    })
}

#[cfg(test)]
mod tests {
    //! The hooks over the node, on a copy of the Python runtime's data
    //! directory: what each one writes, defers and answers.

    use super::*;
    use crate::node::test_support::{Native, node};
    use crate::platform::SqlValue;

    fn text(s: &str) -> SqlValue {
        SqlValue::Text(s.to_owned())
    }

    fn execute(node: &Native, sql: &str, params: &[SqlValue]) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(sql, params))
            .unwrap();
    }

    fn query(node: &Native, sql: &str, params: &[SqlValue]) -> Vec<Vec<SqlValue>> {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query(sql, params))
            .unwrap()
    }

    /// A knock on alice's listing in `status`, for `group_id`; `rule` the
    /// rule that decided it.
    fn seed(node: &Native, status: &str, group_id: &str, rule: Option<&str>) {
        let now = node.now_secs();
        let rule = rule.map_or(SqlValue::Null, text);
        execute(
            node,
            "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, \
             identity, mailbox_id, kp_ref, ts, lapses_at, received_at, status, group_id, rule, \
             anchor, rule_hash, knock) VALUES ('kn-1', 'k-1', 'door-a', 'directory.example.org', \
             'alice', 'ac:v0:knocker', 'mb-knocker', 'kp-1', ?, ?, ?, ?, ?, ?, 'owner_domain', \
             'h-od', ?)",
            &[
                SqlValue::Integer(now - 5),
                SqlValue::Integer(now + 3_600),
                SqlValue::Integer(now),
                text(status),
                text(group_id),
                rule,
                SqlValue::Blob(vec![9; 40]),
            ],
        );
    }

    fn status(node: &Native) -> String {
        match &query(node, "SELECT status FROM knock_requests", &[])[0][0] {
            SqlValue::Text(s) => s.clone(),
            other => panic!("{other:?}"),
        }
    }

    fn in_core(node: &Native, group: &str) -> bool {
        let gid = agentconnect_core::encoding::b64_decode(group, "group").unwrap();
        lock(node.databases().unwrap().client())
            .load_group(&gid)
            .unwrap()
            .is_some()
    }

    fn intent() -> Json {
        crate::pyjson::loads(br#"{"type": "knock_add", "request_id": "kn-1"}"#, 64).unwrap()
    }

    /// A knock no longer waiting, or one whose stored knock the core can't
    /// restore, isn't built: the intent fails (`not_built`).
    #[tokio::test]
    async fn a_knock_that_cant_be_added_isnt_built() {
        let (_dir, node, group) = node();
        let gid = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();
        assert_eq!(build_add(&node, &gid, &intent()), Err(NotBuilt::Other));
        seed(&node, "approving", &group, None);
        assert_eq!(build_add(&node, &gid, &intent()), Err(NotBuilt::Other));
        assert_eq!(
            status(&node),
            "approving",
            "the worker fails it, not the build"
        );
    }

    /// An approval that fails in a group nobody else was ever in: decided
    /// failed and audited, the group gone from the store, and once that
    /// committed, from the core.
    #[tokio::test]
    async fn a_failed_approval_ends_its_group_after_the_commit() {
        let (_dir, node, group) = node();
        execute(
            &node,
            "DELETE FROM members WHERE group_id = ?",
            &[text(&group)],
        );
        seed(&node, "approving", &group, None);
        assert!(in_core(&node, &group));
        let pulses = node.pulses();
        add_failed(&node, "kn-1", "relay_refused").unwrap();
        assert!(node.pulses() > pulses, "its event told once it committed");
        assert_eq!(status(&node), "failed");
        let rows = query(
            &node,
            "SELECT 1 FROM groups WHERE group_id = ?",
            &[text(&group)],
        );
        assert_eq!(rows, Vec::<Vec<SqlValue>>::new(), "its row gone");
        assert!(!in_core(&node, &group), "deleted once it committed");
        let audit = query(
            &node,
            "SELECT kind, decision, reason FROM audit WHERE sender = 'ac:v0:knocker'",
            &[],
        );
        assert_eq!(
            audit,
            vec![vec![
                text("knock"),
                text("drop"),
                text("knock_approval_failed:relay_refused")
            ]]
        );
        let told = query(
            &node,
            "SELECT 1 FROM events WHERE type = 'knock_approval_failed'",
            &[],
        );
        assert_eq!(told.len(), 1);
    }

    /// The Welcome's id is stored before it goes out, so a retry after the
    /// link dropped sends the same frame under the same id, never a second
    /// Welcome.
    #[tokio::test]
    async fn a_welcome_keeps_its_id_across_a_retry() {
        let (_dir, node, group) = node();
        seed(&node, "approving", &group, None);
        let mut payload = crate::pyjson::loads(
            br#"{"intent": {"type": "knock_add", "request_id": "kn-1"}, "welcome": "d2Vs"}"#,
            256,
        )
        .unwrap();
        execute(
            &node,
            "INSERT INTO outbox (kind, group_id, payload, created_at) VALUES ('commit', ?, ?, 0)",
            &[text(&group), text(&crate::pyjson::dumps(&payload))],
        );
        let seq = match &query(&node, "SELECT MAX(seq) FROM outbox", &[])[0][0] {
            SqlValue::Integer(n) => *n,
            other => panic!("{other:?}"),
        };
        let row = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| crate::store::groups::get(tx, &group))
            .unwrap()
            .unwrap();
        // The link is down: the row runs again once it is back.
        let first = after_add(&node, seq, &row, &intent(), &mut payload).await;
        assert_eq!(first, Err(Stop::NotConnected));
        let id = payload.get("welcome_msg_id").cloned().unwrap();
        assert!(matches!(&id, Json::String(s) if !s.is_empty()));
        assert!(payload.get("welcome_sent").is_none());
        let again = after_add(&node, seq, &row, &intent(), &mut payload).await;
        assert_eq!(again, Err(Stop::NotConnected));
        assert_eq!(payload.get("welcome_msg_id"), Some(&id), "the same id");
        assert_eq!(status(&node), "approving");
    }

    /// The human's knock whose Welcome went: showing its group to the agent
    /// isn't ported, so the row waits for it. A rule's knock waits too, at
    /// both hooks, until the rules are reachable on the node.
    #[tokio::test]
    async fn the_reveal_and_a_rules_knock_wait() {
        let (_dir, node, group) = node();
        seed(&node, "approving", &group, None);
        let row = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| crate::store::groups::get(tx, &group))
            .unwrap()
            .unwrap();
        let mut payload = crate::pyjson::loads(
            br#"{"intent": {"type": "knock_add", "request_id": "kn-1"}}"#,
            64,
        )
        .unwrap();
        let waits = after_add(&node, 1, &row, &intent(), &mut payload).await;
        assert_eq!(waits, Err(Stop::Transient));
        assert_eq!(status(&node), "approving");
        execute(&node, "DELETE FROM knock_requests", &[]);
        execute(
            &node,
            "DELETE FROM members WHERE group_id = ?",
            &[text(&group)],
        );
        seed(&node, "approving", &group, Some("od"));
        // A rule's knock waits: no Add built, nothing removed or sent.
        let gid = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();
        assert_eq!(
            build_add(&node, &gid, &intent()),
            Err(NotBuilt::Retry(Stop::Transient))
        );
        let waits = after_add(&node, 1, &row, &intent(), &mut payload).await;
        assert_eq!(waits, Err(Stop::Transient));
        assert_eq!(status(&node), "approving");
        assert!(in_core(&node, &group), "its group untouched");
    }

    /// A knock row the store can't read fails alone, as every other store
    /// failure that won't pass does: the build fails the intent, and the
    /// failure and the after-Add hooks fail the row. Retried, it would come
    /// back on every pass and hold its group's commits.
    #[tokio::test]
    async fn a_corrupt_knock_row_fails_rather_than_waiting() {
        let (_dir, node, group) = node();
        seed(&node, "approving", &group, None);
        let row = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| crate::store::groups::get(tx, &group))
            .unwrap()
            .unwrap();
        execute(&node, "UPDATE knock_requests SET lapses_at = 'x'", &[]);
        let gid = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();
        assert_eq!(build_add(&node, &gid, &intent()), Err(NotBuilt::Other));
        assert!(
            matches!(add_failed(&node, "kn-1", "failed"), Err(Stop::Error(_))),
            "add_failed"
        );
        let mut payload = crate::pyjson::loads(
            br#"{"intent": {"type": "knock_add", "request_id": "kn-1"}}"#,
            64,
        )
        .unwrap();
        let after = after_add(&node, 1, &row, &intent(), &mut payload).await;
        assert!(matches!(after, Err(Stop::Error(_))), "after_add: {after:?}");
    }

    /// A store error that may pass (here a missing table, which the store
    /// reads as one) postpones each hook rather than failing the knock:
    /// failing it would remove a knocker an approval added, over a store
    /// that answers again a moment later.
    #[tokio::test]
    async fn a_store_error_that_may_pass_postpones_the_knock() {
        let (_dir, node, group) = node();
        seed(&node, "approving", &group, None);
        let row = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| crate::store::groups::get(tx, &group))
            .unwrap()
            .unwrap();
        execute(&node, "DROP TABLE knock_requests", &[]);
        let gid = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();
        assert_eq!(
            build_add(&node, &gid, &intent()),
            Err(NotBuilt::Retry(Stop::Transient))
        );
        assert_eq!(add_failed(&node, "kn-1", "failed"), Err(Stop::Transient));
        let mut payload = crate::pyjson::loads(
            br#"{"intent": {"type": "knock_add", "request_id": "kn-1"}}"#,
            64,
        )
        .unwrap();
        let after = after_add(&node, 1, &row, &intent(), &mut payload).await;
        assert_eq!(after, Err(Stop::Transient));
    }
}
