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
//! sees. Once a knock's Welcome is sent, its group is the agent's
//! ([`owner::reveal`]): its events reach the agent, and delivery is woken
//! for the messages that waited in the inbox, after the commit.

use std::ops::Deref;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::b64;
use agentconnect_core::group::KEY_PACKAGE_ENDS_TOO_SOON;
use agentconnect_core::knock::{OpenedKnock, VerifiedKnock};
use agentconnect_core::rng::Rng;
use serde_json::Value;

use super::Node;
use super::storage::NodeStorage;
use crate::after_commit;
use crate::commit::{Built, NotBuilt, Refusal};
use crate::emit::{self, Event, Recording};
use crate::evaluation;
use crate::inbound::Failure;
use crate::introductions::{self, DecidingHost, Member};
use crate::knocks::owner::{
    self, BuildError, KnockAudit, KnockOwnerHost, OwnerKnocks, OwnerLimits,
};
use crate::owner_domains::Rule;
use crate::platform::{FailpointError, StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::relay::RelayError;
use crate::rules::connections;
use crate::send::{BoxFuture, Stop};
use crate::settle::Settle;
use crate::store::policy::{AuditRow, audit_add};
use crate::store::{GroupRow, Store, trust};
use crate::store::{groups, members};
use crate::trust::{Introduced, Request};

/// What waits for the hook's transaction to commit.
enum Pending {
    /// The core's delete of a group nobody else was ever in.
    Delete(Vec<u8>),
    /// Events to tell the adapters of.
    Notify(Vec<Event>),
    /// Delivery, for the messages a group shown to the agent kept waiting.
    WakeDelivery,
}

/// Run `f` with a source of fresh keys from `rng` (`secrets.token_hex(32)`);
/// a random source that failed fails it, never an empty key.
pub(super) fn with_fresh<R>(
    rng: &Rng,
    f: impl FnOnce(&mut dyn FnMut() -> String) -> Result<R, StorageError>,
) -> Result<R, StorageError> {
    let mut failed = false;
    let done = f(&mut || {
        if let Ok(key) = rng.array::<32>() {
            agentconnect_core::encoding::hex(&key)
        } else {
            failed = true;
            String::new()
        }
    });
    if failed {
        return Err(StorageError::Backend("the random source failed".into()));
    }
    done
}

/// The node a host works over: borrowed for one hook's call, or held
/// weakly by the node's own knock service, so the service never keeps the
/// node alive.
pub(super) enum Handle<'n, T: Transport + 'static, M: Timer + 'static> {
    Borrowed(&'n Node<T, M>),
    Weak(Weak<Node<T, M>>),
}

/// The node for one call: never held across an await.
pub(super) enum NodeRef<'a, T: Transport + 'static, M: Timer + 'static> {
    Borrowed(&'a Node<T, M>),
    Shared(Arc<Node<T, M>>),
}

impl<T: Transport + 'static, M: Timer + 'static> Deref for NodeRef<'_, T, M> {
    type Target = Node<T, M>;

    fn deref(&self) -> &Node<T, M> {
        match self {
            Self::Borrowed(node) => node,
            Self::Shared(node) => node,
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Handle<'_, T, M> {
    /// The node, `None` once it is gone.
    pub(super) fn get(&self) -> Option<NodeRef<'_, T, M>> {
        match self {
            Self::Borrowed(node) => Some(NodeRef::Borrowed(node)),
            Self::Weak(node) => node.upgrade().map(NodeRef::Shared),
        }
    }
}

/// A store failure for a node that is gone.
fn gone() -> Failure {
    super::inbound::storage("stopped")
}

impl<T: Transport + 'static, M: Timer + 'static> Recording for Handle<'_, T, M> {
    fn now(&self) -> i64 {
        self.get().map_or(0, |n| n.now_secs())
    }
    fn hidden_from_agent(&self, group_id: Option<&str>) -> Result<bool, Failure> {
        self.get().ok_or_else(gone)?.hidden_from_agent(group_id)
    }
    fn visible_to_restricted(&self, group_id: &str) -> Result<bool, Failure> {
        self.get().ok_or_else(gone)?.visible_to_restricted(group_id)
    }
    #[allow(clippy::too_many_arguments)] // the trait's
    fn add_event(
        &self,
        group_id: Option<&str>,
        kind: &str,
        data: &Json,
        now: i64,
        event_id: &str,
        agent: bool,
        restricted: bool,
    ) -> Result<bool, Failure> {
        self.get()
            .ok_or_else(gone)?
            .add_event(group_id, kind, data, now, event_id, agent, restricted)
    }
    fn event_notified(&self, event_id: &str) -> Result<bool, Failure> {
        self.get().ok_or_else(gone)?.event_notified(event_id)
    }
    fn agent_visible(&self, event_id: &str) -> Result<bool, Failure> {
        self.get().ok_or_else(gone)?.agent_visible(event_id)
    }
    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        self.get().ok_or_else(gone)?.mark_notified(event_id)
    }
    fn wake_events(&self) {
        if let Some(node) = self.get() {
            node.wake_events();
        }
    }
    fn pulse(&self) {
        if let Some(node) = self.get() {
            node.pulse();
        }
    }
}

/// The knock service's host over the node: for one hook's call, or the
/// node's own service ([`NodeKnockHost::shared`]).
pub(super) struct NodeKnockHost<'n, T: Transport + 'static, M: Timer + 'static> {
    node: Handle<'n, T, M>,
    store: Store<NodeStorage>,
    /// What the host's transactions left for after their commit, in order.
    pending: Arc<Mutex<Vec<Pending>>>,
    /// Its one-off events' ids, from the node's randomness.
    rng: Rng,
    /// The relay link, for the Welcome.
    link: Arc<crate::relay::RelayLink<T, M>>,
    /// This runtime's identity, this instance's id (hex) and its mailbox.
    me: String,
    instance_id_hex: String,
    mailbox: String,
}

impl<'n, T: Transport + 'static, M: Timer + 'static> NodeKnockHost<'n, T, M> {
    /// The host over `node`, `None` once it has stopped.
    pub(super) fn new(node: &'n Node<T, M>) -> Option<Self> {
        Self::over(Handle::Borrowed(node), node)
    }

    /// The node's own service's host, holding it weakly; `None` once it
    /// has stopped.
    pub(super) fn shared(node: &Arc<Node<T, M>>) -> Option<NodeKnockHost<'static, T, M>> {
        NodeKnockHost::over(Handle::Weak(Arc::downgrade(node)), node)
    }

    fn over(handle: Handle<'n, T, M>, node: &Node<T, M>) -> Option<Self> {
        Some(Self {
            node: handle,
            store: Store::new(NodeStorage::new(&node.databases()?)),
            pending: Arc::default(),
            rng: super::child(node.event_rng()),
            link: Arc::clone(node.link()),
            me: node.me(),
            instance_id_hex: format!("{:016x}", node.instance().instance_id()),
            mailbox: node.mailbox(),
        })
    }

    /// Whether the node serves a restricted tier: the isolation check's.
    fn serves_restricted(&self) -> bool {
        self.node
            .get()
            .is_some_and(|n| n.isolation().serves_restricted)
    }

    /// Run `f` with a source of fresh keys ([`with_fresh`]).
    fn with_fresh<R>(
        &self,
        f: impl FnOnce(&mut dyn FnMut() -> String) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        with_fresh(&self.rng, f)
    }

    /// Run `f` over the node's routes' host, in a node transaction of its
    /// own: a seam it reaches fails it, named.
    fn with_rules<R>(
        &self,
        f: impl FnOnce(&super::api::hosts::ApiHost<'_, '_, T, M>) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        let node = self
            .node
            .get()
            .ok_or_else(|| StorageError::Backend("stopped".into()))?;
        node.transact(None, |t| {
            f(&super::api::hosts::ApiHost::new(t)).map_err(super::inbound::storage)
        })
        .map_err(|f| StorageError::Backend(f.reason))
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
                Pending::Delete(group_id) => {
                    if let Some(node) = self.node.get() {
                        node.erase_group(&b64(&group_id));
                    }
                }
                Pending::Notify(events) => {
                    for event in &events {
                        if emit::queue(&self.node, event).is_err() {
                            tracing::warn!("knock_notice_failed");
                        }
                    }
                }
                Pending::WakeDelivery => {
                    if let Some(node) = self.node.get() {
                        Settle::wake_delivery(&*node);
                    }
                }
            }
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> KnockOwnerHost for NodeKnockHost<'_, T, M> {
    type Storage = NodeStorage;
    type Opened = OpenedKnock;
    type Verified = VerifiedKnock;

    fn store(&self) -> &Store<NodeStorage> {
        &self.store
    }
    fn now(&self) -> i64 {
        Recording::now(&self.node)
    }
    fn me(&self) -> String {
        self.me.clone()
    }
    fn instance_id_hex(&self) -> String {
        self.instance_id_hex.clone()
    }
    /// The config's `[knock]` limits; a node gone admits nothing.
    fn limits(&self) -> OwnerLimits {
        let limit = |key: &str| self.node.get().map_or(0, |n| n.knock_limit(key));
        let size = |key: &str| usize::try_from(limit(key)).unwrap_or(0);
        OwnerLimits {
            failures_per_hour: size("failures_per_sender_per_hour"),
            opened_per_minute: size("opened_per_door_per_minute"),
            max_pending: u64::try_from(limit("max_pending_per_door")).unwrap_or(0),
            ledger_capacity: size("ledger_capacity"),
        }
    }
    /// The listing manager's kept door keys (`listings.door`): none
    /// before it started.
    fn has_door(&self, door_id: &str) -> bool {
        self.node
            .get()
            // A lock that can't say (poisoned) isn't "no door": the open
            // that follows answers it as transient, and the knock waits.
            .is_some_and(|n| {
                n.listings()
                    .is_some_and(|l| l.keeps(door_id).unwrap_or(true))
            })
    }
    fn open_knock(
        &self,
        door_id: &str,
        sealed: &[u8],
        now: i64,
    ) -> Option<Result<OpenedKnock, CoreError>> {
        self.node
            .get()?
            .listings()?
            .open_knock(door_id, sealed, now)
    }
    /// The core client's checks, under its lock; a node gone is the
    /// store's failure, so the knock waits unacked.
    fn verify_knock(&self, opened: OpenedKnock) -> Result<VerifiedKnock, CoreError> {
        let databases = self
            .node
            .get()
            .and_then(|n| n.databases())
            .ok_or_else(|| CoreError::Storage("the node has stopped".into()))?;
        databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .verify_knock(opened)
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
                names: None,
            },
            self.node
                .get()
                .ok_or_else(|| StorageError::Backend("stopped".into()))?
                .audit_keep(),
        )
    }
    /// The node's failpoint ([`super::Node::hit`]); none once it stopped.
    fn failpoint(&self, name: &str) -> Result<(), FailpointError> {
        self.node.get().map_or(Ok(()), |node| node.hit(name))
    }
    fn events(&self) -> &dyn Recording {
        &self.node
    }
    fn rng(&self) -> &Rng {
        &self.rng
    }
    fn notify_soon(&self, events: Vec<Event>) {
        if !events.is_empty() {
            self.after_commit(Pending::Notify(events));
        }
    }
    /// Posted to the link at once: handling never waits on it.
    fn ack(&self, msg_id: &str) -> impl Future<Output = ()> + Send {
        if let Some(node) = self.node.get() {
            node.send_ack(msg_id);
        }
        std::future::ready(())
    }
    /// The node's knock timer, for a pass now.
    fn wake(&self) {
        if let Some(node) = self.node.get()
            && let Some(knocks) = node.owner_knocks()
        {
            knocks.wake();
        }
    }
    /// `rules.tell_capped`, after the knock's commit, in a transaction of
    /// its own. One that fails is logged: the knock is decided either way.
    fn tell_capped(&self, capped: &[(String, &'static str)]) -> impl Future<Output = ()> + Send {
        if !capped.is_empty()
            && let Some(node) = self.node.get()
        {
            let capped: Vec<(String, String)> = capped
                .iter()
                .map(|(rule, cap)| (rule.clone(), (*cap).to_owned()))
                .collect();
            let told = node.transact(None, |t| {
                crate::rules::revoke::tell_capped(&super::api::hosts::ApiHost::new(t), &capped)
                    .map_err(super::inbound::storage)
            });
            if told.is_err() {
                tracing::warn!("rule_cap_tell_failed");
            }
        }
        std::future::ready(())
    }
    /// `_approve_soon`: the node's knock service carries out the rule's
    /// approval now; one that fails is left to the knock timer.
    fn approve_soon(&self, request_id: &str) {
        if let Some(node) = self.node.get()
            && let Some(knocks) = node.owner_knocks()
        {
            knocks.approve_soon(request_id);
        }
    }
    /// Whether the standing rules count: the start-up isolation check's
    /// answer ([`Node::set_isolation`](super::Node::set_isolation)), none
    /// until it gave one.
    fn rules_active(&self) -> bool {
        self.node.get().is_some_and(|n| n.isolation().rules_active)
    }
    fn owner_domain_rules(&self, tx: &dyn Tx) -> Result<Vec<Rule>, StorageError> {
        // `store.trust_rules()`, as the owner-domain checks read them.
        Ok(trust::rules(tx)?
            .into_iter()
            .map(|r| {
                let fields = Value::from(&r.fields);
                let domains = fields["domains"].as_array().map_or_else(Vec::new, |d| {
                    d.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                });
                Rule {
                    name: r.name,
                    kind: r.kind,
                    enabled: r.enabled,
                    domains,
                }
            })
            .collect())
    }
    fn decide(
        &self,
        tx: &mut dyn Tx,
        request: &Request,
        now: i64,
    ) -> Result<evaluation::Decision, StorageError> {
        let restricted = self.serves_restricted();
        self.with_fresh(|fresh| {
            evaluation::decide(tx, request, self.rules_active(), now, restricted, fresh)
        })
    }
    fn still_approves(
        &self,
        tx: &dyn Tx,
        request: &Request,
        rule: &str,
        digest: &str,
    ) -> Result<bool, StorageError> {
        evaluation::still_approves(
            tx,
            request,
            rule,
            digest,
            self.rules_active(),
            self.serves_restricted(),
        )
    }
    fn add_rule_use(&self, tx: &mut dyn Tx, rule: &str, now: i64) -> Result<(), StorageError> {
        trust::add_use(tx, rule, now)
    }
    fn add_open_identity(
        &self,
        tx: &mut dyn Tx,
        rule: &str,
        identity: &str,
        now: i64,
    ) -> Result<(), StorageError> {
        self.with_fresh(|fresh| trust::add_open_identity(tx, rule, identity, now, fresh))
    }
    fn introductions(
        &self,
        tx: &dyn Tx,
        identity: &str,
        now: i64,
        since: i64,
    ) -> Result<Vec<Introduced>, StorageError> {
        introductions::candidates(&KnockIntros(self), tx, identity, now, since)
    }
    fn pick_introduction(
        &self,
        tx: &dyn Tx,
        rule: &str,
        introductions: &[Introduced],
    ) -> Result<Option<Introduced>, StorageError> {
        introductions::pick(tx, rule, introductions)
    }
    fn use_introduction(
        &self,
        tx: &mut dyn Tx,
        intro: &Introduced,
        request_id: &str,
    ) -> Result<String, StorageError> {
        Ok(introductions::use_introduction(&KnockIntros(self), tx, intro, request_id)?.intro_id)
    }
    fn introductions_used_by(
        &self,
        tx: &dyn Tx,
        intro_id: Option<&str>,
    ) -> Result<Vec<Introduced>, StorageError> {
        introductions::used_by(&KnockIntros(self), tx, intro_id)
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
        let ends = connections::ends_at_with(tx, &c, tier, self.now())?;
        Ok(Some((c.ended_at, ends)))
    }
    /// The approved knock's new group, in the node's core: this instance
    /// alone in it, the knocker added by the Add the approval queues.
    fn create_group(&self, name: &str, purpose: &str) -> Result<Vec<u8>, CoreError> {
        let databases = self
            .node
            .get()
            .and_then(|n| n.databases())
            .ok_or_else(|| CoreError::Storage("the node has stopped".into()))?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(client.create_group(name, purpose)?.group_id().to_vec())
    }
    fn delete_group(&self, group_id: &[u8]) {
        if let Some(node) = self.node.get() {
            node.erase_unnoted_group(&b64(group_id));
        }
    }
    fn delete_group_soon(&self, tx: &mut dyn Tx, group_id: &[u8]) -> Result<(), StorageError> {
        super::erase::note(tx, &b64(group_id), true)?;
        self.after_commit(Pending::Delete(group_id.to_vec()));
        Ok(())
    }
    /// The new group's members, policy and epoch, read from the core into
    /// the approval's transaction (`refresh_in`).
    fn refresh(&self, tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
        let node = self
            .node
            .get()
            .ok_or_else(|| StorageError::Backend("stopped".into()))?;
        super::tx::refresh_in(&node, tx, group_id)
    }
    fn default_adapter(&self) -> String {
        self.node
            .get()
            .map_or_else(String::new, |n| n.default_adapter.clone())
    }
    fn display_name(&self) -> String {
        self.node
            .get()
            .map_or_else(String::new, |n| n.display_name.clone())
    }
    fn new_msg_id(&self) -> String {
        // `new_msg_id`: 16 random bytes; an empty id (a random source that
        // failed) is refused by the relay as malformed, never sent twice.
        self.rng
            .array::<16>()
            .map_or_else(|_| String::new(), |id| b64(&id))
    }
    /// Called in the transaction that queues a row: woken once it commits.
    fn wake_outbox(&self) {
        if let Some(node) = self.node.get() {
            node.wake_outbox_after_commit();
        }
    }
    fn enqueue_removal(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        payload: &Json,
        now: i64,
    ) -> Result<bool, StorageError> {
        let stopped = || StorageError::Backend("stopped".into());
        let node = self.node.get().ok_or_else(stopped)?;
        let databases = node.databases().ok_or_else(stopped)?;
        if let Some(intent) = payload.get("intent")
            && let Err(e) = super::noted::note(&databases, group_id, intent)
        {
            tracing::warn!(error = %e, "removal_not_queued");
            return Ok(false);
        }
        super::noted::enqueue_commit(&databases, tx, group_id, payload, now)?;
        self.wake_outbox();
        Ok(true)
    }
    /// The group timer revokes a closed group's invites: woken once the
    /// transaction that closes them commits.
    fn wake_invites(&self) {
        if let Some(node) = self.node.get() {
            node.wake_groups();
        }
    }
    /// A rule's approval, for the human (`RuleService.approved`): its
    /// audit row and `auto_approved`, recorded in the approval's own
    /// transaction through the routes' host over it. The event is handed
    /// back for the knock service to tell after its commit; anything else
    /// it raised fails the approval rather than be lost.
    fn rule_approved(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        request_id: &str,
    ) -> Result<Vec<Event>, StorageError> {
        let node = self
            .node
            .get()
            .ok_or_else(|| StorageError::Backend("stopped".into()))?;
        let databases = node
            .databases()
            .ok_or_else(|| StorageError::Backend("stopped".into()))?;
        let t = super::tx::InTx::lent_to(&node, &databases, node.now_secs(), tx);
        let host = super::api::hosts::ApiHost::new(&t);
        let told = {
            let mut lent = t.lend();
            connections::approved(&host, &mut **lent, group_id, "knock", request_id)
        };
        if let Some(port) = host.seam() {
            return Err(StorageError::NotPorted(port));
        }
        rule_answer(&t, &told?)
    }
    fn add_knock(&self, group_id: &[u8], secret: &[u8]) -> Result<Built, CoreError> {
        let databases = self
            .node
            .get()
            .and_then(|n| n.databases())
            .ok_or(CoreError::Malformed("the node has stopped"))?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let verified = client.restore_knock(secret)?;
        let mut group = client
            .load_group(group_id)?
            .ok_or(CoreError::Malformed("the knock's group"))?;
        Ok(Built::from(group.add_knocker(&client, &verified)?))
    }
    fn mailbox(&self) -> String {
        self.mailbox.clone()
    }
    fn request<'a>(
        &'a self,
        frame: Json,
        msg_id: &'a str,
    ) -> BoxFuture<'a, Result<Result<(), Refusal>, Stop>> {
        let link = Arc::clone(&self.link);
        Box::pin(async move {
            relay_answer(
                link.request(&Value::from(&frame), msg_id, || {}).await,
                msg_id,
            )
        })
    }
    /// The group is the agent's: its events are told and delivery woken
    /// once the hook's transaction commits.
    fn reveal_to_agent(&self, tx: &mut dyn Tx, group_id: &str) -> Result<Vec<Event>, StorageError> {
        let released = owner::reveal(tx, group_id)?;
        self.after_commit(Pending::WakeDelivery);
        if let Some(node) = self.node.get() {
            node.wake_groups();
        }
        Ok(released)
    }
    /// The owner files that are due, fetched over the node's pinned
    /// transport and stored. A node without one ([`Node::start_knocker`]
    /// didn't run) can't reach any: each due fetch fails as `unreachable`,
    /// Python's failed check, so nothing is vouched by a check that didn't
    /// run.
    async fn fetch_due(&self, now: i64) -> Result<Vec<String>, Failure> {
        let (rules, waiting, connected) = self
            .store
            .transaction(|tx| {
                let rules = KnockOwnerHost::owner_domain_rules(self, tx)?;
                let checking: Vec<Option<String>> =
                    crate::store::knocks::in_states(tx, &["checking"])?
                        .into_iter()
                        .map(|r| r.owner_domain)
                        .collect();
                let autos: Vec<crate::owner_domains::OpenAuto> = trust::open_autos(tx)?
                    .into_iter()
                    .map(|c| crate::owner_domains::OpenAuto {
                        rule: c.rule,
                        owner_domain: c.owner_domain,
                    })
                    .collect();
                let connected = crate::owner_domains::connected_domains(&rules, &autos);
                Ok((
                    rules,
                    crate::owner_domains::waiting_domains(&checking),
                    connected,
                ))
            })
            .map_err(crate::emit::stored)?;
        crate::owner_domains::fetch_due(
            &OwnerFileHost(self),
            self.rules_active(),
            &rules,
            &waiting,
            &connected,
            now,
        )
        .await
        .map_err(|e| match e {
            crate::owner_domains::FetchError::Storage(e) => crate::emit::stored(e),
            crate::owner_domains::FetchError::Event(f) => f,
        })
    }
    /// The rules' connections due to end, through the node's routes' host.
    /// The node starts only with none active while their port is missing
    /// ([`Node::open`](super::Node::open)), so none is left active here.
    fn end_due(&self) -> Result<(), StorageError> {
        if let Some(node) = self.node.get() {
            node.count_running();
        }
        // Each in a transaction of its own: one that fails keeps no other
        // alive, and is tried again at the next pass.
        let open = self.with_rules(|h| connections::open(h))?;
        let mut failed = Ok(());
        for c in &open {
            let ended = self.with_rules(|h| {
                let now = connections::open(h)?;
                let same = |o: &&trust::AutoConnection| {
                    (&o.group_id, &o.identity, &o.request_id)
                        == (&c.group_id, &c.identity, &c.request_id)
                };
                now.iter()
                    .find(same)
                    .map_or(Ok(()), |c| connections::end_if_due(h, c))
            });
            if ended.is_err() && failed.is_ok() {
                failed = ended;
            }
        }
        failed
    }
    fn next_end(&self) -> Result<Option<i64>, StorageError> {
        self.with_rules(|h| crate::rules::connections::next_end(h))
    }
    fn recheck_owner_domains(
        &self,
        fetched: &[String],
    ) -> impl Future<Output = Result<(), Failure>> + Send {
        let fetched: std::collections::BTreeSet<String> = fetched.iter().cloned().collect();
        std::future::ready(
            self.with_rules(|h| crate::rules::revoke::recheck_owner_domains(h, &fetched))
                .map_err(crate::emit::stored),
        )
    }
    fn retention_now(&self) -> i64 {
        let node = self.node.get();
        node.map_or(0, |n| n.retention_now())
    }
    /// The node's; none once it is gone (stopping).
    fn audit_retention_days(&self) -> Option<i64> {
        self.node.get().map(|n| n.audit_retention_days())
    }
    fn lapse_sent(&self) -> Result<(), Failure> {
        self.node
            .get()
            .ok_or_else(|| super::inbound::storage("stopped"))?
            .lapse_sent()
    }
}

/// The introductions' host for a knock's decision (`Engine.introductions`
/// as the knock service uses it): what it reads of groups, and the
/// `introduction_used` event, written in the decision's transaction and
/// told once it commits.
struct KnockIntros<'h, 'n, T: Transport + 'static, M: Timer + 'static>(&'h NodeKnockHost<'n, T, M>);

impl<T: Transport + 'static, M: Timer + 'static> DecidingHost for KnockIntros<'_, '_, T, M> {
    fn now(&self) -> i64 {
        KnockOwnerHost::now(self.0)
    }
    fn me(&self) -> String {
        self.0.me.clone()
    }
    fn rules_active(&self) -> bool {
        KnockOwnerHost::rules_active(self.0)
    }
    fn members(&self, tx: &dyn Tx, group_id: &str) -> Result<Vec<Member>, StorageError> {
        Ok(members::of(tx, group_id)?
            .into_iter()
            .map(|m| Member {
                identity: m.identity,
                instances: m
                    .instances
                    .iter()
                    .map(super::introductions::instance_id)
                    .collect(),
            })
            .collect())
    }
    fn confirmed(
        &self,
        tx: &dyn Tx,
        group_id: &str,
        instance: &crate::admissions::Instance,
    ) -> Result<bool, StorageError> {
        Ok(crate::store::admissions::load(tx, group_id)?.confirmed(instance))
    }

    fn group_status(&self, tx: &dyn Tx, group_id: &str) -> Result<Option<String>, StorageError> {
        Ok(groups::get(tx, group_id)?.map(|g| g.status))
    }
    fn told(
        &self,
        tx: &mut dyn Tx,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, StorageError> {
        let mut batch = Vec::new();
        let recording = emit::InTx {
            tx: std::cell::RefCell::new(tx),
            engine: &self.0.node,
            now: KnockOwnerHost::now(self.0),
        };
        emit::emit(
            &recording,
            None,
            kind,
            Some(cause),
            data,
            &mut emit::Causes::default(),
            &self.0.rng,
            Some(&mut batch),
        )
        .map_err(|f| StorageError::Backend(f.reason))?;
        self.0.notify_soon(batch);
        Ok(None)
    }
    /// Told by [`Self::told`] once the transaction commits.
    fn notify_soon(&self, _: Vec<Json>) {}
}

/// The owner files' host over the node: its pinned fetch, or, without
/// one, a fetch that fails as `unreachable`.
struct OwnerFileHost<'h, 'n, T: Transport + 'static, M: Timer + 'static>(
    &'h NodeKnockHost<'n, T, M>,
);

impl<T: Transport + 'static, M: Timer + 'static> crate::owner_domains::DomainHost
    for OwnerFileHost<'_, '_, T, M>
{
    type Storage = NodeStorage;

    fn store(&self) -> &Store<NodeStorage> {
        &self.0.store
    }
    fn now(&self) -> i64 {
        KnockOwnerHost::now(self.0)
    }
    fn fetch(&self, domain: &str) -> impl Future<Output = crate::ownerfile::OwnerFetch> + Send {
        let files = self
            .0
            .node
            .get()
            .and_then(|n| n.knocking.owner_files.get().cloned());
        let domain = domain.to_owned();
        async move {
            match files {
                Some(files) => files.fetch(&domain).await,
                None => crate::ownerfile::OwnerFetch {
                    data: None,
                    failure: Some("unreachable"),
                },
            }
        }
    }
    fn events(&self) -> &dyn Recording {
        &self.0.node
    }
    fn rng(&self) -> &Rng {
        &self.0.rng
    }
}

/// The door owner's knock service on the node (`Engine.knocks`): one for
/// the node's life, so its rate windows and replay ledger hold across
/// knocks. Its host holds the node weakly.
pub(super) struct NodeKnocks<T: Transport + 'static, M: Timer + 'static> {
    owner: OwnerKnocks<NodeKnockHost<'static, T, M>>,
    /// The knock timer's sleep.
    timer: Arc<M>,
    /// Its backoff's jitter.
    backoff_rng: Rng,
    /// A wake-up asked for since the last pass started (`_wake`, an
    /// `asyncio.Event`: set until the next pass clears it).
    woken: std::sync::atomic::AtomicBool,
    wake: tokio::sync::Notify,
}

impl<T: Transport + 'static, M: Timer + 'static> NodeKnocks<T, M> {
    /// Until `due` or a wake-up (`_wait`). Waiters hear that a pass ended.
    async fn wait(&self, due: Option<f64>) {
        let woken = self.wake.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        self.owner.host().events().pulse();
        if self.woken.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        match due {
            None => woken.await,
            Some(at) => {
                let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs_f64(at.max(0.0));
                tokio::select! {
                    () = woken => {}
                    () = self.timer.sleep_until(at) => {}
                }
            }
        }
    }
}

/// The node's knock service, as the node keeps it.
pub(super) trait KnockPort: Send + Sync {
    /// A `knock` envelope on one of this node's doors (`on_knock`); what
    /// its transactions left for after their commit runs once they did.
    ///
    /// # Errors
    ///
    /// A transient failure: the frame stays unacked.
    fn on_knock<'a>(&'a self, env: &'a Value)
    -> crate::inbound::BoxFuture<'a, Result<(), Failure>>;

    /// Knocks dropped since the node started.
    fn dropped(&self) -> u64;

    /// The knock timer (`run`): a pass, then a wait until the next is due
    /// or a wake-up; a pass that fails is logged by its reason and tried
    /// again after a backoff, and one with work due at once can't spin.
    fn run(&self) -> crate::inbound::BoxFuture<'_, ()>;

    /// Wake the knock timer for a pass now (`wake`).
    fn wake(&self);

    /// Carry out a standing rule's decision on a knock now
    /// (`_approve_soon`); one that fails is logged and left to the knock
    /// timer.
    fn approve_soon(&self, request_id: &str);

    /// The knocks waiting for the human's decision (`approvals`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn approvals(&self, human: &crate::tokens::Human<'_>) -> Result<Vec<Json>, Failure>;

    /// Reject a waiting knock (`reject`); what its transaction left for
    /// after its commit runs once it did.
    ///
    /// # Errors
    ///
    /// `404 not_found` for no such waiting knock, or the store's.
    fn reject(
        &self,
        human: &crate::tokens::Human<'_>,
        request_id: &str,
    ) -> Result<Value, crate::knocks::owner::OwnerError>;

    /// Block an identity ([`OwnerKnocks::block`]).
    ///
    /// # Errors
    ///
    /// `400 bad_request` for what can't be blocked, or the store's.
    fn block(
        &self,
        human: &crate::tokens::Human<'_>,
        identity: &str,
    ) -> Result<Json, crate::knocks::owner::OwnerError>;

    /// The human approves the waiting knock `request_id` (`approve`): its
    /// group created, its frame and the knocker's Add queued, `approving`;
    /// what the approval left for after its commit runs once it committed.
    ///
    /// # Errors
    ///
    /// The approval's refusals (no such waiting knock, a lapsed one, a
    /// purpose that isn't one line), or the store's.
    fn approve(
        &self,
        human: &crate::tokens::Human<'_>,
        request_id: &str,
        purpose: Option<&str>,
    ) -> Result<Json, crate::knocks::owner::OwnerError>;

    /// End the rules' connections due now (`rules.end_due`), then carry out
    /// what their transactions left for after the commit.
    ///
    /// # Errors
    ///
    /// The store's.
    fn end_due(&self) -> Result<(), StorageError>;

    /// The approved knock `request_id` can't be completed
    /// (`knocks.add_failed`), in the caller's transaction `tx`: what it
    /// leaves for after the commit (the core's delete of its group, its
    /// notice) waits for [`KnockPort::flush`] once that commits.
    ///
    /// # Errors
    ///
    /// The store's.
    fn add_failed_in(
        &self,
        tx: &mut dyn Tx,
        request_id: &str,
        code: &str,
    ) -> Result<(), StorageError>;

    /// Carry out what the service's committed transactions left for after
    /// their commit.
    fn flush(&self);
}

impl<T: Transport + 'static, M: Timer + 'static> KnockPort for NodeKnocks<T, M> {
    fn on_knock<'a>(
        &'a self,
        env: &'a Value,
    ) -> crate::inbound::BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async move {
            let done = self.owner.on_knock(env).await;
            self.owner.host().flush();
            done
        })
    }

    fn dropped(&self) -> u64 {
        self.owner.dropped()
    }

    fn approvals(&self, human: &crate::tokens::Human<'_>) -> Result<Vec<Json>, Failure> {
        let out = self.owner.approvals(human);
        self.owner.host().flush();
        out
    }

    fn reject(
        &self,
        human: &crate::tokens::Human<'_>,
        request_id: &str,
    ) -> Result<Value, crate::knocks::owner::OwnerError> {
        let out = self.owner.reject(human, request_id);
        self.owner.host().flush();
        out
    }

    fn block(
        &self,
        human: &crate::tokens::Human<'_>,
        identity: &str,
    ) -> Result<Json, crate::knocks::owner::OwnerError> {
        let out = self.owner.block(human, identity);
        self.owner.host().flush();
        out
    }

    fn approve(
        &self,
        human: &crate::tokens::Human<'_>,
        request_id: &str,
        purpose: Option<&str>,
    ) -> Result<Json, crate::knocks::owner::OwnerError> {
        let out = self.owner.approve(human, request_id, purpose);
        self.owner.host().flush();
        out
    }

    fn run(&self) -> crate::inbound::BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut backoff = crate::backoff::Backoff::new(
                1.0,
                300.0,
                crate::backoff::Backoff::DEFAULT_FACTOR,
                super::child(&self.backoff_rng),
            )
            .expect("constant settings");
            let mut busy = 0;
            loop {
                self.woken.store(false, std::sync::atomic::Ordering::SeqCst);
                let step = self.owner.step().await;
                self.owner.host().flush();
                if let Err(failure) = &step {
                    tracing::warn!(error = %failure.reason, "knock_timer_failed");
                }
                let due = crate::listing::manager::after_pass(
                    KnockOwnerHost::now(self.owner.host()),
                    step.as_ref().ok().copied().flatten(),
                    step.is_err(),
                    &mut backoff,
                    &mut busy,
                );
                self.wait(due).await;
            }
        })
    }

    fn wake(&self) {
        self.woken.store(true, std::sync::atomic::Ordering::SeqCst);
        self.wake.notify_waiters();
    }

    fn end_due(&self) -> Result<(), StorageError> {
        let done = KnockOwnerHost::end_due(self.owner.host());
        self.owner.host().flush();
        done
    }

    fn add_failed_in(
        &self,
        tx: &mut dyn Tx,
        request_id: &str,
        code: &str,
    ) -> Result<(), StorageError> {
        owner::add_failed(self.owner.host(), tx, request_id, code)
    }

    fn flush(&self) {
        self.owner.host().flush();
    }

    fn approve_soon(&self, request_id: &str) {
        let done = self.owner.approve_auto(request_id);
        self.owner.host().flush();
        if let Err(failure) = done {
            tracing::warn!(error = %failure.reason, "knock_auto_approve_retry");
            self.owner.host().wake();
        }
    }
}

/// The node's knock services: the `[knock]` limits, and the door owner's
/// knock service, the knocker's side and the owner files' fetch, each once
/// started.
pub(super) struct KnockState {
    /// Each of the `[knock]` limits, by key (`Config::knock_limits`).
    pub(super) limits: Vec<(&'static str, i64)>,
    /// The door owner's knock service ([`Node::start_knocks`]).
    pub(super) knocks: std::sync::OnceLock<Arc<dyn KnockPort>>,
    /// The knocker's side ([`Node::start_knocker`]).
    pub(super) knocker: std::sync::OnceLock<Arc<dyn super::knocker::KnockerPort>>,
    /// The owner files' fetch, once the knocker started over the pinned
    /// transport ([`Node::start_knocker`]).
    pub(super) owner_files: std::sync::OnceLock<Arc<dyn super::knocker::OwnerFiles>>,
}

impl KnockState {
    pub(super) fn of(config: &crate::config::Config) -> Self {
        Self {
            limits: config.knock_limits.clone(),
            knocks: std::sync::OnceLock::new(),
            knocker: std::sync::OnceLock::new(),
            owner_files: std::sync::OnceLock::new(),
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Start the door owner's knock service, its replay ledger loaded from
    /// the database; once only. A ledger that can't be read leaves it
    /// unstarted: every knock then waits unacked, and the relay delivers it
    /// again.
    pub fn start_knocks(self: &Arc<Self>) {
        if self.knocking.knocks.get().is_some() {
            return;
        }
        let Some(host) = NodeKnockHost::shared(self) else {
            return;
        };
        if let Ok(owner) = OwnerKnocks::new(host) {
            let knocks = NodeKnocks {
                owner,
                timer: Arc::clone(&self.timer),
                backoff_rng: super::child(&self.backoff_rng),
                woken: std::sync::atomic::AtomicBool::new(false),
                wake: tokio::sync::Notify::new(),
            };
            let _ = self
                .knocking
                .knocks
                .set(Arc::new(knocks) as Arc<dyn KnockPort>);
        } else {
            tracing::warn!("knock_ledger_unreadable");
        }
    }

    /// End the rules' connections whose lifetime passed (while the node
    /// was down, say) before anything is delivered or sent: the knock
    /// service is started for it if it isn't. One that can't be ended now
    /// is logged; the knock timer's passes try again.
    pub(super) fn end_lapsed_connections(self: &Arc<Self>) {
        self.start_knocks();
        if let Some(knocks) = self.owner_knocks()
            && let Err(e) = knocks.end_due()
        {
            tracing::warn!(error = %e, "rule_connections_not_ended");
        }
    }

    /// The `[knock]` limit `key` (`config.knock_<key>`); one the config
    /// doesn't have is 0, so nothing is admitted.
    fn knock_limit(&self, key: &str) -> i64 {
        let value = self
            .knocking
            .limits
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v);
        debug_assert!(value.is_some(), "the config has every knock limit: {key}");
        value.unwrap_or_default()
    }

    /// How many days the audit log keeps a row (`audit_retention_days`).
    fn audit_retention_days(&self) -> i64 {
        self.kept.audit_retention_days
    }

    /// The door owner's knock service, once started.
    pub(super) fn owner_knocks(&self) -> Option<&Arc<dyn KnockPort>> {
        self.knocking.knocks.get()
    }
}

/// The relay's answer to a request, as the Add's hook reads it: taken,
/// refused (its code and the group's epoch, for the hook to decide), the
/// link down (the row waits for it), or another request on the id still
/// waiting (not now).
///
/// A websocket request keeps no REST `ts` and is signed by no REST call, so
/// neither `TsNotKept` nor `NotSigned` comes out of it: seeing either here
/// is a bug. A debug build panics, so the regression fails its tests; a
/// release build fails the row alone, said loudly with the Add's message
/// id, rather than retrying it for ever. If this request ever goes over
/// REST, a failure of the store for now would be transient: map it again
/// then.
#[allow(
    clippy::manual_assert,
    reason = "a debug build panics on a bug only, as the store's lock-order check does"
)]
fn relay_answer(
    answer: Result<Value, RelayError>,
    msg_id: &str,
) -> Result<Result<(), Refusal>, Stop> {
    match answer {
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
        // Another request on the id still waiting: not now.
        Err(RelayError::Pending(_)) => Err(Stop::Transient),
        Err(e @ (RelayError::TsNotKept(_) | RelayError::NotSigned(_) | RelayError::BadUrl(_))) => {
            let code = match e {
                RelayError::TsNotKept(_) => "TsNotKept",
                RelayError::BadUrl(_) => "BadUrl",
                _ => "NotSigned",
            };
            if cfg!(debug_assertions) {
                panic!("a knock's Add met a REST request's failure: {code}");
            }
            let msg = crate::log::hid_str(Some(msg_id));
            tracing::error!(msg_id = %msg, code, "knock_add_rest_failure");
            Err(Stop::Error(code.into()))
        }
    }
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

/// The node's `build` for a `knock_add` intent (`_build`'s knock branch),
/// its failures as [`add_not_built`] reads them.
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
    owner::build_add(&host, gid, intent).map_err(add_not_built)
}

/// Why a knock's Add wasn't built, as `_build_commit` takes it: a knock no
/// longer to add, or the core's refusal, fails the intent; a failure the
/// core says may pass (its `transient` kind) is a "not now" counted
/// toward the row's tries; the store's postpones the row.
fn add_not_built(e: BuildError) -> NotBuilt {
    match e {
        BuildError::Core(e) if e.kind() == agentconnect_core::ErrorKind::Transient => {
            NotBuilt::Transient
        }
        BuildError::Core(CoreError::InvalidKeyPackage(KEY_PACKAGE_ENDS_TOO_SOON)) => {
            NotBuilt::KeyPackageEnds
        }
        BuildError::Gone(_) | BuildError::Core(_) => NotBuilt::Other,
        BuildError::Failed(f) => not_built(f),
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

/// What a block of `identity` does to their approved joins.
#[cfg(test)]
pub(super) fn withdraw_joins<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    identity: &str,
) -> Result<i64, Stop> {
    let host = NodeKnockHost::new(node).ok_or(Stop::Transient)?;
    after_commit::transaction(|| {
        host.store
            .transaction(|tx| owner::withdraw_joins(&host, tx, identity))
    })
    .map_err(stored)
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

/// A rule's approval over a lent transaction (`t`), given the events
/// `connections::approved` handed back (`told`): the events `t` recorded,
/// for the knock service to tell after its commit. `approved` records
/// through the host, which tells nothing itself, so an event it handed back
/// would be lost; that, or anything else `t` raised that only a node
/// transaction tells, fails the approval alone, in every build.
fn rule_answer<T: Transport + 'static, M: Timer + 'static>(
    t: &super::tx::InTx<'_, T, M>,
    told: &[Json],
) -> Result<Vec<Event>, StorageError> {
    let events = t.take_events();
    if told.is_empty() && t.raised_nothing() && !t.outbox_woken() {
        Ok(events)
    } else {
        Err(StorageError::Corrupt(
            "a rule's approval raised what only a node transaction tells".into(),
        ))
    }
}

#[cfg(test)]
pub(in crate::node) mod tests {
    //! The hooks over the node, on a copy of the Python runtime's data
    //! directory: what each one writes, defers and answers.

    use super::*;
    use crate::node::api::Isolation;
    use crate::node::test_support::{Native, end_groups, node};
    use crate::platform::{ManualTimer, NativeTransport, SqlValue, Storage};

    fn text(s: &str) -> SqlValue {
        SqlValue::Text(s.to_owned())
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

    fn query<T: Transport + 'static, M: Timer + 'static>(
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

    /// A knock on alice's listing in `status`, for `group_id`; `rule` the
    /// rule that decided it.
    pub(in crate::node) fn seed<M: Timer + 'static>(
        node: &Node<NativeTransport, M>,
        status: &str,
        group_id: &str,
        rule: Option<&str>,
    ) {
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

    fn status<M: Timer + 'static>(node: &Node<NativeTransport, M>) -> SqlValue {
        query(node, "SELECT status FROM knock_requests", &[])[0][0].clone()
    }

    fn in_core(node: &Native, group: &str) -> bool {
        let gid = agentconnect_core::encoding::b64_decode(group, "group").unwrap();
        node.databases()
            .unwrap()
            .client()
            .lock()
            .unwrap()
            .load_group(&gid)
            .unwrap()
            .is_some()
    }

    fn intent() -> Json {
        crate::pyjson::loads(br#"{"type": "knock_add", "request_id": "kn-1"}"#, 64).unwrap()
    }

    /// A `knock` envelope from `sender` on door `door_id`, its ciphertext
    /// random bytes.
    fn knock_env(node: &Native, sender: &str, door_id: &str) -> Value {
        let ct = node.event_rng().array::<64>().unwrap();
        serde_json::json!({
            "t": "knock",
            "sender": sender,
            "door_id": door_id,
            "msg_id": "m-knock-1",
            "ct": b64(&ct),
        })
    }

    /// The node's knock service takes a knock: one for a door it keeps no
    /// key of is dropped as SPEC 6.6.3 says, audited and recorded in the
    /// inbox with nothing else, and counted.
    #[tokio::test]
    async fn a_knock_on_an_unknown_door_is_dropped() {
        let (_dir, node, _) = node();
        let node = Arc::new(node);
        node.start_knocks();
        let door = b64(&node.event_rng().array::<16>().unwrap());
        let env = knock_env(&node, "mb-knocker", &door);
        let acks = node.acks_sent();
        crate::receive::Handling::knock(&*node, &env).await.unwrap();
        assert_eq!(node.acks_sent(), acks + 1, "acked");
        assert_eq!(
            query(
                &node,
                "SELECT decision, reason FROM audit WHERE kind = 'knock'",
                &[]
            ),
            [[text("drop"), text("knock_check:unknown_door")]]
        );
        assert_eq!(
            query(
                &node,
                "SELECT state FROM inbox WHERE msg_id = 'm-knock-1'",
                &[]
            ),
            [[text("dropped")]]
        );
        assert_eq!(node.owner_knocks().map(|k| k.dropped()), Some(1));
    }

    /// The host's standing rules read the start-up isolation check's
    /// answer: none counts until it gave one. Then an open rule approves a
    /// knock on its listing, its use and the knocker's identity are kept
    /// (under a key made once).
    #[test]
    fn the_rules_count_once_the_isolation_check_says_so() {
        let (_dir, node, _) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        let knocker = format!("ac:v0:{}", b64(&node.event_rng().array::<32>().unwrap()));
        execute(
            &node,
            "INSERT INTO trust_rules (name, kind, enabled, created_at, changed_at, caps, profile, \
             purpose, fields) VALUES ('open-alice', 'open', 1, 0, 0, '{\"new_per_hour\": 4, \"new_per_day\": 24, \"open_at_once\": 16}', 'restricted', NULL, \
             '{\"directory\": \"directory.example.org\", \"name\": \"alice\"}')",
            &[],
        );
        let request = Request {
            via: "knock".into(),
            identity: knocker.clone(),
            directory: Some("directory.example.org".into()),
            name: Some("alice".into()),
            ..Request::default()
        };
        let now = host.now();
        let decide = |host: &NodeKnockHost<'_, _, _>| {
            host.store()
                .transaction(|tx| host.decide(tx, &request, now))
                .unwrap()
        };
        assert!(!host.rules_active());
        assert_eq!(decide(&host).approval, None);
        node.set_isolation(crate::node::api::Isolation {
            rules_active: true,
            serves_restricted: true,
        })
        .unwrap();
        let approval = decide(&host).approval.unwrap();
        assert_eq!(
            (approval.rule.as_str(), approval.anchor.as_str()),
            ("open-alice", "open")
        );
        let rules = host
            .store()
            .transaction(|tx| host.owner_domain_rules(tx))
            .unwrap();
        let rules: Vec<_> = rules
            .iter()
            .map(|r| (r.name.as_str(), r.kind.as_str(), r.enabled, r.domains.len()))
            .collect();
        assert_eq!(rules, [("open-alice", "open", true, 0)]);
        host.store()
            .transaction(|tx| {
                host.add_rule_use(tx, "open-alice", now)?;
                host.add_open_identity(tx, "open-alice", &knocker, now)
            })
            .unwrap();
        assert_eq!(
            query(&node, "SELECT rule, at FROM rule_uses", &[]),
            [[text("open-alice"), SqlValue::Integer(now)]]
        );
        assert_eq!(
            query(
                &node,
                "SELECT LENGTH(value) FROM kv WHERE key = 'open/identity_mac_key'",
                &[]
            ),
            [[SqlValue::Integer(64)]]
        );
    }

    /// The approval an open, restricted-profile rule gave (`open-alice`)
    /// and the node whose answer it was given under: both of the start-up
    /// isolation check's flags true.
    fn a_rules_approval() -> (Request, crate::evaluation::Approval) {
        let (_dir, node) = with_open_alice(Some(Isolation {
            rules_active: true,
            serves_restricted: true,
        }));
        let host = NodeKnockHost::new(&node).unwrap();
        let request = Request {
            via: "knock".into(),
            identity: format!("ac:v0:{}", b64(&node.event_rng().array::<32>().unwrap())),
            directory: Some("directory.example.org".into()),
            name: Some("alice".into()),
            ..Request::default()
        };
        let now = host.now();
        let approval = host
            .store()
            .transaction(|tx| host.decide(tx, &request, now))
            .unwrap()
            .approval
            .unwrap();
        (request, approval)
    }

    /// A node with the `open-alice` rule, and `isolation` set when given.
    fn with_open_alice(isolation: Option<Isolation>) -> (tempfile::TempDir, Native) {
        let (dir, node, _) = node();
        execute(
            &node,
            "INSERT INTO trust_rules (name, kind, enabled, created_at, changed_at, caps, \
             profile, purpose, fields) VALUES ('open-alice', 'open', 1, 0, 0, \
             '{\"new_per_hour\": 4, \"new_per_day\": 24, \"open_at_once\": 16}', \
             'restricted', NULL, \
             '{\"directory\": \"directory.example.org\", \"name\": \"alice\"}')",
            &[],
        );
        if let Some(isolation) = isolation {
            node.set_isolation(isolation).unwrap();
        }
        (dir, node)
    }

    /// Whether `approval` still stands for `request` on a node with
    /// `isolation` (`still_approves`, as `approve_auto` and the Add ask).
    fn stands(
        isolation: Isolation,
        request: &Request,
        approval: &crate::evaluation::Approval,
    ) -> bool {
        let (_dir, node) = with_open_alice(Some(isolation));
        let host = NodeKnockHost::new(&node).unwrap();
        host.store()
            .transaction(|tx| host.still_approves(&*tx, request, &approval.rule, &approval.hash))
            .unwrap()
    }

    /// A rule's approval stands under the answer it was given, and not on
    /// a node whose rules don't count, as across a restart with the
    /// isolation changed: the knock goes to the human.
    #[test]
    fn a_rules_approval_falls_once_the_rules_dont_count() {
        let (request, approval) = a_rules_approval();
        let both = Isolation {
            rules_active: true,
            serves_restricted: true,
        };
        assert!(stands(both, &request, &approval));
        let inactive = Isolation {
            rules_active: false,
            serves_restricted: true,
        };
        assert!(!stands(inactive, &request, &approval));
    }

    /// A restricted-profile rule's approval falls on a node that doesn't
    /// serve the restricted tier: no tier group is made for it.
    #[test]
    fn a_restricted_rules_approval_falls_once_its_tier_isnt_served() {
        let (request, approval) = a_rules_approval();
        let unserved = Isolation {
            rules_active: true,
            serves_restricted: false,
        };
        assert!(!stands(unserved, &request, &approval));
    }

    /// An unused introduction of the knocker is shown to the decision and
    /// used in its transaction, its event the human's; an open rule picks
    /// none.
    #[test]
    fn a_knockers_introduction_is_used_by_the_decision() {
        let (_dir, node, group) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        let knocker = format!("ac:v0:{}", b64(&node.event_rng().array::<32>().unwrap()));
        let now = host.now();
        let blob = |n| node.event_rng().array::<32>().unwrap()[..n].to_vec();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                crate::store::introductions::add(
                    tx,
                    &crate::store::introductions::IntroductionRow {
                        intro_id: "intro-1".into(),
                        group_id: group.clone(),
                        introducer: node.me(),
                        instance_id: "00000000000000aa".into(),
                        introduced: knocker.clone(),
                        issued_at: now,
                        expires_at: now + 3_600,
                        origin: "human".into(),
                        object: blob(32),
                        sig_key: blob(32),
                        received_at: now,
                        status: "unused".into(),
                        request_id: None,
                    },
                )
            })
            .unwrap();
        let shown = host
            .store()
            .transaction(|tx| host.introductions(tx, &knocker, now, now))
            .unwrap();
        assert_eq!(shown.len(), 1);
        let picked = host
            .store()
            .transaction(|tx| host.pick_introduction(tx, "open-alice", &shown))
            .unwrap();
        assert_eq!(picked, None, "an open rule picks no introduction");
        let used = after_commit::transaction(|| {
            host.store()
                .transaction(|tx| host.use_introduction(tx, &shown[0], "kn-1"))
        })
        .unwrap();
        assert_eq!(used, "intro-1");
        // Recorded with the decision, the human's alone: marked told as it
        // is written.
        assert_eq!(
            query(
                &node,
                "SELECT notified FROM events WHERE type = 'introduction_used'",
                &[],
            ),
            [[SqlValue::Integer(1)]]
        );
        let held = host
            .store()
            .transaction(|tx| host.introductions_used_by(tx, Some("intro-1")))
            .unwrap();
        assert_eq!(held.len(), 1);
    }

    /// A rule's decision is carried out through the node's knock service
    /// (`_approve_soon`): with the rules no longer counting, the rule no
    /// longer stands, and the knock goes to the human. One that fails is
    /// left for the knock timer.
    #[tokio::test]
    async fn a_rules_knock_that_no_rule_stands_for_goes_to_the_human() {
        let (_dir, node, group) = node();
        let node = Arc::new(node);
        node.start_knocks();
        seed(&node, "auto", &group, Some("od"));
        // An approval that fails (a row it can't read) is left to the timer.
        NodeKnockHost::new(&node).unwrap().approve_soon("kn-1");
        assert_eq!(status(&node), text("auto"));
        let knocker = format!("ac:v0:{}", b64(&node.event_rng().array::<32>().unwrap()));
        execute(
            &node,
            "UPDATE knock_requests SET identity = ?",
            &[text(&knocker)],
        );
        let host = NodeKnockHost::new(&node).unwrap();
        host.approve_soon("kn-1");
        assert_eq!(status(&node), text("pending"));
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'knock_received'",
                &[]
            ),
            [[SqlValue::Integer(1)]]
        );
    }

    /// The knock timer's housekeeping over the node: the audit's retention
    /// is the node's, no rule's connection is due to end, and with no knock
    /// of the node's own waiting there is nothing for the knocker to lapse.
    #[tokio::test]
    async fn the_knock_timers_housekeeping_reads_the_node() {
        let (_dir, node, _group) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        assert_eq!(
            KnockOwnerHost::audit_retention_days(&host),
            Some(node.audit_retention_days())
        );
        assert_eq!(KnockOwnerHost::next_end(&host), Ok(None));
        assert_eq!(KnockOwnerHost::end_due(&host), Ok(()));
        assert!(KnockOwnerHost::lapse_sent(&host).is_ok());
    }

    /// The introductions' host for a knock's decision reads the node: its
    /// time, its identity and whether the rules count.
    #[test]
    fn a_knocks_introductions_host_reads_the_node() {
        let (_dir, node, _group) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        let intros = KnockIntros(&host);
        assert_eq!(DecidingHost::now(&intros), KnockOwnerHost::now(&host));
        assert_eq!(DecidingHost::me(&intros), node.me());
        assert!(
            !DecidingHost::rules_active(&intros),
            "none before the isolation check"
        );
    }

    /// The door owner's knock service starts once only; and a knock host
    /// whose node is gone answers that it stopped, never a decision: no
    /// retention, no rule's connection ended, nothing lapsed, no group made
    /// or refreshed and no rule's approval recorded.
    #[tokio::test]
    async fn a_knock_host_over_a_gone_node_answers_stopped() {
        let (_dir, node, _group) = node();
        let node = Arc::new(node);
        node.start_knocks();
        let started = node.knocking.knocks.get().map(Arc::as_ptr);
        node.start_knocks();
        assert_eq!(
            node.knocking.knocks.get().map(Arc::as_ptr),
            started,
            "once only"
        );
        let host = NodeKnockHost::shared(&node).unwrap();
        let (_dir2, stopped, _) = self::node();
        let stopped = Arc::new(stopped);
        stopped.stop().await;
        stopped.start_knocks();
        assert!(
            stopped.knocking.knocks.get().is_none(),
            "a stopped node starts none"
        );
        let gone = Arc::downgrade(&node);
        drop(node);
        assert!(gone.upgrade().is_none(), "the host holds the node weakly");
        assert_eq!(KnockOwnerHost::audit_retention_days(&host), None);
        assert!(KnockOwnerHost::lapse_sent(&host).is_err());
        assert!(KnockOwnerHost::end_due(&host).is_err());
        assert!(KnockOwnerHost::create_group(&host, "alice", "").is_err());
        let stopped = |answer: Result<(), StorageError>| {
            assert!(
                matches!(answer, Err(StorageError::Backend(ref why)) if why == "stopped"),
                "{answer:?}"
            );
        };
        // A transaction of a live node's store: this one's stopped with it.
        let (_dir3, live, _) = self::node();
        let store = live.databases().unwrap();
        stopped(
            store
                .store()
                .transaction(|tx| Ok(KnockOwnerHost::refresh(&host, tx, "g")))
                .unwrap(),
        );
        stopped(
            store
                .store()
                .transaction(|tx| {
                    Ok(KnockOwnerHost::rule_approved(&host, tx, "g", "kn-1").map(drop))
                })
                .unwrap(),
        );
    }

    /// A rule's live connection counts toward the owner domains whose files
    /// are due: the knock host's fetch and the knock timer's next pass both
    /// read it, and with no rule of an owner domain nothing is fetched.
    #[tokio::test]
    async fn a_live_rule_connection_is_read_for_the_owner_files_due() {
        let (_dir, node, group) = node();
        let node = Arc::new(node);
        execute(
            &node,
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at, owner_domain) VALUES (?, 'ac:v0:peer', 'od', \
             'owner_domain', 'knock', 'kn-9', 'h', 0, 'example.com')",
            &[text(&group)],
        );
        let host = NodeKnockHost::new(&node).unwrap();
        assert_eq!(
            host.fetch_due(host.now()).await.unwrap(),
            Vec::<String>::new()
        );
        let owner = OwnerKnocks::new(NodeKnockHost::shared(&node).unwrap()).unwrap();
        assert!(owner.next_due().is_ok());
    }

    /// A knock an open rule approved goes through on the node, end to end
    /// (`_approve_soon`, `approve_auto`): its group made, hidden and in the
    /// restricted tier for a restricted-profile rule, its Add queued, the
    /// connection recorded, and the rule's approval audited and told to the
    /// human (`auto_approved`) once it commits.
    #[tokio::test]
    async fn a_knock_an_open_rule_approved_goes_through_end_to_end() {
        let (_dir, node) = with_open_alice(Some(Isolation {
            rules_active: true,
            serves_restricted: true,
        }));
        let node = Arc::new(node);
        node.start_knocks();
        let group = String::new();
        seed(&node, "auto", &group, Some("open-alice"));
        let knocker = format!("ac:v0:{}", b64(&node.event_rng().array::<32>().unwrap()));
        let request = Request {
            via: "knock".into(),
            identity: knocker.clone(),
            directory: Some("directory.example.org".into()),
            name: Some("alice".into()),
            ..Request::default()
        };
        let host = NodeKnockHost::new(&node).unwrap();
        let now = host.now();
        let approval = host
            .store()
            .transaction(|tx| host.decide(tx, &request, now))
            .unwrap()
            .approval
            .unwrap();
        execute(
            &node,
            "UPDATE knock_requests SET identity = ?, group_id = NULL, anchor = ?, rule_hash = ?",
            &[text(&knocker), text(&approval.anchor), text(&approval.hash)],
        );
        // The seeded fixture's core draws the fixture group's id first: a
        // group made now would collide with it, so that draw is spent.
        assert!(KnockOwnerHost::create_group(&host, "alice", "").is_err());
        host.approve_soon("kn-1");
        assert_eq!(status(&node), text("approving"));
        let made = query(&node, "SELECT group_id FROM knock_requests", &[]);
        let SqlValue::Text(made) = &made[0][0] else {
            panic!("{made:?}")
        };
        assert_eq!(
            query(
                &node,
                "SELECT hidden, tier FROM groups WHERE group_id = ?",
                &[text(made)]
            ),
            [[SqlValue::Integer(1), SqlValue::Integer(1)]],
            "hidden until the knocker is in, and the restricted tier's"
        );
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM outbox WHERE kind = 'commit' AND group_id = ?",
                &[text(made)]
            ),
            [[SqlValue::Integer(1)]],
            "its Add queued"
        );
        assert_eq!(
            query(
                &node,
                "SELECT rule FROM auto_connections WHERE group_id = ? AND identity = ?",
                &[text(made), text(&knocker)]
            ),
            [[text("open-alice")]]
        );
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM audit WHERE decision = 'auto_approved'",
                &[]
            ),
            [[SqlValue::Integer(1)]]
        );
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'auto_approved'",
                &[]
            ),
            [[SqlValue::Integer(1)]]
        );
    }

    /// A rule's approval answers with the events its transaction recorded,
    /// for the knock service to tell after the commit; an event
    /// `connections::approved` handed back itself, or a wake nobody carries
    /// over, fails it alone rather than be lost, in every build.
    #[test]
    fn a_rules_approval_that_handed_back_anything_fails_alone() {
        let (_dir, node, group) = node();
        let databases = node.databases().unwrap();
        node.tx(|tx| {
            let t = super::super::tx::InTx::lent_to(&node, &databases, node.now_secs(), &mut *tx);
            t.emit(
                Some(&group),
                "auto_approved",
                None,
                &Json::Object(Vec::new()),
            )
            .unwrap();
            let recorded = rule_answer(&t, &[]).unwrap();
            assert_eq!(recorded.len(), 1, "recorded, to be told after the commit");
            assert!(matches!(
                rule_answer(&t, &[Json::Null]),
                Err(StorageError::Corrupt(_))
            ));
            t.wake_outbox();
            assert!(matches!(
                rule_answer(&t, &[]),
                Err(StorageError::Corrupt(_))
            ));
            Ok(())
        })
        .unwrap();
    }

    /// A rule withdrawn or changed between a knock's decision and its
    /// approval approves nothing: disabled, deleted, narrowed to another
    /// name, its profile changed or its caps at zero, the knock goes to the
    /// human, with no group made, no connection recorded and no
    /// `auto_approved` told.
    #[tokio::test]
    async fn a_rule_changed_after_the_decision_approves_nothing() {
        let changes = [
            ("disabled", "UPDATE trust_rules SET enabled = 0"),
            ("deleted", "DELETE FROM trust_rules"),
            (
                "narrowed",
                "UPDATE trust_rules SET fields = '{\"directory\": \"directory.example.org\", \"name\": \"bob\"}'",
            ),
            ("profile", "UPDATE trust_rules SET profile = 'full'"),
            (
                "caps",
                "UPDATE trust_rules SET caps = '{\"new_per_hour\": 0, \"new_per_day\": 0, \"open_at_once\": 0}'",
            ),
        ];
        for (name, change) in changes {
            let (_dir, node) = with_open_alice(Some(Isolation {
                rules_active: true,
                serves_restricted: true,
            }));
            let node = Arc::new(node);
            node.start_knocks();
            seed(&node, "auto", "", Some("open-alice"));
            let knocker = format!("ac:v0:{}", b64(&node.event_rng().array::<32>().unwrap()));
            let request = Request {
                via: "knock".into(),
                identity: knocker.clone(),
                directory: Some("directory.example.org".into()),
                name: Some("alice".into()),
                ..Request::default()
            };
            let host = NodeKnockHost::new(&node).unwrap();
            let now = host.now();
            let approval = host
                .store()
                .transaction(|tx| host.decide(tx, &request, now))
                .unwrap()
                .approval
                .unwrap();
            execute(
                &node,
                "UPDATE knock_requests SET identity = ?, group_id = NULL, anchor = ?, rule_hash = ?",
                &[text(&knocker), text(&approval.anchor), text(&approval.hash)],
            );
            // The fixture group's id is the core's first draw: spent here.
            assert!(KnockOwnerHost::create_group(&host, "alice", "").is_err());
            execute(&node, change, &[]);
            host.approve_soon("kn-1");
            assert_eq!(status(&node), text("pending"), "{name}");
            for (what, sql) in [
                (
                    "hidden groups",
                    "SELECT COUNT(*) FROM groups WHERE hidden = 1",
                ),
                ("connections", "SELECT COUNT(*) FROM auto_connections"),
                (
                    "told",
                    "SELECT COUNT(*) FROM events WHERE type = 'auto_approved'",
                ),
            ] {
                assert_eq!(
                    query(&node, sql, &[]),
                    [[SqlValue::Integer(0)]],
                    "{name}: {what}"
                );
            }
        }
    }

    /// A rule at a cap is told to the human after the knock's commit, once
    /// per rule and cap per window; a node with no rule at a cap tells
    /// nothing.
    #[tokio::test]
    async fn a_rule_at_a_cap_is_told_to_the_human() {
        let (_dir, node, _) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        host.tell_capped(&[]).await;
        host.tell_capped(&[("open-alice".into(), "new_per_hour")])
            .await;
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'rule_cap_reached'",
                &[]
            ),
            [[SqlValue::Integer(1)]]
        );
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM kv WHERE key = 'rules/cap_told/open-alice/new_per_hour'",
                &[]
            ),
            [[SqlValue::Integer(1)]]
        );
    }

    /// The knock timer sleeps until what waits for the human lapses, then
    /// lapses it; a wake-up runs a pass at once.
    #[tokio::test]
    async fn the_knock_timer_lapses_what_is_due() {
        use crate::platform::{FakeClock, ManualTimer};

        let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, group) = crate::node::test_support::node_on(clock, Arc::clone(&timer));
        let node = Arc::new(node);
        seed(&node, "pending", &group, None);
        let knocker = format!("ac:v0:{}", b64(&node.event_rng().array::<32>().unwrap()));
        execute(
            &node,
            "UPDATE knock_requests SET identity = ?",
            &[text(&knocker)],
        );
        node.start_knocks();
        let worker = tokio::spawn({
            let node = Arc::clone(&node);
            async move { node.owner_knocks().unwrap().run().await }
        });
        // Asleep until the knock lapses, an hour on.
        for _ in 0..10_000 {
            if timer.waiting() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(timer.waiting(), 1, "the timer never slept");
        assert_eq!(status(&node), text("pending"));
        timer.advance(std::time::Duration::from_secs(3_600));
        for _ in 0..10_000 {
            if status(&node) == text("expired") {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(status(&node), text("expired"));
        // Woken: a pass at once, whatever the timer says.
        execute(
            &node,
            "UPDATE knock_requests SET status = 'pending', decided_at = NULL",
            &[],
        );
        node.owner_knocks().unwrap().wake();
        for _ in 0..10_000 {
            if status(&node) == text("expired") {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(status(&node), text("expired"), "woken");
        worker.abort();
    }

    /// The node starts its knock timer with its other workers: a knock
    /// already past its lapse when it starts lapses.
    #[tokio::test]
    async fn the_node_starts_its_knock_timer() {
        let (_dir, node, group) = node();
        let node = Arc::new(node);
        seed(&node, "pending", &group, None);
        let knocker = format!("ac:v0:{}", b64(&node.event_rng().array::<32>().unwrap()));
        execute(
            &node,
            "UPDATE knock_requests SET identity = ?, lapses_at = ?",
            &[text(&knocker), SqlValue::Integer(node.now_secs() - 1)],
        );
        node.start(&crate::platform::TokioSpawn::new(
            tokio::runtime::Handle::current(),
        ));
        for _ in 0..10_000 {
            if status(&node) == text("expired") {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(status(&node), text("expired"));
        node.stop().await;
    }

    /// A rule's knock whose connection's lifetime passed before its Add
    /// (the knocker never added) is failed when the node starts, before
    /// anything else runs: the approval fails as `lifetime`, audited, and
    /// its group goes from the core.
    #[tokio::test]
    async fn a_lapsed_knock_connection_fails_its_approval_at_start() {
        let (_dir, node, group) = node();
        let node = Arc::new(node);
        seed(&node, "approving", &group, Some("od"));
        let now = node.now_secs();
        execute(
            &node,
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at, expires_at) VALUES (?, 'ac:v0:knocker', 'od', \
             'owner_domain', 'knock', 'kn-1', 'h-od', ?, ?)",
            &[
                text(&group),
                SqlValue::Integer(now - 100),
                SqlValue::Integer(now - 1),
            ],
        );
        node.start(&crate::platform::TokioSpawn::new(
            tokio::runtime::Handle::current(),
        ));
        assert_eq!(
            status(&node),
            text("failed"),
            "at start, not at a later pass"
        );
        assert_eq!(
            query(
                &node,
                "SELECT COUNT(*) FROM audit WHERE reason = 'knock_approval_failed:lifetime'",
                &[]
            ),
            [[SqlValue::Integer(1)]]
        );
        assert!(!in_core(&node, &group), "its group deleted");
        node.stop().await;
    }

    /// The Python engine's ends of the rules' due connections
    /// (`testdata/runtime-rule-connections-end.json`), replayed on the node
    /// as its start ends them: the same rows read back, and nothing written
    /// where nothing was due.
    #[tokio::test]
    async fn the_due_connections_end_as_the_pythons_do() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../testdata/runtime-rule-connections-end.json");
        let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let json_of = |v: &SqlValue| match v {
            SqlValue::Integer(n) => Value::from(*n),
            SqlValue::Text(t) => Value::from(t.as_str()),
            // The vectors' columns are integers, text or NULL alone.
            other => {
                assert_eq!(other, &SqlValue::Null);
                Value::Null
            }
        };
        let everything = |node: &Native| {
            let tables = query(
                node,
                "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY 1",
                &[],
            );
            tables
                .iter()
                .map(|t| {
                    let name = json_of(&t[0]);
                    let sql = format!("SELECT * FROM \"{}\"", name.as_str().unwrap());
                    query(node, &sql, &[])
                })
                .collect::<Vec<_>>()
        };
        for case in vectors["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let (_dir, node, group) = node();
            assert_eq!(group, vectors["group"].as_str().unwrap());
            let node = Arc::new(node);
            for statement in case["seed"].as_array().unwrap() {
                let args: Vec<SqlValue> = statement[1]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| match v {
                        Value::Null => SqlValue::Null,
                        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
                        Value::String(s) => text(s),
                        other => panic!("{other}"),
                    })
                    .collect();
                execute(&node, statement[0].as_str().unwrap(), &args);
            }
            node.believe_clock();
            // What the open connections are counted by is noted once.
            node.count_running();
            let before = everything(&node);
            node.end_lapsed_connections();
            let want = &case["recorded"];
            assert_eq!(
                before == everything(&node),
                want["unchanged"].as_bool().unwrap(),
                "{name}: wrote nothing"
            );
            for q in vectors["queries"].as_array().unwrap() {
                let (table, sql) = (q[0].as_str().unwrap(), q[1].as_str().unwrap());
                let got: Vec<Vec<Value>> = query(&node, sql, &[])
                    .iter()
                    .map(|r| r.iter().map(json_of).collect())
                    .collect();
                assert_eq!(Value::from(got), want["read"][table], "{name}: {table}");
            }
            node.stop().await;
        }
    }

    /// A store holding an active rule connection opens: the node ends its
    /// connections when they are due, as the Python runtime does.
    #[tokio::test]
    async fn a_store_with_an_active_rule_connection_opens() {
        use crate::platform::FakeClock;

        let (dir, node, group) = node();
        execute(
            &node,
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at) VALUES (?, 'ac:v0:someone', 'od', 'owner_domain', \
             'knock', 'kn-1', 'h-od', 0)",
            &[text(&group)],
        );
        drop(node);
        let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
        let opened = crate::node::test_support::open_at(
            dir.path(),
            clock,
            Arc::new(crate::platform::TokioTimer),
        )
        .unwrap();
        assert_eq!(
            query(
                &opened,
                "SELECT COUNT(*) FROM auto_connections WHERE ended_at IS NULL",
                &[]
            ),
            [[SqlValue::Integer(1)]]
        );
        opened.stop().await;
    }

    /// An owner file that is due fails as `unreachable` while its fetch
    /// isn't on the node: the failure is stored, never a fetch that didn't
    /// happen answered as nothing due.
    #[tokio::test]
    async fn an_owner_file_due_fails_unreachable() {
        let (_dir, node, group) = node();
        seed(&node, "checking", &group, None);
        execute(
            &node,
            "UPDATE knock_requests SET owner_domain = 'example.com'",
            &[],
        );
        execute(
            &node,
            "INSERT INTO trust_rules (name, kind, enabled, created_at, changed_at, caps, profile, \
             purpose, fields) VALUES ('od', 'owner_domain', 1, 0, 0, '{}', 'standard', NULL, \
             '{\"domains\": [\"example.com\"]}')",
            &[],
        );
        node.set_isolation(crate::node::api::Isolation {
            rules_active: true,
            serves_restricted: false,
        })
        .unwrap();
        let host = NodeKnockHost::new(&node).unwrap();
        let fetched = host.fetch_due(host.now()).await.unwrap();
        assert_eq!(fetched, ["example.com"]);
        assert_eq!(
            query(
                &node,
                "SELECT domain, failure FROM owner_domain_fetches",
                &[]
            ),
            [[text("example.com"), text("unreachable")]]
        );
    }

    /// The rules' connections are ended and rechecked by the ported
    /// functions through the node's routes' host, never a hook that does
    /// nothing: with none open, none ends and none is next.
    #[tokio::test]
    async fn the_rule_connections_run_through_the_ported_functions() {
        let (_dir, node, _) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        host.end_due().unwrap();
        assert_eq!(host.next_end().unwrap(), None);
        host.recheck_owner_domains(&["example.com".into()])
            .await
            .unwrap();
        // A store the functions can't read fails them, named.
        execute(&node, "DROP TABLE auto_connections", &[]);
        assert!(host.end_due().is_err());
        assert!(host.next_end().is_err());
    }

    /// A pass on a node that is going away purges nothing: its audit
    /// retention can't be read, and is never read as none, so an ended
    /// connection the configured retention keeps stays listed.
    #[tokio::test]
    async fn a_pass_without_the_retention_purges_nothing() {
        let (_dir, node, group) = node();
        let node = Arc::new(node);
        execute(
            &node,
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at, ended_at) VALUES (?, 'ac:v0:someone', 'od', \
             'owner_domain', 'knock', 'kn-1', 'h-od', 0, 1)",
            &[text(&group)],
        );
        // The databases outlive the node a moment, as a worker's do.
        let databases = node.databases().unwrap();
        let owner = OwnerKnocks::new(NodeKnockHost::shared(&node).unwrap()).unwrap();
        drop(node);
        assert_eq!(owner.host().audit_retention_days(), None);
        owner.purge_knocks().unwrap();
        let left = databases
            .store()
            .transaction(|tx| tx.query("SELECT COUNT(*) FROM auto_connections", &[]))
            .unwrap();
        assert_eq!(left, [[SqlValue::Integer(1)]]);
    }

    /// What a rule used of its caps, and whom an open one connected, aren't
    /// forgotten while the clock is ahead: that would open the caps again.
    #[tokio::test]
    async fn a_clock_that_jumps_ahead_forgets_no_uses() {
        let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
        let now = node.now_secs();
        for sql in [
            "INSERT INTO rule_uses (rule, at) VALUES ('r', ?)",
            "INSERT INTO open_identities (rule, mac, at) VALUES ('r', 'm', ?)",
        ] {
            execute(&node, sql, &[SqlValue::Integer(now)]);
        }
        execute(
            &node,
            "INSERT INTO introductions (intro_id, group_id, introducer, instance_id, introduced, \
             issued_at, expires_at, origin, object, sig_key, received_at, status) \
             VALUES ('i', ?, 'ac:v0:p', '0011223344556677', 'ac:v0:q', ?2, ?2, 'listed', \
             zeroblob(8), zeroblob(8), ?2, 'unused')",
            &[text(&group), SqlValue::Integer(now)],
        );
        let left = || {
            let sql = "SELECT (SELECT COUNT(*) FROM rule_uses), \
                       (SELECT COUNT(*) FROM open_identities), \
                       (SELECT COUNT(*) FROM introductions)";
            query(&node, sql, &[])
        };
        let owner = OwnerKnocks::new(NodeKnockHost::new(&node).unwrap()).unwrap();
        node.believe_clock();
        let due = now + crate::introductions::LEDGER_GRACE_SECS + 1;
        assert_eq!(owner.next_due().unwrap(), Some(due));
        let day = std::time::Duration::from_hours(24);
        node.timer.set_clock(node.timer.now() + day * 9);
        node.count_running();
        owner.purge().unwrap();
        assert_eq!(left(), [vec![SqlValue::Integer(1); 3]]);
        // The introduction's purge is past by the clock: the timer looks again
        // in an hour, not at once.
        let now = node.now_secs();
        assert_eq!(owner.next_due().unwrap(), Some(now + 3600));
        // Nine days that have really passed.
        node.timer.advance(day * 9);
        assert!(owner.next_due().unwrap().unwrap() <= node.now_secs());
        owner.purge().unwrap();
        assert_eq!(left(), [vec![SqlValue::Integer(0); 3]]);
    }

    /// A rule's connection from `approved_at` for a day, and one that never
    /// ends, on a node whose clock is at `now`.
    fn made<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        group: &str,
        approved_at: i64,
    ) {
        for (identity, expires_at) in [
            ("ac:v0:a", SqlValue::Integer(approved_at + 86_400)),
            ("ac:v0:b", SqlValue::Null),
        ] {
            execute(
                node,
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, \
                 request_id, rule_hash, approved_at, expires_at, mailbox_id) VALUES (?, ?, \
                 'gone', 'pinned', 'join', ?, 'h', ?, ?, 'mb-k')",
                &[
                    text(group),
                    text(identity),
                    text(identity),
                    SqlValue::Integer(approved_at),
                    expires_at,
                ],
            );
        }
    }

    /// Which of the two are open, and that their times are as stored.
    fn open_of<T: Transport + 'static, M: Timer + 'static>(
        node: &Node<T, M>,
        approved_at: i64,
    ) -> Vec<bool> {
        let rows = query(
            node,
            "SELECT approved_at, ended_at IS NULL FROM auto_connections ORDER BY identity",
            &[],
        );
        let at = SqlValue::Integer(approved_at);
        assert!(rows.iter().all(|r| r[0] == at), "no time is rewritten");
        rows.iter().map(|r| r[1] == SqlValue::Integer(1)).collect()
    }

    /// A rule's connection made while the clock was ahead lasts its lifetime
    /// from when the node noticed it, not until the time it was stored with.
    #[tokio::test]
    async fn a_connection_made_in_the_future_ends_after_its_lifetime() {
        let hour = std::time::Duration::from_hours(1);
        for ahead in [3600, 30 * 86_400, 40 * 365 * 86_400] {
            let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
            let at = node.now_secs() + ahead;
            made(&node, &group, at);
            let host = NodeKnockHost::new(&node).unwrap();
            host.end_due().unwrap();
            let left = || host.next_end().unwrap().map(|e| e - node.now_secs());
            assert_eq!(left(), Some(86_400), "{ahead}");
            // Counted from the second after the pass that noticed it.
            node.timer.advance(hour);
            host.end_due().unwrap();
            assert_eq!(left(), Some(86_401 - 3600), "{ahead}");
            node.timer.advance(std::time::Duration::from_hours(23));
            host.end_due().unwrap();
            assert_eq!(left(), Some(1), "{ahead}");
            assert_eq!(open_of(&node, at), [true, true], "{ahead}");
            node.timer.advance(std::time::Duration::from_secs(1));
            host.end_due().unwrap();
            assert_eq!(open_of(&node, at), [false, true], "{ahead}");
            assert_eq!(left(), None);
        }
    }

    /// Set the clock by `secs`; nothing has run.
    fn set_by<T: Transport + 'static>(node: &Node<T, ManualTimer>, secs: i64) {
        let by = std::time::Duration::from_secs(secs.unsigned_abs());
        let now = node.timer.now();
        let to = if secs < 0 { now - by } else { now + by };
        node.timer.set_clock(to);
    }

    /// The clock is put back while a rule's connection is open, by less than it
    /// has lasted, by more, or by years: it ends when it would have, with a
    /// restart in between too. What the runtime was off isn't counted then.
    #[tokio::test]
    async fn a_clock_put_back_makes_no_connection_last_longer() {
        let secs = std::time::Duration::from_secs;
        for (back, restart) in [
            (3600, false),
            (40_000, false),
            (1_700_000_000, false),
            (40_000, true),
        ] {
            let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
            let at = node.now_secs();
            made(&node, &group, at);
            let host = NodeKnockHost::new(&node).unwrap();
            let left = || host.next_end().unwrap().map(|e| e - node.now_secs());
            host.end_due().unwrap();
            node.timer.advance(secs(36_000));
            host.end_due().unwrap();
            assert_eq!(left(), Some(86_400 - 36_000));
            if restart {
                node.forget_count();
            }
            set_by(&node, -back);
            host.end_due().unwrap();
            // The second under way when it was noticed isn't counted.
            assert_eq!(left(), Some(86_401 - 36_000), "{back}");
            node.timer.advance(secs(86_400 - 36_000));
            host.end_due().unwrap();
            assert_eq!((left(), open_of(&node, at)), (Some(1), vec![true, true]));
            node.timer.advance(secs(1));
            host.end_due().unwrap();
            assert_eq!(open_of(&node, at), [false, true], "{back} {restart}");
        }
    }

    /// A connection put under another rule lasts that one's lifetime from then,
    /// whether the clock is put back before or after it.
    #[tokio::test]
    async fn a_pinned_connection_lasts_its_new_lifetime() {
        let secs = std::time::Duration::from_secs;
        for (before, after) in [(0, 0), (3600, 0), (0, 3600), (3600, 3600), (50_000, 90_000)] {
            let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
            let at = node.now_secs();
            made(&node, &group, at);
            let host = NodeKnockHost::new(&node).unwrap();
            let left = || host.next_end().unwrap().map(|e| e - node.now_secs());
            host.end_due().unwrap();
            node.timer.advance(secs(36_000));
            host.end_due().unwrap();
            set_by(&node, -before);
            // Not stored yet when it is pinned.
            node.timer.advance(secs(200));
            let now = node.now_secs();
            node.tx(|tx| {
                let ends = Some(now + 86_400);
                crate::store::trust::move_auto(
                    tx, &group, "ac:v0:a", "gone", "pinned", "h", ends, now,
                )
            })
            .unwrap();
            assert_eq!(left(), Some(86_400), "{before} {after}");
            host.end_due().unwrap();
            assert_eq!(left(), Some(86_400), "{before} {after}");
            set_by(&node, -after);
            node.timer.advance(secs(86_399));
            host.end_due().unwrap();
            assert_eq!(open_of(&node, at), [true, true], "{before} {after}");
            node.timer.advance(secs(2));
            host.end_due().unwrap();
            assert_eq!(open_of(&node, at), [false, true], "{before} {after}");
        }
    }

    /// With a clock that is right a rule's connection ends to the second as its
    /// times say, whatever has run and however long the runtime was off, and the
    /// count is stored every few minutes, not at every pass.
    #[tokio::test]
    async fn a_right_clock_ends_a_connection_as_stored() {
        let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
        let secs = std::time::Duration::from_secs;
        let at = node.now_secs();
        made(&node, &group, at);
        let host = NodeKnockHost::new(&node).unwrap();
        let kept = || query(&node, "SELECT value FROM kv WHERE key = 'open-ran'", &[]);
        host.end_due().unwrap();
        let before = kept();
        node.timer.advance(secs(299));
        host.end_due().unwrap();
        assert_eq!(kept(), before, "not at every pass");
        node.timer.advance(secs(1));
        host.end_due().unwrap();
        assert_eq!(kept(), [[text("300")]]);
        // Corrected in passing: no reason to store it either.
        node.timer.advance(secs(10));
        set_by(&node, -5);
        host.end_due().unwrap();
        assert_eq!(kept(), [[text("300")]]);
        set_by(&node, 5);
        node.forget_count();
        set_by(&node, 40_000);
        host.end_due().unwrap();
        assert_eq!(host.next_end().unwrap(), Some(at + 86_400));
        node.timer.advance(secs(86_399 - 40_310));
        host.end_due().unwrap();
        assert_eq!(host.next_end().unwrap(), Some(at + 86_400));
        assert_eq!(open_of(&node, at), [true, true]);
        node.timer.advance(secs(1));
        host.end_due().unwrap();
        assert_eq!(open_of(&node, at), [false, true]);
        // Ended, or approved anew, a connection's count goes with it.
        execute(&node, "UPDATE auto_connections SET ended_at = 1", &[]);
        host.end_due().unwrap();
        assert_eq!(
            query(&node, "SELECT 1 FROM kv WHERE key LIKE 'open-%'", &[]).len(),
            0
        );
    }

    /// The store refuses to end the first of two connections that are due: the
    /// other one ends all the same, and the first at the next pass.
    #[tokio::test]
    async fn a_connection_that_cant_be_ended_keeps_no_other() {
        let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
        let at = node.now_secs() - 2 * 86_400;
        made(&node, &group, at);
        execute(&node, "UPDATE auto_connections SET expires_at = 1", &[]);
        execute(
            &node,
            "CREATE TRIGGER stuck BEFORE UPDATE ON auto_connections \
             WHEN old.identity = 'ac:v0:a' \
             BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END",
            &[],
        );
        let host = NodeKnockHost::new(&node).unwrap();
        assert!(host.end_due().is_err());
        assert_eq!(open_of(&node, at), [true, false]);
        execute(&node, "DROP TRIGGER stuck", &[]);
        host.end_due().unwrap();
        assert_eq!(open_of(&node, at), [false, false]);
    }

    /// The clock is behind for an hour, by an hour or by years, and then put
    /// right: a rule's connection ends when it would have, not before.
    #[tokio::test]
    async fn a_clock_that_is_behind_ends_no_connection() {
        for behind in [3600, 1_700_000_000_i64] {
            let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
            let real = node.now_secs() + behind;
            made(&node, &group, real - 60);
            let host = NodeKnockHost::new(&node).unwrap();
            for _ in 0..3 {
                host.end_due().unwrap();
                node.timer.advance(std::time::Duration::from_mins(20));
            }
            // Put right by a jump, which counts nothing.
            let set = |at: i64| {
                let since = std::time::Duration::from_secs(u64::try_from(at).unwrap());
                node.timer.set_clock(std::time::UNIX_EPOCH + since);
            };
            set(real + 3600);
            host.end_due().unwrap();
            assert_eq!(host.next_end().unwrap(), Some(real - 60 + 86_400));
            set(real - 60 + 86_399);
            host.end_due().unwrap();
            assert_eq!(open_of(&node, real - 60), [true, true], "{behind}");
            set(real - 60 + 86_400);
            host.end_due().unwrap();
            assert_eq!(open_of(&node, real - 60), [false, true], "{behind}");
        }
    }

    /// A rule's connection past its end whose knocker is a member ends
    /// through the ported function: the removal of the instances it brought
    /// in is queued and it is marked ending, to close once the removal
    /// commits.
    #[tokio::test]
    async fn a_member_connection_past_its_end_is_removed() {
        let (_dir, node, group) = node();
        let member = format!("ac:v0:{}", b64(&node.event_rng().array::<32>().unwrap()));
        execute(
            &node,
            "INSERT INTO members (group_id, identity, display_name, role, verified, instances) \
             VALUES (?, ?, 'Knocker', 'member', 0, \
             '[{\"instance_id\": \"00000000000000bb\", \"mailbox_id\": \"mb-k\"}]')",
            &[text(&group), text(&member)],
        );
        execute(
            &node,
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at, expires_at, mailbox_id) VALUES (?, ?, 'od', 'owner_domain', \
             'knock', 'kn-1', 'h-od', 0, 1, 'mb-k')",
            &[text(&group), text(&member)],
        );
        let host = NodeKnockHost::new(&node).unwrap();
        host.end_due().unwrap();
        assert_eq!(
            query(
                &node,
                "SELECT ending IS NOT NULL, ended_at FROM auto_connections",
                &[]
            ),
            [[SqlValue::Integer(1), SqlValue::Null]]
        );
        let queued = query(
            &node,
            "SELECT json_extract(payload, '$.intent.type'), \
             json_extract(payload, '$.intent.identity'), json_extract(payload, '$.intent.instances') \
             FROM outbox WHERE kind = 'commit' \
             AND group_id = ? ORDER BY seq DESC LIMIT 1",
            &[text(&group)],
        );
        assert_eq!(
            queued,
            [[
                text("remove_instances"),
                text(&member),
                text("[\"00000000000000bb\"]")
            ]]
        );
    }

    /// A knock's Add that met a failure the core says may pass (storage,
    /// keys, randomness, internal) is retried, counted toward the row's
    /// tries, as any commit's build is; the core's refusal and a knock gone
    /// fail the intent.
    #[test]
    fn a_knock_add_the_core_may_build_later_is_retried() {
        use agentconnect_core::Error;
        for e in [
            Error::Storage("disk".into()),
            Error::StorageKey,
            Error::Rng,
            Error::Internal("x"),
        ] {
            assert_eq!(add_not_built(BuildError::Core(e)), NotBuilt::Transient);
        }
        assert_eq!(
            add_not_built(BuildError::Core(Error::UnknownMember)),
            NotBuilt::Other
        );
        assert_eq!(add_not_built(BuildError::Gone("gone")), NotBuilt::Other);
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
            text("approving"),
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
        assert_eq!(status(&node), text("failed"));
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
        let seq = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                crate::store::outbox::enqueue(tx, "commit", Some(&group), &payload, 0)
            })
            .unwrap();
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
        assert_eq!(status(&node), text("approving"));
    }

    /// The human's knock whose Welcome went: the knock is approved and its
    /// group the agent's. Its events so far that the agent may see get the
    /// agent's numbers, one the human alone sees doesn't, and once the
    /// transaction commits the events worker and delivery are woken.
    #[tokio::test]
    async fn a_welcome_sent_shows_the_group_to_the_agent() {
        let (_dir, node, group) = node();
        seed(&node, "approving", &group, None);
        execute(
            &node,
            "UPDATE groups SET hidden = 1 WHERE group_id = ?",
            &[text(&group)],
        );
        for (kind, id) in [("member_joined", "e-agent"), ("knock_received", "e-human")] {
            execute(
                &node,
                "INSERT INTO events (group_id, type, data, at, event_id, notified) \
                 VALUES (?, ?, '{}', 0, ?, 1)",
                &[text(&group), text(kind), text(id)],
            );
        }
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
        let (events, delivery) = (node.event_wakes(), node.delivery_wakes());
        let shown = after_add(&node, 1, &row, &intent(), &mut payload).await;
        assert_eq!(shown, Ok(()));
        assert_eq!(status(&node), text("approved"));
        assert_eq!(
            query(
                &node,
                "SELECT hidden FROM groups WHERE group_id = ?",
                &[text(&group)]
            ),
            [[SqlValue::Integer(0)]]
        );
        assert_eq!(
            query(
                &node,
                "SELECT event_id, agent_seq IS NOT NULL, notified FROM events \
                 WHERE event_id LIKE 'e-%' ORDER BY event_id",
                &[]
            ),
            [
                [text("e-agent"), SqlValue::Integer(1), SqlValue::Integer(0)],
                [text("e-human"), SqlValue::Integer(0), SqlValue::Integer(1)],
            ]
        );
        assert!(node.event_wakes() > events, "the events worker woken");
        assert_eq!(node.delivery_wakes(), delivery + 1, "delivery woken once");
    }

    /// A restricted tier's group is shown to the tier's agent, never the
    /// main one: its events take the tier's numbers. One recorded without
    /// an id is told by Python's `str()` of it.
    #[test]
    fn a_tier_group_is_shown_to_the_tier_agent() {
        let (_dir, node, group) = node();
        execute(
            &node,
            "UPDATE groups SET hidden = 1, tier = 1 WHERE group_id = ?",
            &[text(&group)],
        );
        execute(
            &node,
            "INSERT INTO events (group_id, type, data, at, notified) \
             VALUES (?, 'member_joined', '{}', 0, 1)",
            &[text(&group)],
        );
        let shown = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| owner::reveal(tx, &group))
            .unwrap();
        let ids: Vec<&str> = shown.iter().map(|e| e.event_id.as_str()).collect();
        assert_eq!(ids, ["None"]);
        assert_eq!(
            query(
                &node,
                "SELECT agent_seq IS NULL, restricted_seq IS NOT NULL FROM events \
                 WHERE event_id IS NULL",
                &[]
            ),
            [[SqlValue::Integer(1), SqlValue::Integer(1)]]
        );
    }

    /// A rule's knock is rechecked when its Add is built, as any knock's
    /// approval is: one whose rule no longer approves it (here, no rule by
    /// that name is left) isn't built, and its hook fails the approval and
    /// deletes its group from the core. Nothing waits on the rules.
    #[tokio::test]
    async fn a_rules_knock_whose_rule_is_gone_isnt_added() {
        let (_dir, node, group) = node();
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
        seed(&node, "approving", &group, Some("od"));
        let gid = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();
        assert_eq!(
            build_add(&node, &gid, &intent()).map(drop),
            Err(NotBuilt::Other)
        );
        assert_eq!(
            status(&node),
            text("approving"),
            "the worker's hook decides"
        );
        let done = after_add(&node, 1, &row, &intent(), &mut payload).await;
        assert_eq!(done, Ok(()));
        assert_eq!(status(&node), text("failed"));
        assert!(!in_core(&node, &group), "its group deleted");
    }

    /// A knock row the store can't read fails alone, as every other store
    /// failure that won't pass does: the build fails the intent, the failure
    /// ends the approval, and there is nothing left to do after an Add.
    /// Retried, it would come back on every pass and hold its group's commits.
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
        assert_eq!(add_failed(&node, "kn-1", "failed"), Ok(()));
        assert_eq!(status(&node), text("failed"));
        execute(&node, "UPDATE knock_requests SET status = 'approving'", &[]);
        let mut payload = crate::pyjson::loads(
            br#"{"intent": {"type": "knock_add", "request_id": "kn-1"}}"#,
            64,
        )
        .unwrap();
        let after = after_add(&node, 1, &row, &intent(), &mut payload).await;
        assert!(matches!(after, Err(Stop::Error(_))), "after_add: {after:?}");
    }

    /// The knocker of [`seed`]'s request is in `group`, which its rule made a
    /// connection of.
    fn added(node: &Native, group: &str) {
        execute(
            node,
            "INSERT INTO members (group_id, identity) VALUES (?, 'ac:v0:knocker')",
            &[text(group)],
        );
        execute(
            node,
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at) VALUES (?, 'ac:v0:knocker', 'od', 'owner_domain', \
             'knock', 'kn-1', 'h-od', 0)",
            &[text(group)],
        );
    }

    /// What `after_add` leaves of [`seed`]'s request: its state, whether its
    /// secret is kept, the codes the human is told and whose removal is queued.
    async fn after_add_leaves(node: &Native, group: &str) -> (SqlValue, bool, Vec<String>, usize) {
        let row = node
            .tx(|tx| crate::store::groups::get(tx, group))
            .unwrap()
            .unwrap();
        let mut payload = crate::pyjson::loads(
            br#"{"intent": {"type": "knock_add", "request_id": "kn-1"}, "welcome": "x",
                "welcome_sent": true}"#,
            64,
        )
        .unwrap();
        let after = after_add(node, 1, &row, &intent(), &mut payload).await;
        assert!(matches!(after, Err(Stop::Error(_))), "{after:?}");
        left(node)
    }

    fn left(node: &Native) -> (SqlValue, bool, Vec<String>, usize) {
        let told = query(
            node,
            "SELECT json_extract(data, '$.code') FROM events \
             WHERE type = 'knock_approval_failed'",
            &[],
        );
        let told = told.into_iter().map(|mut r| match r.remove(0) {
            SqlValue::Text(code) => code,
            other => panic!("{other:?}"),
        });
        let kept = "SELECT 1 FROM knock_requests WHERE knock IS NOT NULL";
        let removed = "SELECT 1 FROM outbox WHERE kind = 'commit' AND state = 'queued' \
             AND payload LIKE '%\"remove\"%ac:v0:knocker%'";
        (
            status(node),
            !query(node, kept, &[]).is_empty(),
            told.collect(),
            query(node, removed, &[]).len(),
        )
    }

    /// A step after the Add that fails for good ends the approval at once: the
    /// human hears of it, the secret goes, and the knocker is removed again.
    #[tokio::test]
    async fn a_step_that_fails_for_good_after_the_add_ends_the_approval() {
        for damage in [
            // Not the knock's own row, then that one.
            "UPDATE auto_connections SET expires_at = 'x'",
            "UPDATE knock_requests SET lapses_at = 'x'",
            "UPDATE knock_requests SET received_at = 'x', group_id = x'00'",
            "UPDATE knock_requests SET identity = x'00'",
        ] {
            let (_dir, node, group) = node();
            seed(&node, "approving", &group, Some("od"));
            added(&node, &group);
            let add = r#"{"intent": {"type": "knock_add", "request_id": "kn-1"}}"#;
            execute(
                &node,
                "INSERT INTO outbox (kind, group_id, payload, state, created_at) \
                 VALUES ('commit', ?, ?, 'sent', 0)",
                &[text(&group), text(add)],
            );
            execute(&node, damage, &[]);
            let ended = (text("failed"), false, vec!["failed".to_owned()], 1);
            assert_eq!(after_add_leaves(&node, &group).await, ended, "{damage}");
            let live = "SELECT 1 FROM auto_connections WHERE ended_at IS NULL";
            assert!(query(&node, live, &[]).is_empty(), "{damage}");
            // Nothing of it is told or queued again.
            add_failed(&node, "kn-1", "failed").unwrap();
            assert_eq!(left(&node), ended, "{damage}, again");
        }
    }

    /// An Add that lands once its approval has failed, in a group that was kept:
    /// the knocker is removed again, and queued for it once.
    #[tokio::test]
    async fn an_add_that_lands_after_its_approval_failed_is_undone() {
        for (kept, told) in [
            // The request can't be read, nor a member, and one that a human
            // invited is there.
            ("UPDATE knock_requests SET lapses_at = 'x'", "lapsed"),
            ("UPDATE members SET instances = 'x'", "lapsed"),
            (
                "INSERT INTO members (group_id, identity) \
                 SELECT group_id, 'ac:v0:guest' FROM groups",
                "lapsed",
            ),
        ] {
            let (_dir, node, group) = node();
            seed(&node, "approving", &group, Some("od"));
            execute(&node, "UPDATE knock_requests SET ts = 0", &[]);
            execute(&node, kept, &[]);
            let owner = OwnerKnocks::new(NodeKnockHost::new(&node).unwrap()).unwrap();
            owner.expire_due(None).unwrap();
            let ended = |removals| (text("failed"), false, vec![told.to_owned()], removals);
            assert_eq!(left(&node), ended(0), "{kept}");

            added(&node, &group);
            let row = node
                .tx(|tx| crate::store::groups::get(tx, &group))
                .unwrap()
                .unwrap();
            for _ in 0..2 {
                let mut payload = crate::pyjson::loads(
                    br#"{"intent": {"type": "knock_add", "request_id": "kn-1"}, "welcome": "x"}"#,
                    64,
                )
                .unwrap();
                let _ = after_add(&node, 1, &row, &intent(), &mut payload).await;
                assert_eq!(left(&node), ended(1), "{kept}");
                assert!(payload.get("welcome_sent").is_none(), "{kept}");
            }
            let live = "SELECT 1 FROM auto_connections WHERE ended_at IS NULL";
            assert!(query(&node, live, &[]).is_empty(), "{kept}");
        }
    }

    /// The steps after an Add run again once the knock is approved: the knocker
    /// stays.
    #[tokio::test]
    async fn an_approved_knocker_stays_when_the_steps_run_again() {
        let (_dir, node, group) = node();
        seed(&node, "approved", &group, Some("od"));
        added(&node, &group);
        let row = node
            .tx(|tx| crate::store::groups::get(tx, &group))
            .unwrap()
            .unwrap();
        let mut payload = crate::pyjson::loads(br#"{"welcome": "x"}"#, 64).unwrap();
        let again = after_add(&node, 1, &row, &intent(), &mut payload).await;
        assert_eq!(again, Ok(()));
        let (state, _, told, removals) = left(&node);
        assert_eq!((state, told, removals), (text("approved"), vec![], 0));
        let live = "SELECT 1 FROM auto_connections WHERE ended_at IS NULL";
        assert_eq!(query(&node, live, &[]).len(), 1);
    }

    /// A member whose name can't be read may be the knocker: the human is told
    /// so, and other approvals lapse all the same.
    #[tokio::test]
    async fn an_unreadable_member_keeps_no_other_approval_from_lapsing() {
        for known in [true, false] {
            let (_dir, node, group) = node();
            seed(&node, "approving", &group, None);
            added(&node, &group);
            execute(
                &node,
                "INSERT INTO knock_requests SELECT 'kn-2', 'k-2', door_id, directory, name, \
                 'ac:v0:other', mailbox_id, kp_ref, display_name, note, 0, 0, received_at + 1, \
                 knock, 'approving', NULL, purpose, decided_at, NULL, NULL, NULL, owner_domain, \
                 owner_check, intro_id FROM knock_requests",
                &[],
            );
            execute(&node, "UPDATE knock_requests SET ts = 0", &[]);
            execute(
                &node,
                "UPDATE members SET identity = x'00' WHERE identity = 'ac:v0:knocker'",
                &[],
            );
            if !known {
                let unread = "UPDATE knock_requests SET identity = x'00' WHERE request_id = 'kn-1'";
                execute(&node, unread, &[]);
            }
            let owner = OwnerKnocks::new(NodeKnockHost::new(&node).unwrap()).unwrap();
            owner.expire_due(None).unwrap();
            let states = "SELECT DISTINCT status, knock IS NULL FROM knock_requests";
            assert_eq!(
                query(&node, states, &[]),
                [[text("failed"), SqlValue::Integer(1)]]
            );
            let (_, _, told, removals) = left(&node);
            assert_eq!(
                (told, removals),
                (vec!["knocker_unknown".into(), "lapsed".into()], 0)
            );
        }
    }

    /// In a group this instance has left there is nobody to remove.
    #[tokio::test]
    async fn an_unreadable_approval_queues_nothing_in_a_group_that_was_left() {
        let (_dir, node, group) = node();
        seed(&node, "approving", &group, None);
        added(&node, &group);
        execute(&node, "UPDATE groups SET status = 'left'", &[]);
        execute(&node, "UPDATE knock_requests SET lapses_at = 'x'", &[]);
        assert_eq!(
            after_add_leaves(&node, &group).await,
            (text("failed"), false, vec!["failed".to_owned()], 0)
        );
    }

    /// A request whose row can't be read keeps no other from lapsing, and an
    /// approval among them ends as one that can't be completed.
    #[tokio::test]
    async fn an_unreadable_request_keeps_no_other_from_lapsing() {
        for (unread, ends) in [("pending", "pending"), ("approving", "failed")] {
            let (_dir, node, group) = node();
            seed(&node, unread, &group, None);
            execute(
                &node,
                "INSERT INTO knock_requests SELECT 'kn-2', 'k-2', door_id, directory, name, \
                 'ac:v0:other', mailbox_id, kp_ref, display_name, note, 0, 0, received_at + 1, \
                 knock, 'pending', NULL, purpose, decided_at, NULL, NULL, NULL, owner_domain, \
                 owner_check, intro_id FROM knock_requests",
                &[],
            );
            execute(
                &node,
                "UPDATE knock_requests SET ts = 'x', lapses_at = 'x' WHERE request_id = 'kn-1'",
                &[],
            );
            let owner = OwnerKnocks::new(NodeKnockHost::new(&node).unwrap()).unwrap();
            owner.expire_due(None).unwrap();
            assert_eq!(
                query(
                    &node,
                    "SELECT status FROM knock_requests ORDER BY request_id",
                    &[]
                ),
                [[text(ends)], [text("expired")]],
                "{unread}"
            );
        }
    }

    /// Nobody is removed on a guess: the approval ends, and the human is told
    /// that it isn't known who was added.
    #[tokio::test]
    async fn an_approval_whose_knocker_cant_be_told_removes_nobody() {
        for guest in [
            // Two others, and one who may have come by an invite.
            "INSERT INTO members (group_id, identity) VALUES (?, 'ac:v0:another')",
            "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, status) \
             VALUES ('i-1', ?, 0, 1, 0, 'exhausted')",
        ] {
            let (_dir, node, group) = node();
            seed(&node, "approving", &group, None);
            added(&node, &group);
            execute(&node, guest, &[text(&group)]);
            execute(&node, "UPDATE knock_requests SET identity = x'00'", &[]);
            let unknown = vec!["knocker_unknown".to_owned()];
            assert_eq!(
                after_add_leaves(&node, &group).await,
                (text("failed"), false, unknown, 0),
                "{guest}"
            );
        }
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

    /// A rule's approval of a request no connection was recorded for tells
    /// nothing (`RuleService.approved`).
    #[tokio::test]
    async fn a_rules_approval_without_its_connection_tells_nothing() {
        let (_dir, node, group) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        let databases = node.databases().unwrap();
        databases
            .store()
            .transaction(|tx| {
                assert_eq!(
                    host.rule_approved(tx, &group, "kn-1").map(|e| e.len()),
                    Ok(0)
                );
                Ok(())
            })
            .unwrap();
    }

    /// A knock's audit row is its metadata alone, under no group.
    #[test]
    fn a_knocks_audit_row_is_its_metadata() {
        let (_dir, node, _group) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        let before = query(&node, "SELECT COUNT(*) FROM audit", &[]);
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                host.audit_knock(
                    tx,
                    &KnockAudit {
                        sender: "ac:v0:x",
                        msg_id: "m-1",
                        size: 321,
                        decision: "dropped",
                        reason: "knock_check:door",
                    },
                )
            })
            .unwrap();
        let after = query(&node, "SELECT COUNT(*) FROM audit", &[]);
        assert_ne!(before, after, "one row more");
        let row = query(
            &node,
            "SELECT group_id, direction, sender, msg_id, kind, size, decision, reason FROM audit \
             ORDER BY seq DESC LIMIT 1",
            &[],
        );
        assert_eq!(
            row[0],
            vec![
                text(""),
                text("in"),
                text("ac:v0:x"),
                text("m-1"),
                text("knock"),
                SqlValue::Integer(321),
                text("dropped"),
                text("knock_check:door"),
            ]
        );
    }

    /// A knock's group goes from the core when its approval fails; one the
    /// core doesn't know is nothing to delete.
    #[test]
    fn a_knocks_group_is_deleted_from_the_core() {
        let (_dir, node, group) = node();
        end_groups(&node);
        let host = NodeKnockHost::new(&node).unwrap();
        host.delete_group(&[7; 16]);
        assert!(in_core(&node, &group));
        let gid = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();
        host.delete_group(&gid);
        assert!(!in_core(&node, &group));
    }

    /// The Add's relay request, with the link down, waits for the link
    /// (`NotConnected`), never failing the row.
    #[tokio::test]
    async fn an_adds_request_without_the_relay_waits_for_it() {
        let (_dir, node, _group) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        let frame = crate::pyjson::loads(br#"{"t": "commit"}"#, 64).unwrap();
        assert_eq!(host.request(frame, "m-1").await, Err(Stop::NotConnected));
    }

    /// A rule's connection ends when its rule, its tier or its own expiry
    /// says, whichever is first; an identity no rule connected has none.
    #[test]
    fn a_rule_connections_end_is_read_from_the_store() {
        let (_dir, node, group) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        execute(
            &node,
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at, expires_at, ended_at) \
             VALUES (?, 'ac:v0:x', 'gone', 'a', 'knock', 'kn-1', 'h', 0, 500, 7)",
            &[text(&group)],
        );
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                assert_eq!(
                    host.auto_connection_end(&*tx, &group, "ac:v0:x").unwrap(),
                    Some((Some(7), Some(500)))
                );
                assert_eq!(
                    host.auto_connection_end(&*tx, &group, "ac:v0:y").unwrap(),
                    None
                );
                Ok(())
            })
            .unwrap();
    }

    /// The host answers for the node: its identity and mailbox, a fresh
    /// message id each time (16 random bytes), no adapter or name of its
    /// own, and wake-ups and acks that end with nothing waiting for them.
    #[tokio::test]
    async fn the_knock_host_answers_for_its_node() {
        let (_dir, node, _group) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        assert_eq!(KnockOwnerHost::me(&host), node.me());
        assert_eq!(host.mailbox(), node.mailbox());
        assert_eq!(
            host.instance_id_hex(),
            node.instance().cert().instance_id_hex()
        );
        let (a, b) = (host.new_msg_id(), host.new_msg_id());
        assert_ne!(a, b);
        assert_eq!(
            agentconnect_core::encoding::b64_decode(&a, "msg_id")
                .unwrap()
                .len(),
            16
        );
        assert_eq!(host.default_adapter(), node.default_adapter);
        assert_eq!(host.display_name(), node.display_name);
        host.wake();
        host.wake_outbox();
        host.wake_invites();
        host.approve_soon("kn-1");
        host.ack("m-1").await;
        host.tell_capped(&[("r".into(), "hour")]).await;
    }

    /// An approval's rows wake the outbox, and its closed invites the group
    /// timer, once their transaction commits: never before (neither would
    /// be found), nor for one that rolled back.
    #[tokio::test]
    async fn the_owners_wakes_wait_for_the_commit() {
        let (_dir, node, _group) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let timer = node.group_wake.notified();
        tokio::pin!(timer);
        let wakes = node.outbox_wakes();
        for commit in [false, true] {
            let done = after_commit::transaction(|| {
                host.wake_outbox();
                host.wake_invites();
                assert_eq!(node.outbox_wakes(), wakes, "not before the commit");
                assert!(timer.as_mut().poll(&mut cx).is_pending());
                if commit { Ok(()) } else { Err("rolled back") }
            });
            assert_eq!(done.is_ok(), commit);
            assert_eq!(node.outbox_wakes(), wakes + u64::from(commit));
            assert_eq!(timer.as_mut().poll(&mut cx).is_ready(), commit);
        }
    }

    /// A group deleted "soon" stays in the core until the host's work
    /// after the commit runs, and then goes.
    #[test]
    fn a_group_deleted_soon_goes_once_the_host_flushes() {
        let (_dir, node, group) = node();
        end_groups(&node);
        let host = NodeKnockHost::new(&node).unwrap();
        let gid = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();
        node.tx(|tx| host.delete_group_soon(tx, &gid)).unwrap();
        assert!(in_core(&node, &group), "not before the commit");
        let noted = "SELECT value FROM kv WHERE key = 'groups_to_erase'";
        let noted = || crate::node::test_support::query(&node, noted).len();
        assert_eq!(noted(), 1, "with the commit");
        host.flush();
        assert_eq!(noted(), 0);
        assert!(!in_core(&node, &group));
    }

    /// The core's Add needs a knock it can restore and a group it knows:
    /// either missing is refused, and nothing is built.
    #[test]
    fn an_add_needs_a_restorable_knock_and_a_known_group() {
        let (_dir, node, group) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        let gid = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();
        assert!(host.add_knock(&gid, &[9; 40]).is_err());
        assert!(host.add_knock(&[7; 16], &[9; 40]).is_err());
    }

    /// Python's `str()` of an intent's request id: a string as it is,
    /// nothing as `None`, anything else as JSON.
    #[test]
    fn a_request_id_reads_as_the_python_prints_it() {
        let intent = |text: &[u8]| crate::pyjson::loads(text, 64).unwrap();
        assert_eq!(request_id_of(&intent(br#"{"request_id": "kn-1"}"#)), "kn-1");
        assert_eq!(request_id_of(&intent(br#"{"request_id": null}"#)), "None");
        assert_eq!(request_id_of(&intent(br"{}")), "None");
        assert_eq!(request_id_of(&intent(br#"{"request_id": 7}"#)), "7");
    }

    /// A knock the owner verified and kept, from a knocker on a door of its
    /// own, and a fresh group to add it to: the knock's secret (as the
    /// owner's store keeps it), the group's id and the knocker's identity.
    fn kept_knock(node: &Native) -> (Vec<u8>, Vec<u8>, String) {
        use agentconnect_core::clock::FakeClock as CoreClock;
        use agentconnect_core::knock::Door;
        use agentconnect_core::{Client, Identity, MemoryStore};

        let now = u64::try_from(node.now_secs()).unwrap();
        let clock = Arc::new(CoreClock::new(std::time::Duration::from_secs(now)));
        let knocker_id = Identity::generate(&Rng::for_test("node-knock-add-knocker")).unwrap();
        let instance = knocker_id
            .create_instance(&Rng::for_test("node-knock-add-instance"), clock.as_ref())
            .unwrap();
        let knocker = Client::new(
            MemoryStore::new(),
            Rng::for_test("node-knock-add-client"),
            instance,
            clock,
        )
        .unwrap();
        let door =
            Door::generate(&Rng::for_test("node-knock-add-door"), now + 7 * 24 * 3600).unwrap();
        let (sealed, _) = knocker
            .create_knock(door.id(), door.public_key(), "bob", None)
            .unwrap();
        let opened = door.open_knock(door.id(), &sealed, now).unwrap();
        let databases = node.databases().unwrap();
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let verified = client.verify_knock(opened).unwrap();
        // The node's seeded random source draws the fixture's own group's
        // id first: the next draw is a fresh group.
        let group = (0..4)
            .find_map(|_| client.create_group("alice", "Plans").ok())
            .expect("a fresh group");
        (
            verified.to_secret_bytes().to_vec(),
            group.group_id().to_vec(),
            knocker_id.id(),
        )
    }

    /// A kept knock, restored from its secret, is added to its fresh group
    /// by the core (the host's Add).
    #[test]
    fn a_kept_knock_is_added_to_its_group() {
        let (_dir, node, _group) = node();
        let (secret, gid, _) = kept_knock(&node);
        let host = NodeKnockHost::new(&node).unwrap();
        assert!(host.add_knock(&gid, &secret).is_ok());
    }

    /// The node's build for an approved knock adds the knocker to the
    /// knock's group.
    #[test]
    fn an_approved_knock_is_built_into_its_add() {
        let (_dir, node, _group) = node();
        let (secret, gid, knocker) = kept_knock(&node);
        let now = node.now_secs();
        execute(
            &node,
            "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, \
             identity, mailbox_id, kp_ref, ts, lapses_at, received_at, status, group_id, \
             knock) VALUES ('kn-1', 'k-1', 'door-a', 'directory.example.org', 'alice', \
             ?, 'mb-k', 'kp-1', ?, ?, ?, 'approving', ?, ?)",
            &[
                text(&knocker),
                SqlValue::Integer(now - 5),
                SqlValue::Integer(now + 3_600),
                SqlValue::Integer(now),
                text(&agentconnect_core::encoding::b64(&gid)),
                SqlValue::Blob(secret),
            ],
        );
        assert!(build_add(&node, &gid, &intent()).is_ok());
    }

    /// A node that stopped has no host: the build waits rather than failing
    /// the intent.
    #[tokio::test]
    async fn a_stopped_node_postpones_a_knocks_build() {
        let (_dir, node, group) = node();
        let gid = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();
        node.stop().await;
        assert_eq!(
            build_add(&node, &gid, &intent()),
            Err(NotBuilt::Retry(Stop::Transient))
        );
    }

    /// A node that stopped has no store to delete a knock's group from:
    /// the host's delete leaves the group where it is (seen through a
    /// handle kept from before the stop), never half-deleting it.
    #[tokio::test]
    async fn a_stopped_nodes_host_leaves_the_group() {
        let (_dir, node, group) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        let kept = node.databases().unwrap();
        node.stop().await;
        assert!(node.databases().is_none(), "the node let its store go");
        let gid = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();
        host.delete_group(&gid);
        assert!(
            kept.client()
                .lock()
                .unwrap()
                .load_group(&gid)
                .unwrap()
                .is_some(),
            "the group is still in the core"
        );
    }

    /// In a restricted tier's group a rule's connection ends with the
    /// tier's lifetime too, read from its profile (here the defaults).
    #[test]
    fn a_tier_groups_connection_ends_with_the_tiers_lifetime() {
        let (_dir, node, group) = node();
        let host = NodeKnockHost::new(&node).unwrap();
        execute(
            &node,
            "UPDATE groups SET tier = 1 WHERE group_id = ?",
            &[text(&group)],
        );
        execute(
            &node,
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at) VALUES (?, 'ac:v0:x', 'gone', 'a', 'knock', 'kn-1', 'h', 0)",
            &[text(&group)],
        );
        let lifetime = crate::tier::restricted_limits(None).unwrap()["lifetime_secs"];
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                assert_eq!(
                    host.auto_connection_end(&*tx, &group, "ac:v0:x").unwrap(),
                    Some((None, Some(lifetime)))
                );
                Ok(())
            })
            .unwrap();
    }

    /// A kept knock whose stored secret isn't bytes is a row the store
    /// can't read: past the knock row's own read, the build fails the
    /// intent rather than coming back on every pass.
    #[test]
    fn a_knock_whose_secret_cant_be_read_isnt_built() {
        let (_dir, node, _group) = node();
        let (secret, gid, knocker) = kept_knock(&node);
        let now = node.now_secs();
        execute(
            &node,
            "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, \
             identity, mailbox_id, kp_ref, ts, lapses_at, received_at, status, group_id, \
             knock) VALUES ('kn-1', 'k-1', 'door-a', 'directory.example.org', 'alice', \
             ?, 'mb-k', 'kp-1', ?, ?, ?, 'approving', ?, ?)",
            &[
                text(&knocker),
                SqlValue::Integer(now - 5),
                SqlValue::Integer(now + 3_600),
                SqlValue::Integer(now),
                text(&agentconnect_core::encoding::b64(&gid)),
                SqlValue::Blob(secret),
            ],
        );
        execute(&node, "UPDATE knock_requests SET knock = 'not bytes'", &[]);
        assert_eq!(build_add(&node, &gid, &intent()), Err(NotBuilt::Other));
    }

    /// The relay's answer, as the Add's hook reads it: taken; refused,
    /// with its code and the group's epoch now; the link down, so the row
    /// waits for it; another request on the id still waiting, so not now;
    /// a REST request's failure, which a websocket request can't meet, is a
    /// bug.
    #[test]
    fn the_relays_answer_to_an_add_is_read_as_the_hook_needs() {
        assert_eq!(
            relay_answer(Ok(serde_json::json!({"t": "accepted"})), "m-1"),
            Ok(Ok(()))
        );
        assert_eq!(
            relay_answer(
                Err(RelayError::Refused {
                    code: "epoch_conflict".into(),
                    why: None,
                    current_epoch: Some(4),
                    retry_after: None,
                }),
                "m-1",
            ),
            Ok(Err(Refusal {
                code: "epoch_conflict".into(),
                current_epoch: Some(4),
            }))
        );
        assert_eq!(
            relay_answer(Err(RelayError::NotConnected("down".into())), "m-1"),
            Err(Stop::NotConnected)
        );
        assert_eq!(
            relay_answer(Err(RelayError::Pending("m-1".into())), "m-1"),
            Err(Stop::Transient)
        );
        // A REST request's failure is a bug here: a panic in a debug build,
        // a row failed alone (never retried) in a release build.
        for (failure, code) in [
            (RelayError::TsNotKept("store".into()), "TsNotKept"),
            (RelayError::NotSigned("key".into()), "NotSigned"),
        ] {
            let bug = std::panic::catch_unwind(|| relay_answer(Err(failure), "m-1"));
            #[cfg(debug_assertions)]
            assert!(bug.is_err(), "a debug build panics on {code}");
            #[cfg(not(debug_assertions))]
            assert_eq!(bug.unwrap(), Err(Stop::Error(code.into())));
        }
    }

    /// The service's host holds its node weakly: once the node has gone,
    /// what needs it answers that it stopped (a store failure, for another
    /// try), an event can't be written, a knock can't be opened, and what
    /// only tells the node does nothing. None of it panics.
    #[tokio::test]
    async fn the_services_host_answers_stopped_once_its_node_is_gone() {
        let _ = logged("");
        let (_dir, node, _group) = node();
        let node = Arc::new(node);
        let host = NodeKnockHost::shared(&node).unwrap();
        node.stop().await;
        drop(node);
        assert!(host.node.get().is_none(), "the node is gone");
        let events = host.events();
        assert_eq!(events.now(), 0);
        assert_eq!(
            events.hidden_from_agent(None).unwrap_err().reason,
            "StorageError"
        );
        assert!(events.visible_to_restricted("g").is_err());
        assert!(
            events
                .add_event(None, "knock", &Json::Null, 0, "e-1", true, false)
                .is_err()
        );
        assert!(events.event_notified("e-1").is_err());
        assert!(events.agent_visible("e-1").is_err());
        assert!(events.mark_notified("e-1").is_err());
        events.wake_events();
        events.pulse();
        assert!(host.open_knock("d", &[], 0).is_none());
        let audit = KnockAudit {
            sender: "mailbox:m",
            msg_id: "m-1",
            size: 1,
            decision: "drop",
            reason: "unknown_door",
        };
        let audited = host.store().transaction(|tx| host.audit_knock(tx, &audit));
        assert!(matches!(audited, Err(StorageError::Backend(ref why)) if why == "stopped"));
        assert!(!host.rules_active());
        host.ack("m-1").await;
        host.wake();
        host.approve_soon("r-1");
        host.tell_capped(&[("rule".into(), "per_day")]).await;
        // What committed is carried out all the same: a group's delete
        // has no core to go to, and a notice that can't be told is logged.
        host.pending.lock().unwrap().extend([
            Pending::Delete(vec![1; 16]),
            Pending::Notify(vec![Event {
                kind: "knock_approved".into(),
                group_id: None,
                data: Json::Null,
                event_id: "e-1".into(),
            }]),
        ]);
        host.flush();
        assert!(logged("knock_notice_failed"));
    }

    /// The WARN records named `event` the process logged so far.
    fn warned(event: &str) -> Vec<crate::log::Record> {
        let _ = logged("");
        records_now()
            .into_iter()
            .filter(|r| r.event == event && r.level == tracing::Level::WARN)
            .collect()
    }

    /// Lapsed rule connections that can't be ended at start (the store
    /// fails) are logged by kind and the node goes on: nothing is ended,
    /// and the knock timer's passes try again.
    #[tokio::test]
    async fn lapsed_connections_that_cant_be_ended_are_logged() {
        let (_dir, node, _group) = node();
        let node = Arc::new(node);
        let _ = logged("");
        execute(
            &node,
            "ALTER TABLE auto_connections RENAME TO autos_away",
            &[],
        );
        node.end_lapsed_connections();
        assert!(logged("rule_connections_not_ended"));
        node.stop().await;
    }

    /// What the process logged at INFO and above, from the first call on:
    /// one collector for the process, as each test runs in its own.
    fn logged(event: &str) -> bool {
        use std::sync::Mutex;
        fn records() -> &'static Mutex<Vec<crate::log::Record>> {
            RECORDS.get_or_init(|| {
                let collector = crate::log::Collector::new(tracing::Level::INFO, |r| {
                    records().lock().unwrap().push(r);
                });
                tracing::subscriber::set_global_default(collector).unwrap();
                Mutex::new(Vec::new())
            })
        }
        let _ = records();
        records_now()
            .iter()
            .any(|r| r.event == event && r.level == tracing::Level::WARN)
    }

    static RECORDS: std::sync::OnceLock<std::sync::Mutex<Vec<crate::log::Record>>> =
        std::sync::OnceLock::new();

    /// The records collected so far.
    fn records_now() -> Vec<crate::log::Record> {
        RECORDS
            .get()
            .map_or_else(Vec::new, |r| r.lock().unwrap().clone())
    }

    /// A knock's Add the relay refused, on the node: the request ends
    /// failed and the human is told (`knock_approval_failed`); a request
    /// that is gone is nothing to do; a node that stopped answers for
    /// another try.
    #[tokio::test]
    async fn a_refused_add_fails_the_knock_and_tells_the_human() {
        let (_dir, node, group) = node();
        seed(&node, "approving", &group, None);
        assert_eq!(add_failed(&node, "kn-1", "relay_refused"), Ok(()));
        assert_eq!(status(&node), text("failed"));
        assert_eq!(
            query(&node, "SELECT type FROM events", &[]),
            vec![vec![text("knock_approval_failed")]]
        );
        assert_eq!(add_failed(&node, "kn-9", "relay_refused"), Ok(()));
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM events", &[])[0][0],
            SqlValue::Integer(1)
        );
        node.stop().await;
        assert_eq!(
            add_failed(&node, "kn-1", "relay_refused"),
            Err(Stop::Transient)
        );
    }

    /// A pass of the knock timer that fails is logged with its reason and
    /// tried again after a backoff, never at once: nothing runs before the
    /// first wait is over, and the next pass runs once it is.
    #[tokio::test]
    async fn a_failed_knock_timer_pass_is_logged_and_backs_off() {
        use crate::platform::ManualTimer;

        let _ = logged("");
        let clock = Arc::new(agentconnect_core::clock::FakeClock::new(
            std::time::Duration::from_hours(482_136),
        ));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (_dir, node, _group) = crate::node::test_support::node_on(clock, Arc::clone(&timer));
        let node = Arc::new(node);
        node.start_knocks();
        execute(&node, "DROP TABLE knock_requests", &[]);
        let knocks = Arc::clone(node.knocking.knocks.get().unwrap());
        let pass = tokio::spawn(async move { knocks.run().await });
        let failed = || warned("knock_timer_failed").len();
        let hang = std::time::Duration::from_secs(30);
        tokio::time::timeout(hang, async {
            while failed() == 0 || timer.waiting() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("one failed pass, then a wait");
        let first = &warned("knock_timer_failed")[0];
        assert!(
            first
                .fields
                .iter()
                .any(|(k, v)| k == "error" && v.as_str().is_some_and(|e| !e.is_empty())),
            "its reason: {:?}",
            first.fields
        );
        timer.advance(std::time::Duration::from_millis(400));
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert_eq!(failed(), 1, "no pass before the backoff is over");
        tokio::time::timeout(hang, async {
            while failed() < 2 {
                timer.advance(std::time::Duration::from_secs(1));
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the next pass after the backoff");
        pass.abort();
        node.stop().await;
    }

    /// A knock ledger that can't be read leaves the knock service
    /// unstarted, logged: its knocks then wait for it, unacked.
    #[tokio::test]
    async fn an_unreadable_ledger_leaves_the_knock_service_unstarted() {
        let (_dir, node, _group) = node();
        let _ = logged("");
        execute(&node, "DROP TABLE knock_ledger", &[]);
        let node = Arc::new(node);
        node.start_knocks();
        assert!(node.knocking.knocks.get().is_none(), "unstarted");
        assert!(logged("knock_ledger_unreadable"));
        node.stop().await;
    }

    /// The rules' cap notice told after a knock's commit: one that can't
    /// be written is logged, and the knock is decided either way.
    #[tokio::test]
    async fn a_cap_notice_that_cant_be_written_is_logged() {
        let (_dir, node, _group) = node();
        let _ = logged("");
        execute(&node, "DROP TABLE kv", &[]);
        let host = NodeKnockHost::new(&node).unwrap();
        host.tell_capped(&[("rule".into(), "per_day")]).await;
        assert!(logged("rule_cap_tell_failed"));
    }
}

#[cfg(test)]
mod scenarios;
