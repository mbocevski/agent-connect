//! The knocker's side of knocking on the node (`KnockService`'s knocks): its
//! host over the node's parts, held weakly, so the knocks it keeps never
//! keep the node alive. A knock's lookups go to the pinned directories and
//! owner files over the node's pinned transport; the knock itself is the
//! core client's, its frame the outbox's, sent over the relay link.
//!
//! The routes that knock and claim an owner domain are the local API's
//! port; the outbox's frame rows reach [`Node::knock_send_frame`].

use std::sync::Arc;

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::b64;
use agentconnect_core::knock::{Knock, KnockExpectation};
use agentconnect_core::rng::Rng;
use serde_json::{Map, Value};

use super::Node;
use super::joiner::NodeJoinTx;
use super::knocks::Handle;
use super::storage::NodeStorage;
use crate::config::{Config, DirectoryConfig};
use crate::directory::{DirectoryClient, DirectoryError};
use crate::emit::{self, Causes, Event, Recording};
use crate::inbound::Failure;
use crate::knocks::knocker::{KnockSender, Knocks, Sent};
use crate::knocks::routes;
use crate::knocks::{KnockerHost, LookupError, Lookups};
use crate::ownerfile::{OwnerFetch, fetch_owner_file};
use crate::platform::{Clock, FailpointError, PinnedTransport, StorageError, Timer, Transport};
use crate::pyjson::Json;
use crate::relay::{RelayError, RelayLink};
use crate::send::{BoxFuture, Ran, Stop};
use crate::store::Store;
use crate::tokens::Human;
use crate::welcome::JoinTx;

/// The knocker's host over the node.
pub(super) struct NodeKnocker<T: Transport + 'static, M: Timer + 'static> {
    node: Handle<'static, T, M>,
    store: Store<NodeStorage>,
    me: String,
    mailbox: String,
    relay_host: String,
    directories: Vec<DirectoryConfig>,
    domain_check: bool,
    agent_may_knock: bool,
    max_outgoing: i64,
    per_hour: i64,
    display_name: String,
    default_adapter: String,
    clock: Arc<dyn Clock>,
    timer: Arc<M>,
    transport: Arc<T>,
    link: Arc<RelayLink<T, M>>,
    rng: Rng,
}

impl<T: Transport + 'static, M: Timer + 'static> NodeKnocker<T, M> {
    fn databases(&self) -> Result<Arc<super::Databases>, CoreError> {
        self.node
            .get()
            .and_then(|n| n.databases())
            .ok_or_else(|| CoreError::Storage("the node has stopped".into()))
    }

    fn limit(config: &Config, key: &str) -> i64 {
        config
            .knock_limits
            .iter()
            .find(|(k, _)| *k == key)
            .map_or(0, |(_, v)| *v)
    }

    fn client(&self, directory: &DirectoryConfig) -> Result<DirectoryClient<T, M>, DirectoryError>
    where
        T: PinnedTransport,
    {
        DirectoryClient::new(
            &directory.url,
            Arc::clone(&self.transport),
            Arc::clone(&self.timer),
            Arc::clone(&self.clock),
        )
    }
}

impl<T, M> KnockerHost for NodeKnocker<T, M>
where
    T: Transport + PinnedTransport + 'static,
    M: Timer + 'static,
{
    type Storage = NodeStorage;

    fn store(&self) -> &Store<NodeStorage> {
        &self.store
    }
    /// One `listing_marks_full` a directory and a day (its id from a stable
    /// cause), with the directory's name only.
    fn directory_marks_full(&self, directory: &str) {
        let now = self.now();
        let cause = format!("listing_marks_full/{directory}/{}", now.div_euclid(86_400));
        let data = Json::Object(vec![(
            "directory".into(),
            Json::String(directory.to_owned()),
        )]);
        if emit::emit(
            &self.node,
            None,
            "listing_marks_full",
            Some(&cause),
            &data,
            &mut Causes::default(),
            &self.rng,
            None,
        )
        .is_err()
        {
            tracing::warn!("listing_marks_full_not_told");
        }
    }
    fn now(&self) -> i64 {
        Recording::now(&self.node)
    }
    fn me(&self) -> String {
        self.me.clone()
    }
    fn relay_host(&self) -> &str {
        &self.relay_host
    }
    fn directories(&self) -> &[DirectoryConfig] {
        &self.directories
    }
    fn domain_check(&self) -> bool {
        self.domain_check
    }
    async fn fetch_listing(
        &self,
        directory: &DirectoryConfig,
        name: &str,
    ) -> Result<Vec<u8>, DirectoryError> {
        self.client(directory)?.fetch_listing(name).await
    }
    async fn search(
        &self,
        directory: &DirectoryConfig,
        q: Option<&str>,
        skill: Option<&str>,
    ) -> Result<Map<String, Value>, DirectoryError> {
        self.client(directory)?.search(q, skill).await
    }
    async fn fetch_owner(&self, domain: &str) -> OwnerFetch {
        fetch_owner_file(
            self.transport.as_ref(),
            self.timer.as_ref(),
            self.clock.as_ref(),
            domain,
        )
        .await
    }
}

impl<T, M> KnockSender for NodeKnocker<T, M>
where
    T: Transport + PinnedTransport + 'static,
    M: Timer + 'static,
{
    fn agent_may_knock(&self) -> bool {
        self.agent_may_knock
    }
    fn max_outgoing(&self) -> i64 {
        self.max_outgoing
    }
    fn per_hour(&self) -> i64 {
        self.per_hour
    }
    fn display_name(&self) -> String {
        self.display_name.clone()
    }
    fn mailbox(&self) -> String {
        self.mailbox.clone()
    }
    fn new_msg_id(&self) -> String {
        // `new_msg_id`: 16 random bytes; an empty id (a random source that
        // failed) is refused by the relay as malformed, never sent twice.
        self.rng
            .array::<16>()
            .map_or_else(|_| String::new(), |id| b64(&id))
    }
    fn create_knock(
        &self,
        (door_id, door_key): (&[u8; 16], &[u8]),
        display_name: &str,
        note: Option<&str>,
        ts: u64,
        owner_domain: Option<&str>,
    ) -> Result<(Vec<u8>, Knock), CoreError> {
        let databases = self
            .node
            .get()
            .and_then(|n| n.databases())
            .ok_or_else(|| CoreError::Storage("the node has stopped".into()))?;
        databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .create_knock_claiming_at(door_id, door_key, display_name, note, owner_domain, ts)
    }
    fn forget_knock(&self, knock: &Knock) -> Result<(), CoreError> {
        let databases = self
            .node
            .get()
            .and_then(|n| n.databases())
            .ok_or_else(|| CoreError::Storage("the node has stopped".into()))?;
        databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .forget_knock(knock)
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
    /// Told at once: the knocks call it once their transaction committed.
    fn notify_soon(&self, events: Vec<Event>) {
        for event in &events {
            if emit::queue(&self.node, event).is_err() {
                tracing::warn!("knock_notice_failed");
            }
        }
    }
    /// Called in the transaction that queues the knock: woken once it
    /// commits.
    fn wake_outbox(&self) {
        if let Some(node) = self.node.get() {
            node.wake_outbox_after_commit();
        }
    }
    /// The node's knock timer, for a pass now.
    fn wake(&self) {
        if let Some(node) = self.node.get()
            && let Some(knocks) = node.owner_knocks()
        {
            knocks.wake();
        }
    }
    fn pulse(&self) {
        self.node.pulse();
    }
    fn request<'a>(
        &'a self,
        frame: Value,
        msg_id: &'a str,
        on_sent: Box<dyn FnOnce() + Send + 'a>,
    ) -> BoxFuture<'a, Result<(), RelayError>> {
        let link = Arc::clone(&self.link);
        Box::pin(async move { link.request(&frame, msg_id, on_sent).await.map(drop) })
    }
    fn unwrap_welcome(&self, knock: &Knock, wrapped: &[u8]) -> Result<(), CoreError> {
        knock.secret().unwrap_welcome(wrapped).map(drop)
    }
    fn join_knock(
        &self,
        knock: &Knock,
        (identity, name): (&str, &str),
        wrapped: &[u8],
        (key, context): (&str, &[u8]),
        known: &[Vec<u8>],
    ) -> Result<Vec<u8>, CoreError> {
        let expected = KnockExpectation {
            identity: identity.to_owned(),
            name: name.to_owned(),
        };
        let databases = self.databases()?;
        let joined = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .join_knock_journaled_checked(knock, &expected, wrapped, key, context, known)?;
        Ok(joined.value.group_id().to_vec())
    }
    fn group_meta(&self, gid: &[u8]) -> Result<(String, String), CoreError> {
        let databases = self.databases()?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let meta = client
            .load_group(gid)?
            .ok_or(CoreError::Malformed("the knock's group"))?
            .meta()?;
        Ok((meta.name, meta.purpose))
    }
    fn group_epoch(&self, gid: &[u8]) -> Result<i64, CoreError> {
        let databases = self.databases()?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let epoch = client
            .load_group(gid)?
            .ok_or(CoreError::Malformed("the knock's group"))?
            .epoch();
        Ok(i64::try_from(epoch).unwrap_or(i64::MAX))
    }
    fn default_adapter(&self) -> String {
        self.default_adapter.clone()
    }
    /// The join's body in a node transaction under `scope`, as an invite's
    /// join runs (`_apply`): the refresh is the node's view refresh, the
    /// capabilities and the Agent Card are queued in it, and its events are
    /// told once it commits. It passes the failpoints around its commit. A
    /// node that stopped runs nothing.
    fn apply(
        &self,
        scope: Option<&emit::Scope>,
        body: &mut dyn FnMut(&dyn JoinTx) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        let node = self.node.get().ok_or_else(super::inbound::stopped)?;
        node.transact(scope, |t| {
            body(&NodeJoinTx { t })?;
            if scope.is_some() {
                t.failpoints("knock_welcome")?;
            }
            Ok(())
        })
    }
    fn journal_consume(&self, key: &str) {
        if let Ok(databases) = self.databases() {
            // Suppressed, as the Python's is: the entry is consumed again.
            let _ = databases
                .client()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .journal_consume(None, key);
        }
    }
    fn ack(&self, msg_id: &str) {
        if let Some(node) = self.node.get() {
            node.send_ack(msg_id);
        }
    }
    fn journal_pending_knocks(&self) -> Result<Vec<String>, CoreError> {
        let databases = self.databases()?;
        let pending = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .journal_pending()?;
        // A context that doesn't read is no knock's, as the Python's
        // suppressed parse makes it.
        Ok(pending
            .iter()
            .filter_map(|e| serde_json::from_slice::<Value>(&e.context).ok())
            .filter_map(|c| c.get("knock_id").and_then(Value::as_str).map(str::to_owned))
            .collect())
    }
}

/// The owner files' fetch, as the node keeps it: over its pinned
/// transport (`OwnerFileFetcher.fetch`).
pub(super) trait OwnerFiles: Send + Sync {
    /// `domain`'s owner file.
    fn fetch<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, OwnerFetch>;
}

/// The owner files over the node's pinned transport.
struct PinnedOwnerFiles<T, M> {
    transport: Arc<T>,
    timer: Arc<M>,
    clock: Arc<dyn Clock>,
}

impl<T, M> OwnerFiles for PinnedOwnerFiles<T, M>
where
    T: Transport + PinnedTransport + 'static,
    M: Timer + 'static,
{
    fn fetch<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, OwnerFetch> {
        Box::pin(fetch_owner_file(
            self.transport.as_ref(),
            self.timer.as_ref(),
            self.clock.as_ref(),
            domain,
        ))
    }
}

/// The knocker's side, as the node keeps it.
pub(in crate::node) trait KnockerPort: Send + Sync {
    /// The outbox's `knock` frame (`send_frame`).
    fn send_frame<'a>(&'a self, payload: &'a Json) -> BoxFuture<'a, Result<Ran, Stop>>;

    /// A Welcome no pending join opened, for a waiting knock (`on_welcome`).
    ///
    /// # Errors
    ///
    /// A transient failure: the Welcome waits, unacked.
    fn on_welcome(&self, env: &Value, wrapped: &[u8]) -> Result<Option<String>, Failure>;

    /// A knock join the core journalled, from the journal replay
    /// (`finish_welcome`, under the Welcome-and-lapse lock): the group.
    ///
    /// # Errors
    ///
    /// A transient failure: the entry stays pending.
    fn replay_welcome(
        &self,
        env: &Value,
        knock_id: &str,
        gid: &[u8],
        sender: &str,
    ) -> Result<String, Failure>;

    /// Whether a knock waits for an answer (`waiting`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn waiting(&self) -> Result<bool, StorageError>;

    /// A pinned directory's search (`search`), for the local API.
    fn search<'a>(
        &'a self,
        search: &'a routes::Search,
    ) -> BoxFuture<'a, Result<Value, LookupError>>;

    /// A listing, checked as a knock would check it (`inspect`), for the
    /// local API.
    fn inspect<'a>(
        &'a self,
        inspect: &'a routes::Inspect,
    ) -> BoxFuture<'a, Result<Value, LookupError>>;

    /// A knock (`knock`), the human's when `human` is given.
    fn knock<'a>(
        &'a self,
        human: Option<&'a Human<'a>>,
        knock: &'a routes::Knock,
    ) -> BoxFuture<'a, Result<Json, LookupError>>;

    /// This runtime's own knocks (`knocks`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn knocks(&self) -> Result<Json, StorageError>;

    /// The owner domain the knocks claim (`claimed_domain`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn claimed_domain(&self, human: &Human<'_>) -> Result<Value, StorageError>;

    /// Claim an owner domain on every knock from now on, or stop
    /// (`claim_domain`).
    ///
    /// # Errors
    ///
    /// A refusal for the local API, or the store's.
    fn claim_domain(&self, human: &Human<'_>, domain: Option<&str>) -> Result<Value, LookupError>;

    /// The knocks that got no Welcome lapse (`lapse_due`).
    ///
    /// # Errors
    ///
    /// The store's, the core's, or an event's.
    fn lapse_due(&self) -> Result<(), Failure>;
}

impl<T, M> KnockerPort for Knocks<NodeKnocker<T, M>>
where
    T: Transport + PinnedTransport + 'static,
    M: Timer + 'static,
{
    fn send_frame<'a>(&'a self, payload: &'a Json) -> BoxFuture<'a, Result<Ran, Stop>> {
        Box::pin(async move {
            match Knocks::send_frame(self, payload).await? {
                Sent::Done => Ok(Ran::Done),
                // As the outbox fails a row with no code of its own.
                Sent::Failed => Ok(Ran::Failed("failed".into())),
            }
        })
    }

    fn on_welcome(&self, env: &Value, wrapped: &[u8]) -> Result<Option<String>, Failure> {
        Knocks::on_welcome(self, env, wrapped)
    }

    fn replay_welcome(
        &self,
        env: &Value,
        knock_id: &str,
        gid: &[u8],
        sender: &str,
    ) -> Result<String, Failure> {
        Knocks::replay_welcome(self, env, knock_id, gid, Some(sender))
    }

    fn waiting(&self) -> Result<bool, StorageError> {
        Knocks::waiting(self)
    }

    fn lapse_due(&self) -> Result<(), Failure> {
        Knocks::lapse_due(self)
    }

    fn search<'a>(
        &'a self,
        search: &'a routes::Search,
    ) -> BoxFuture<'a, Result<Value, LookupError>> {
        Box::pin(self.lookups().search(
            search.directory.as_deref(),
            search.q.as_deref(),
            search.skill.as_deref(),
        ))
    }

    fn inspect<'a>(
        &'a self,
        inspect: &'a routes::Inspect,
    ) -> BoxFuture<'a, Result<Value, LookupError>> {
        Box::pin(
            self.lookups()
                .inspect(&inspect.listing, inspect.domain_check),
        )
    }

    fn knock<'a>(
        &'a self,
        human: Option<&'a Human<'a>>,
        knock: &'a routes::Knock,
    ) -> BoxFuture<'a, Result<Json, LookupError>> {
        Box::pin(async move {
            let options = crate::knocks::knocker::KnockOptions {
                listing_sha256: knock.listing_sha256.as_deref(),
                display_name: knock.display_name.as_deref(),
                note: knock.note.as_deref(),
                domain_check: knock.domain_check,
                owner_domain: knock.owner_domain.as_deref(),
            };
            Knocks::knock(self, human, &knock.listing, &options).await
        })
    }

    fn knocks(&self) -> Result<Json, StorageError> {
        Knocks::knocks(self)
    }

    fn claimed_domain(&self, human: &Human<'_>) -> Result<Value, StorageError> {
        Knocks::claimed_domain(self, human)
    }

    fn claim_domain(&self, human: &Human<'_>, domain: Option<&str>) -> Result<Value, LookupError> {
        Knocks::claim_domain(self, human, domain)
    }
}

impl<T, M> Node<T, M>
where
    T: Transport + PinnedTransport + 'static,
    M: Timer + 'static,
{
    /// Start the knocker's side (`Engine.knocks`' knocks), over the node's
    /// pinned transport; once only. A node that stopped has none to start.
    pub fn start_knocker(self: &Arc<Self>, config: &Config) {
        // The knock timer's owner files go over the same pinned transport.
        let files: Arc<dyn OwnerFiles> = Arc::new(PinnedOwnerFiles {
            transport: Arc::clone(&self.transport),
            timer: Arc::clone(&self.timer),
            clock: Arc::clone(&self.clock),
        });
        let _ = self.knocking.owner_files.set(files);
        let Some(host) = self.knocker_host(config) else {
            return;
        };
        let knocks: Arc<dyn KnockerPort> = Arc::new(Knocks::new(Lookups::new(host)));
        let _ = self.knocking.knocker.set(knocks);
    }

    /// The knocker's host, `None` once the node has stopped.
    fn knocker_host(self: &Arc<Self>, config: &Config) -> Option<NodeKnocker<T, M>> {
        let databases = self.databases()?;
        Some(NodeKnocker {
            node: Handle::Weak(Arc::downgrade(self)),
            store: Store::new(NodeStorage::new(&databases)),
            me: self.me(),
            mailbox: self.mailbox(),
            relay_host: config.relay_host.clone(),
            directories: config.directories.clone(),
            domain_check: config.knock_domain_check,
            agent_may_knock: config.knock_agent_may_knock,
            max_outgoing: NodeKnocker::<T, M>::limit(config, "max_outgoing"),
            per_hour: NodeKnocker::<T, M>::limit(config, "per_hour"),
            display_name: config.display_name.clone(),
            default_adapter: config.default_adapter.clone(),
            clock: Arc::clone(&self.clock),
            timer: Arc::clone(&self.timer),
            transport: Arc::clone(&self.transport),
            link: Arc::clone(self.link()),
            rng: super::child(self.event_rng()),
        })
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// The outbox's `knock` frame row (`_run_frame`'s knock): the knocker's
    /// to send. A node whose knocker didn't start leaves the row waiting.
    ///
    /// # Errors
    ///
    /// A [`Stop`]: the row is tried again.
    pub async fn knock_send_frame(&self, payload: &Json) -> Result<Ran, Stop> {
        match self.knocking.knocker.get() {
            Some(knocker) => knocker.send_frame(payload).await,
            None => Err(Stop::Transient),
        }
    }

    /// A Welcome no pending join opened, for one of this node's knocks: the
    /// group joined, or `None`. A node whose knocker didn't start leaves it
    /// waiting, unacked.
    ///
    /// # Errors
    ///
    /// A transient failure; one that waits, never counted, while the
    /// knocker isn't running.
    pub(super) fn knock_welcome(
        &self,
        env: &Value,
        wrapped: &[u8],
    ) -> Result<Option<String>, Failure> {
        match self.knocking.knocker.get() {
            Some(knocker) => knocker.on_welcome(env, wrapped),
            None => Err(super::inbound::unstarted("knocker")),
        }
    }

    /// A knock join the core journalled and nothing finished, from the
    /// journal replay: the group joined. A node whose knocker didn't start
    /// leaves the entry waiting.
    ///
    /// # Errors
    ///
    /// A transient failure; one that waits, never counted, while the
    /// knocker isn't running.
    pub(super) fn knock_replay(
        &self,
        env: &Value,
        knock_id: &str,
        gid: &[u8],
        sender: &str,
    ) -> Result<String, Failure> {
        match self.knocking.knocker.get() {
            Some(knocker) => knocker.replay_welcome(env, knock_id, gid, sender),
            None => Err(super::inbound::unstarted("knocker")),
        }
    }

    /// The knocker's knocks that got no Welcome lapse. A node whose
    /// knocker didn't start has nothing to lapse while no knock of its own
    /// waits; with one waiting it fails the pass, naming it, so the timer
    /// backs off rather than finding the same deadline due again.
    ///
    /// # Errors
    ///
    /// The knocker's, or that it isn't running while a knock waits.
    pub(super) fn lapse_sent(&self) -> Result<(), Failure> {
        if let Some(knocker) = self.knocking.knocker.get() {
            return knocker.lapse_due();
        }
        let waiting = self.tx(|tx| crate::store::sent::in_states(tx, &["queued", "sent"]))?;
        if waiting.is_empty() {
            Ok(())
        } else {
            Err(super::inbound::storage("the knocker isn't running"))
        }
    }

    /// Whether one of this node's knocks waits; `None` before its knocker
    /// started.
    pub(super) fn knocks_waiting(&self) -> Option<bool> {
        self.knocking
            .knocker
            .get()
            .map(|k| k.waiting().unwrap_or(true))
    }
}

#[cfg(test)]
mod tests {
    //! The knocker's host over a node with a pinned transport: what each of
    //! its parts reaches, and a knock frame on the node.

    use agentconnect_core::knock::Door;
    use serde_json::json;

    use super::*;
    use crate::node::listing::tests::{Listed, node, one};
    use crate::platform::{SqlValue, Storage as _, StorageError, Tx};

    fn write(node: &Listed, sql: &str, params: &[SqlValue]) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(sql, params))
            .unwrap();
    }

    /// The host reaches the node's parts: the directory and the owner file
    /// over the pinned transport (refused here), the core's knock and its
    /// forgetting, one `listing_marks_full` a directory and a day, fresh
    /// message ids, and the relay link (down here).
    #[tokio::test]
    async fn the_knocker_works_over_the_nodes_parts() {
        let (_dir, node, _group, cfg, _both) = node();
        let host = node.knocker_host(&cfg).unwrap();
        assert_eq!(host.directories(), cfg.directories.as_slice());
        assert_eq!(host.relay_host(), cfg.relay_host);
        assert_eq!(host.domain_check(), cfg.knock_domain_check);
        assert_eq!(host.agent_may_knock(), cfg.knock_agent_may_knock);
        assert!(host.max_outgoing() > 0 && host.per_hour() > 0);
        assert_eq!(host.display_name(), cfg.display_name);
        assert_eq!((host.me(), host.mailbox()), (node.me(), node.mailbox()));
        let directory = &cfg.directories[0];
        assert!(host.fetch_listing(directory, "planner").await.is_err());
        assert!(host.search(directory, Some("plans"), None).await.is_err());
        assert!(host.fetch_owner("example.com").await.failure.is_some());
        host.directory_marks_full("evil.example");
        host.directory_marks_full("evil.example");
        assert_eq!(
            one(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'listing_marks_full'"
            ),
            SqlValue::Integer(1),
            "once a directory and a day"
        );
        let door = Door::generate(&Rng::for_test("node-knocker-door"), 1 << 40).unwrap();
        let now = u64::try_from(host.now()).unwrap();
        let (sealed, knock) = host
            .create_knock((door.id(), door.public_key()), "Me", Some("hi"), now, None)
            .unwrap();
        assert_ne!(sealed.len(), 0);
        assert_eq!(knock.ts, now);
        host.forget_knock(&knock).unwrap();
        let (a, b) = (host.new_msg_id(), host.new_msg_id());
        assert!(!a.is_empty() && a != b);
        let sent = host
            .request(json!({"t": "knock"}), "m-1", Box::new(|| {}))
            .await;
        assert!(matches!(sent, Err(RelayError::NotConnected(_))));
        host.wake();
        host.pulse();
        node.stop().await;
    }

    /// Queuing a knock wakes the outbox once its transaction commits, never
    /// before (the row wouldn't be found) nor for one that rolled back.
    #[tokio::test]
    async fn a_queued_knock_wakes_the_outbox_once_it_commits() {
        let (_dir, node, _group, cfg, _both) = node();
        let host = node.knocker_host(&cfg).unwrap();
        let wakes = node.outbox_wakes();
        let queue = |commit: bool| {
            crate::after_commit::transaction(|| {
                host.wake_outbox();
                assert_eq!(node.outbox_wakes(), wakes, "not before the commit");
                if commit { Ok(()) } else { Err("rolled back") }
            })
        };
        assert!(queue(false).is_err());
        assert_eq!(node.outbox_wakes(), wakes);
        queue(true).unwrap();
        assert_eq!(node.outbox_wakes(), wakes + 1);
        node.stop().await;
    }

    /// The knocker host's join hooks over the node: a join's body runs in
    /// one node transaction, its refresh reading the core and its
    /// capabilities queued in it, and a body that fails keeps nothing; an
    /// acked Welcome is acked once, and consuming a journal entry the core
    /// doesn't hold is suppressed.
    #[tokio::test]
    async fn the_knocker_hosts_join_hooks_work_over_the_node() {
        let (_dir, node, group, cfg, _both) = node();
        let host = node.knocker_host(&cfg).unwrap();
        let capabilities = || {
            one(
                &node,
                "SELECT COUNT(*) FROM outbox WHERE payload LIKE '%control.capabilities%'",
            )
        };
        let before = capabilities();
        let scope = crate::emit::Scope::new("mb", "k", crate::emit::Step::Apply);
        let failed = host.apply(Some(&scope), &mut |t| {
            t.send_capabilities(&group)?;
            Err(super::super::inbound::stopped())
        });
        assert!(failed.is_err());
        assert_eq!(capabilities(), before, "a body that fails keeps nothing");
        host.apply(Some(&scope), &mut |t| {
            t.refresh(&group)?;
            t.send_capabilities(&group)?;
            t.send_card(&group, &["ac:v0:owner"])
        })
        .unwrap();
        assert_ne!(capabilities(), before, "queued with the join");
        host.journal_consume("no/such-entry");
        assert_eq!(host.journal_pending_knocks().unwrap(), Vec::<String>::new());
        let acks = node.acks_sent();
        host.ack("m-welcome");
        assert_eq!(node.acks_sent(), acks + 1);
        assert_eq!(host.default_adapter(), cfg.default_adapter);
        node.stop().await;
    }

    /// The knocker host over a node that is gone answers that it stopped,
    /// never a knock: none is made or forgotten, no group refreshed, nothing
    /// is consumed, acked or woken. A stopped node starts no knocker.
    #[tokio::test]
    async fn the_knocker_host_over_a_gone_node_answers_stopped() {
        let (_dir, node, _group, cfg, _both) = node();
        node.start_knocks();
        let host = node.knocker_host(&cfg).unwrap();
        host.wake_outbox();
        host.wake();
        let door = Door::generate(&Rng::for_test("node-knocker-gone-door"), 1 << 40).unwrap();
        let now = u64::try_from(host.now()).unwrap();
        let (_, knock) = host
            .create_knock((door.id(), door.public_key()), "Me", None, now, None)
            .unwrap();
        node.stop().await;
        node.start_knocker(&cfg);
        assert!(
            node.knocking.knocker.get().is_none(),
            "a stopped node starts none"
        );
        let gone = Arc::downgrade(&node);
        drop(node);
        assert!(gone.upgrade().is_none(), "the host holds the node weakly");
        assert!(
            host.create_knock((door.id(), door.public_key()), "Me", None, now, None)
                .is_err()
        );
        assert!(host.forget_knock(&knock).is_err());
        assert!(host.journal_pending_knocks().is_err());
        // A join's body runs nowhere: the node stopped.
        let ran = host.apply(None, &mut |_| unreachable!("no node to run it on"));
        assert_eq!(ran.unwrap_err().reason, "stopped");
        host.journal_consume("no/such-entry");
        host.ack("m-1");
        host.wake();
    }

    /// A lapse whose event can't be recorded ends nothing: the knock still
    /// waits, and the next pass ends it and tells it once.
    #[tokio::test]
    async fn a_lapse_that_cant_be_told_ends_nothing() {
        let (_dir, node, _group, cfg, _both) = node();
        node.start_knocker(&cfg);
        write(
            &node,
            "INSERT INTO knocks (knock_id, directory, name, identity, door_id, listing, \
             listing_sha256, owner_state, display_name, msg_id, ts, gives_up_at, created_at, \
             status) VALUES ('k-1', 'directory.example.org', 'planner', 'ac:v0:x', 'd', x'00', \
             'sha', 'unclaimed', 'Me', 'm-1', 0, 3900, 0, 'sent')",
            &[],
        );
        let status = || one(&node, "SELECT status FROM knocks");
        let told = || {
            one(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'knock_lapsed'",
            )
        };
        write(&node, "ALTER TABLE events RENAME TO events_away", &[]);
        node.lapse_sent().unwrap_err();
        write(&node, "ALTER TABLE events_away RENAME TO events", &[]);
        assert_eq!(status(), SqlValue::Text("sent".into()), "still waits");
        node.lapse_sent().unwrap();
        assert_eq!(status(), SqlValue::Text("lapsed".into()));
        assert_eq!(told(), SqlValue::Integer(1));
        node.lapse_sent().unwrap();
        assert_eq!(told(), SqlValue::Integer(1), "told once");
        node.stop().await;
    }

    /// A sent knock's row the store can't read is refused, never read as
    /// something else: a listing or a secret that isn't bytes is a corrupt
    /// row, and a knock with no row has no secret.
    #[tokio::test]
    async fn a_sent_knocks_row_that_doesnt_read_is_refused() {
        let (_dir, node, _group, _cfg, _both) = node();
        write(
            &node,
            "INSERT INTO knocks (knock_id, directory, name, identity, door_id, listing, \
             listing_sha256, owner_state, display_name, secret, msg_id, ts, gives_up_at, \
             created_at, status) VALUES ('k-text', 'directory.example.org', 'alice', \
             'ac:v0:x', 'door', 'not bytes', 'sha', 'none', 'Me', 'not bytes either', 'm', 0, \
             0, 0, 'sent')",
            &[],
        );
        let databases = node.databases().unwrap();
        let read =
            |f: &dyn Fn(&dyn Tx) -> bool| databases.store().transaction(|tx| Ok(f(&*tx))).unwrap();
        assert!(read(&|tx| matches!(
            crate::store::sent::in_states(tx, &[]),
            Err(StorageError::Corrupt(_))
        )));
        assert!(read(&|tx| matches!(
            crate::store::sent::secret(tx, "k-text"),
            Err(StorageError::Corrupt(_))
        )));
        assert!(read(&|tx| matches!(
            crate::store::sent::secret(tx, "no-such-knock"),
            Ok(None)
        )));
        node.stop().await;
    }

    /// A knock's note is the knocker's own words: its request and its
    /// options show every other field in `Debug`, never the note.
    #[test]
    fn a_knocks_note_never_shows_in_debug() {
        let note = "meet me at the usual place";
        let request = crate::knocks::routes::Knock {
            listing: "directory.example.org/a/alice".into(),
            listing_sha256: None,
            display_name: Some("Me".into()),
            note: Some(note.into()),
            domain_check: None,
            owner_domain: None,
        };
        let options = crate::knocks::knocker::KnockOptions {
            display_name: Some("Me"),
            note: Some(note),
            ..Default::default()
        };
        for shown in [format!("{request:?}"), format!("{options:?}")] {
            assert!(!shown.contains(note), "{shown}");
            assert!(
                shown.contains("[redacted]") && shown.contains("Me"),
                "{shown}"
            );
        }
    }

    /// A knock frame row waits on a node whose knocker didn't start; once
    /// it did, a knock too close to its lapse fails, and the agent is told.
    #[tokio::test]
    async fn a_knock_frame_runs_on_the_node() {
        let (_dir, node, _group, cfg, _both) = node();
        let payload = crate::pyjson::loads(
            br#"{"frame": {"t": "knock"}, "msg_id": "m-1", "knock_id": "k-1"}"#,
            16,
        )
        .unwrap();
        assert_eq!(node.knock_send_frame(&payload).await, Err(Stop::Transient));
        node.start_knocker(&cfg);
        // Not one of this node's knocks: failed, nothing to tell.
        assert_eq!(
            node.knock_send_frame(&payload).await,
            Ok(Ran::Failed("failed".into()))
        );
        write(
            &node,
            "INSERT INTO knocks (knock_id, directory, name, identity, door_id, listing, \
             listing_sha256, owner_state, display_name, msg_id, ts, gives_up_at, created_at, \
             status) VALUES ('k-1', 'directory.example.org', 'planner', 'ac:v0:x', 'd', x'00', \
             'sha', 'unclaimed', 'Me', 'm-1', 0, 3900, 0, 'queued')",
            &[],
        );
        assert_eq!(
            node.knock_send_frame(&payload).await,
            Ok(Ran::Failed("failed".into()))
        );
        assert_eq!(
            one(&node, "SELECT status FROM knocks"),
            SqlValue::Text("failed".into())
        );
        assert_eq!(
            one(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'knock_failed'"
            ),
            SqlValue::Integer(1)
        );
        node.stop().await;
    }

    /// A Welcome no knock of this node's opens is recorded and acked, the
    /// waiting Welcome's mark cleared, whether or not an invite's join is
    /// pending; before the knocker started it waits, unacked.
    /// Whether a join may come follows the knocks that wait.
    #[tokio::test]
    async fn a_welcome_reaches_the_knocks_when_no_join_is_pending() {
        let (_dir, node, _group, cfg, _both) = node();
        let env = json!({
            "t": "deliver",
            "v": 0,
            "kind": "welcome",
            "sender": "mb-owner",
            "msg_id": "w-1",
            "ct": "d2VsY29tZQ",
        });
        let welcome = || crate::receive::Handling::welcome(&*node, &env);
        assert!(welcome().await.is_err(), "no knocker yet");
        assert!(
            crate::receive::Lookups::may_join(&*node),
            "may, as it can't tell"
        );
        node.start_knocker(&cfg);
        assert!(!crate::receive::Lookups::may_join(&*node), "no knock waits");
        write(
            &node,
            "INSERT INTO kv (key, value) VALUES ('welcome_waiting', '1')",
            &[],
        );
        let acks = node.acks_sent();
        welcome().await.unwrap();
        assert_eq!(node.acks_sent(), acks + 1);
        assert_eq!(
            one(&node, "SELECT state FROM inbox WHERE msg_id = 'w-1'"),
            SqlValue::Text("done".into())
        );
        assert_eq!(
            one(&node, "SELECT value FROM kv WHERE key = 'welcome_waiting'"),
            SqlValue::Text(String::new())
        );
        // A knock waits: a join may come.
        write(
            &node,
            "INSERT INTO knocks (knock_id, directory, name, identity, door_id, listing, \
             listing_sha256, owner_state, display_name, msg_id, ts, gives_up_at, created_at, \
             status) VALUES ('k-1', 'directory.example.org', 'planner', 'ac:v0:x', 'd', x'00', \
             'sha', 'unclaimed', 'Me', 'm-1', 0, 3900, 0, 'sent')",
            &[],
        );
        assert!(crate::receive::Lookups::may_join(&*node));
        // An invite's join is pending, but it keeps no URL: its secret
        // opens nothing, so the knocks have the Welcome, which none opens.
        write(
            &node,
            "INSERT INTO joins (invite_id, meta, display_name, created_at) \
             VALUES ('inv-1', '{}', 'Me', 0)",
            &[],
        );
        let second = json!({"v": 0, "kind": "welcome_wrapped", "sender": "mb-owner", "msg_id": "w-2",
            "ct": "d2VsY29tZQ"});
        let groups = one(&node, "SELECT COUNT(*) FROM groups");
        crate::receive::Handling::welcome(&*node, &second)
            .await
            .unwrap();
        assert_eq!(node.acks_sent(), acks + 2);
        // Matched by no waiting knock: done under the sender's Welcome key
        // only, with no group, and the knock left as it was.
        assert_eq!(
            one(
                &node,
                "SELECT sender || ' ' || state FROM inbox WHERE msg_id = 'w-2'"
            ),
            SqlValue::Text("welcome:mb-owner done".into())
        );
        assert_eq!(one(&node, "SELECT COUNT(*) FROM groups"), groups);
        assert_eq!(
            one(
                &node,
                "SELECT status || ' ' || COALESCE(group_id, '-') FROM knocks WHERE knock_id = 'k-1'"
            ),
            SqlValue::Text("sent -".into())
        );
        node.stop().await;
    }

    /// The pass's lapse on a node whose knocker didn't start: nothing to
    /// do while no knock of its own waits, a failure naming it once one
    /// does; once started, the knocker lapses what is due.
    #[tokio::test]
    async fn the_pass_lapses_through_the_knocker() {
        let (_dir, node, _group, cfg, _both) = node();
        node.lapse_sent().unwrap();
        write(
            &node,
            "INSERT INTO knocks (knock_id, directory, name, identity, door_id, listing, \
             listing_sha256, owner_state, display_name, msg_id, ts, gives_up_at, created_at, \
             status) VALUES ('k-1', 'directory.example.org', 'planner', 'ac:v0:x', 'd', x'00', \
             'sha', 'unclaimed', 'Me', 'm-1', 0, 3900, 0, 'sent')",
            &[],
        );
        assert!(
            node.lapse_sent().is_err(),
            "a knock waits, nothing to lapse it"
        );
        node.start_knocker(&cfg);
        node.lapse_sent().unwrap();
        assert_eq!(
            one(&node, "SELECT status FROM knocks"),
            SqlValue::Text("lapsed".into())
        );
        node.stop().await;
    }

    /// Whether a join may come, when the knocks can't be read: one may, so
    /// a message for a group this node doesn't hold is parked, never
    /// dropped.
    #[tokio::test]
    async fn a_join_may_come_while_the_knocks_cant_be_read() {
        let (_dir, node, _group, cfg, _both) = node();
        node.start_knocker(&cfg);
        assert!(!crate::receive::Lookups::may_join(&*node), "no knock waits");
        write(&node, "ALTER TABLE knocks RENAME TO knocks_gone", &[]);
        assert!(crate::receive::Lookups::may_join(&*node));
        node.stop().await;
    }

    /// A node with a knock that waits for `example.com`'s check, a rule that
    /// allows the domain, the rules counting, and its knocker started over
    /// a pinned transport that answers the domain's owner file with
    /// `status` and `body`.
    fn checking(
        status: u16,
        body: impl Fn(&str) -> String,
    ) -> (tempfile::TempDir, Arc<Listed>, String) {
        use std::collections::HashMap;
        use std::net::{IpAddr, Ipv4Addr};

        use crate::node::listing::tests::{answer, node_with};
        use crate::platform::{HttpRequest, MemoryPinnedTransport};

        // A real identity: an owner file names keys, and drops what isn't one.
        let knocker = agentconnect_core::Identity::generate(&Rng::for_test("owner-file-knocker"))
            .unwrap()
            .id();
        let body = body(&knocker);
        let names = HashMap::from([(
            "example.com.".to_owned(),
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 215, 15))],
        )]);
        let pinned =
            MemoryPinnedTransport::new(names, move |_: &HttpRequest, _| Ok(answer(status, &body)));
        let (dir, node, _group, cfg, _both) = node_with(pinned);
        node.set_isolation(crate::node::api::Isolation {
            rules_active: true,
            serves_restricted: false,
        })
        .unwrap();
        node.start_knocker(&cfg);
        write(
            &node,
            "INSERT INTO trust_rules (name, kind, enabled, created_at, changed_at, caps, profile, \
             purpose, fields) VALUES ('od', 'owner_domain', 1, 0, 0, \
             '{\"new_per_hour\": 4, \"new_per_day\": 24, \"open_at_once\": 16}', 'standard', \
             NULL, '{\"domains\": [\"example.com\"]}')",
            &[],
        );
        let now = node.now_secs();
        write(
            &node,
            "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, identity, \
             mailbox_id, kp_ref, ts, lapses_at, received_at, status, owner_domain, knock) \
             VALUES ('kn-1', 'k-1', 'door-a', 'directory.example.org', 'alice', ?, 'mb-k', 'kp-1', \
             ?, ?, ?, 'checking', 'example.com', x'09')",
            &[
                SqlValue::Text(knocker.clone()),
                SqlValue::Integer(now - 5),
                SqlValue::Integer(now + 3_600),
                SqlValue::Integer(now),
            ],
        );
        (dir, node, knocker)
    }

    /// The knock timer fetches a due owner file over the node's pinned
    /// transport: one that vouches for the knocker settles the knock its
    /// rule decides as vouched.
    #[tokio::test]
    async fn a_vouching_owner_file_settles_a_knock_as_vouched() {
        let (_dir, node, _) = checking(200, |knocker| {
            format!("{{\"v\": 0, \"identities\": [{{\"identity\": \"{knocker}\"}}]}}")
        });
        let owner = crate::knocks::owner::OwnerKnocks::new(
            crate::node::knocks::NodeKnockHost::new(&node).unwrap(),
        )
        .unwrap();
        owner.owner_domain_pass().await.unwrap();
        assert_eq!(
            one(&node, "SELECT failure FROM owner_domain_fetches"),
            SqlValue::Null
        );
        assert_eq!(
            one(&node, "SELECT owner_check FROM knock_requests"),
            SqlValue::Text("vouches".into())
        );
        assert_eq!(
            one(&node, "SELECT status FROM knock_requests"),
            SqlValue::Text("auto".into())
        );
        node.stop().await;
    }

    /// A fetch the owner's host refuses takes Python's failed check: the
    /// failure is stored, and the knock isn't vouched (here, to the human).
    #[tokio::test]
    async fn an_owner_file_that_cant_be_fetched_vouches_for_nothing() {
        let (_dir, node, _) = checking(404, |_| "{}".into());
        let owner = crate::knocks::owner::OwnerKnocks::new(
            crate::node::knocks::NodeKnockHost::new(&node).unwrap(),
        )
        .unwrap();
        owner.owner_domain_pass().await.unwrap();
        assert_eq!(
            one(&node, "SELECT failure FROM owner_domain_fetches"),
            SqlValue::Text("status".into())
        );
        assert_ne!(
            one(&node, "SELECT status FROM knock_requests"),
            SqlValue::Text("auto".into())
        );
        node.stop().await;
    }

    /// A Welcome whose ciphertext isn't base64 is the sender's bytes, the
    /// same on every try: it fails alone at once (the Python's
    /// `binascii.Error`), never read as a store hiccup to retry; one that
    /// is base64 but no knock opens is recorded and acked.
    #[tokio::test]
    async fn a_welcome_that_isnt_base64_fails_alone() {
        let (_dir, node, _group, cfg, _both) = node();
        node.start_knocker(&cfg);
        let env = |msg_id: &str, ct: &str| {
            json!({
                "t": "deliver",
                "v": 0,
                "kind": "welcome",
                "sender": "mb-owner",
                "msg_id": msg_id,
                "ct": ct,
            })
        };
        let bad = env("w-1", "not base64!");
        let failed = crate::receive::Handling::welcome(&*node, &bad)
            .await
            .unwrap_err();
        assert_eq!(
            (failed.kind, failed.reason.as_str()),
            (crate::inbound::Kind::Fails, "Error")
        );
        let junk = env("w-2", "anVuaw");
        crate::receive::Handling::welcome(&*node, &junk)
            .await
            .unwrap();
        assert_eq!(
            one(&node, "SELECT state FROM inbox WHERE msg_id = 'w-2'"),
            SqlValue::Text("done".into())
        );
    }

    /// A listing owner: its identity, and its core client on its own
    /// clock at `now`.
    fn owner_at(
        now: u64,
    ) -> (
        agentconnect_core::identity::Identity,
        agentconnect_core::Client<agentconnect_core::MemoryStore>,
    ) {
        let clock = Arc::new(agentconnect_core::clock::FakeClock::new(
            std::time::Duration::from_secs(now),
        ));
        let owner_id =
            agentconnect_core::identity::Identity::generate(&Rng::for_test("node-knock-owner-ik"))
                .unwrap();
        let instance = owner_id
            .create_instance(&Rng::for_test("node-knock-owner"), clock.as_ref())
            .unwrap();
        let client = agentconnect_core::Client::new(
            agentconnect_core::MemoryStore::new(),
            Rng::for_test("node-knock-owner-client"),
            instance,
            clock,
        )
        .unwrap();
        (owner_id, client)
    }

    /// `owner`'s listing "planner", signed, its token from a directory key
    /// of the test's own: what a sent knock keeps of what it knocked on.
    fn owner_listing(owner: &agentconnect_core::identity::Identity, now: u64) -> Vec<u8> {
        use agentconnect_core::listing::{DirectoryKey, E2eParams, ListingCard, TokenGrant};

        let rng = Rng::for_test("node-knock-listing");
        let token = DirectoryKey::generate(&rng)
            .unwrap()
            .issue_token(
                &rng,
                &TokenGrant {
                    directory: "directory.example.org".into(),
                    name: "planner".into(),
                    identity: owner.id(),
                    owner_domain: None,
                    issued_at: now,
                    expires_at: now + 30 * 24 * 3600,
                },
            )
            .unwrap();
        ListingCard {
            name: "Release planner".into(),
            description: "Plans release trains.".into(),
            version: "1.0.0".into(),
            provider: None,
            streaming: false,
            push_notifications: false,
            default_input_modes: vec!["text/plain".into()],
            default_output_modes: vec!["text/plain".into()],
            skills: vec![agentconnect_core::listing::ListingSkill {
                id: "planning".into(),
                name: "Planning".into(),
                description: "Plans releases.".into(),
                tags: vec!["planning".into()],
                examples: vec![],
                input_modes: vec![],
                output_modes: vec![],
            }],
            extension_description: None,
            params: E2eParams {
                identity: owner.id(),
                name: "planner".into(),
                directory: "directory.example.org".into(),
                relay: "relay.example.org".into(),
                seq: 1,
                issued_at: now,
                door: None,
                owner_domain: None,
                token,
            },
        }
        .sign(owner)
        .unwrap()
        .bytes()
        .to_vec()
    }

    /// A knock `knock_id` sent on `identity`'s listing "planner" (`listing`,
    /// as kept) at `created_at`, waiting an hour, its secret `secret`.
    fn sent_knock(
        node: &Listed,
        knock_id: &str,
        (identity, listing): (&str, Vec<u8>),
        created_at: i64,
        secret: Vec<u8>,
    ) {
        write(
            node,
            "INSERT INTO knocks (knock_id, directory, name, identity, door_id, listing, \
             listing_sha256, owner_state, display_name, msg_id, ts, gives_up_at, created_at, \
             status, secret) VALUES (?, 'directory.example.org', 'planner', ?, 'd', ?, \
             'sha', 'unclaimed', 'Me', ?, ?, ?, ?, 'sent', ?)",
            &[
                SqlValue::Text(knock_id.to_owned()),
                SqlValue::Text(identity.to_owned()),
                SqlValue::Blob(listing),
                SqlValue::Text(format!("m-{knock_id}")),
                SqlValue::Integer(created_at),
                SqlValue::Integer(created_at + 3600),
                SqlValue::Integer(created_at),
                SqlValue::Blob(secret),
            ],
        );
    }

    /// The knocker's core holds the group `gid`, named "planner", with the
    /// owner and this node as its members, and no journal entry pending.
    fn joined_in_core(node: &Listed, gid: &[u8], owner_identity: &str) {
        let databases = node.databases().unwrap();
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let joined = client.load_group(gid).unwrap().expect("joined");
        assert_eq!(joined.meta().unwrap().name, "planner");
        let mut members: Vec<String> = joined
            .members()
            .unwrap()
            .into_iter()
            .map(|m| m.identity)
            .collect();
        members.sort();
        let mut expected = vec![owner_identity.to_owned(), node.me()];
        expected.sort();
        assert_eq!(members, expected);
        assert!(client.journal_pending().unwrap().is_empty(), "consumed");
    }

    /// A knock the owner approved is joined from its Welcome on the node:
    /// in its core, the owner's group with the listed identity and name and
    /// this node as its other member; in its store, the group's row with
    /// its members, the knock joined, the Welcome recorded and acked, and
    /// the journal entry consumed. Another waiting knock whose kept secret
    /// doesn't read is passed over; past its deadline it lapses, and the
    /// joined one doesn't.
    #[tokio::test]
    async fn an_approved_knocks_welcome_is_joined_on_the_node() {
        let (_dir, node, _group, cfg, _both) = node();
        node.start_knocker(&cfg);
        let host = node.knocker_host(&cfg).unwrap();
        let now = u64::try_from(host.now()).unwrap();
        let (owner_id, owner) = owner_at(now);
        let owner_identity = owner.instance().identity().to_owned();
        let door = Door::generate(&Rng::for_test("node-knock-door"), now + 7 * 24 * 3600).unwrap();
        let (sealed, knock) = host
            .create_knock((door.id(), door.public_key()), "Me", Some("hi"), now, None)
            .unwrap();
        let t = host.now();
        let listing = owner_listing(&owner_id, now);
        sent_knock(
            &node,
            "k-1",
            (&owner_identity, listing.clone()),
            t,
            knock.to_json().to_vec(),
        );
        sent_knock(&node, "k-0", ("ac:v0:x", listing), t - 1, vec![0]);
        // The owner opens the knock and adds the knocker to a fresh group.
        let opened = door.open_knock(door.id(), &sealed, now).unwrap();
        let verified = owner.verify_knock(opened).unwrap();
        let mut group = owner.create_group("planner", "Plans").unwrap();
        let out = group.add_knocker(&owner, &verified).unwrap();
        let env = json!({
            "t": "deliver",
            "v": 0,
            "kind": "welcome_wrapped",
            "sender": "mb-owner",
            "msg_id": "w-1",
            "ct": agentconnect_core::encoding::b64(&out.welcome.unwrap()),
        });
        let acks = node.acks_sent();
        crate::receive::Handling::welcome(&*node, &env)
            .await
            .unwrap();
        assert_eq!(node.acks_sent(), acks + 1, "acked");
        joined_in_core(&node, group.group_id(), &owner_identity);
        let gid = agentconnect_core::encoding::b64(group.group_id());
        let row = |sql: &str| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| tx.query(sql, &[SqlValue::Text(gid.clone())]))
                .unwrap()
        };
        // Active, and its agent's to see: the agent knocked on it.
        assert_eq!(
            row("SELECT status, epoch, hidden, tier FROM groups WHERE group_id = ?"),
            vec![vec![
                SqlValue::Text("active".into()),
                SqlValue::Integer(1),
                SqlValue::Integer(0),
                SqlValue::Integer(0),
            ]]
        );
        assert_eq!(
            row("SELECT COUNT(*) FROM members WHERE group_id = ?")[0][0],
            SqlValue::Integer(2),
            "both members, read from the core"
        );
        assert_eq!(
            row("SELECT state FROM inbox WHERE group_id = ?"),
            vec![vec![SqlValue::Text("done".into())]]
        );
        assert_eq!(
            row("SELECT type FROM events WHERE group_id = ?"),
            vec![vec![SqlValue::Text("joined".into())]]
        );
        assert_eq!(
            row("SELECT agent_seq IS NOT NULL FROM events WHERE group_id = ?")[0][0],
            SqlValue::Integer(1),
            "the agent sees it joined"
        );
        let status = |id: &str| {
            one(
                &node,
                &format!("SELECT status FROM knocks WHERE knock_id = '{id}'"),
            )
        };
        assert_eq!(status("k-1"), SqlValue::Text("joined".into()));
        assert_eq!(status("k-0"), SqlValue::Text("sent".into()), "passed over");
        write(&node, "UPDATE knocks SET gives_up_at = 0", &[]);
        node.lapse_sent().unwrap();
        assert_eq!(status("k-1"), SqlValue::Text("joined".into()));
        assert_eq!(status("k-0"), SqlValue::Text("lapsed".into()));
        node.stop().await;
    }

    /// A knock's frame while the store can't be read is tried again, never
    /// counted as failed: nothing says the knock is gone.
    #[tokio::test]
    async fn a_knock_frame_over_an_unreadable_store_is_tried_again() {
        let (_dir, node, _group, cfg, _both) = node();
        node.start_knocker(&cfg);
        let payload = crate::pyjson::loads(
            br#"{"frame": {"t": "knock"}, "msg_id": "m-1", "knock_id": "k-1"}"#,
            16,
        )
        .unwrap();
        write(&node, "ALTER TABLE knocks RENAME TO away", &[]);
        assert_eq!(node.knock_send_frame(&payload).await, Err(Stop::Transient));
        write(&node, "ALTER TABLE away RENAME TO knocks", &[]);
        // Read again, it is what it was: no knock of this node's.
        assert_eq!(
            node.knock_send_frame(&payload).await,
            Ok(Ran::Failed("failed".into()))
        );
        node.stop().await;
    }

    /// A fresh knock's frame while the relay link is down waits for it
    /// (the row stays queued, nothing is failed or told); one whose
    /// `msg_id` isn't text is sent under none, the same way.
    #[tokio::test]
    async fn a_knock_frame_waits_for_the_link() {
        let (_dir, node, _group, cfg, _both) = node();
        node.start_knocker(&cfg);
        let now = node.now_secs();
        write(
            &node,
            "INSERT INTO knocks (knock_id, directory, name, identity, door_id, listing, \
             listing_sha256, owner_state, display_name, msg_id, ts, gives_up_at, created_at, \
             status) VALUES ('k-1', 'directory.example.org', 'planner', 'ac:v0:x', 'd', x'00', \
             'sha', 'unclaimed', 'Me', 'm-1', ?, ?, ?, 'queued')",
            &[
                SqlValue::Integer(now),
                SqlValue::Integer(now + 3600),
                SqlValue::Integer(now),
            ],
        );
        for payload in [
            br#"{"frame": {"t": "knock"}, "msg_id": "m-1", "knock_id": "k-1"}"#.as_slice(),
            br#"{"frame": {"t": "knock"}, "msg_id": 7, "knock_id": "k-1"}"#.as_slice(),
        ] {
            let payload = crate::pyjson::loads(payload, 16).unwrap();
            assert_eq!(
                node.knock_send_frame(&payload).await,
                Err(Stop::NotConnected)
            );
        }
        assert_eq!(
            one(&node, "SELECT status FROM knocks"),
            SqlValue::Text("queued".into())
        );
        assert_eq!(
            one(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'knock_failed'"
            ),
            SqlValue::Integer(0)
        );
        node.stop().await;
    }
}
