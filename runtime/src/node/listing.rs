//! The owner's listing and its doors on the node (`ListingManager` in the
//! engine; SPEC §6.6.1, §13.2; `docs/discovery.md`): the host of
//! [`crate::listing::manager`] over the node's daemon database, the relay's
//! REST calls and the configured directories.
//!
//! The node keeps one manager for as long as it runs: it holds the door
//! keys it registered and its rounds' state. Its host holds what it needs
//! by `Arc` (the databases, the relay's REST client, the clock and the
//! timer) and the node itself only weakly, for the events, so the node can
//! be dropped while the manager lives. It is started with the node
//! ([`Node::start_listings`]), which loads the door keys and runs the
//! listing worker under the supervisor; until then the node has none.
//!
//! The node reaches the manager through [`ListingPort`], which keeps the
//! node free of the directory transport's bound: a node over a transport
//! that can't reach a directory has no listings.

use std::sync::{Arc, Weak};
use std::time::{Duration, UNIX_EPOCH};

use agentconnect_core::knock::{Door, OpenedKnock};
use agentconnect_core::{Identity, Rng};
use serde_json::{Map, Value};

use super::Node;
use super::inbound::storage;
use super::storage::NodeStorage;
use crate::config::{Config, DirectoryConfig};
use crate::directory::{DirectoryClient, DirectoryError};
use crate::emit::Recording;
use crate::inbound::{BoxFuture, Failure};
use crate::listing::manager::{ListingError, ListingHost, ListingManager, Withdrawn};
use crate::ownerfile::fetch_owner_file;
use crate::platform::{
    Clock, FailpointError, PinnedTransport, Spawn, StorageError, Timer, Transport,
};
use crate::pyjson::Json;
use crate::relay::{RelayError, RelayRest};
use crate::store::Store;

/// What the node asks of its listing manager.
pub(crate) trait ListingPort: Send + Sync {
    /// What publishing `body` would sign, for the human to check
    /// ([`ListingManager::preview`]), an owner domain's file fetched over
    /// the node's own transport.
    fn preview<'a>(
        &'a self,
        body: &'a Map<String, Value>,
    ) -> BoxFuture<'a, Result<Value, ListingError>>;

    /// The human's publish ([`ListingManager::publish`]).
    fn publish<'a>(
        &'a self,
        body: &'a Map<String, Value>,
    ) -> BoxFuture<'a, Result<Value, ListingError>>;

    /// Withdraw the listing (`ListingManager.withdraw`).
    fn withdraw(&self, force: bool, human: bool) -> BoxFuture<'_, Result<Withdrawn, ListingError>>;

    /// A withdrawal was stored for the manager to finish
    /// ([`ListingManager::withdrawal_asked`]): called in the transaction
    /// that stores it.
    fn withdrawal_asked(&self);

    /// Run a worker pass now ([`ListingManager::wake`]).
    fn wake(&self);

    /// Whether the key of the door `door_id` is kept
    /// ([`ListingManager::keeps`]); an error when that is unknown.
    fn keeps(&self, door_id: &str) -> Result<bool, agentconnect_core::Error>;

    /// Open a sealed knock with the key of the door `door_id`; `None` when
    /// no key for it is kept ([`ListingManager::open_knock`]).
    fn open_knock(
        &self,
        door_id: &str,
        sealed: &[u8],
        now: i64,
    ) -> Option<Result<OpenedKnock, agentconnect_core::Error>>;
}

impl<T, M> ListingPort for ListingManager<NodeListingHost<T, M>>
where
    T: Transport + PinnedTransport + 'static,
    M: Timer + 'static,
{
    fn preview<'a>(
        &'a self,
        body: &'a Map<String, Value>,
    ) -> BoxFuture<'a, Result<Value, ListingError>> {
        Box::pin(async move {
            let host = self.host();
            let fetch = async |domain: &str| {
                fetch_owner_file(&*host.transport, &*host.timer, &*host.clock, domain).await
            };
            ListingManager::preview(self, body, fetch).await
        })
    }

    fn publish<'a>(
        &'a self,
        body: &'a Map<String, Value>,
    ) -> BoxFuture<'a, Result<Value, ListingError>> {
        Box::pin(ListingManager::publish(self, body))
    }

    fn withdraw(&self, force: bool, human: bool) -> BoxFuture<'_, Result<Withdrawn, ListingError>> {
        Box::pin(ListingManager::withdraw(self, force, human))
    }

    fn withdrawal_asked(&self) {
        ListingManager::withdrawal_asked(self);
    }

    fn wake(&self) {
        ListingManager::wake(self);
    }

    fn keeps(&self, door_id: &str) -> Result<bool, agentconnect_core::Error> {
        ListingManager::keeps(self, door_id)
    }

    fn open_knock(
        &self,
        door_id: &str,
        sealed: &[u8],
        now: i64,
    ) -> Option<Result<OpenedKnock, agentconnect_core::Error>> {
        ListingManager::open_knock(self, door_id, sealed, now)
    }
}

/// A withdrawal as the local API answers it (`withdraw`'s dict), its keys
/// in the Python's order.
pub(crate) fn withdrawn_json(w: &Withdrawn) -> Json {
    let text = |s: &str| Json::String(s.to_owned());
    let count = |n: usize| Json::Number(i64::try_from(n).unwrap_or(i64::MAX).into());
    Json::Object(vec![
        ("directory".into(), text(&w.directory)),
        ("name".into(), text(&w.name)),
        ("seq".into(), Json::Number(w.seq.into())),
        ("state".into(), text(&w.state)),
        ("doors_closed".into(), count(w.doors_closed)),
        ("doors_close_pending".into(), count(w.doors_close_pending)),
        ("forced".into(), Json::Bool(w.forced)),
    ])
}

/// The node's events, for a host that outlives a call: the node, weakly,
/// so the manager never keeps it alive. A node gone answers `stopped`.
pub(super) struct NodeEvents<T: Transport + 'static, M: Timer + 'static> {
    node: Weak<Node<T, M>>,
    clock: Arc<dyn Clock>,
}

fn gone() -> Failure {
    storage("stopped")
}

impl<T: Transport + 'static, M: Timer + 'static> NodeEvents<T, M> {
    fn with<R>(&self, f: impl FnOnce(&Node<T, M>) -> Result<R, Failure>) -> Result<R, Failure> {
        // Upgraded for the one call: never held across an await.
        let node = self.node.upgrade().ok_or_else(gone)?;
        f(&node)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Recording for NodeEvents<T, M> {
    fn now(&self) -> i64 {
        unix_seconds(self.clock.as_ref())
    }

    fn hidden_from_agent(&self, group_id: Option<&str>) -> Result<bool, Failure> {
        self.with(|n| n.hidden_from_agent(group_id))
    }

    fn visible_to_restricted(&self, group_id: &str) -> Result<bool, Failure> {
        self.with(|n| n.visible_to_restricted(group_id))
    }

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
        self.with(|n| n.add_event(group_id, kind, data, now, event_id, agent, restricted))
    }

    fn event_notified(&self, event_id: &str) -> Result<bool, Failure> {
        self.with(|n| n.event_notified(event_id))
    }

    fn agent_visible(&self, event_id: &str) -> Result<bool, Failure> {
        self.with(|n| n.agent_visible(event_id))
    }

    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        self.with(|n| n.mark_notified(event_id))
    }

    fn wake_events(&self) {
        let _ = self.with(|n| {
            n.wake_events();
            Ok(())
        });
    }

    fn pulse(&self) {
        let _ = self.with(|n| {
            n.pulse();
            Ok(())
        });
    }
}

fn unix_seconds(clock: &dyn Clock) -> i64 {
    clock
        .now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The listing manager's host on the node.
pub(crate) struct NodeListingHost<T: Transport + 'static, M: Timer + 'static> {
    store: Store<NodeStorage>,
    identity: Arc<Identity>,
    relay_host: String,
    directories: Vec<DirectoryConfig>,
    door_lifetime_secs: i64,
    rng: Rng,
    backoff_rng: Rng,
    clock: Arc<dyn Clock>,
    timer: Arc<M>,
    transport: Arc<T>,
    rest: Arc<RelayRest<T, M>>,
    events: NodeEvents<T, M>,
    /// The failpoint a test armed, which fails once.
    #[cfg(test)]
    armed: std::sync::Mutex<Option<&'static str>>,
}

impl<T: Transport + 'static, M: Timer + 'static> NodeListingHost<T, M> {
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

impl<T, M> ListingHost for NodeListingHost<T, M>
where
    T: Transport + PinnedTransport + 'static,
    M: Timer + 'static,
{
    type Storage = NodeStorage;

    fn store(&self) -> &Store<NodeStorage> {
        &self.store
    }

    fn now(&self) -> i64 {
        unix_seconds(self.clock.as_ref())
    }

    fn identity(&self) -> &Identity {
        &self.identity
    }

    fn relay_host(&self) -> &str {
        &self.relay_host
    }

    fn directories(&self) -> &[DirectoryConfig] {
        &self.directories
    }

    fn door_lifetime_secs(&self) -> i64 {
        self.door_lifetime_secs
    }

    fn rng(&self) -> &Rng {
        &self.rng
    }

    fn generate_door(&self, expires_at: u64) -> Result<Door, agentconnect_core::Error> {
        Door::generate(&self.rng, expires_at)
    }

    /// The node arms no failpoint; a test may.
    fn failpoint(&self, name: &str) -> Result<(), FailpointError> {
        #[cfg(test)]
        if self.armed.lock().unwrap().take_if(|a| *a == name).is_some() {
            return Err(FailpointError(name.into()));
        }
        #[cfg(not(test))]
        let _ = name;
        Ok(())
    }

    fn events(&self) -> &dyn Recording {
        &self.events
    }

    async fn create_door(&self, door_id: &str, expires_at: u64) -> Result<(), RelayError> {
        self.rest.create_door(door_id, expires_at).await.map(drop)
    }

    async fn close_door(&self, door_id: &str) -> Result<(), RelayError> {
        self.rest.close_door(door_id).await
    }

    async fn publish(
        &self,
        directory: &DirectoryConfig,
        listing: &[u8],
    ) -> Result<Map<String, Value>, DirectoryError> {
        self.client(directory)?.publish(listing).await
    }

    async fn fetch_listing(
        &self,
        directory: &DirectoryConfig,
        name: &str,
    ) -> Result<Vec<u8>, DirectoryError> {
        self.client(directory)?.fetch_listing(name).await
    }

    async fn withdraw(
        &self,
        directory: &DirectoryConfig,
        withdrawal: &[u8],
    ) -> Result<Map<String, Value>, DirectoryError> {
        self.client(directory)?.withdraw(withdrawal).await
    }

    fn active_groups(&self) -> Result<usize, StorageError> {
        self.store.transaction(|tx| {
            Ok(tx
                .query("SELECT 1 FROM groups WHERE status = 'active'", &[])?
                .len())
        })
    }

    fn rules_enabled(&self) -> Result<bool, StorageError> {
        self.store.transaction(|tx| {
            let rows = tx.query("SELECT 1 FROM trust_rules WHERE enabled != 0 LIMIT 1", &[])?;
            Ok(!rows.is_empty())
        })
    }

    fn backoff_rng(&self) -> Rng {
        super::child(&self.backoff_rng)
    }

    async fn sleep_until(&self, at: f64) {
        let at = UNIX_EPOCH + Duration::from_secs_f64(at.max(0.0));
        self.timer.sleep_until(at).await;
    }
}

impl<T, M> Node<T, M>
where
    T: Transport + PinnedTransport + 'static,
    M: Timer + 'static,
{
    /// Start the listing manager (`Engine.start`'s `listings`): its door
    /// keys loaded, then its worker under the supervisor, renewing and
    /// retrying the listing. Once only. The relay's REST client is the
    /// node's ([`Node::rest_handle`]).
    ///
    /// # Errors
    ///
    /// The store's: the node stopped, or the door keys couldn't be read.
    pub fn start_listings(
        self: &Arc<Self>,
        config: &Config,
        spawn: &dyn Spawn,
    ) -> Result<(), ListingError> {
        let host = self.listing_host(config)?;
        let manager = Arc::new(ListingManager::new(host));
        manager.load_doors()?;
        let port: Arc<dyn ListingPort> = Arc::clone(&manager) as Arc<dyn ListingPort>;
        if self.listings.set(port).is_err() {
            return Ok(());
        }
        self.spawn_worker(spawn, "listings", move || {
            let manager = Arc::clone(&manager);
            Box::pin(async move { manager.run().await })
        });
        Ok(())
    }

    /// The listing manager's host.
    fn listing_host(
        self: &Arc<Self>,
        config: &Config,
    ) -> Result<NodeListingHost<T, M>, ListingError> {
        let databases = self
            .databases()
            .ok_or_else(|| ListingError::Storage(StorageError::Backend("stopped".into())))?;
        let store = Store::new(NodeStorage::new(&databases));
        let host = NodeListingHost {
            store,
            identity: Arc::clone(&self.identity),
            relay_host: config.relay_host.clone(),
            directories: config.directories.clone(),
            door_lifetime_secs: config.listing_door_lifetime_secs,
            rng: super::child(&self.backoff_rng),
            backoff_rng: super::child(&self.backoff_rng),
            clock: Arc::clone(&self.clock),
            timer: Arc::clone(&self.timer),
            transport: Arc::clone(&self.transport),
            rest: self.rest_handle(),
            events: NodeEvents {
                node: Arc::downgrade(self),
                clock: Arc::clone(&self.clock),
            },
            #[cfg(test)]
            armed: std::sync::Mutex::new(None),
        };
        Ok(host)
    }
}

#[cfg(test)]
mod scenarios;

#[cfg(test)]
pub(super) mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::Path;

    use serde_json::json;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
    use crate::identity::Seeded;
    use crate::node::Options;
    use crate::node::api::Caller;
    use crate::platform::{
        FakeClock, HttpRequest, HttpResponse, KeyStore as _, MemoryConnection, MemoryKeyStore,
        MemoryPinnedTransport, MemoryTransport, SqlValue, Storage as _, TokioSpawn, TokioTimer,
        TransportError,
    };
    use crate::rules::DisableOptions;
    use crate::tokens::HumanDigest;

    pub(super) const DIRECTORY: &str = "directory.example.org";
    pub(super) const START: i64 = 1_735_689_600;

    /// The relay's REST calls and a directory, both in memory.
    pub(in crate::node) struct Both {
        pub(in crate::node) rest: MemoryTransport,
        pub(in crate::node) pinned: MemoryPinnedTransport,
    }

    impl Transport for Both {
        type Conn = MemoryConnection;

        fn connect(
            &self,
            url: &str,
        ) -> impl Future<Output = Result<Self::Conn, TransportError>> + Send {
            self.rest.connect(url)
        }

        fn request(
            &self,
            request: HttpRequest,
        ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
            self.rest.request(request)
        }
    }

    impl PinnedTransport for Both {
        fn resolve(
            &self,
            host: &str,
            port: u16,
        ) -> impl Future<Output = Result<Vec<IpAddr>, TransportError>> + Send {
            self.pinned.resolve(host, port)
        }

        fn request_to(
            &self,
            request: HttpRequest,
            address: IpAddr,
            max_body: usize,
            timeout: Duration,
        ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
            self.pinned.request_to(request, address, max_body, timeout)
        }
    }

    pub(in crate::node) type Listed = Node<Both, TokioTimer>;

    pub(in crate::node) fn answer(status: u16, body: &str) -> HttpResponse {
        HttpResponse {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.as_bytes().to_vec(),
        }
    }

    /// A node over the fixture's data directory, its relay and directory
    /// in memory (a door opened and closed; the directory answering 503).
    pub(in crate::node) fn node() -> (tempfile::TempDir, Arc<Listed>, String, Config, Arc<Both>) {
        let names = HashMap::from([(
            format!("{DIRECTORY}."),
            // Public, as the client asks of an address; the transport is in memory.
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14))],
        )]);
        node_with(MemoryPinnedTransport::new(names, |_: &HttpRequest, _| {
            Ok(answer(503, "{}"))
        }))
    }

    /// [`node`] over `pinned`, for the hosts its names and answers.
    pub(in crate::node) fn node_with(
        pinned: MemoryPinnedTransport,
    ) -> (tempfile::TempDir, Arc<Listed>, String, Config, Arc<Both>) {
        let clock = Arc::new(FakeClock::new(Duration::from_secs(
            u64::try_from(START).unwrap(),
        )));
        node_at(pinned, clock, |_| {})
    }

    /// [`node_with`] on `clock`, for a test that moves the time on, its
    /// config changed by `configure` before it opens.
    pub(in crate::node) fn node_at(
        pinned: MemoryPinnedTransport,
        clock: Arc<FakeClock>,
        configure: impl FnOnce(&mut Config),
    ) -> (tempfile::TempDir, Arc<Listed>, String, Config, Arc<Both>) {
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
        cfg.directories = vec![DirectoryConfig {
            host: DIRECTORY.into(),
            keys: vec![Sha256::digest(b"agentconnect/test/listing-dk").into()],
            url: format!("https://{DIRECTORY}"),
        }];
        configure(&mut cfg);
        let (rest, _incoming) = MemoryTransport::new(|r: &HttpRequest| match r.method.as_str() {
            "POST" => Ok(answer(201, r#"{"door_id": "d"}"#)),
            _ => Ok(answer(200, "")),
        });
        let both = Arc::new(Both { rest, pinned });
        let node = Node::open(
            &cfg,
            keys as Arc<dyn crate::platform::KeyStore>,
            clock,
            Arc::new(TokioTimer),
            Arc::clone(&both),
            Options {
                testing: Some(Seeded::new(expected["seed"].as_u64().unwrap())),
                ..Options::default()
            },
        )
        .unwrap();
        let group = expected["group_id"].as_str().unwrap().to_owned();
        (dir, Arc::new(node), group, cfg, both)
    }

    fn write(node: &Listed, sql: &str, params: &[SqlValue]) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(sql, params).map(drop))
            .unwrap();
    }

    pub(in crate::node) fn one(node: &Listed, sql: &str) -> SqlValue {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query(sql, &[]))
            .unwrap()
            .remove(0)
            .remove(0)
    }

    /// The host answers from the node's databases, clock, identity and
    /// config, calls the relay over the node's transport (its `ts` kept
    /// across restarts) and each directory over the pinned one.
    #[tokio::test]
    async fn the_host_works_over_the_nodes_parts() {
        let (_dir, node, _group, cfg, both) = node();
        let host = node.listing_host(&cfg).unwrap();
        assert_eq!(host.now(), START);
        assert_eq!(host.identity().id(), node.me());
        assert_eq!(host.relay_host(), "relay.test");
        assert_eq!(host.directories(), cfg.directories.as_slice());
        assert_eq!(host.door_lifetime_secs(), cfg.listing_door_lifetime_secs);
        let _ = host.rng().array::<8>().unwrap();
        let _ = host.backoff_rng().array::<8>().unwrap();
        assert!(
            host.generate_door(u64::try_from(START).unwrap() + 3600)
                .is_ok()
        );
        assert!(host.failpoint("withdraw.after_close").is_ok());
        assert_eq!(host.active_groups().unwrap(), 1);
        assert!(!host.rules_enabled().unwrap());
        write(
            &node,
            "INSERT INTO trust_rules VALUES ('r', 'pinned', 1, 0, 0, '{}', 'standard', NULL, '{}')",
            &[],
        );
        assert!(host.rules_enabled().unwrap());
        host.sleep_until(0.0).await;
        host.create_door("d", 1).await.unwrap();
        host.close_door("d").await.unwrap();
        // The last ts kept is where a host made later starts.
        let later = node.listing_host(&cfg).unwrap();
        later.close_door("d").await.unwrap();
        let calls: Vec<(String, String)> = both
            .rest
            .requests()
            .into_iter()
            .map(|r| (r.method, r.url))
            .collect();
        assert_eq!(
            calls,
            [
                ("POST".into(), "http://127.0.0.1:9/v0/doors".into()),
                ("DELETE".into(), "http://127.0.0.1:9/v0/doors/d".into()),
                ("DELETE".into(), "http://127.0.0.1:9/v0/doors/d".into())
            ]
        );
        let kept = one(&node, "SELECT value FROM kv WHERE key = 'relay/rest_ts'");
        assert_ne!(kept, SqlValue::Null, "the last ts is kept");
        let directory = &cfg.directories[0];
        assert!(host.publish(directory, b"{}").await.is_err());
        assert!(host.fetch_listing(directory, "door").await.is_err());
        assert!(host.withdraw(directory, b"{}").await.is_err());
        assert_eq!(both.pinned.requests().len(), 3, "each to the directory");
        // A directory URL the client refuses is its error, not a call.
        let bad = DirectoryConfig {
            url: "ftp://nowhere".into(),
            ..directory.clone()
        };
        assert!(host.publish(&bad, b"{}").await.is_err());
        assert_eq!(both.pinned.requests().len(), 3);
        // The node stopped behind the host: a door call's ts can't be kept,
        // so nothing is signed or sent, and the manager reads it as a local
        // failure to try again, never as the relay's answer.
        node.stop().await;
        let e = host.close_door("d").await.unwrap_err();
        assert!(matches!(e, RelayError::TsNotKept(_)), "{e:?}");
        assert!(!crate::listing::manager::NOT_REGISTERED.contains(&e.code()));
        assert_ne!(e.code(), "door_not_open");
        assert_eq!(both.rest.requests().len(), 3, "nothing sent");
        // Nor does the host keep the databases open: its store answers
        // that the node stopped.
        let stopped = host.store().transaction(|_| Ok(()));
        assert_eq!(stopped, Err(StorageError::Backend("stopped".into())));
    }

    /// The events go to the node while it lives; once it is gone they
    /// answer that it stopped, and the clock still tells the time.
    #[tokio::test]
    async fn the_events_reach_the_node_while_it_lives() {
        let (_dir, node, group, cfg, _both) = node();
        let host = node.listing_host(&cfg).unwrap();
        let events = host.events();
        assert!(!events.hidden_from_agent(None).unwrap());
        assert!(!events.visible_to_restricted(&group).unwrap());
        let data = Json::Object(vec![]);
        assert!(
            events
                .add_event(
                    Some(&group),
                    "listing_published",
                    &data,
                    START,
                    "e1",
                    true,
                    false
                )
                .unwrap()
        );
        assert!(!events.event_notified("e1").unwrap());
        assert!(events.agent_visible("e1").unwrap());
        events.mark_notified("e1").unwrap();
        assert!(events.event_notified("e1").unwrap());
        events.wake_events();
        events.pulse();
        drop(node);
        assert_eq!(events.now(), START);
        let stopped = events.hidden_from_agent(Some(&group)).unwrap_err();
        assert_eq!(stopped.reason, gone().reason);
        events.wake_events();
        events.pulse();
    }

    /// Started once, with the node: its door keys loaded and its worker
    /// under the supervisor; a second start keeps the first. A node that
    /// stopped has none to start.
    #[tokio::test]
    async fn the_listings_start_once_with_the_node() {
        let (_dir, node, _group, cfg, both) = node();
        assert!(node.listings().is_none());
        let spawn = TokioSpawn::new(tokio::runtime::Handle::current());
        node.start_listings(&cfg, &spawn).unwrap();
        let first = Arc::clone(node.listings().unwrap());
        node.start_listings(&cfg, &spawn).unwrap();
        assert!(Arc::ptr_eq(&first, node.listings().unwrap()));
        node.stop().await;
        // Stopped: its databases are gone, and so is a host's.
        assert!(matches!(
            node.listing_host(&cfg),
            Err(ListingError::Storage(_))
        ));
        assert!(matches!(
            node.start_listings(&cfg, &spawn),
            Err(ListingError::Storage(_))
        ));
        // The test transport's WebSocket side: no test end is listening.
        let _ = both.connect("ws://127.0.0.1:9").await;
    }

    /// Disabling the open rule whose listing this daemon publishes
    /// withdraws it, once the rule is off: its door closed at the relay,
    /// nothing signed to send the directory, and the withdrawal answered as
    /// the Python answers it.
    #[tokio::test]
    async fn disabling_the_open_rule_withdraws_its_listing() {
        let (_dir, node, _group, cfg, both) = node();
        let manager = Arc::new(ListingManager::new(node.listing_host(&cfg).unwrap()));
        manager.load_doors().unwrap();
        assert!(node.listings.set(manager).is_ok());
        an_open_rule_and_its_listing(&node);
        let digest = HumanDigest::for_tests("human token");
        let human = digest.admit("human token").unwrap();
        let options = DisableOptions {
            end_connections: false,
            withdraw_listing: true,
            withdraw: false,
        };
        let answer = Value::from(
            &node
                .trust_rule_disable(&human, "door", options)
                .await
                .unwrap(),
        );
        assert_eq!(answer["enabled"], json!(false));
        assert_eq!(
            answer["withdrawal"],
            json!({"directory": DIRECTORY, "name": "door", "seq": 0, "state": "withdrawn",
                "doors_closed": 1, "doors_close_pending": 0, "forced": false})
        );
        assert!(
            both.rest
                .requests()
                .iter()
                .any(|r| r.method == "DELETE" && r.url.ends_with("/v0/doors/d1"))
        );
        assert!(
            both.pinned.requests().is_empty(),
            "nothing signed: no directory call"
        );
    }

    /// The withdrawal is stored with the rule's change: the process gone
    /// once the rule is off (here its node has no listing manager, so
    /// nothing was withdrawn), the next start's worker withdraws it. A
    /// listing that isn't the rule's stays.
    #[tokio::test]
    async fn a_disables_withdrawal_that_was_cut_off_is_the_next_starts() {
        for ours in [true, false] {
            let (_dir, node, _group, cfg, _both) = node();
            an_open_rule_and_its_listing(&node);
            if !ours {
                write(&node, "UPDATE listings SET name = 'other'", &[]);
                write(&node, "UPDATE doors SET name = 'other'", &[]);
            }
            let digest = HumanDigest::for_tests("human token");
            let human = digest.admit("human token").unwrap();
            let options = DisableOptions {
                end_connections: false,
                withdraw_listing: true,
                withdraw: false,
            };
            let answer = node.trust_rule_disable(&human, "door", options).await;
            assert_eq!(answer.is_err(), ours, "no manager to withdraw it");
            let enabled = one(&node, "SELECT enabled FROM trust_rules");
            assert_eq!(enabled, SqlValue::Integer(0));
            let state = || one(&node, "SELECT state FROM listings");
            assert_eq!(state(), SqlValue::Text("published".into()));
            let manager = ListingManager::new(node.listing_host(&cfg).unwrap());
            manager.load_doors().unwrap();
            manager.step().await.unwrap();
            let want = if ours { "withdrawn" } else { "published" };
            assert_eq!(state(), SqlValue::Text(want.into()));
        }
    }

    /// The node's manager, whose withdrawal never gets to run: what a
    /// process that ends right after the rule's transaction leaves.
    struct EndsAfterTheCommit {
        manager: Arc<ListingManager<NodeListingHost<Both, TokioTimer>>>,
        wakes: std::sync::atomic::AtomicUsize,
    }

    impl ListingPort for EndsAfterTheCommit {
        fn preview<'a>(
            &'a self,
            body: &'a Map<String, Value>,
        ) -> BoxFuture<'a, Result<Value, ListingError>> {
            ListingPort::preview(&*self.manager, body)
        }

        fn publish<'a>(
            &'a self,
            body: &'a Map<String, Value>,
        ) -> BoxFuture<'a, Result<Value, ListingError>> {
            ListingPort::publish(&*self.manager, body)
        }

        fn withdraw(&self, _: bool, _: bool) -> BoxFuture<'_, Result<Withdrawn, ListingError>> {
            Box::pin(std::future::pending())
        }

        fn withdrawal_asked(&self) {
            self.manager.withdrawal_asked();
        }

        fn wake(&self) {
            self.wakes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }

        fn keeps(&self, door_id: &str) -> Result<bool, agentconnect_core::Error> {
            self.manager.keeps(door_id)
        }

        fn open_knock(
            &self,
            door_id: &str,
            sealed: &[u8],
            now: i64,
        ) -> Option<Result<OpenedKnock, agentconnect_core::Error>> {
            self.manager.open_knock(door_id, sealed, now)
        }
    }

    /// A publish that was already waiting when the open rule was disabled
    /// doesn't bring its listing back, though the process ends before the
    /// disable's own withdrawal runs: the next start withdraws it. The
    /// worker is woken for a call that is cut off there. A disable that is
    /// refused leaves the publish alone.
    #[tokio::test]
    async fn a_publish_that_waited_doesnt_outlast_a_disables_withdrawal() {
        for refused in [false, true] {
            let (_dir, node, _group, mut cfg, _both) = node();
            let mut body = Value::from(&publish_body(&node, &mut cfg, None));
            let manager = Arc::new(ListingManager::new(node.listing_host(&cfg).unwrap()));
            let port = Arc::new(EndsAfterTheCommit {
                manager: Arc::clone(&manager),
                wakes: std::sync::atomic::AtomicUsize::new(0),
            });
            assert!(node.listings.set(Arc::clone(&port) as _).is_ok());
            let digest = HumanDigest::for_tests("human token");
            let human = digest.admit("human token").unwrap();
            let shown = node.listing_preview(&human, &Json::from(&body)).await;
            body["content_sha256"] = Value::from(&shown.unwrap())["content_sha256"].clone();
            let body = body.as_object().unwrap().clone();
            manager.publish(&body).await.unwrap();
            let fields = json!({"directory": DIRECTORY, "name": "planner"}).to_string();
            write(
                &node,
                "INSERT INTO trust_rules \
                 VALUES ('door', 'open', 1, 0, 0, '{}', 'standard', NULL, ?)",
                &[SqlValue::Text(fields)],
            );

            let held = manager.hold().await;
            let publish = tokio::spawn({
                let manager = Arc::clone(&manager);
                async move { manager.publish(&body).await.is_ok() }
            });
            for _ in 0..1000 {
                tokio::task::yield_now().await;
            }
            let options = DisableOptions {
                end_connections: false,
                withdraw_listing: true,
                withdraw: false,
            };
            let rule = if refused { "no-such-rule" } else { "door" };
            let cut_off = tokio::time::timeout(
                Duration::ZERO,
                node.trust_rule_disable(&human, rule, options),
            )
            .await;
            assert_eq!(cut_off.is_ok(), refused);
            let wakes = port.wakes.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(wakes, usize::from(!refused), "the worker is woken for it");
            drop(held);
            assert!(publish.await.unwrap());

            let next = ListingManager::new(node.listing_host(&cfg).unwrap());
            next.load_doors().unwrap();
            next.step().await.unwrap();
            // Signed, and the directory answers 503: it can't say more yet.
            let want = if refused { "publishing" } else { "withdrawing" };
            assert_eq!(
                one(&node, "SELECT state FROM listings"),
                SqlValue::Text(want.into())
            );
        }
    }

    /// The open rule `door` and the listing it is for, published with one
    /// door; nothing was signed.
    fn an_open_rule_and_its_listing(node: &Listed) {
        let fields = json!({"directory": DIRECTORY, "name": "door"}).to_string();
        write(
            node,
            "INSERT INTO trust_rules VALUES ('door', 'open', 1, 0, 0, '{}', 'standard', NULL, ?)",
            &[SqlValue::Text(fields)],
        );
        let token = b64_token();
        write(
            node,
            "INSERT INTO listings (directory, name, state, content, token, token_expires_at, \
             created_at, updated_at) VALUES (?, 'door', 'published', '{}', ?, ?, ?, ?)",
            &[
                SqlValue::Text(DIRECTORY.into()),
                SqlValue::Text(token),
                SqlValue::Integer(START + 86_400),
                SqlValue::Integer(START),
                SqlValue::Integer(START),
            ],
        );
        write(
            node,
            "INSERT INTO doors (door_id, directory, name, secret, expires_at, created_at, state) \
             VALUES ('d1', ?, 'door', NULL, ?, ?, 'published')",
            &[
                SqlValue::Text(DIRECTORY.into()),
                SqlValue::Integer(START + 3600),
                SqlValue::Integer(START),
            ],
        );
    }

    /// A manager with one door's key kept; that door's id.
    fn keeping_a_door(
        node: &Arc<Listed>,
        cfg: &Config,
    ) -> (
        Arc<ListingManager<NodeListingHost<Both, TokioTimer>>>,
        String,
    ) {
        let door = Door::generate(
            &Rng::for_test("node-listing-poisoned-door"),
            u64::try_from(START + 3600).unwrap(),
        )
        .unwrap();
        let id = agentconnect_core::encoding::b64(door.id());
        write(
            node,
            "INSERT INTO doors (door_id, directory, name, secret, expires_at, created_at, \
             state) VALUES (?, ?, 'door', ?, ?, ?, 'registered')",
            &[
                SqlValue::Text(id.clone()),
                SqlValue::Text(DIRECTORY.into()),
                SqlValue::Blob(door.to_secret_bytes().to_vec()),
                SqlValue::Integer(START + 3600),
                SqlValue::Integer(START),
            ],
        );
        let manager = Arc::new(ListingManager::new(node.listing_host(cfg).unwrap()));
        manager.load_doors().unwrap();
        (manager, id)
    }

    const POISONED: agentconnect_core::Error =
        agentconnect_core::Error::Internal("door keys' lock poisoned");

    /// A poisoned keys' lock opens no knock: the transient Internal error,
    /// so the knock waits unacked, never a panic of the inbound worker.
    #[tokio::test]
    async fn a_poisoned_keys_lock_opens_no_knock() {
        let (_dir, node, _group, cfg, _both) = node();
        let (manager, id) = keeping_a_door(&node, &cfg);
        manager.poison_keys();
        let opened = manager.open_knock(&id, b"sealed", START).unwrap();
        assert!(matches!(opened, Err(ref e) if *e == POISONED), "{opened:?}");
        let elsewhere = manager.open_knock("elsewhere", b"sealed", START).unwrap();
        assert!(
            matches!(elsewhere, Err(ref e) if *e == POISONED),
            "never None: unknown"
        );
    }

    /// Whether a door's key is kept is unknown under a poisoned lock: an
    /// error, never "not kept", which would drop the knock for good.
    #[tokio::test]
    async fn a_poisoned_keys_lock_doesnt_say_a_key_isnt_kept() {
        let (_dir, node, _group, cfg, _both) = node();
        let (manager, id) = keeping_a_door(&node, &cfg);
        manager.poison_keys();
        assert_eq!(manager.keeps(&id), Err(POISONED));
        assert_eq!(manager.keeps("elsewhere"), Err(POISONED));
    }

    /// The kept keys aren't listed under a poisoned lock.
    #[tokio::test]
    async fn a_poisoned_keys_lock_lists_no_kept_keys() {
        let (_dir, node, _group, cfg, _both) = node();
        let (manager, id) = keeping_a_door(&node, &cfg);
        assert_eq!(manager.kept(), Ok(vec![id]));
        manager.poison_keys();
        assert_eq!(manager.kept(), Err(POISONED));
    }

    /// Loading the keys again under a poisoned lock is the error too.
    #[tokio::test]
    async fn a_poisoned_keys_lock_loads_no_keys() {
        let (_dir, node, _group, cfg, _both) = node();
        let (manager, _id) = keeping_a_door(&node, &cfg);
        manager.poison_keys();
        let loaded = manager.load_doors();
        assert!(
            matches!(loaded, Err(ListingError::Core(ref e)) if *e == POISONED),
            "{loaded:?}"
        );
    }

    /// A door's key, kept in the store as the manager writes it; its id.
    fn kept_door(node: &Listed, expires_at: u64) -> String {
        let door = Door::generate(node.event_rng(), expires_at).unwrap();
        let id = agentconnect_core::encoding::b64(door.id());
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                crate::store::doors::add(
                    tx,
                    &id,
                    "directory.example.org",
                    "alice",
                    &door.to_secret_bytes(),
                    i64::try_from(expires_at).unwrap(),
                    0,
                )
            })
            .unwrap();
        id
    }

    /// A knock another agent sealed to one of this node's doors is opened
    /// with the kept key, verified by the core and recorded for the human,
    /// then acked; the same knock again is a replay, dropped.
    #[tokio::test]
    async fn a_knock_on_a_kept_door_reaches_the_human() {
        use agentconnect_core::clock::FakeClock;
        use agentconnect_core::{Client, Identity, MemoryStore};

        let (_dir, node, _group, cfg, _both) = node();
        let now = node.now_secs();
        let id = kept_door(&node, u64::try_from(now + 86_400).unwrap());
        let spawn = TokioSpawn::new(tokio::runtime::Handle::current());
        node.start_listings(&cfg, &spawn).unwrap();
        node.start_knocks();
        let door = Door::from_secret_bytes(
            &node
                .databases()
                .unwrap()
                .store()
                .transaction(|tx| crate::store::doors::secrets(tx))
                .unwrap()[0]
                .secret,
        )
        .unwrap();
        // The knocker: an identity of its own, on the node's time.
        let rng = Rng::for_test("node-knocker");
        let clock = Arc::new(FakeClock::new(std::time::Duration::from_secs(
            u64::try_from(now).unwrap(),
        )));
        let knocker = Identity::generate(&rng).unwrap();
        let instance = knocker.create_instance(&rng, &*clock).unwrap();
        let client = Client::new(MemoryStore::new(), rng, instance, clock).unwrap();
        let (sealed, _) = client
            .create_knock(door.id(), door.public_key(), "bob's agent", Some("hello"))
            .unwrap();
        let env = json!({
            "t": "knock",
            "sender": "mb-knocker",
            "door_id": id,
            "msg_id": "m-knock-1",
            "ct": agentconnect_core::encoding::b64(&sealed),
        });
        let acks = node.acks_sent();
        crate::receive::Handling::knock(&*node, &env).await.unwrap();
        assert_eq!(
            one(&node, "SELECT status FROM knock_requests"),
            SqlValue::Text("pending".into())
        );
        assert_eq!(
            one(
                &node,
                "SELECT COUNT(*) FROM events WHERE type = 'knock_received'"
            ),
            SqlValue::Integer(1)
        );
        assert_eq!(node.acks_sent(), acks + 1);
        let again = json!({
            "t": "knock",
            "sender": "mb-knocker",
            "door_id": id,
            "msg_id": "m-knock-2",
            "ct": agentconnect_core::encoding::b64(&sealed),
        });
        crate::receive::Handling::knock(&*node, &again)
            .await
            .unwrap();
        assert_eq!(
            one(&node, "SELECT COUNT(*) FROM knock_requests"),
            SqlValue::Integer(1),
            "a replay is dropped"
        );
        node.stop().await;
        // Stopped: the knock service keeps no database of its own, so a
        // knock now waits unacked.
        assert!(
            crate::receive::Handling::knock(&*node, &again)
                .await
                .is_err()
        );
    }

    /// Knocks on a node whose door keys' lock is poisoned wait: whether
    /// their door's key is kept is unknown, so none is opened, dropped,
    /// acked or counted against its sender, and the relay delivers them
    /// again (after the restart that clears the lock).
    #[tokio::test]
    async fn knocks_wait_while_the_keys_lock_is_poisoned() {
        let (_dir, node, _group, cfg, _both) = node();
        let (manager, id) = keeping_a_door(&node, &cfg);
        manager.poison_keys();
        assert!(node.listings.set(manager).is_ok());
        node.start_knocks();
        let acks = node.acks_sent();
        for n in 0..4 {
            let env = json!({
                "t": "knock",
                "sender": "mb-knocker",
                "door_id": id,
                "msg_id": format!("m-knock-{n}"),
                "ct": agentconnect_core::encoding::b64(&node.event_rng().array::<64>().unwrap()),
            });
            assert!(crate::receive::Handling::knock(&*node, &env).await.is_err());
        }
        assert_eq!(node.acks_sent(), acks, "none acked");
        assert_eq!(
            one(&node, "SELECT COUNT(*) FROM audit WHERE kind = 'knock'"),
            SqlValue::Integer(0),
            "none dropped"
        );
        assert_eq!(
            one(
                &node,
                "SELECT COUNT(*) FROM inbox WHERE msg_id LIKE 'm-knock-%'"
            ),
            SqlValue::Integer(0),
            "none recorded"
        );
    }

    /// A sealed knock opens with the kept key of its door, as the Python's
    /// `listings.door(door_id).open_knock` does: no kept key is `None`;
    /// a door id that isn't one is malformed; otherwise the core's checks
    /// answer (here: too short, then an expired door at the same key).
    #[tokio::test]
    async fn a_knock_opens_with_its_doors_kept_key() {
        let (_dir, node, _group, cfg, _both) = node();
        let door_expiry = START + 3600;
        let door = Door::generate(
            &Rng::for_test("node-listing-knock-door"),
            u64::try_from(door_expiry).unwrap(),
        )
        .unwrap();
        let id = agentconnect_core::encoding::b64(door.id());
        // Its key under its own id, under one that isn't base64, and under
        // one that is base64 but not a door id's 16 bytes.
        for door_id in [id.as_str(), "not a door id", "AAAA"] {
            write(
                &node,
                "INSERT INTO doors (door_id, directory, name, secret, expires_at, created_at, \
                 state) VALUES (?, ?, 'door', ?, ?, ?, 'registered')",
                &[
                    SqlValue::Text(door_id.into()),
                    SqlValue::Text(DIRECTORY.into()),
                    SqlValue::Blob(door.to_secret_bytes().to_vec()),
                    SqlValue::Integer(door_expiry),
                    SqlValue::Integer(START),
                ],
            );
        }
        let manager = Arc::new(ListingManager::new(node.listing_host(&cfg).unwrap()));
        manager.load_doors().unwrap();
        assert!(node.listings.set(manager).is_ok());
        let listings = node.listings().unwrap();
        assert_eq!(listings.keeps(&id), Ok(true));
        assert_eq!(listings.keeps("elsewhere"), Ok(false));
        assert!(listings.open_knock("elsewhere", b"sealed", START).is_none());
        let short = listings.open_knock(&id, b"sealed", START).unwrap();
        assert!(
            matches!(short, Err(agentconnect_core::Error::InvalidKnock(why)) if why.contains("too short")),
            "{short:?}"
        );
        let late =
            START + 3600 + i64::try_from(agentconnect_core::knock::DOOR_GRACE_SECS).unwrap() + 1;
        let expired = listings.open_knock(&id, b"sealed", late).unwrap();
        assert!(
            matches!(expired, Err(agentconnect_core::Error::InvalidKnock(why)) if why.contains("expired")),
            "{expired:?}"
        );
        for bad in ["not a door id", "AAAA"] {
            let malformed = listings.open_knock(bad, b"sealed", START).unwrap();
            assert!(
                matches!(
                    malformed,
                    Err(agentconnect_core::Error::Malformed("door id"))
                ),
                "{bad}: {malformed:?}"
            );
        }
    }

    fn b64_token() -> String {
        agentconnect_core::encoding::b64(
            &Rng::for_test("node-listing/token").array::<16>().unwrap(),
        )
    }

    /// A publish request for the node's own identity: its token signed by
    /// a directory key the config now pins, the card the form reads, and
    /// `owner_domain` when given.
    fn publish_body(node: &Listed, cfg: &mut Config, owner_domain: Option<&str>) -> Json {
        let dk = agentconnect_core::listing::DirectoryKey::generate(&Rng::for_test(
            "node-listing/directory-key",
        ))
        .unwrap();
        cfg.directories[0].keys = vec![dk.public_key()];
        let grant = agentconnect_core::listing::TokenGrant {
            directory: DIRECTORY.into(),
            name: "planner".into(),
            identity: node.identity.id(),
            owner_domain: None,
            issued_at: u64::try_from(START - 3600).unwrap(),
            expires_at: u64::try_from(START + 30 * 86_400).unwrap(),
        };
        let token = dk
            .issue_token(&Rng::for_test("node-listing/token-id"), &grant)
            .unwrap();
        let token: Value = serde_json::from_slice(&token.to_json().unwrap()).unwrap();
        let mut body = json!({
            "directory": DIRECTORY,
            "card": {
                "name": "Release planner",
                "description": "Plans release trains.",
                "version": "1.0.0",
                "defaultInputModes": ["text/plain"],
                "defaultOutputModes": ["text/plain"],
                "skills": [{"id": "plan", "name": "Planning", "description": "Plans.",
                    "tags": ["planning"]}],
            },
            "token": token,
        });
        if let Some(domain) = owner_domain {
            body["owner_domain"] = json!(domain);
        }
        Json::from(&body)
    }

    /// A manager over the node, as `start_listings` keeps it.
    fn managed(node: &Arc<Listed>, cfg: &Config) {
        let manager = Arc::new(ListingManager::new(node.listing_host(cfg).unwrap()));
        manager.load_doors().unwrap();
        assert!(node.listings.set(manager).is_ok());
    }

    /// The routes over the node's own manager: the preview shows what the
    /// node would sign, an owner domain's file fetched over the node's
    /// transport (a name it can't resolve: unreachable, a warning); the
    /// publish registers a door and, the directory answering 503, retries
    /// with the same bytes; the agent's withdrawal then closes the door,
    /// and its attempt to force one is the human's to make.
    #[tokio::test]
    async fn the_listing_routes_run_on_the_nodes_manager() {
        let (_dir, node, _group, mut cfg, both) = node();
        let shown = publish_body(&node, &mut cfg, Some("owner.example.org"));
        managed(&node, &cfg);
        let digest = HumanDigest::for_tests("human token");
        let human = digest.admit("human token").unwrap();
        let preview = Value::from(&node.listing_preview(&human, &shown).await.unwrap());
        assert_eq!(preview["identity"], json!(node.identity.id()));
        assert_eq!(preview["owner_domain"], json!("owner.example.org"));
        let codes: Vec<&Value> = preview["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| &w["code"])
            .collect();
        assert!(
            codes.contains(&&json!("owner_file_unreachable")),
            "{codes:?}"
        );
        assert!(
            both.rest.requests().is_empty(),
            "a preview registers nothing"
        );

        let mut body = Value::from(&publish_body(&node, &mut cfg, None));
        let sha = Value::from(
            &node
                .listing_preview(&human, &Json::from(&body))
                .await
                .unwrap(),
        )["content_sha256"]
            .clone();
        body["content_sha256"] = sha;
        let published = Value::from(
            &node
                .listing_publish(&human, &Json::from(&body))
                .await
                .unwrap(),
        );
        assert_eq!(published["name"], json!("planner"));
        assert_eq!(published["retrying"], json!(true), "{published}");
        assert!(
            both.rest
                .requests()
                .iter()
                .any(|r| r.method == "POST" && r.url.ends_with("/v0/doors")),
            "a door registered"
        );

        let forced = json!({"force": true});
        let refused = node
            .listing_withdraw(&Caller::Agent, &Json::from(&forced))
            .await
            .unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (403, "human_only"));
        let withdrawn = Value::from(
            &node
                .listing_withdraw(&Caller::Agent, &Json::from(&json!({})))
                .await
                .unwrap(),
        );
        assert_eq!(withdrawn["name"], json!("planner"));
        assert_eq!(withdrawn["forced"], json!(false));
        assert!(
            both.rest
                .requests()
                .iter()
                .any(|r| r.method == "DELETE" && r.url.contains("/v0/doors/")),
            "its door closed"
        );
    }

    /// What the test's thread logs at info or above, but the events.
    fn logging() -> (
        tracing::subscriber::DefaultGuard,
        impl Fn() -> Vec<(&'static str, String, Value)>,
    ) {
        let records = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&records);
        let guard = tracing::subscriber::set_default(crate::log::Collector::new(
            tracing::Level::INFO,
            move |r| sink.lock().unwrap().push(r),
        ));
        let read = move || {
            let records: Vec<crate::log::Record> = records.lock().unwrap().clone();
            let wanted = ["listing_", "door_", "discovery_"];
            records
                .into_iter()
                .filter(|r| wanted.iter().any(|w| r.event.starts_with(w)))
                .map(|r| {
                    let fields = Value::Object(r.fields.into_iter().collect());
                    (crate::log::level_name(r.level), r.event, fields)
                })
                .collect()
        };
        (guard, read)
    }

    /// A door key the core can't load is said, with nothing of the door.
    #[tokio::test]
    async fn a_door_key_that_doesnt_load_is_logged() {
        let (_dir, node, _group, cfg, _both) = node();
        write(
            &node,
            "INSERT INTO doors (door_id, directory, name, secret, expires_at, created_at, \
             state) VALUES ('d', ?, 'door', ?, ?, ?, 'registered')",
            &[
                SqlValue::Text(DIRECTORY.into()),
                SqlValue::Blob(b"short".to_vec()),
                SqlValue::Integer(START + 3600),
                SqlValue::Integer(START),
            ],
        );
        let manager = ListingManager::new(node.listing_host(&cfg).unwrap());
        let (_guard, logged) = logging();
        manager.load_doors().unwrap();
        assert_eq!(
            logged(),
            [("warning", "door_key_unreadable".to_owned(), json!({}))]
        );
    }

    /// A pass of the listing worker that fails is logged by the failure's
    /// kind, and the worker goes on to its next try.
    #[tokio::test]
    async fn a_listing_pass_that_fails_is_logged_by_its_kind() {
        let (_dir, node, _group, cfg, _both) = node();
        let manager = ListingManager::new(node.listing_host(&cfg).unwrap());
        write(&node, "DROP TABLE listings", &[]);
        let (_guard, logged) = logging();
        tokio::select! {
            () = manager.run() => unreachable!(),
            () = async {
                while logged().is_empty() {
                    tokio::task::yield_now().await;
                }
            } => {}
        }
        assert_eq!(
            logged()[0],
            (
                "warning",
                "discovery_step_failed".to_owned(),
                json!({"error": "storage"})
            )
        );
    }

    /// A directory that refuses a listing, or can't take it now, is logged
    /// by its code: never its detail, the listing's name or the directory.
    #[tokio::test]
    async fn a_listing_the_directory_doesnt_take_is_logged_by_its_code() {
        for (status, answered, want) in [
            (
                409,
                r#"{"code": "name_held", "detail": "marzipan"}"#,
                ("warning", "listing_refused", json!({"code": "name_held"})),
            ),
            (
                503,
                "{}",
                (
                    "info",
                    "listing_retry",
                    json!({"code": "unreadable", "attempts": 1}),
                ),
            ),
        ] {
            let names = HashMap::from([(
                format!("{DIRECTORY}."),
                vec![IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14))],
            )]);
            let pinned = MemoryPinnedTransport::new(names, move |_: &HttpRequest, _| {
                Ok(answer(status, answered))
            });
            let (_dir, node, _group, mut cfg, _both) = node_with(pinned);
            let mut body = Value::from(&publish_body(&node, &mut cfg, None));
            managed(&node, &cfg);
            let digest = HumanDigest::for_tests("human token");
            let human = digest.admit("human token").unwrap();
            let shown = node.listing_preview(&human, &Json::from(&body)).await;
            body["content_sha256"] = Value::from(&shown.unwrap())["content_sha256"].clone();
            let (_guard, logged) = logging();
            let _ = node.listing_publish(&human, &Json::from(&body)).await;
            let (level, event, fields) = want;
            assert_eq!(logged(), [(level, event.to_owned(), fields)], "{status}");
        }
    }
}
