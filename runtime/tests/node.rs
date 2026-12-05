//! The node opens a data directory the Python runtime made
//! (`testdata/data-dir/`), as `Engine.__init__` opens it: the same identity
//! from its seed, the data directory's lock held until it stops (and
//! released when it can't open), and the relay link up once started.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use agentconnect_relay::{Limits, Quotas, Relay, Server, ServerLimits, SqliteStore};
use agentconnect_runtime::config::Config;
use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, DataDirLock, MLS_DB};
use agentconnect_runtime::identity::Seeded;
use agentconnect_runtime::log::{Collector, Record};
use agentconnect_runtime::node::{Node, NodeError, Options};
use agentconnect_runtime::platform::{
    Clock, FakeClock, KeyStore, MemoryKeyStore, NativeTransport, TokioSpawn, TokioTimer,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tracing::Level;

const DB_KEY_LABEL: &[u8] = b"agentconnect/test/data-dir-db-key";
const HOST: &str = "relay.test";

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn expected() -> Value {
    let raw = std::fs::read_to_string(testdata("data-dir.json")).unwrap();
    serde_json::from_str(&raw).unwrap()
}

/// A copy of the fixture, its keystore holding the database key.
fn fixture() -> (tempfile::TempDir, MemoryKeyStore) {
    let dir = tempfile::tempdir().unwrap();
    for name in [MLS_DB, DAEMON_DB] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let keys = MemoryKeyStore::new();
    keys.put(DB_KEY, &Sha256::digest(DB_KEY_LABEL)).unwrap();
    (dir, keys)
}

fn config(dir: &Path, relay: Option<&str>) -> Config {
    let mut cfg = Config::from_tables(
        &serde_json::Map::new(),
        false,
        Path::new("/c/config.toml"),
        &BTreeMap::new(),
    )
    .unwrap();
    cfg.data_dir = dir.to_owned();
    cfg.relay_url = relay.unwrap_or_default().to_owned();
    cfg.relay_host = HOST.to_owned();
    cfg
}

fn options() -> Options {
    Options {
        testing: Some(Seeded::new(expected()["seed"].as_u64().unwrap())),
        ..Options::default()
    }
}

fn clock() -> Arc<FakeClock> {
    // The Python's fake clock's start (2025-01-01, `DEFAULT_FAKE_START`):
    // the fixture's instance certificate was made then. The relay shares it.
    Arc::new(FakeClock::new(Duration::from_secs(1_735_689_600)))
}

type Native = Node<NativeTransport, TokioTimer>;

/// What the suite logged. One collector for the process: a thread's own
/// (`set_default`) can miss an event whose callsite another test's thread
/// registered first.
fn records() -> &'static Mutex<Vec<Record>> {
    static RECORDS: OnceLock<Mutex<Vec<Record>>> = OnceLock::new();
    RECORDS.get_or_init(|| {
        let collector = Collector::new(Level::INFO, |r| records().lock().unwrap().push(r));
        tracing::subscriber::set_global_default(collector).unwrap();
        Mutex::new(Vec::new())
    })
}

fn open(cfg: &Config, keys: &MemoryKeyStore, clock: &Arc<FakeClock>) -> Result<Native, NodeError> {
    Node::open(
        cfg,
        keys,
        clock.clone() as Arc<dyn Clock>,
        Arc::new(TokioTimer),
        Arc::new(NativeTransport::new().unwrap()),
        options(),
    )
}

#[tokio::test]
async fn the_node_opens_the_python_data_directory_and_holds_it_until_stopped() {
    let (dir, keys) = fixture();
    let cfg = config(dir.path(), Some("ws://127.0.0.1:9"));
    let clock = clock();
    let node = open(&cfg, &keys, &clock).unwrap();
    assert_eq!(node.me(), expected()["identity"].as_str().unwrap());
    assert_eq!(node.instance().identity(), node.me());
    // Another runtime can't open it meanwhile.
    assert!(matches!(open(&cfg, &keys, &clock), Err(NodeError::Lock(_))));
    node.stop().await;
    assert!(!DataDirLock::probe(dir.path()).unwrap().0, "released");
    drop(node);
    // Its identity and instance are stored now: the same again, unseeded.
    let again = Node::<NativeTransport, TokioTimer>::open(
        &cfg,
        &keys,
        clock.clone() as Arc<dyn Clock>,
        Arc::new(TokioTimer),
        Arc::new(NativeTransport::new().unwrap()),
        Options::default(),
    )
    .unwrap();
    assert_eq!(again.me(), expected()["identity"].as_str().unwrap());
    let instance = again.instance().instance_id();
    again.stop().await;
    // The instance comes from the seed too: another copy, the same one.
    let (other, keys) = fixture();
    let seeded = open(
        &config(other.path(), Some("ws://127.0.0.1:9")),
        &keys,
        &clock,
    )
    .unwrap();
    assert_eq!(seeded.instance().instance_id(), instance);
    seeded.stop().await;
}

/// A node starts on a new data directory: the files made, and the
/// identity, instance and database key made in an empty keystore.
#[tokio::test]
async fn a_node_starts_on_a_new_data_directory() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let keys = MemoryKeyStore::new();
    let clock = clock();
    let node = open(&config(&data, Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    assert_eq!(
        node.me(),
        expected()["identity"].as_str().unwrap(),
        "from the seed"
    );
    for name in [MLS_DB, DAEMON_DB] {
        assert!(data.join(name).is_file(), "{name}");
    }
    assert!(keys.get(DB_KEY).unwrap().is_some());
    node.stop().await;
    drop(node);
    // And opened again as it is.
    let again = open(&config(&data, Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    assert_eq!(again.me(), expected()["identity"].as_str().unwrap());
    again.stop().await;
}

/// The data directory stays locked while its databases are open: a node
/// that stopped while something still holds them keeps the lock until the
/// last holder lets go, so a second runtime never writes the same files.
#[tokio::test]
async fn the_lock_outlives_the_open_databases() {
    let (dir, keys) = fixture();
    let cfg = config(dir.path(), Some("ws://127.0.0.1:9"));
    let clock = clock();
    let node = open(&cfg, &keys, &clock).unwrap();
    let held = node.databases().unwrap();
    node.stop().await;
    assert!(
        matches!(open(&cfg, &keys, &clock), Err(NodeError::Lock(_))),
        "refused while the databases are open"
    );
    drop(node);
    assert!(matches!(open(&cfg, &keys, &clock), Err(NodeError::Lock(_))));
    drop(held);
    open(&cfg, &keys, &clock).unwrap().stop().await;
}

/// Stop waits for every worker to end before it lets go of the databases:
/// a worker still holding them would keep them open past the release.
#[tokio::test(flavor = "current_thread")]
async fn stop_waits_for_the_workers_before_it_releases_the_directory() {
    let (dir, keys) = fixture();
    let cfg = config(dir.path(), Some("ws://127.0.0.1:9"));
    let clock = clock();
    let node = Arc::new(open(&cfg, &keys, &clock).unwrap());
    let databases = node.databases().unwrap();
    node.spawn_worker(
        &TokioSpawn::new(tokio::runtime::Handle::current()),
        "holder",
        move || {
            let held = Arc::clone(&databases);
            Box::pin(async move {
                let _held = held;
                std::future::pending::<()>().await;
            })
        },
    );
    tokio::task::yield_now().await; // the worker runs, holding them
    node.stop().await;
    assert!(!DataDirLock::probe(dir.path()).unwrap().0, "released");
    open(&cfg, &keys, &clock).unwrap().stop().await;
}

/// The review's probe: a stopped node can't write any more, and another
/// opens the directory and writes; while the first runs, none can open it.
#[tokio::test]
async fn a_stopped_node_hands_the_directory_over() {
    use agentconnect_runtime::platform::Storage as _;
    let (dir, keys) = fixture();
    let cfg = config(dir.path(), Some("ws://127.0.0.1:9"));
    let clock = clock();
    let first = open(&cfg, &keys, &clock).unwrap();
    assert!(matches!(open(&cfg, &keys, &clock), Err(NodeError::Lock(_))));
    first.stop().await;
    assert!(
        first.databases().is_none(),
        "a stopped node holds no databases"
    );
    let second = open(&cfg, &keys, &clock).unwrap();
    second
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO kv (key, value) VALUES ('probe/442', 'second')",
                &[],
            )
            .map(drop)
        })
        .unwrap();
    second.stop().await;
}

/// The client is the core's over the MLS store, a node's randomness may
/// come from the caller, and neither shows a secret in its debug output.
#[tokio::test]
async fn the_databases_hand_out_the_core_client() {
    let (dir, keys) = fixture();
    let cfg = config(dir.path(), Some("ws://127.0.0.1:9"));
    let clock = clock();
    let node = Native::open(
        &cfg,
        &keys,
        clock.clone() as Arc<dyn Clock>,
        Arc::new(TokioTimer),
        Arc::new(NativeTransport::new().unwrap()),
        Options {
            backoff_rng: Some(agentconnect_core::Rng::for_test("node-backoff")),
            ..options()
        },
    )
    .unwrap();
    let databases = node.databases().unwrap();
    let group = expected()["group_id"].as_str().unwrap().to_owned();
    let raw = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();
    let loaded = databases.client().lock().unwrap().load_group(&raw).unwrap();
    let epoch = loaded.expect("the fixture's group").epoch();
    assert_eq!(epoch, expected()["epoch"].as_u64().unwrap());
    assert_eq!(format!("{node:?} {databases:?}"), "Node Databases");
    drop(databases);
    node.stop().await;
}

/// A node dropped without stopping closes its databases before it
/// releases the directory.
#[tokio::test]
async fn a_dropped_node_releases_the_directory_after_its_databases() {
    let (dir, keys) = fixture();
    let cfg = config(dir.path(), Some("ws://127.0.0.1:9"));
    let clock = clock();
    let node = open(&cfg, &keys, &clock).unwrap();
    let held = node.databases().unwrap();
    drop(node);
    assert!(matches!(open(&cfg, &keys, &clock), Err(NodeError::Lock(_))));
    drop(held);
    assert!(!DataDirLock::probe(dir.path()).unwrap().0);
}

#[tokio::test]
async fn a_node_that_cant_open_releases_the_data_directory() {
    let (dir, keys) = fixture();
    let clock = clock();
    let no_relay = open(&config(dir.path(), None), &keys, &clock);
    assert!(matches!(no_relay, Err(NodeError::NoRelay)), "{no_relay:?}");
    assert!(!DataDirLock::probe(dir.path()).unwrap().0);
    // A wrong database key: refused, and released too.
    let wrong = MemoryKeyStore::new();
    wrong.put(DB_KEY, &Sha256::digest(b"another key")).unwrap();
    let refused = open(
        &config(dir.path(), Some("ws://127.0.0.1:9")),
        &wrong,
        &clock,
    );
    assert!(matches!(refused, Err(NodeError::Storage(_))), "{refused:?}");
    assert!(!DataDirLock::probe(dir.path()).unwrap().0);
}

#[tokio::test]
async fn a_started_node_connects_to_the_relay_and_logs_its_start_and_stop() {
    let _ = records();
    let clock = clock();
    let relay = Relay::new(
        SqliteStore::in_memory().await.unwrap(),
        clock.clone(),
        HOST,
        Limits::default(),
    )
    .with_quotas(Quotas::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(
        Server::new(Arc::new(relay), ServerLimits::default())
            .serve(listener, std::future::pending()),
    );

    let (dir, keys) = fixture();
    let node = Arc::new(
        open(
            &config(dir.path(), Some(&format!("ws://{addr}"))),
            &keys,
            &clock,
        )
        .unwrap(),
    );
    let mut frames = node.take_frames().unwrap();
    assert!(node.take_frames().is_none(), "taken once");
    node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
    tokio::time::timeout(Duration::from_secs(20), node.link().wait_connected())
        .await
        .expect("the link authenticates");
    let first = tokio::time::timeout(Duration::from_secs(20), frames.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first, json!({"t": "_caught_up", "connection": 1}));
    node.stop().await;
    assert!(!DataDirLock::probe(dir.path()).unwrap().0);

    let records = records().lock().unwrap();
    let started = records
        .iter()
        .find(|r| r.event == "daemon_started")
        .unwrap();
    let tag = agentconnect_runtime::log::hid_str(Some(&node.me()));
    assert_eq!(started.fields[0], ("identity".into(), Value::String(tag)));
    assert!(records.iter().any(|r| r.event == "daemon_stopped"));
    assert!(!records.iter().any(|r| r.event == "worker_died"));
}
