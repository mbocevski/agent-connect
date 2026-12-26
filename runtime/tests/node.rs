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
use agentconnect_runtime::envelope::named_id;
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
fn fixture() -> (tempfile::TempDir, Arc<MemoryKeyStore>) {
    let dir = tempfile::tempdir().unwrap();
    for name in [MLS_DB, DAEMON_DB] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let keys = Arc::new(MemoryKeyStore::new());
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

fn open(
    cfg: &Config,
    keys: &Arc<MemoryKeyStore>,
    clock: &Arc<FakeClock>,
) -> Result<Native, NodeError> {
    Node::open(
        cfg,
        Arc::clone(keys) as Arc<dyn KeyStore>,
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
        Arc::clone(&keys) as Arc<dyn KeyStore>,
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
    let keys = Arc::new(MemoryKeyStore::new());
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

/// The REST client's last `ts` is stored as it is used (`relay/rest_ts`)
/// and read at the next open, so a restart in the same second never signs
/// the same input again. One that isn't a number is a corrupt row: the node
/// doesn't open on it, and the data directory is released.
#[tokio::test]
async fn the_rest_clients_last_ts_outlives_a_restart() {
    use agentconnect_runtime::node::REST_TS_KEY;
    use agentconnect_runtime::platform::{SqlValue, Storage as _, StorageError};
    let (dir, keys) = fixture();
    let cfg = config(dir.path(), Some("ws://127.0.0.1:9"));
    let clock = clock();
    let stored = |node: &Native| {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.query(
                    "SELECT value FROM kv WHERE key = ?",
                    &[SqlValue::Text(REST_TS_KEY.into())],
                )
            })
            .unwrap()
    };
    let first = open(&cfg, &keys, &clock).unwrap();
    assert!(stored(&first).is_empty(), "nothing signed yet");
    let ts = first.rest_handle().next_ts().unwrap();
    assert_eq!(
        stored(&first),
        vec![vec![SqlValue::Text(ts.to_string())]],
        "stored as it is used"
    );
    first.stop().await;
    // The clock hasn't moved: the next `ts` follows the stored one.
    let again = open(&cfg, &keys, &clock).unwrap();
    assert_eq!(again.rest().next_ts().unwrap(), ts + 1);
    again
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.execute(
                "UPDATE kv SET value = 'soon' WHERE key = ?",
                &[SqlValue::Text(REST_TS_KEY.into())],
            )
            .map(drop)
        })
        .unwrap();
    again.stop().await;
    let refused = open(&cfg, &keys, &clock);
    assert!(
        matches!(refused, Err(NodeError::Storage(StorageError::Corrupt(_)))),
        "{refused:?}"
    );
    assert!(!DataDirLock::probe(dir.path()).unwrap().0, "released");
}

/// A `ts` the node can't store is never signed: the request isn't sent
/// (the relay here is unreachable, so one sent would fail as
/// `relay_unreachable`), as the Python's store error, raised out of `_ts`,
/// stops it. The next request uses a later `ts`, never the unstored one.
/// A handle that outlives a stopped node can't store one either.
#[tokio::test]
async fn a_ts_the_node_cant_store_is_never_signed() {
    use agentconnect_runtime::node::REST_TS_KEY;
    use agentconnect_runtime::platform::{SqlValue, Storage as _};
    let (dir, keys) = fixture();
    let cfg = config(dir.path(), Some("ws://127.0.0.1:9"));
    let clock = clock();
    let node = open(&cfg, &keys, &clock).unwrap();
    let execute = |sql: &str| {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(sql, &[]).map(drop))
            .unwrap();
    };
    // An injected failure of the kv write that stores it.
    for event in ["INSERT", "UPDATE"] {
        execute(&format!(
            "CREATE TRIGGER ts_{event} BEFORE {event} ON kv WHEN NEW.key = '{REST_TS_KEY}' \
             BEGIN SELECT RAISE(ABORT, 'injected'); END"
        ));
    }
    let refused = node.rest().revoke_invite("an-invite").await.unwrap_err();
    assert_eq!(refused.code(), "ts_not_kept", "{refused:?}");
    let stored = |node: &Native| {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.query(
                    "SELECT value FROM kv WHERE key = ?",
                    &[SqlValue::Text(REST_TS_KEY.into())],
                )
            })
            .unwrap()
    };
    assert!(stored(&node).is_empty(), "nothing stored");
    let handle = node.rest_handle();
    let unstored = handle.next_ts().unwrap_err();
    assert_eq!(unstored.code(), "ts_not_kept");

    for event in ["INSERT", "UPDATE"] {
        execute(&format!("DROP TRIGGER ts_{event}"));
    }
    let now = clock.unix_millis() / 1000;
    let ts = handle.next_ts().unwrap();
    assert_eq!(ts, now + 2, "after the two it couldn't store");
    assert_eq!(stored(&node), vec![vec![SqlValue::Text(ts.to_string())]]);

    node.stop().await;
    assert_eq!(handle.next_ts().unwrap_err().code(), "ts_not_kept");
}

/// A REST call made inside a store transaction would wait on its own
/// connection's lock to store its `ts`: it is refused, at once, never a
/// hang, and the node goes on answering.
#[tokio::test]
async fn a_rest_call_inside_a_store_transaction_is_refused_not_hung() {
    use agentconnect_runtime::platform::Storage as _;
    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let inside = node
        .databases()
        .unwrap()
        .store()
        .transaction(|_| Ok(node.rest().next_ts()))
        .unwrap();
    assert_eq!(
        inside.unwrap_err(),
        agentconnect_runtime::relay::RelayError::TsNotKept("inside a store transaction".into())
    );
    assert!(node.rest().next_ts().is_ok(), "outside one, as before");
    node.stop().await;
}

/// The lock order holds across threads (`last`, then the store, never the
/// reverse): one thread making REST calls from inside store transactions,
/// refused each time, and another making them outside, both finish. The
/// bound only catches a hang; it waits on nothing else.
#[tokio::test]
async fn rest_calls_inside_and_outside_transactions_at_once_never_hang() {
    use agentconnect_runtime::platform::Storage as _;
    let (dir, keys) = fixture();
    let clock = clock();
    let node =
        Arc::new(open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap());
    let (finished, done) = std::sync::mpsc::channel();
    let inside = {
        let (node, finished) = (Arc::clone(&node), finished.clone());
        std::thread::spawn(move || {
            for _ in 0..200 {
                let got = node
                    .databases()
                    .unwrap()
                    .store()
                    .transaction(|_| Ok(node.rest().next_ts()))
                    .unwrap();
                assert!(got.is_err(), "refused inside a transaction");
            }
            finished.send("inside").unwrap();
        })
    };
    let outside = {
        let node = Arc::clone(&node);
        std::thread::spawn(move || {
            for _ in 0..200 {
                assert!(node.rest().next_ts().is_ok());
            }
            finished.send("outside").unwrap();
        })
    };
    for _ in 0..2 {
        done.recv_timeout(Duration::from_secs(60))
            .expect("both threads finish: no lock cycle");
    }
    inside.join().unwrap();
    outside.join().unwrap();
    node.stop().await;
}

/// Requests at once store their `ts` in the order they took them: after
/// two threads' calls, however they interleaved, a restart signs above
/// every one of them, never one already used.
#[tokio::test]
async fn concurrent_requests_never_leave_a_lower_ts_stored() {
    let (dir, keys) = fixture();
    let cfg = config(dir.path(), Some("ws://127.0.0.1:9"));
    let clock = clock();
    let node = open(&cfg, &keys, &clock).unwrap();
    let handle = node.rest_handle();
    let taken: Vec<u64> = std::thread::scope(|scope| {
        let runs: Vec<_> = (0..2)
            .map(|_| {
                let handle = Arc::clone(&handle);
                scope.spawn(move || {
                    (0..20)
                        .map(|_| handle.next_ts().unwrap())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        runs.into_iter().flat_map(|r| r.join().unwrap()).collect()
    });
    let highest = *taken.iter().max().unwrap();
    // Fewer than REST_TS_LEAD_SECS in one second: past that lead the next
    // ts starts again at the clock, as the Python's does (the relay
    // refuses one far ahead).
    assert_eq!(taken.len(), 40);
    node.stop().await;
    drop(handle);
    let again = open(&cfg, &keys, &clock).unwrap();
    assert_eq!(again.rest().next_ts().unwrap(), highest + 1);
    again.stop().await;
}

/// What the core keeps is encrypted on disk: a group the node's client
/// makes leaves its name in none of the MLS store's files, and the store
/// isn't plain SQLite. (A wrong key is refused: `data_dir.rs`.)
#[tokio::test]
async fn the_mls_store_holds_no_plaintext() {
    let (dir, keys) = fixture();
    let cfg = config(dir.path(), Some("ws://127.0.0.1:9"));
    let node = Native::open(
        &cfg,
        Arc::clone(&keys) as Arc<dyn KeyStore>,
        clock() as Arc<dyn Clock>,
        Arc::new(TokioTimer),
        Arc::new(NativeTransport::new().unwrap()),
        // Randomness of its own: the fixture's seed would draw the id of the
        // group it already holds.
        Options {
            testing: Some(Seeded::new(expected()["seed"].as_u64().unwrap() + 1)),
            ..Options::default()
        },
    )
    .unwrap();
    let name = "a group named in confidence";
    let made = {
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        client.create_group(name, "p").unwrap().group_id().to_vec()
    };
    node.stop().await;
    let files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("mls.sqlite3")
        })
        .collect();
    assert!(!files.is_empty());
    for path in &files {
        let bytes = std::fs::read(path).unwrap();
        assert!(
            !bytes.windows(name.len()).any(|w| w == name.as_bytes()),
            "{}",
            path.display()
        );
    }
    let store = std::fs::read(dir.path().join("mls.sqlite3")).unwrap();
    assert!(!store.starts_with(b"SQLite format 3"));
    // And the group is there, under the key.
    let again = Native::open(
        &cfg,
        Arc::clone(&keys) as Arc<dyn KeyStore>,
        clock() as Arc<dyn Clock>,
        Arc::new(TokioTimer),
        Arc::new(NativeTransport::new().unwrap()),
        options(),
    )
    .unwrap();
    {
        let databases = again.databases().unwrap();
        let client = databases.client().lock().unwrap();
        assert!(
            client.load_group(&made).unwrap().is_some(),
            "the group was kept"
        );
    }
    again.stop().await;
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
        Arc::clone(&keys) as Arc<dyn KeyStore>,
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

/// A separate-OS-user setup that isn't safe is refused before anything is
/// made or opened, however the node is opened: the data directory isn't even
/// created, and no key is read or written.
#[tokio::test]
async fn an_unsafe_isolation_is_refused_before_the_data_directory_is_touched() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("data");
    let mut cfg = config(&dir, Some("ws://127.0.0.1:9"));
    cfg.keystore = "file".into();
    cfg.isolation = true;
    cfg.isolation_agent_users = vec!["no-such-user-ac".into()];
    let keys = Arc::new(MemoryKeyStore::new());
    let parts = || {
        (
            Arc::new(TokioTimer),
            Arc::new(NativeTransport::new().unwrap()),
        )
    };
    let (timer, transport) = parts();
    let given = Node::open(
        &cfg,
        Arc::clone(&keys) as Arc<dyn KeyStore>,
        clock(),
        timer,
        transport,
        options(),
    );
    let (timer, transport) = parts();
    let configured = Node::open_configured(&cfg, clock(), timer, transport, options());
    for refused in [given, configured] {
        let refused = refused.err().unwrap();
        assert!(matches!(refused, NodeError::Isolation(_)), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "isolation: no such user 'no-such-user-ac'"
        );
    }
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    assert!(keys.get("identity").unwrap().is_none());
}

#[tokio::test]
async fn a_node_that_cant_open_releases_the_data_directory() {
    let (dir, keys) = fixture();
    let clock = clock();
    let no_relay = open(&config(dir.path(), None), &keys, &clock);
    assert!(matches!(no_relay, Err(NodeError::NoRelay)), "{no_relay:?}");
    assert!(!DataDirLock::probe(dir.path()).unwrap().0);
    // A wrong database key: refused, and released too.
    let wrong = Arc::new(MemoryKeyStore::new());
    wrong.put(DB_KEY, &Sha256::digest(b"another key")).unwrap();
    let refused = open(
        &config(dir.path(), Some("ws://127.0.0.1:9")),
        &wrong,
        &clock,
    );
    assert!(matches!(refused, Err(NodeError::Storage(_))), "{refused:?}");
    assert!(!DataDirLock::probe(dir.path()).unwrap().0);
}

/// A pinned card keys file (`a2a.card_keys_file`) the Python runtime can't
/// load stops the start here too, as does one holding a private key; the
/// data directory is released.
#[tokio::test]
async fn a_card_keys_file_that_cant_be_used_stops_the_start() {
    use agentconnect_runtime::card_keys::KeysError;
    let (dir, keys) = fixture();
    let clock = clock();
    let files = tempfile::tempdir().unwrap();
    let file = |name: &str, text: &[u8]| {
        let path = files.path().join(name);
        std::fs::write(&path, text).unwrap();
        path
    };
    type Expected = fn(&KeysError) -> bool;
    let cases: [(PathBuf, Expected); 5] = [
        (files.path().join("missing.json"), |e| matches!(e, KeysError::Unreadable(_))),
        (file("latin1.json", b"{\"keys\": \"\xff\"}"), |e| matches!(e, KeysError::Unreadable(_))),
        (file("bad.json", b"{not json"), |e| *e == KeysError::NotJson),
        (
            file("private.json", br#"{"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k", "x": "AA", "d": "AA"}]}"#),
            |e| matches!(e, KeysError::PrivateKey { .. }),
        ),
        (
            file("none.json", br#"{"keys": [{"kty": "RSA", "kid": "k", "alg": "none", "n": "AQ", "e": "AQ"}]}"#),
            |e| matches!(e, KeysError::BadAlgorithm(_)),
        ),
    ];
    for (path, expected) in cases {
        let mut cfg = config(dir.path(), Some("ws://127.0.0.1:9"));
        cfg.a2a_card_keys_file = Some(path.clone());
        match open(&cfg, &keys, &clock) {
            Err(NodeError::CardKeys { reason: e, .. }) => assert!(expected(&e), "{path:?}: {e}"),
            other => panic!("{path:?}: {other:?}"),
        }
        assert!(!DataDirLock::probe(dir.path()).unwrap().0, "released");
    }
}

/// A card keys file that pins nothing stops the start, where the Python
/// runtime would start and check no card's signature: the error names the
/// file and what is wrong with it. Without the setting, nothing is pinned and
/// the node starts.
#[tokio::test]
async fn a_card_keys_file_without_a_usable_key_stops_the_start() {
    let (dir, keys) = fixture();
    let clock = clock();
    let files = tempfile::tempdir().unwrap();
    let path = files.path().join("card-keys.json");
    let mut cfg = config(dir.path(), Some("ws://127.0.0.1:9"));
    cfg.a2a_card_keys_file = Some(path.clone());
    let short = r#"{"keys": [{"kty": "RSA", "kid": "hunter2", "n": "gQ", "e": "Aw"}]}"#;
    for (text, why) in [
        (r#"["keys"]"#, "it isn't a JSON object"),
        (r#""keys""#, "it isn't a JSON object"),
        (r#"{"kyes": []}"#, "it has no `keys` list"),
        (r#"{"keys": {"hunter2": {}}}"#, "its `keys` isn't a list"),
        (r#"{"keys": "hunter2"}"#, "its `keys` isn't a list"),
        (r#"{"keys": null}"#, "its `keys` isn't a list"),
        (r#"{"keys": []}"#, "its `keys` list is empty"),
        (
            r#"{"keys": ["hunter2"]}"#,
            "no usable key (entry 1: it isn't an object)",
        ),
        (
            r#"{"keys": [{"kty": "OKP"}, 1]}"#,
            "no usable key (entry 1: it has no `kid`)",
        ),
        (
            r#"{"keys": [{"kty": "oct", "kid": "hunter2"}]}"#,
            "no usable key (entry 1: it is a symmetric key)",
        ),
        (
            r#"{"keys": [{"kty": "RSA", "kid": "hunter2", "e": "AQAB"}]}"#,
            "no usable key (entry 1: it isn't a public key that can be read)",
        ),
        (
            short,
            "no usable key (entry 1: its algorithm or size isn't supported)",
        ),
    ] {
        std::fs::write(&path, text).unwrap();
        let refused = match open(&cfg, &keys, &clock) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("{text}: the node opened"),
        };
        assert!(refused.contains(why), "{text}: {refused}");
        assert!(refused.contains(&path.display().to_string()), "{refused}");
        assert!(!refused.contains("hunter2"), "{refused}");
        assert!(!DataDirLock::probe(dir.path()).unwrap().0, "released");
    }
    cfg.a2a_card_keys_file = None;
    open(&cfg, &keys, &clock).unwrap().stop().await;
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

/// A revoke the human asked for is stored before the relay is asked: cut
/// off there, by a stop or by a crash (the data directory as it was while
/// the call still waited), the invite takes no more joins, its secret is
/// gone, and the next start finishes it at the relay.
#[tokio::test]
async fn a_revoke_cut_off_at_the_relay_is_finished_by_the_next_start() {
    use agentconnect_runtime::node::api::Caller;
    use agentconnect_runtime::platform::{ManualTimer, SqlValue, Storage as _};

    let status = |node: &Node<NativeTransport, ManualTimer>, invite_id: &str| {
        let rows = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.query(
                    "SELECT status FROM invites WHERE invite_id = ?",
                    &[SqlValue::Text(invite_id.to_owned())],
                )
            })
            .unwrap();
        match &rows[0][0] {
            SqlValue::Text(status) => status.clone(),
            other => panic!("{other:?}"),
        }
    };
    for crash in [false, true] {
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
        // A relay that takes the connection and never answers.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let (dir, keys) = fixture();
        let open = |dir: &Path, addr: std::net::SocketAddr| {
            Node::open(
                &config(dir, Some(&format!("ws://{addr}"))),
                Arc::clone(&keys) as Arc<dyn KeyStore>,
                clock.clone() as Arc<dyn Clock>,
                Arc::new(ManualTimer::new(Arc::clone(&clock))),
                Arc::new(NativeTransport::new().unwrap()),
                options(),
            )
            .unwrap()
        };
        let node = open(dir.path(), addr);
        let group = expected()["group_id"].as_str().unwrap().to_owned();
        let made = node
            .create_invite(
                &Caller::Agent,
                &group,
                &agentconnect_runtime::pyjson::Json::Object(Vec::new()),
            )
            .await
            .unwrap();
        let id = Value::from(&made)["invite_id"].as_str().unwrap().to_owned();
        node.stop().await;

        let node = open(dir.path(), silent_addr);
        let after = tempfile::tempdir().unwrap();
        {
            let mut revoke = Box::pin(node.revoke_invite(&Caller::Agent, &id));
            tokio::select! {
                answer = &mut revoke => panic!("the relay never answered: {answer:?}"),
                asked = silent.accept() => drop(asked.unwrap()),
            }
            for entry in std::fs::read_dir(dir.path()).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_file() {
                    std::fs::copy(entry.path(), after.path().join(entry.file_name())).unwrap();
                }
            }
        }
        assert_eq!(status(&node, &id), "revoking");
        assert_eq!(keys.get(&format!("invite/{id}")).unwrap(), None);
        node.stop().await;

        let node = Arc::new(open(if crash { after.path() } else { dir.path() }, addr));
        assert_eq!(status(&node, &id), "revoking");
        node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
        tokio::time::timeout(Duration::from_secs(20), async {
            while status(&node, &id) != "revoked" {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("revoked once the link is up");
        assert_eq!(
            node.rest().invite_meta(&id).await.unwrap()["status"],
            "revoked",
            "revoked at the relay"
        );
        node.stop().await;
    }
}

/// The group timer revokes an invite a commit closed (`revoking`) at the
/// relay once the link is up: its secret is gone from the keystore, the
/// relay has it revoked, and so does the row.
#[tokio::test]
async fn the_group_timer_revokes_a_closed_invite_at_the_relay() {
    use agentconnect_runtime::platform::{ManualTimer, SqlValue, Storage as _};
    use agentconnect_runtime::store::invites::{NewInvite, add_invite};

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
    // The relay's clock is the fake one: so are the REST calls' deadlines,
    // which a timer on the real clock would find long past.
    let node = Arc::new(
        Node::open(
            &config(dir.path(), Some(&format!("ws://{addr}"))),
            Arc::clone(&keys) as Arc<dyn KeyStore>,
            clock.clone() as Arc<dyn Clock>,
            Arc::new(ManualTimer::new(Arc::clone(&clock))),
            Arc::new(NativeTransport::new().unwrap()),
            options(),
        )
        .unwrap(),
    );
    let group = expected()["group_id"].as_str().unwrap().to_owned();
    let invite_id = agentconnect_core::encoding::b64(&Sha256::digest(b"timer-revoke")[..16]);
    let now = i64::try_from(clock.unix_millis() / 1000).unwrap();
    let meta = serde_json::Map::from_iter([
        ("invite_id".to_owned(), json!(invite_id)),
        ("group_name".to_owned(), json!("g")),
        ("inviter_name".to_owned(), json!("a")),
        ("purpose".to_owned(), json!("")),
        ("expires_at".to_owned(), json!(now + 3600)),
        ("max_uses".to_owned(), json!(1)),
        ("inviter_mailbox".to_owned(), json!(node.mailbox())),
    ]);
    node.rest().create_invite(meta).await.unwrap();
    assert!(node.rest().invite_meta(&invite_id).await.is_ok(), "open");
    let secret = Sha256::digest(b"timer-revoke-secret");
    keys.put(&format!("invite/{invite_id}"), &secret).unwrap();
    let invite = NewInvite {
        invite_id: &invite_id,
        group_id: &group,
        expires_at: now + 3600,
        max_uses: 1,
        status: "revoking",
        replica: false,
        instance: None,
        pinned_only: false,
        no_fallback: false,
        or_introduced: false,
    };
    // One the relay never had: it answers that it holds none, so the
    // invite is taken as revoked, as the Python takes it.
    let unknown = agentconnect_core::encoding::b64(&Sha256::digest(b"timer-unknown")[..16]);
    let never_made = NewInvite {
        invite_id: &unknown,
        ..invite.clone()
    };
    let status = |node: &Node<NativeTransport, ManualTimer>, invite_id: &str| {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.query(
                    "SELECT status FROM invites WHERE invite_id = ?",
                    &[SqlValue::Text(invite_id.to_owned())],
                )
            })
            .unwrap()
    };
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            add_invite(tx, &invite, now)?;
            add_invite(tx, &never_made, now)
        })
        .unwrap();

    node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
    let revoked = vec![vec![SqlValue::Text("revoked".into())]];
    tokio::time::timeout(Duration::from_secs(20), async {
        while status(&node, &invite_id) != revoked || status(&node, &unknown) != revoked {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("revoked once the link is up");
    assert_eq!(keys.get(&format!("invite/{invite_id}")).unwrap(), None);
    assert_eq!(
        node.rest().invite_meta(&invite_id).await.unwrap()["status"],
        "revoked",
        "revoked at the relay"
    );
    node.stop().await;
}

/// A delivery the node can't handle yet (its path not ported, or the
/// service that handles it not started) waits: it is never acked, never
/// recorded and never counted, however often it comes, so the relay
/// redelivers it once the node can and none is lost.
#[tokio::test]
async fn a_frame_whose_path_isnt_ported_waits_unacked() {
    use agentconnect_runtime::backoff::Backoff;
    use agentconnect_runtime::inbound::{Attempts as _, Counter, Frames as _, Inbound};
    use agentconnect_runtime::platform::Storage as _;

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let group = expected()["group_id"].as_str().unwrap().to_owned();
    let counter = Counter::new(&node, clock.as_ref());
    let backoff = Backoff::new(
        1.0,
        300.0,
        2.0,
        agentconnect_core::Rng::for_test("node-inbound"),
    )
    .unwrap();
    let timer = TokioTimer;
    let mut worker = Inbound::new(&node, &counter, clock.as_ref(), &timer, backoff);
    let door = agentconnect_core::encoding::b64(
        &agentconnect_core::Rng::for_test("node-door")
            .array::<16>()
            .unwrap(),
    );
    let not_held = agentconnect_core::encoding::b64(b"a group not held");
    // Well formed: a knock while the knock service hasn't started (this
    // node isn't running) and a Welcome, which the node can't handle yet;
    // and a message for a group this node doesn't hold, parked (left
    // unacked, nothing kept) while a Welcome may still come.
    let envs = [
        json!({"v": 0, "kind": "knock", "msg_id": named_id("m-knock"), "sender": "PeerMailbox-0000000000",
            "door_id": door, "ct": "Y3Q"}),
        json!({"v": 0, "kind": "welcome_wrapped", "msg_id": named_id("m-welcome"),
            "sender": "PeerMailbox-0000000000", "group_id": group, "ct": "Y3Q"}),
        json!({"v": 0, "kind": "application", "msg_id": named_id("m-parked"), "sender": "PeerMailbox-0000000000",
            "group_id": not_held, "epoch": 0, "ct": "Y3Q"}),
    ];
    for env in envs {
        let frame = json!({"t": "deliver", "env": env});
        let key = node.key(&frame).expect("a message's frame");
        for _ in 0..10 {
            worker.process(&frame).await;
        }
        assert_eq!(node.count(&key).unwrap(), 0, "{env}: never counted");
    }
    assert_eq!(
        node.acks_sent(),
        0,
        "never acked, the parked message included"
    );
    let rows = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query("SELECT COUNT(*) FROM inbox", &[]))
        .unwrap();
    assert_eq!(
        rows[0][0],
        agentconnect_runtime::platform::SqlValue::Integer(0),
        "nothing recorded"
    );
    // A join request is the node's now: one that names no invite of its is
    // marked handled and acked, once.
    let join = json!({"t": "deliver", "env": {"v": 0, "kind": "join_request",
        "msg_id": named_id("m-join"), "sender": "PeerMailbox-0000000000", "ct": "Y3Q"}});
    worker.process(&join).await;
    assert_eq!(node.acks_sent(), 1, "the join request acked");
    let rows = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.query(
                &format!(
                    "SELECT state FROM inbox WHERE msg_id = '{}'",
                    named_id("m-join")
                ),
                &[],
            )
        })
        .unwrap();
    assert_eq!(
        rows,
        [[agentconnect_runtime::platform::SqlValue::Text(
            "done".into()
        )]]
    );
    node.stop().await;
}

/// The handlings of a message are counted in the store, and cleared.
#[tokio::test]
async fn a_messages_handlings_are_counted_in_the_store() {
    use agentconnect_runtime::inbound::{Attempts as _, Frames as _};

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    assert_eq!(node.attempt("k", 5).unwrap(), 1);
    assert_eq!(node.attempt("k", 6).unwrap(), 2);
    assert_eq!(node.count("k").unwrap(), 2);
    node.clear("k").unwrap();
    assert_eq!(node.count("k").unwrap(), 0);
    // A frame of no message has nothing to record: settled as it is.
    let settled = node
        .fail_frame(
            &json!({"t": "accepted", "msg_id": "m"}),
            agentconnect_runtime::inbound::Cause::Exhausted,
            true,
        )
        .await;
    assert!(settled);
    assert_eq!(node.acks_sent(), 0);
    node.stop().await;
}

/// The node's hosts answer from its store and core: groups, the journal,
/// the bare settling of a failing frame, and the paths not ported yet,
/// which fail closed.
#[tokio::test]
async fn the_node_hosts_answer_from_its_store_and_core() {
    use agentconnect_runtime::inbound::{Cause, Failure, Frames, Kind};
    use agentconnect_runtime::journal::{Bare as _, Write};
    use agentconnect_runtime::platform::{SqlValue, Storage as _};
    use agentconnect_runtime::receive::Dispatching;
    use agentconnect_runtime::settle::Settle;

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let group = expected()["group_id"].as_str().unwrap().to_owned();
    let gid = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();

    // Groups and the journal, from the store and the core.
    assert_eq!(node.group_status(&group).as_deref(), Some("active"));
    assert_eq!(node.group_status("missing"), None);
    assert_eq!(node.group_epoch(&group), expected()["epoch"].as_u64());
    assert!(Settle::pending(&node).unwrap().is_empty());
    node.consume("no-such-key", Some(&gid)).unwrap();
    node.delete_group(b"no-such-group");
    assert!(node.followup().is_none());

    // The caught-up gate and the give-up.
    node.caught_up(3);
    assert_eq!(Dispatching::gave_up(&node), 0);
    Frames::gave_up(
        &node,
        &Failure {
            kind: Kind::Transient,
            group_id: Some(group.clone()),
            reason: "failure_unrecorded".into(),
        },
    )
    .await;
    node.note_online();
    node.wake_groups();
    node.wake_delivery();
    node.housekeeping().await;
    node.processed(&json!({}));
    node.renotify().await.unwrap();

    // Nothing pending in the journal: the replay has nothing to finish.
    node.replay_journal().await.unwrap();
    // An envelope that isn't one is dropped as malformed; with no msg_id,
    // there is nothing to ack.
    node.handle_env(&json!({})).await.unwrap();
    node.forget_join_secrets().unwrap();
    let joined = Write::JoinedOutOfSync {
        group_id: group.clone(),
        invite_id: None,
    };
    node.atomically(vec![joined]).await.unwrap();

    // A frame whose message fails for good, its handlings exhausted, is
    // settled bare: marked failed under its unchecked key, then acked. Its
    // full record can't be written here (the audit log is away), so the
    // handling that isn't the last leaves it.
    let env = json!({"v": 0, "kind": "application", "msg_id": named_id("m-9"), "sender": "PeerMailbox-0000000000",
        "group_id": group, "epoch": 0, "ct": "Y3Q"});
    let frame = json!({"t": "deliver", "env": env});
    let audit = |sql: &str| {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(sql, &[]).map(drop))
            .unwrap();
    };
    audit("ALTER TABLE audit RENAME TO audit_away");
    let failure = Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: "ValueError".into(),
    };
    assert!(
        !node
            .fail_frame(&frame, Cause::Failed(failure.clone()), false)
            .await,
        "not yet"
    );
    assert!(
        node.fail_frame(&frame, Cause::Failed(failure), true).await,
        "settled bare"
    );
    audit("ALTER TABLE audit_away RENAME TO audit");
    assert_eq!(node.acks_sent(), 1);
    let rows = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query("SELECT sender, msg_id, group_id, state FROM inbox", &[]))
        .unwrap();
    let unchecked = agentconnect_runtime::envelope::unchecked_sender(&env);
    assert_eq!(
        rows,
        [vec![
            SqlValue::Text(unchecked),
            SqlValue::Text(named_id("m-9")),
            SqlValue::Text(group.clone()),
            SqlValue::Text("failed".into()),
        ]]
    );
    // Recorded once: a second bare settle writes nothing new.
    let again = Write::RecordFailed {
        sender: agentconnect_runtime::envelope::inbox_sender(&env),
        row: agentconnect_runtime::envelope::unchecked_sender(&env),
        msg_id: named_id("m-9"),
        group_id: Some(group.clone()),
    };
    node.atomically(vec![again]).await.unwrap();
    let count = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query("SELECT COUNT(*) FROM inbox", &[]))
        .unwrap();
    assert_eq!(count[0][0], SqlValue::Integer(1));
    node.stop().await;
    // A stopped node holds no databases: its hosts fail, closed.
    assert!(node.group_status(&group).is_none());
    assert!(Settle::pending(&node).is_err());
}

/// The node records an event as the Python's `Engine.emit` does: under its
/// stable id, once, in the agent's sequence unless the group is hidden from
/// the agent or the event is the human's alone, which are marked notified
/// at once.
#[tokio::test]
async fn the_node_records_its_events_in_the_store() {
    use agentconnect_runtime::emit::{Causes, HUMAN_EVENTS, event_id};
    use agentconnect_runtime::platform::{SqlValue, Storage as _};
    use agentconnect_runtime::pyjson::{self, Json};
    use agentconnect_runtime::receive::Dispatching;

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let group = expected()["group_id"].as_str().unwrap().to_owned();
    let store = || node.databases().unwrap();
    let events = || {
        store()
            .store()
            .transaction(|tx| {
                tx.query(
                    "SELECT group_id, type, data, at, event_id, agent_seq IS NOT NULL, \
                     restricted_seq IS NOT NULL, notified FROM events ORDER BY seq",
                    &[],
                )
            })
            .unwrap()
    };
    let before = events().len();
    let data = pyjson::loads(br#"{"reason":"r","epoch":4}"#, 8).unwrap();
    let id = |group: Option<&str>, kind: &str, cause: Option<&str>, data: &Json| {
        let rng = agentconnect_core::rng::Rng::for_test("unused: the id has a cause");
        event_id(group, kind, cause, data, &mut Causes::default(), &rng).unwrap()
    };
    // An event's row; `seen` is whether it is in the agent's sequence, in
    // the restricted tier's, and notified already.
    let row = |group: Option<&str>, kind: &str, cause: Option<&str>, seen: [bool; 3]| {
        let [agent, restricted, notified] = seen.map(|b| SqlValue::Integer(i64::from(b)));
        vec![
            group.map_or(SqlValue::Null, |g| SqlValue::Text(g.into())),
            SqlValue::Text(kind.into()),
            SqlValue::Text(pyjson::dumps(&data)),
            SqlValue::Integer(1_735_689_600),
            SqlValue::Text(id(group, kind, cause, &data)),
            agent,
            restricted,
            notified,
        ]
    };

    // The agent's: in its sequence, for the events worker.
    Dispatching::emit(&node, &group, "relay_misbehaviour", "c-1", data.clone())
        .await
        .unwrap();
    assert_eq!(node.event_wakes(), 2, "recorded, then queued");
    // Raised again (after a crash, say): the same id, recorded once, and
    // the events worker told again while no adapter has it.
    Dispatching::emit(&node, &group, "relay_misbehaviour", "c-1", data.clone())
        .await
        .unwrap();
    assert_eq!(node.event_wakes(), 4);
    // Once the adapters have it, raising it again tells nobody.
    let c1 = id(Some(&group), "relay_misbehaviour", Some("c-1"), &data);
    store()
        .store()
        .transaction(|tx| {
            tx.execute(
                "UPDATE events SET notified = 1 WHERE event_id = ?",
                &[SqlValue::Text(c1.clone())],
            )
            .map(drop)
        })
        .unwrap();
    Dispatching::emit(&node, &group, "relay_misbehaviour", "c-1", data.clone())
        .await
        .unwrap();
    assert_eq!(node.event_wakes(), 4);
    assert_eq!(node.pulses(), 0);
    // The human's alone: marked notified at once.
    let human = HUMAN_EVENTS[0];
    node.emit_event(Some(&group), human, Some("c-2"), &data)
        .unwrap();
    assert_eq!(node.pulses(), 1);
    // No group, no cause: the id comes from the data's epoch.
    node.emit_event(None, "relay_misbehaviour", None, &data)
        .unwrap();
    // A group hidden from the agent: marked notified at once.
    store()
        .store()
        .transaction(|tx| {
            tx.execute(
                "UPDATE groups SET hidden = 1 WHERE group_id = ?",
                &[SqlValue::Text(group.clone())],
            )
            .map(drop)
        })
        .unwrap();
    node.emit_event(Some(&group), "relay_misbehaviour", Some("c-3"), &data)
        .unwrap();
    assert_eq!(node.pulses(), 2);
    // The restricted tier's group: not the agent's, the tier's agent's.
    store()
        .store()
        .transaction(|tx| {
            tx.execute(
                "UPDATE groups SET hidden = 0, tier = 1 WHERE group_id = ?",
                &[SqlValue::Text(group.clone())],
            )
            .map(drop)
        })
        .unwrap();
    node.emit_event(Some(&group), "relay_misbehaviour", Some("c-5"), &data)
        .unwrap();
    // A tier group not the tier's yet (hidden): neither agent's.
    store()
        .store()
        .transaction(|tx| {
            tx.execute(
                "UPDATE groups SET hidden = 1 WHERE group_id = ?",
                &[SqlValue::Text(group.clone())],
            )
            .map(drop)
        })
        .unwrap();
    node.emit_event(Some(&group), "relay_misbehaviour", Some("c-6"), &data)
        .unwrap();
    // A group whose row is gone: hidden from every agent (fails closed).
    let gone = Some("Z29uZQ");
    node.emit_event(gone, "relay_misbehaviour", Some("c-7"), &data)
        .unwrap();

    let (g, kind) = (Some(group.as_str()), "relay_misbehaviour");
    assert_eq!(
        events()[before..],
        [
            row(g, kind, Some("c-1"), [true, false, true]),
            row(g, human, Some("c-2"), [false, false, true]),
            row(None, kind, None, [true, false, false]),
            row(g, kind, Some("c-3"), [false, false, true]),
            row(g, kind, Some("c-5"), [false, true, false]),
            row(g, kind, Some("c-6"), [false, false, true]),
            row(gone, kind, Some("c-7"), [false, false, true]),
        ]
    );
    node.stop().await;
    // A stopped node records nothing, and says so.
    assert!(
        node.emit_event(None, "relay_misbehaviour", Some("c-4"), &data)
            .is_err()
    );
}

/// A started node whose frames nobody took runs the inbound worker on them:
/// the journal's replay first (nothing pending: it finishes nothing and
/// gives nothing up), then the relay's frames as they come. The link's one
/// connection drains, and its drain's end makes the node caught up as of
/// that connection.
#[tokio::test]
async fn a_started_node_runs_its_inbound_worker() {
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
    let (dir, keys) = fixture();
    let node = Arc::new(
        open(
            &config(dir.path(), Some(&format!("ws://{addr}"))),
            &keys,
            &clock,
        )
        .unwrap(),
    );
    node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
    let within = |what: &'static str, done: Box<dyn Fn() -> bool>| async move {
        tokio::time::timeout(Duration::from_secs(20), async {
            while !done() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect(what);
    };
    tokio::spawn(
        Server::new(Arc::new(relay), ServerLimits::default())
            .serve(listener, std::future::pending()),
    );
    let n = Arc::clone(&node);
    within("the drain caught up", Box::new(move || n.drained() != 0)).await;
    assert_eq!(node.drained(), 1, "the one connection's drain");
    assert_eq!(node.given_up(), 0, "the replay gave nothing up");
    node.stop().await;
    assert_eq!(node.acks_sent(), 0, "nothing to ack");
    assert!(!DataDirLock::probe(dir.path()).unwrap().0);
}

/// A journal entry whose failure couldn't be recorded is settled bare
/// through the node: its message marked failed, the entry consumed. A
/// Welcome's entry waits for the joins' port: nothing is written.
#[tokio::test]
async fn a_journal_entry_is_settled_bare_through_the_node() {
    use agentconnect_core::journal::JournalEntry;
    use agentconnect_runtime::inbound::{Failure, FrameFailing, Frames, Kind};
    use agentconnect_runtime::journal::Bare;
    use agentconnect_runtime::platform::{SqlValue, Storage as _};
    use agentconnect_runtime::receive::Dispatching;

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let group = expected()["group_id"].as_str().unwrap().to_owned();
    let gid = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();
    let env = json!({"v": 0, "kind": "application", "msg_id": named_id("m-5"), "sender": "PeerMailbox-0000000000",
        "group_id": group, "epoch": 0, "ct": "Y3Q"});
    let entry = JournalEntry {
        group_id: gid.clone(),
        key: agentconnect_runtime::envelope::journal_key(
            "PeerMailbox-0000000000",
            &named_id("m-5"),
        ),
        welcome: false,
        context: json!({"env": env, "from_relay": true})
            .to_string()
            .into_bytes(),
        event: None,
    };
    assert_eq!(Frames::entry_key(&node, &entry), entry.key);
    assert_eq!(Bare::key(&node, &entry), entry.key);
    assert!(!Bare::welcome(&node, &entry));
    assert_eq!(Bare::group_id(&node, &entry), gid.as_slice());
    assert_eq!(FrameFailing::joined(&node, &entry), None);
    assert_eq!(FrameFailing::event(&node, &entry), Value::Null);
    let failure = Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: "ValueError".into(),
    };
    // It fails alone with its report (`_fail_entry`), and a bare settle
    // after it finds it recorded.
    assert!(Frames::fail_entry(&node, &entry, failure).await);
    assert!(Frames::fail_entry_bare(&node, &entry).await);
    let rows = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query("SELECT sender, msg_id, state FROM inbox", &[]))
        .unwrap();
    assert_eq!(
        rows,
        [vec![
            SqlValue::Text("PeerMailbox-0000000000".into()),
            SqlValue::Text(named_id("m-5")),
            SqlValue::Text("failed".into()),
        ]]
    );
    // A Welcome's: its group is recorded out of sync.
    let welcome = JournalEntry {
        welcome: true,
        key: "welcome:PeerMailbox-0000000000/w".into(),
        ..entry
    };
    assert!(FrameFailing::joined(&node, &welcome).is_some());
    assert!(Frames::fail_entry_bare(&node, &welcome).await);
    // What a frame's settling and acking go through.
    FrameFailing::settle_recorded(&node, &env).await.unwrap();
    // A message recorded done is acked; so is a pending one while its
    // group's pending messages are within their limits.
    FrameFailing::ack_recorded(&node, &env, "done")
        .await
        .unwrap();
    assert_eq!(node.acks_sent(), 1);
    FrameFailing::ack_recorded(&node, &env, "pending")
        .await
        .unwrap();
    assert_eq!(node.acks_sent(), 2);
    Dispatching::ack(&node, "m-5").await;
    assert_eq!(node.acks_sent(), 3);
    node.stop().await;
}

/// A message recorded under its own key already is never recorded again
/// under its unchecked one: a bare settle of its frame, with no journal
/// entry, writes no `unchecked:` row.
#[tokio::test]
async fn a_recorded_message_is_never_recorded_again_as_unchecked() {
    use agentconnect_runtime::inbound::{Cause, Frames};
    use agentconnect_runtime::platform::{SqlValue, Storage as _};

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let group = expected()["group_id"].as_str().unwrap().to_owned();
    let env = json!({"v": 0, "kind": "application", "msg_id": named_id("m-7"), "sender": "PeerMailbox-0000000000",
        "group_id": group, "epoch": 0, "ct": "Y3Q"});
    let sender = agentconnect_runtime::envelope::inbox_sender(&env);
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            agentconnect_runtime::store::inbox::record(
                tx,
                &sender,
                &named_id("m-7"),
                Some(&group),
                "done",
                5,
                None,
                None,
            )
        })
        .unwrap();
    let frame = json!({"t": "deliver", "env": env});
    assert!(
        node.fail_frame(&frame, Cause::Exhausted, true).await,
        "settled bare"
    );
    let rows = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query("SELECT sender, state FROM inbox ORDER BY seq", &[]))
        .unwrap();
    assert_eq!(
        rows,
        [vec![SqlValue::Text(sender), SqlValue::Text("done".into())]]
    );
    node.stop().await;
}

/// A group message goes to the core under the client's lock, journalled
/// under its key and context, with its envelope's sender bound to the MLS
/// sender. A peer starts a group and invites the node's core; its messages
/// then come through the node: under another member's mailbox it is refused
/// and reported, acked with nothing journalled; under its real sender the
/// core processes it once, and the frame waits for the effects' port,
/// unacked, its journal entry pending, a redelivery replaying it; and bytes
/// that aren't an MLS message are acked and dropped, with no inbox row.
#[tokio::test]
async fn a_group_message_goes_to_the_core_and_waits_for_its_effects() {
    use agentconnect_core::encoding::b64;
    use agentconnect_core::{
        Client, Identity, Invite, InviteLink, InviteMeta, JoinRequest, MemoryStore, Rng,
    };
    use agentconnect_runtime::inbound::{Cause, Failure, Frames as _, Kind};
    use agentconnect_runtime::platform::{SqlValue, Storage as _};
    use agentconnect_runtime::receive::{CoreRefusal, Dispatching, Finishing, Grouping};

    let _ = records();
    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let databases = node.databases().unwrap();
    // Every delivery decision waits at the tests' seam (a port no one
    // closes), so the effects stop there and wait, until it is lifted below.
    node.decisions_wait_for_tests(true);

    // A peer, in memory, starts a group and the node's core joins it.
    let rng = Rng::for_test("node-peer");
    let identity = Identity::generate(&rng).unwrap();
    let instance = identity.create_instance(&rng, clock.as_ref()).unwrap();
    let peer = Client::new(
        MemoryStore::new(),
        Rng::for_test("node-peer-client"),
        instance,
        clock.clone(),
    )
    .unwrap();
    let mut group = peer.create_group("Trip", "Plan").unwrap();
    let invite = Invite::create(
        peer.rng(),
        peer.clock(),
        "relay.example.org",
        Duration::from_secs(3600),
    )
    .unwrap();
    let link = InviteLink::parse(&invite.url()).unwrap();
    let (gid, epoch, own) = {
        let client = databases.client().lock().unwrap();
        let request = client.create_join_request(link.secret(), "node").unwrap();
        let request = JoinRequest::from_json(&request.to_json().unwrap()).unwrap();
        let verified = peer
            .verify_join_request(&request, &invite, &request.mailbox_id)
            .unwrap();
        let out = group.add_member(&peer, &verified, &invite, true).unwrap();
        group.confirm_pending_commit(&peer, &out.msg_id).unwrap();
        let meta = InviteMeta::expected(invite.secret().id(), "Trip", "Plan");
        let joined = client
            .join_from_wrapped_welcome(link.secret(), &meta, out.welcome.as_ref().unwrap())
            .unwrap();
        let own = client.instance().mailbox_id();
        (joined.group_id().to_vec(), joined.epoch(), own)
    };
    let group_id = b64(&gid);
    databases
        .store()
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO groups (group_id, name, purpose, policy, adapter, epoch, \
                 created_at, last_own_commit_at) \
                 VALUES (?, 'Trip', 'Plan', '{}', 'a2a', ?, 0, 0)",
                &[
                    SqlValue::Text(group_id.clone()),
                    SqlValue::Integer(i64::try_from(epoch).unwrap()),
                ],
            )
            .map(drop)
        })
        .unwrap();
    let sender = peer.instance().mailbox_id();
    let inner = serde_json::to_vec(&json!({
        "v": 0, "seq": 1, "sender": peer.instance().identity(),
        "instance_id": peer.instance().cert().instance_id_hex(), "to": ["*"], "hop": 0,
        "origin": "agent", "kind": "a2a.message", "body": {"text": "hi"},
    }))
    .unwrap();
    let ct = group.seal(&peer, &inner).unwrap();
    let env = |msg_id: &str, sender: &str, ct: &[u8]| {
        json!({"v": 0, "kind": "application", "msg_id": named_id(msg_id), "sender": sender,
            "group_id": group_id, "epoch": epoch, "ct": b64(ct)})
    };
    let pending = || {
        databases
            .client()
            .lock()
            .unwrap()
            .journal_pending()
            .unwrap()
    };
    let inbox = || {
        databases
            .store()
            .transaction(|tx| tx.query("SELECT COUNT(*) FROM inbox", &[]))
            .unwrap()[0][0]
            .clone()
    };

    // Under the node's own mailbox: refused, nothing journalled, acked,
    // reported as the relay's misbehaviour.
    node.handle_env(&env("m-1", &own, &ct)).await.unwrap();
    assert!(pending().is_empty());
    assert_eq!(node.acks_sent(), 1);
    let reported = databases
        .store()
        .transaction(|tx| {
            tx.query(
                "SELECT data FROM events WHERE group_id = ? AND type = 'relay_misbehaviour'",
                &[SqlValue::Text(group_id.clone())],
            )
        })
        .unwrap();
    assert_eq!(
        reported,
        [vec![SqlValue::Text(
            r#"{"reason": "sender_mismatch"}"#.into()
        )]]
    );

    // Under its real sender: processed once, journalled, waiting unacked.
    let real = env("m-1", &sender, &ct);
    for _ in 0..2 {
        let waits = node.handle_env(&real).await.unwrap_err();
        assert_eq!(waits.kind, Kind::NotServed);
        let entries = pending();
        assert_eq!(entries.len(), 1, "journalled once, replayed after");
        assert_eq!(
            entries[0].key,
            agentconnect_runtime::envelope::journal_key(&sender, &named_id("m-1"))
        );
        assert_eq!(
            entries[0].context,
            agentconnect_runtime::journal::context(&real, true, None, None)
        );
        assert_eq!(entries[0].group_id, gid);
    }
    assert_eq!(node.acks_sent(), 1, "the effects' frame waits unacked");
    assert_eq!(inbox(), SqlValue::Integer(0));
    // Its effects went past the fork watch and the messages the daemon
    // keeps to itself (an agent message isn't one), stopped in the delivery
    // decision at the tests' seam (a port), and rolled back whole: the
    // message counted toward the key update was not kept.
    let counted = databases
        .store()
        .transaction(|tx| {
            tx.query(
                "SELECT msgs_since_commit FROM groups WHERE group_id = ?",
                &[SqlValue::Text(group_id.clone())],
            )
        })
        .unwrap();
    assert_eq!(counted, [vec![SqlValue::Integer(0)]]);
    assert!(records().lock().unwrap().iter().any(|r| {
        r.event == "not_ported" && r.fields.iter().any(|(k, v)| k == "owner" && v == "tests")
    }));

    // The checks before the core mark the group out of sync, after acking:
    // from an epoch ahead of the one the store holds, and an application
    // message labelled a commit. Neither reaches the core, and each mark is
    // kept.
    let marked = || {
        databases
            .store()
            .transaction(|tx| {
                tx.query(
                    "SELECT out_of_sync_reason FROM groups WHERE group_id = ?",
                    &[SqlValue::Text(group_id.clone())],
                )
            })
            .unwrap()
            .remove(0)
            .remove(0)
    };
    let in_sync = || {
        databases
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE groups SET out_of_sync = 0, out_of_sync_reason = NULL \
                     WHERE group_id = ?",
                    &[SqlValue::Text(group_id.clone())],
                )
                .map(drop)
            })
            .unwrap();
    };
    let set_epoch = |e: u64| {
        databases
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE groups SET epoch = ? WHERE group_id = ?",
                    &[
                        SqlValue::Integer(i64::try_from(e).unwrap()),
                        SqlValue::Text(group_id.clone()),
                    ],
                )
                .map(drop)
            })
            .unwrap();
    };
    let ahead = group.seal(&peer, &inner).unwrap();
    set_epoch(epoch - 1);
    node.handle_env(&env("m-ahead", &sender, &ahead))
        .await
        .unwrap();
    assert_eq!(node.acks_sent(), 2, "acked");
    assert_eq!(marked(), SqlValue::Text("epoch_ahead".into()));
    set_epoch(epoch);
    in_sync();
    let mut labelled = env("m-labelled", &sender, &ahead);
    labelled["kind"] = json!("commit");
    node.handle_env(&labelled).await.unwrap();
    assert_eq!(node.acks_sent(), 3, "acked");
    assert_eq!(marked(), SqlValue::Text("kind_mismatch".into()));
    in_sync();
    assert_eq!(pending().len(), 1, "neither at the core");

    // Not an MLS message: acked and dropped, its sender unchecked.
    node.handle_env(&env("m-2", &sender, b"not mls"))
        .await
        .unwrap();
    assert_eq!(node.acks_sent(), 4);
    assert_eq!(inbox(), SqlValue::Integer(0));

    // What the core's refusals mean: a transient failure is retried,
    // unacked; a duplicate's effects are recorded, so it is marked done and
    // acked.
    let refusal = |kind: &str| CoreRefusal {
        kind: Some(kind.into()),
        detail: None,
    };
    let retried = Grouping::rejected(&node, &group_id, &real, &refusal("transient"))
        .await
        .unwrap_err();
    assert_eq!(retried.kind, Kind::Transient);
    assert_eq!(retried.group_id.as_deref(), Some(group_id.as_str()));
    assert_eq!(node.acks_sent(), 4);
    Grouping::rejected(&node, &group_id, &real, &refusal("duplicate"))
        .await
        .unwrap();
    assert_eq!(node.acks_sent(), 5);
    // The node's own message, echoed back by the relay: the core knows it
    // as its own, and its effects record it done; its journal entry is
    // consumed and the relay's copy acked.
    let echo = {
        let client = databases.client().lock().unwrap();
        let mut own_group = client.load_group(&gid).unwrap().unwrap();
        let mine = serde_json::to_vec(&json!({
            "v": 0, "seq": 1, "sender": client.instance().identity(),
            "instance_id": client.instance().cert().instance_id_hex(), "to": ["*"], "hop": 0,
            "origin": "agent", "kind": "a2a.message", "body": {"text": "mine"},
        }))
        .unwrap();
        own_group.seal(&client, &mine).unwrap()
    };
    node.handle_env(&env("m-own", &own, &echo)).await.unwrap();
    assert_eq!(node.acks_sent(), 6);
    let own_row = databases
        .store()
        .transaction(|tx| {
            tx.query(
                &format!(
                    "SELECT state FROM inbox WHERE sender = ? AND msg_id = '{}'",
                    named_id("m-own")
                ),
                &[SqlValue::Text(own.clone())],
            )
        })
        .unwrap();
    assert_eq!(own_row, [vec![SqlValue::Text("done".into())]]);
    assert!(
        !pending()
            .iter()
            .any(|e| e.key == agentconnect_runtime::envelope::journal_key(&own, &named_id("m-own"))),
        "consumed"
    );

    // A message whose group is no longer active is recorded dropped.
    let state = Finishing::apply_dropped(&node, "receive", &env("m-gone", &sender, &ct)).unwrap();
    assert_eq!(state, "dropped");
    let dropped = databases
        .store()
        .transaction(|tx| {
            tx.query(
                &format!(
                    "SELECT group_id, state FROM inbox WHERE msg_id = '{}'",
                    named_id("m-gone")
                ),
                &[],
            )
        })
        .unwrap();
    assert_eq!(
        dropped,
        [vec![
            SqlValue::Text(group_id.clone()),
            SqlValue::Text("dropped".into())
        ]]
    );
    // A relay naming a watched survivor as the sender of another member's
    // message can't end the fork watch: the core refuses the envelope's
    // sender before any effect, so the watch is as it was.
    let watch_key = agentconnect_runtime::forkwatch::key(&group_id);
    let watched = format!(
        r#"{{"alerted": false, "epoch": {epoch}, "since": 0, "survivors": {{"mb-survivor": null}}}}"#
    );
    databases
        .store()
        .transaction(|tx| agentconnect_runtime::store::kv::set(tx, &watch_key, &watched))
        .unwrap();
    let forged = group.seal(&peer, &inner).unwrap();
    let acks = node.acks_sent();
    node.handle_env(&env("m-forged", "mb-survivor", &forged))
        .await
        .unwrap();
    let kept = databases
        .store()
        .transaction(|tx| agentconnect_runtime::store::kv::get(tx, &watch_key))
        .unwrap();
    assert_eq!(kept.as_deref(), Some(watched.as_str()));
    assert_eq!(node.acks_sent(), acks + 1, "refused and acked");

    // A peer reusing a msg id. (b) While the first message's journal entry
    // is pending, a second with the same msg id and other bytes is refused
    // by the core (its journal holds that key for other bytes): acked, with
    // nothing recorded or counted, and the first's entry stays pending. The
    // first's own bytes again are its event, replayed, and counted no more.
    // (a) Once the first is recorded, a third with the same msg id is
    // settled and acked, never decided again. None of the sender's rate (1
    // here) was spent: an attempt that a seam rolled back gave its count
    // back (the first attempts of `m-1` and `m-reuse`), and the replay that
    // recorded `m-reuse` isn't counted, as a replay never is. It has room
    // for exactly one more.
    let sql = |text: &str| {
        databases
            .store()
            .transaction(|tx| tx.execute(text, &[]).map(drop))
            .unwrap();
    };
    sql("DELETE FROM kv WHERE key LIKE 'fork-watch/%'");
    databases
        .store()
        .transaction(|tx| {
            let Value::Object(limits) = json!({"sender_per_minute": 1}) else {
                unreachable!()
            };
            agentconnect_runtime::store::policy::set_safety_overrides(tx, &group_id, &limits)
        })
        .unwrap();
    let mut sealed = |text: &str| {
        let inner = serde_json::to_vec(&json!({
            "v": 0, "seq": 2, "sender": peer.instance().identity(),
            "instance_id": peer.instance().cert().instance_id_hex(), "to": ["*"], "hop": 0,
            "origin": "agent", "kind": "a2a.message", "body": {"parts": [{"text": text}]},
        }))
        .unwrap();
        group.seal(&peer, &inner).unwrap()
    };
    let (first, second, third) = (sealed("first"), sealed("second"), sealed("third"));
    let waits = node
        .handle_env(&env("m-reuse", &sender, &first))
        .await
        .unwrap_err();
    assert_eq!(waits.kind, Kind::NotServed, "the tests' seam");
    let acks = node.acks_sent();
    node.handle_env(&env("m-reuse", &sender, &second))
        .await
        .unwrap();
    assert_eq!(
        node.acks_sent(),
        acks + 1,
        "the other bytes: refused, acked"
    );
    let reused = agentconnect_runtime::envelope::journal_key(&sender, &named_id("m-reuse"));
    assert_eq!(pending().iter().filter(|e| e.key == reused).count(), 1);
    node.decisions_wait_for_tests(false);
    node.handle_env(&env("m-reuse", &sender, &first))
        .await
        .unwrap();
    let delivery = |msg_id: &str| {
        databases
            .store()
            .transaction(|tx| {
                tx.query(
                    "SELECT state, json_extract(delivery, '$.body.parts[0].text') FROM inbox \
                     WHERE msg_id = ?",
                    &[SqlValue::Text(named_id(msg_id))],
                )
            })
            .unwrap()
    };
    let recorded = [vec![
        SqlValue::Text("pending".into()),
        SqlValue::Text("first".into()),
    ]];
    assert_eq!(delivery("m-reuse"), recorded, "the first's event, replayed");
    node.handle_env(&env("m-reuse", &sender, &third))
        .await
        .unwrap();
    assert_eq!(
        delivery("m-reuse"),
        recorded,
        "recorded: settled, not decided"
    );
    assert_eq!(node.acks_sent(), acks + 3, "each acked");
    let audited = || {
        databases
            .store()
            .transaction(|tx| {
                tx.query(
                    &format!(
                        "SELECT msg_id, decision, reason FROM audit \
                         WHERE direction = 'in' AND msg_id LIKE '{}%' ORDER BY seq",
                        &named_id("m-r")[..4]
                    ),
                    &[],
                )
            })
            .unwrap()
    };
    for msg_id in ["m-rate-1", "m-rate-2"] {
        node.handle_env(&env(msg_id, &sender, &sealed(msg_id)))
            .await
            .unwrap();
    }
    let row = |m: &str, d: &str, r: &str| {
        [&named_id(m), d, r]
            .map(|s| SqlValue::Text(s.into()))
            .to_vec()
    };
    assert_eq!(
        audited(),
        [
            row("m-reuse", "deliver", ""),
            row("m-rate-1", "deliver", ""),
            row("m-rate-2", "drop", "rate_limited"),
        ]
    );

    // A copy that failed before the core checked its sender takes no key
    // from the real message: that one is still delivered, and recorded
    // beside the copy.
    databases
        .store()
        .transaction(|tx| {
            let Value::Object(limits) = json!({"sender_per_minute": 100}) else {
                unreachable!()
            };
            agentconnect_runtime::store::policy::set_safety_overrides(tx, &group_id, &limits)
        })
        .unwrap();
    let real = env("m-copied", &sender, &sealed("real"));
    let failure = Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: "ValueError".into(),
    };
    assert!(
        node.fail_frame(
            &json!({"t": "deliver", "env": real}),
            Cause::Failed(failure),
            true
        )
        .await,
        "settled"
    );
    node.handle_env(&real).await.unwrap();
    let copied = databases
        .store()
        .transaction(|tx| {
            tx.query(
                "SELECT sender, state FROM inbox WHERE msg_id = ? ORDER BY seq",
                &[SqlValue::Text(named_id("m-copied"))],
            )
        })
        .unwrap();
    let unchecked = agentconnect_runtime::envelope::unchecked_sender(&real);
    assert_eq!(
        copied,
        [[unchecked.as_str(), "failed"], [sender.as_str(), "pending"]]
            .map(|r| r.map(|s| SqlValue::Text(s.into())).to_vec())
    );

    // Settling a group that ended deletes it from the core.
    databases
        .store()
        .transaction(|tx| {
            tx.execute("UPDATE groups SET status = 'left'", &[])
                .map(drop)
        })
        .unwrap();
    agentconnect_runtime::settle::Settle::delete_group(&node, &gid);
    assert!(
        databases
            .client()
            .lock()
            .unwrap()
            .load_group(&gid)
            .unwrap()
            .is_none()
    );
    let rows = databases
        .store()
        .transaction(|tx| {
            tx.query(
                &format!(
                    "SELECT sender, msg_id, group_id, state FROM inbox WHERE msg_id = '{}'",
                    named_id("m-1")
                ),
                &[],
            )
        })
        .unwrap();
    assert_eq!(
        rows,
        [vec![
            SqlValue::Text(sender.clone()),
            SqlValue::Text(named_id("m-1")),
            SqlValue::Text(group_id.clone()),
            SqlValue::Text("done".into()),
        ]]
    );

    drop(databases);
    node.stop().await;
}

/// A store that fails while a message is routed fails the message, to be
/// retried: it is never taken as new (and processed again) nor acked, as
/// the Python's store raises. Here the inbox can't be read at all.
#[tokio::test]
async fn a_failing_store_leaves_a_message_to_be_retried() {
    use agentconnect_runtime::inbound::Kind;
    use agentconnect_runtime::platform::Storage as _;
    use agentconnect_runtime::receive::Dispatching;

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let group = expected()["group_id"].as_str().unwrap().to_owned();
    let databases = node.databases().unwrap();
    let env = json!({"v": 0, "kind": "application", "msg_id": named_id("m-1"), "sender": "PeerMailbox-0000000000",
        "group_id": group, "epoch": 0, "ct": "Y3Q"});
    // Finishing a processed message whose group can't be read: retried,
    // never taken as a group no longer active (whose message is dropped).
    databases
        .store()
        .transaction(|tx| tx.execute("DROP TABLE groups", &[]).map(drop))
        .unwrap();
    let failed = agentconnect_runtime::receive::finish(&node, &env, &json!({}), true, "receive")
        .await
        .unwrap_err();
    assert_eq!(failed.reason, "StorageError");
    assert_eq!(node.acks_sent(), 0, "not acked");
    databases
        .store()
        .transaction(|tx| tx.execute("DROP TABLE inbox", &[]).map(drop))
        .unwrap();
    let failed = node.handle_env(&env).await.unwrap_err();
    assert_eq!(failed.kind, Kind::Transient);
    assert_eq!(failed.reason, "StorageError");
    assert_eq!(node.acks_sent(), 0, "not acked");
    assert!(
        databases
            .client()
            .lock()
            .unwrap()
            .journal_pending()
            .unwrap()
            .is_empty(),
        "never reached the core"
    );
    // Nor is a malformed envelope's group read as not held, nor a group as
    // inactive, when its row can't be read: retried, unacked.
    databases
        .store()
        .transaction(|tx| tx.execute("DROP TABLE IF EXISTS groups", &[]).map(drop))
        .unwrap();
    let mut malformed = env.clone();
    malformed["epoch"] = json!("not a number");
    let failed = node.handle_env(&malformed).await.unwrap_err();
    assert_eq!(failed.reason, "StorageError");
    assert!(agentconnect_runtime::receive::Finishing::group_active(&node, &group).is_err());
    // Nor routed to a group whose row can't be read, nor counted on a
    // store that can't count.
    let routed = agentconnect_runtime::receive::Handling::group_message(&node, &group, &env)
        .await
        .unwrap_err();
    assert_eq!(routed.reason, "StorageError");
    databases
        .store()
        .transaction(|tx| tx.execute("DROP TABLE attempts", &[]).map(drop))
        .unwrap();
    assert!(agentconnect_runtime::inbound::Attempts::count(&node, "k").is_err());
    assert!(agentconnect_runtime::inbound::Attempts::attempt(&node, "k", 0).is_err());
    assert_eq!(node.acks_sent(), 0, "not acked");
    drop(databases);
    node.stop().await;
}

/// A row the store can't read fails the message that reads it, once, and
/// alone: reading it again finds the same, so it isn't retried (the
/// Python's store raises, and the message fails). The next message is
/// handled. A store that fails is retried (above).
#[tokio::test]
async fn a_corrupt_row_fails_its_message_alone() {
    use agentconnect_runtime::inbound::Kind;
    use agentconnect_runtime::platform::{SqlValue, Storage as _};
    use agentconnect_runtime::receive::Dispatching;
    use agentconnect_runtime::store::inbox;

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let group = expected()["group_id"].as_str().unwrap().to_owned();
    let databases = node.databases().unwrap();
    let env = |msg_id: &str| {
        json!({"v": 0, "kind": "application", "msg_id": named_id(msg_id), "sender": "PeerMailbox-0000000000",
            "group_id": group, "epoch": 0, "ct": "Y3Q"})
    };
    let store = |sql: &str, args: &[SqlValue]| {
        databases
            .store()
            .transaction(|tx| tx.execute(sql, args).map(drop))
            .unwrap();
    };
    // The inbox's row for m-1 with a state the Python never writes.
    databases
        .store()
        .transaction(|tx| {
            inbox::record(
                tx,
                "PeerMailbox-0000000000",
                &named_id("m-1"),
                Some(&group),
                "done",
                1,
                None,
                None,
            )
        })
        .unwrap();
    // A blob: a TEXT column keeps it as one.
    store(
        &format!(
            "UPDATE inbox SET state = X'07' WHERE msg_id = '{}'",
            named_id("m-1")
        ),
        &[],
    );
    let failed = node.handle_env(&env("m-1")).await.unwrap_err();
    assert_eq!(
        (failed.kind, failed.reason.as_str()),
        (Kind::Fails, "CorruptRow")
    );
    assert!(!failed.retried());
    // The next message is handled: whatever the core makes of it, no
    // unreadable row stops it.
    let next = node.handle_env(&env("m-2")).await;
    assert!(
        next.as_ref().err().is_none_or(|f| f.reason != "CorruptRow"),
        "{next:?}"
    );
    // A group policy that isn't JSON: a message whose route reads its
    // group's row (a malformed envelope's group, read before it is
    // dropped) fails alone too.
    store(
        "UPDATE groups SET policy = 'not json' WHERE group_id = ?",
        &[SqlValue::Text(group.clone())],
    );
    let mut malformed = env("m-3");
    malformed["epoch"] = json!("not a number");
    let failed = node.handle_env(&malformed).await.unwrap_err();
    assert_eq!(
        (failed.kind, failed.reason.as_str()),
        (Kind::Fails, "CorruptRow")
    );
    drop(databases);
    node.stop().await;
}

/// A malformed join request is the node's: told to the human with no
/// group and acked, never left to wait for a port (`_malformed_join`).
#[tokio::test]
async fn a_malformed_join_request_is_told_and_acked() {
    use agentconnect_runtime::receive::Dispatching;

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let join = json!({"v": 0, "kind": "join_request", "msg_id": named_id("m-j"), "sender": "PeerMailbox-0000000000",
        "ct": "Y3Q", "to": "not a list"});
    node.handle_env(&join).await.unwrap();
    assert_eq!(node.acks_sent(), 1, "the malformed join request acked");
    node.stop().await;
}

/// A message that fails alone is logged once its failure is recorded, by
/// its group's tag, its kind and its error's type: nothing of the message
/// or of a hostile sender reaches the log.
#[tokio::test]
async fn a_failed_message_is_logged_by_its_group_tag_kind_and_error_only() {
    use agentconnect_runtime::inbound::{Cause, Failure, Frames as _, Kind};

    let _ = records();
    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let group = expected()["group_id"].as_str().unwrap().to_owned();
    let hostile = format!("{}\nforged: line\u{0}", "x".repeat(5000));
    let env = json!({"v": 0, "kind": "application", "msg_id": named_id("m-logged"), "sender": hostile,
        "group_id": group, "epoch": 0, "ct": "Y3Q"});
    let frame = json!({"t": "deliver", "env": env});
    let failure = Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: "ValueError".into(),
    };
    assert!(node.fail_frame(&frame, Cause::Failed(failure), false).await);
    let logged = records().lock().unwrap().clone();
    let tag = Value::String(agentconnect_runtime::log::hid_str(Some(&group)));
    let failed: Vec<_> = logged
        .iter()
        .filter(|r| r.event == "message_failed" && r.fields.first().is_some_and(|(_, v)| *v == tag))
        .collect();
    assert_eq!(failed.len(), 1, "logged once, after its record");
    let fields: Vec<&str> = failed[0].fields.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(fields, ["group", "kind", "error"]);
    assert_eq!(failed[0].fields[2].1, "ValueError");
    let all = format!("{:?}", logged.iter().map(|r| &r.fields).collect::<Vec<_>>());
    assert!(
        !all.contains("forged") && !all.contains("xxxxxxxx"),
        "nothing of the sender"
    );
    node.stop().await;
}

/// A message recorded already is settled and acked again, unless it is
/// pending while its group's pending messages are past their limits (here:
/// the oldest waited more than a week): then its copy stays at the relay,
/// marked unacked. A message for a group
/// this node holds but no longer takes part in is dropped and acked, with
/// no inbox row.
#[tokio::test]
async fn a_recorded_or_dropped_message_is_acked_by_its_state() {
    use agentconnect_runtime::platform::{SqlValue, Storage as _};
    use agentconnect_runtime::receive::{CoreRefusal, Dispatching, Finishing, Grouping, Handling};

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let group = expected()["group_id"].as_str().unwrap().to_owned();
    let databases = node.databases().unwrap();
    let sql = |text: &str, args: &[SqlValue]| {
        databases
            .store()
            .transaction(|tx| tx.query(text, args))
            .unwrap()
    };
    let env = |msg_id: &str, group_id: &str| {
        json!({"v": 0, "kind": "application", "msg_id": named_id(msg_id), "sender": "PeerMailbox-0000000000",
            "group_id": group_id, "epoch": 0, "ct": "Y3Q"})
    };
    for (msg_id, state) in [("m-done", "done"), ("m-pending", "pending")] {
        sql(
            "INSERT INTO inbox (sender, msg_id, group_id, state, received_at, delivery) \
             VALUES ('PeerMailbox-0000000000', ?, ?, ?, 0, '{}')",
            &[
                SqlValue::Text(named_id(msg_id)),
                SqlValue::Text(group.clone()),
                SqlValue::Text(state.into()),
            ],
        );
    }
    node.handle_env(&env("m-done", &group)).await.unwrap();
    assert_eq!(node.acks_sent(), 1, "recorded done: acked again");
    node.handle_env(&env("m-pending", &group)).await.unwrap();
    assert_eq!(node.acks_sent(), 1, "pending: held at the relay");
    assert_eq!(
        sql(
            &format!(
                "SELECT unacked FROM inbox WHERE msg_id = '{}'",
                named_id("m-pending")
            ),
            &[]
        ),
        [vec![SqlValue::Integer(1)]]
    );

    let left = agentconnect_core::encoding::b64(b"the group I left");
    sql(
        "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, \
         last_own_commit_at) VALUES (?, 'n', 'p', 'a2a', 'left', 0, 0)",
        &[SqlValue::Text(left.clone())],
    );
    node.handle_env(&env("m-left", &left)).await.unwrap();
    assert_eq!(node.acks_sent(), 2, "dropped: acked");
    assert_eq!(
        sql(
            &format!(
                "SELECT COUNT(*) FROM inbox WHERE msg_id = '{}'",
                named_id("m-left")
            ),
            &[]
        ),
        [vec![SqlValue::Integer(0)]]
    );

    // The core's answers for a group it holds, and for one it doesn't.
    let gid = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();
    assert_eq!(
        Grouping::core_epoch(&node, &gid).unwrap(),
        expected()["epoch"].as_u64().unwrap()
    );
    assert_eq!(Grouping::core_epoch(&node, b"no such group").unwrap(), 0);
    let refused =
        Grouping::process(&node, b"no such group", b"ct", &env("m-x", &left), "s").unwrap_err();
    assert_eq!(
        refused,
        CoreRefusal {
            kind: Some("malformed".into()),
            detail: None,
        }
    );
    // Nothing journalled under the key: consuming it is a no-op.
    Finishing::consume(&node, &env("m-x", &group)).unwrap();
    Finishing::refresh(&node, &group);
    // The core's checks found an envelope malformed: reported for the
    // group it names, then acked.
    Grouping::malformed(&node, &env("m-bad", &group), "ct")
        .await
        .unwrap();
    assert_eq!(node.acks_sent(), 3);
    assert_eq!(
        sql(
            "SELECT data FROM events WHERE type = 'relay_misbehaviour' AND group_id = ?",
            &[SqlValue::Text(group.clone())],
        ),
        [vec![SqlValue::Text(
            r#"{"reason": "malformed_envelope", "problem": "ct"}"#.into()
        )]]
    );
    // A group whose row went after the message was routed to it: retried.
    let gone = agentconnect_core::encoding::b64(b"a group now gone");
    let retried = Handling::group_message(&node, &gone, &env("m-gone", &gone))
        .await
        .unwrap_err();
    assert_eq!(retried.kind, agentconnect_runtime::inbound::Kind::Transient);
    assert_eq!(node.acks_sent(), 3);
    drop(databases);
    node.stop().await;
    // A stopped node can't reach its core: transient, so retried.
    assert_eq!(
        Grouping::process(&node, &gid, b"ct", &env("m-y", &group), "s").unwrap_err(),
        CoreRefusal {
            kind: Some("transient".into()),
            detail: None,
        }
    );
    // Nor its epoch: retried, never judged against epoch 0.
    let failure = Grouping::core_epoch(&node, &gid).unwrap_err();
    assert_eq!(failure.kind, agentconnect_runtime::inbound::Kind::Transient);
}

/// An envelope whose `sender` isn't a mailbox id (SPEC 7.1: a control or
/// format character, a confusable letter, another length) is dropped as
/// malformed before anything reads it: acked, and never in an inbox row, an
/// audit row or an event, its `relay_misbehaviour` report included.
#[tokio::test(flavor = "current_thread")]
async fn a_sender_that_isnt_a_mailbox_id_reaches_no_row_or_event() {
    use agentconnect_runtime::platform::{SqlValue, Storage as _};
    use agentconnect_runtime::receive::Dispatching as _;

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let group = expected()["group_id"].as_str().unwrap().to_owned();
    let databases = node.databases().unwrap();
    let text_of = |table: &str| -> String {
        let rows = databases
            .store()
            .transaction(|tx| tx.query(&format!("SELECT * FROM {table}"), &[]))
            .unwrap();
        let mut text = String::new();
        for row in rows {
            for value in row {
                if let SqlValue::Text(t) = value {
                    text.push_str(&t);
                    text.push('\n');
                }
            }
        }
        text
    };
    let base = "A".repeat(21);
    let senders = [
        format!("{base}\u{202e}"),
        format!("{base}\u{1b}"),
        format!("{base}\u{0410}"),
        "A".repeat(23),
    ];
    for (n, sender) in senders.iter().enumerate() {
        let env = json!({"v": 0, "kind": "application", "msg_id": named_id(&format!("m-{n}")),
            "sender": sender, "group_id": group, "epoch": 0, "ct": "Y3Q"});
        node.handle_env(&env).await.unwrap();
        assert_eq!(
            node.acks_sent(),
            n as u64 + 1,
            "{sender:?}: dropped and acked"
        );
        for table in ["inbox", "audit", "events"] {
            let seen = text_of(table);
            assert!(
                !seen.contains(sender.as_str()),
                "{sender:?} in {table}: {seen}"
            );
        }
    }
    let reports = text_of("events");
    assert!(reports.contains(r#""problem": "ids""#), "{reports}");
    drop(databases);
    node.stop().await;
}

/// A relay address the link can't use fails the open, and the data
/// directory is free again.
#[tokio::test]
async fn a_node_with_a_relay_it_cant_use_doesnt_open() {
    let (dir, keys) = fixture();
    let clock = clock();
    assert!(open(&config(dir.path(), Some("not a relay url")), &keys, &clock).is_err());
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    node.stop().await;
}

/// A peer, in memory, with a group the node's core joined, stored on the
/// node as an active group with the default policy.
struct Peer {
    client: agentconnect_core::Client<agentconnect_core::MemoryStore>,
    group: agentconnect_core::Group,
    gid: Vec<u8>,
    group_id: String,
    epoch: u64,
    sender: String,
}

impl Peer {
    fn join(node: &Native, clock: &Arc<FakeClock>) -> Self {
        Self::join_with(node, clock, None)
    }

    /// [`Peer::join`]; with `welcome`, the node's core journals its join
    /// under that Welcome's msg id, as a Welcome whose bookkeeping never
    /// finished leaves it.
    fn join_with(node: &Native, clock: &Arc<FakeClock>, welcome: Option<&str>) -> Self {
        use agentconnect_core::encoding::b64;
        use agentconnect_core::{
            Client, Identity, Invite, InviteLink, InviteMeta, JoinRequest, MemoryStore, Rng,
        };
        use agentconnect_runtime::platform::{SqlValue, Storage as _};

        let databases = node.databases().unwrap();
        let rng = Rng::for_test("replay-peer");
        let identity = Identity::generate(&rng).unwrap();
        let instance = identity.create_instance(&rng, clock.as_ref()).unwrap();
        let client = Client::new(
            MemoryStore::new(),
            Rng::for_test("replay-peer-client"),
            instance,
            clock.clone(),
        )
        .unwrap();
        let mut group = client.create_group("Trip", "Plan").unwrap();
        let invite = Invite::create(
            client.rng(),
            client.clock(),
            "relay.example.org",
            Duration::from_secs(3600),
        )
        .unwrap();
        let link = InviteLink::parse(&invite.url()).unwrap();
        let (gid, epoch) = {
            let core = databases.client().lock().unwrap();
            let request = core.create_join_request(link.secret(), "node").unwrap();
            let request = JoinRequest::from_json(&request.to_json().unwrap()).unwrap();
            let verified = client
                .verify_join_request(&request, &invite, &request.mailbox_id)
                .unwrap();
            let out = group.add_member(&client, &verified, &invite, true).unwrap();
            group.confirm_pending_commit(&client, &out.msg_id).unwrap();
            let meta = InviteMeta::expected(invite.secret().id(), "Trip", "Plan");
            let wrapped = out.welcome.as_ref().unwrap();
            let joined = match welcome {
                None => core
                    .join_from_wrapped_welcome(link.secret(), &meta, wrapped)
                    .unwrap(),
                Some(msg_id) => {
                    let sender = client.instance().mailbox_id();
                    let env = json!({"v": 0, "kind": "welcome_wrapped", "msg_id": named_id(msg_id),
                        "sender": sender, "group_id": b64(group.group_id()),
                        "ct": b64(wrapped)});
                    let key = agentconnect_runtime::envelope::journal_key(
                        &agentconnect_runtime::envelope::inbox_sender(&env),
                        &named_id(msg_id),
                    );
                    let invite_id = b64(invite.secret().id());
                    let context =
                        agentconnect_runtime::journal::context(&env, true, Some(&invite_id), None);
                    core.join_journaled(link.secret(), &meta, wrapped, &key, &context)
                        .unwrap()
                        .value
                }
            };
            (joined.group_id().to_vec(), joined.epoch())
        };
        let group_id = b64(&gid);
        databases
            .store()
            .transaction(|tx| {
                tx.execute(
                    "INSERT INTO groups (group_id, name, purpose, policy, adapter, epoch, \
                     created_at, last_own_commit_at) \
                     VALUES (?, 'Trip', 'Plan', '{}', 'a2a', ?, 0, 0)",
                    &[
                        SqlValue::Text(group_id.clone()),
                        SqlValue::Integer(i64::try_from(epoch).unwrap()),
                    ],
                )
                .map(drop)
            })
            .unwrap();
        let sender = client.instance().mailbox_id();
        Self {
            client,
            group,
            gid,
            group_id,
            epoch,
            sender,
        }
    }

    /// An agent message from the peer, sealed: its envelope and ciphertext.
    fn message(&mut self, msg_id: &str, reply_to: &[&str]) -> (Value, Vec<u8>) {
        use agentconnect_core::encoding::b64;
        let mut inner = json!({
            "v": 0, "seq": 1, "sender": self.client.instance().identity(),
            "instance_id": self.client.instance().cert().instance_id_hex(), "to": ["*"],
            "hop": 0, "origin": "agent", "kind": "a2a.message", "body": {"text": msg_id},
        });
        if !reply_to.is_empty() {
            inner["reply_to"] = json!(reply_to);
        }
        let ct = self
            .group
            .seal(&self.client, &serde_json::to_vec(&inner).unwrap())
            .unwrap();
        let env = json!({"v": 0, "kind": "application", "msg_id": named_id(msg_id),
            "sender": self.sender, "group_id": self.group_id, "epoch": self.epoch,
            "ct": b64(&ct)});
        (env, ct)
    }

    /// The node's core processes the message and journals it under
    /// `context`, as a crash before the node recorded its result leaves it.
    fn journal(&self, node: &Native, env: &Value, ct: &[u8], context: &[u8]) {
        let databases = node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        let mut group = core.load_group(&self.gid).unwrap().unwrap();
        let key = agentconnect_runtime::envelope::journal_key(
            &self.sender,
            env["msg_id"].as_str().unwrap(),
        );
        group
            .process_journaled(&core, &key, &self.sender, context, ct)
            .unwrap();
    }

    /// Journal a sealed message with the context the runtime writes.
    fn journal_message(&mut self, node: &Native, msg_id: &str, from_relay: bool) -> Value {
        let (env, ct) = self.message(msg_id, &[]);
        let context = agentconnect_runtime::journal::context(&env, from_relay, None, None);
        self.journal(node, &env, &ct, &context);
        env
    }
}

fn pending_keys(node: &Native) -> Vec<String> {
    let databases = node.databases().unwrap();
    let core = databases.client().lock().unwrap();
    core.journal_pending()
        .unwrap()
        .into_iter()
        .map(|e| e.key)
        .collect()
}

fn inbox_state(node: &Native, msg_id: &str) -> Option<String> {
    use agentconnect_runtime::platform::{SqlValue, Storage as _};
    let rows = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.query(
                "SELECT state FROM inbox WHERE msg_id = ?",
                &[SqlValue::Text(named_id(msg_id))],
            )
        })
        .unwrap();
    rows.first().map(|r| match &r[0] {
        SqlValue::Text(s) => s.clone(),
        other => panic!("{other:?}"),
    })
}

fn exec(node: &Native, sql: &str) {
    use agentconnect_runtime::platform::Storage as _;
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.execute(sql, &[]).map(drop))
        .unwrap();
}

/// The replay finishes what the core journalled and the node never
/// recorded (`_replay_journal`, ADR-004): each message's effects are
/// applied once, its entry consumed. A message journalled from the relay is
/// acked; one journalled as an own commit confirmed at its ack (`confirm`,
/// `from_relay: false`) goes through the same finish but is never acked,
/// as Python's `_finish` does for it. A replay with nothing left finishes
/// nothing.
#[tokio::test]
async fn the_replay_finishes_journalled_messages_by_their_path() {
    use agentconnect_runtime::receive::Dispatching;

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let mut peer = Peer::join(&node, &clock);
    peer.journal_message(&node, "m-relay", true);
    peer.journal_message(&node, "m-confirm", false);
    assert_eq!(pending_keys(&node).len(), 2);
    let acks = node.acks_sent();
    node.replay_journal().await.unwrap();
    assert_eq!(pending_keys(&node), Vec::<String>::new(), "both consumed");
    assert!(
        inbox_state(&node, "m-relay").is_some(),
        "its effects recorded"
    );
    assert!(
        inbox_state(&node, "m-confirm").is_some(),
        "its effects recorded"
    );
    assert_eq!(
        node.acks_sent(),
        acks + 1,
        "only the relay's message is acked: a confirmed one has no relay copy"
    );
    node.replay_journal().await.unwrap();
    assert_eq!(node.acks_sent(), acks + 1, "nothing replayed twice");
    node.stop().await;
}

/// An entry whose context the runtime didn't write can't be finished: its
/// message is recorded as failed, the human hears of it, and the entry goes.
#[tokio::test]
async fn the_replay_tells_of_an_entry_whose_context_it_didnt_write() {
    use agentconnect_runtime::platform::{SqlValue, Storage as _};
    use agentconnect_runtime::receive::Dispatching;

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let mut peer = Peer::join(&node, &clock);
    let (env, ct) = peer.message("m-foreign", &[]);
    peer.journal(&node, &env, &ct, b"[\"not the runtime's\"]");
    node.replay_journal().await.unwrap();
    assert_eq!(pending_keys(&node), Vec::<String>::new());
    assert_eq!(inbox_state(&node, "m-foreign").as_deref(), Some("failed"));
    let sql = "SELECT group_id FROM events WHERE type = 'message_failed'";
    let told = node.databases().unwrap();
    let told = told.store().transaction(|tx| tx.query(sql, &[])).unwrap();
    assert_eq!(told, [[SqlValue::Text(peer.group_id.clone())]]);
    node.stop().await;
}

/// An entry whose message fails for a reason that would repeat (a row the
/// store can't read) fails alone, with its report, and is consumed; the
/// replay goes on to the next (`_replay_journal`'s `_fail_entry`).
#[tokio::test]
async fn an_entry_that_fails_for_good_fails_alone_and_the_replay_goes_on() {
    use agentconnect_runtime::platform::Storage as _;
    use agentconnect_runtime::receive::Dispatching;

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let mut peer = Peer::join(&node, &clock);
    // A reply to a message whose stored hop can't be read.
    exec(
        &node,
        &format!(
            "INSERT INTO hops (group_id, msg_id, hop, at) VALUES ('{}', 'm-bad', 'x', 0)",
            peer.group_id
        ),
    );
    let (env, ct) = peer.message("m-fails", &["m-bad"]);
    let context = agentconnect_runtime::journal::context(&env, true, None, None);
    peer.journal(&node, &env, &ct, &context);
    peer.journal_message(&node, "m-fine", true);
    node.replay_journal().await.unwrap();
    assert_eq!(pending_keys(&node), Vec::<String>::new(), "both consumed");
    assert_eq!(inbox_state(&node, "m-fails").as_deref(), Some("failed"));
    assert!(
        inbox_state(&node, "m-fine").is_some(),
        "the next one goes on"
    );
    let reported = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.query(
                "SELECT COUNT(*) FROM events WHERE type = 'message_failed'",
                &[],
            )
        })
        .unwrap();
    assert_eq!(
        reported,
        [vec![agentconnect_runtime::platform::SqlValue::Integer(1)]]
    );
    node.stop().await;
}

/// An entry that fails for a reason that may pass is set aside: it stays
/// pending, counted once, and neither the replay nor the next one of a new
/// connection stops at it. Once nothing keeps it, the replay of a node started
/// again finishes it and its count goes. An entry whose handlings ran out fails
/// alone unreplayed.
#[tokio::test]
async fn a_transient_failure_sets_its_entry_aside_and_an_exhausted_entry_fails_alone() {
    use agentconnect_runtime::inbound::{Attempts as _, Frames, MAX_ENTRY_ATTEMPTS};
    use agentconnect_runtime::platform::Storage as _;
    use agentconnect_runtime::receive::Dispatching;

    let (dir, keys) = fixture();
    let clock = clock();
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    let mut peer = Peer::join(&node, &clock);
    peer.journal_message(&node, "m-later", true);
    let key = pending_keys(&node).remove(0);
    exec(&node, "ALTER TABLE audit RENAME TO audit_away");
    for _ in 0..2 {
        node.replay_journal().await.unwrap();
        assert_eq!(pending_keys(&node), vec![key.clone()], "it stays pending");
        assert_eq!(node.count(&key).unwrap(), 1, "counted once");
    }
    assert!(Frames::next_try(&node).is_some(), "it is tried apart");
    exec(&node, "ALTER TABLE audit_away RENAME TO audit");
    node.stop().await;
    let node = open(&config(dir.path(), Some("ws://127.0.0.1:9")), &keys, &clock).unwrap();
    node.replay_journal().await.unwrap();
    assert_eq!(pending_keys(&node), Vec::<String>::new());
    assert!(inbox_state(&node, "m-later").is_some());
    assert_eq!(node.count(&key).unwrap(), 0, "its count goes");

    // Handled past the limit already: it fails alone, unreplayed.
    peer.journal_message(&node, "m-exhausted", true);
    let key = pending_keys(&node).remove(0);
    for _ in 0..=MAX_ENTRY_ATTEMPTS {
        node.attempt(&key, 0).unwrap();
    }
    node.replay_journal().await.unwrap();
    assert_eq!(pending_keys(&node), Vec::<String>::new());
    assert_eq!(inbox_state(&node, "m-exhausted").as_deref(), Some("failed"));
    let reasons = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.query(
                "SELECT json_extract(data, '$.reason') FROM events WHERE type = 'message_failed'",
                &[],
            )
        })
        .unwrap();
    assert_eq!(
        reasons,
        [vec![agentconnect_runtime::platform::SqlValue::Text(
            "RetriesExhausted".into()
        )]]
    );
    node.stop().await;
}

/// Run the replay as the node runs it: the inbound worker's first frame.
async fn replay_through_the_worker(node: &Native, clock: &Arc<FakeClock>) {
    use agentconnect_runtime::backoff::Backoff;
    use agentconnect_runtime::inbound::{Counter, Inbound};

    let counter = Counter::new(node, clock.as_ref());
    let backoff =
        Backoff::new(1.0, 300.0, 2.0, agentconnect_core::Rng::for_test("replay")).unwrap();
    let timer = TokioTimer;
    let mut worker = Inbound::new(node, &counter, clock.as_ref(), &timer, backoff);
    worker.take(json!({"t": "_replay_journal"})).await;
}

/// A journalled Welcome whose bookkeeping never ran (here for a group the
/// store still holds: a rejoin, the old membership forgotten and the human
/// told) is finished by the replay on the next start, through the worker
/// as the node starts it: its row recorded, its entry consumed, never
/// counted. A later start, the replay called alone,
/// finds nothing left.
#[tokio::test]
async fn a_journalled_welcome_is_finished_on_the_next_start() {
    use agentconnect_runtime::inbound::Attempts as _;
    use agentconnect_runtime::receive::Dispatching;

    let (dir, keys) = fixture();
    let clock = clock();
    let cfg = config(dir.path(), Some("ws://127.0.0.1:9"));
    let node = open(&cfg, &keys, &clock).unwrap();
    let peer = Peer::join_with(&node, &clock, Some("m-welcome"));
    let key = agentconnect_runtime::envelope::journal_key(
        &format!("welcome:{}", peer.sender),
        &named_id("m-welcome"),
    );
    assert_eq!(pending_keys(&node), vec![key.clone()]);
    node.stop().await;
    drop(node);
    let node = open(&cfg, &keys, &clock).unwrap();
    replay_through_the_worker(&node, &clock).await;
    assert_eq!(node.count(&key).unwrap(), 0, "never counted");
    assert_eq!(pending_keys(&node), Vec::<String>::new(), "consumed");
    assert_eq!(inbox_state(&node, "m-welcome").as_deref(), Some("done"));
    // The rejoin told the human, and the agent, the old membership is gone.
    let told = {
        use agentconnect_runtime::platform::{SqlValue, Storage as _};
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.query(
                    "SELECT type FROM events WHERE group_id = ? AND type IN \
                     ('group_rejoined', 'rejoined', 'joined') ORDER BY seq",
                    &[SqlValue::Text(peer.group_id.clone())],
                )
            })
            .unwrap()
    };
    assert_eq!(
        told.len(),
        3,
        "joined, group_rejoined and rejoined: {told:?}"
    );
    node.stop().await;
    drop(node);
    let node = open(&cfg, &keys, &clock).unwrap();
    node.replay_journal().await.unwrap();
    assert_eq!(pending_keys(&node), Vec::<String>::new());
    node.stop().await;
}
