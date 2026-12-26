//! An open that fails at any of its steps closes the databases before it
//! lets go of the data directory's lock: a runtime that takes the lock the
//! moment it is free must never find them open.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use zeroize::Zeroizing;

use super::{Node, NodeError, Options, REST_TS_KEY, rng_fault};
use crate::config::Config;
use crate::data_dir::{DAEMON_DB, DataDirLock, MLS_DB, release_watch};
use crate::identity::Seeded;
use crate::platform::{
    Clock, FakeClock, KeyStore, KeyStoreError, MemoryKeyStore, NativeTransport, Storage as _,
    StorageError, TokioTimer,
};
use crate::tokens::API_TOKEN_FILE;

/// A keystore whose `fail`th call fails (counted from 1; 0: none does).
struct Failing {
    keys: MemoryKeyStore,
    calls: AtomicUsize,
    fail: usize,
}

impl Failing {
    fn at(fail: usize) -> Arc<Self> {
        Arc::new(Self {
            keys: MemoryKeyStore::new(),
            calls: AtomicUsize::new(0),
            fail,
        })
    }

    fn step(&self) -> Result<(), KeyStoreError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) + 1 == self.fail {
            return Err(KeyStoreError::Backend("failed on request".into()));
        }
        Ok(())
    }
}

impl KeyStore for Failing {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
        self.step()?;
        self.keys.get(name)
    }

    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        self.step()?;
        self.keys.put(name, secret)
    }

    fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool, KeyStoreError> {
        self.step()?;
        self.keys.put_new(name, secret)
    }

    fn delete(&self, name: &str) -> Result<bool, KeyStoreError> {
        self.step()?;
        self.keys.delete(name)
    }
}

type Native = Node<NativeTransport, TokioTimer>;

fn open(
    dir: &Path,
    keys: Arc<Failing>,
    configure: impl FnOnce(&mut Config),
) -> Result<Native, NodeError> {
    let mut config = Config::from_tables(
        &serde_json::Map::new(),
        false,
        Path::new("/c/config.toml"),
        &std::collections::BTreeMap::new(),
    )
    .unwrap();
    dir.clone_into(&mut config.data_dir);
    config.relay_url = "ws://127.0.0.1:9".into();
    config.relay_host = "relay.test".into();
    configure(&mut config);
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    Node::open(
        &config,
        keys,
        clock,
        Arc::new(TokioTimer),
        Arc::new(NativeTransport::new().unwrap()),
        Options {
            testing: Some(Seeded::new(7)),
            ..Options::default()
        },
    )
}

/// `run`'s failed open let go of the lock once, with no database file open.
fn closed_first(step: &str, dir: &Path, run: impl FnOnce() -> Result<Native, NodeError>) {
    release_watch::start(dir);
    let error = run().err().unwrap_or_else(|| panic!("{step} didn't fail"));
    let seen = release_watch::take();
    assert_eq!(
        seen,
        [0],
        "{step} ({error}): database files open at each release"
    );
    assert!(!DataDirLock::probe(dir).unwrap().0, "{step}: released");
}

/// The watch sees a node's databases: else the tests below prove nothing.
#[tokio::test]
async fn the_watch_sees_open_databases() {
    let dir = tempfile::tempdir().unwrap();
    release_watch::start(dir.path());
    let node = open(dir.path(), Failing::at(0), |_| {}).unwrap();
    assert!(release_watch::open_databases(dir.path()) >= 2);
    drop(node);
    assert_eq!(release_watch::take(), [0], "a node that is dropped");
}

/// Each call to the keystore on a first start.
#[tokio::test]
async fn a_failed_keystore_call_closes_the_databases_before_the_lock() {
    let keys = Failing::at(0);
    let dir = tempfile::tempdir().unwrap();
    drop(open(dir.path(), Arc::clone(&keys), |_| {}).unwrap());
    let calls = keys.calls.load(Ordering::SeqCst);
    assert!(
        calls >= 3,
        "the identity, the instance and the database key"
    );
    for n in 1..=calls {
        let dir = tempfile::tempdir().unwrap();
        closed_first(&format!("keystore call {n}"), dir.path(), || {
            open(dir.path(), Failing::at(n), |_| {})
        });
    }
}

/// A file the open refuses: a token others can read, the card keys, either
/// database, and what the runtime database keeps for the relay's client.
#[tokio::test]
async fn a_refused_file_closes_the_databases_before_the_lock() {
    for step in [API_TOKEN_FILE, DAEMON_DB, MLS_DB] {
        let dir = tempfile::tempdir().unwrap();
        let keys = Failing::at(0);
        drop(open(dir.path(), Arc::clone(&keys), |_| {}).unwrap());
        let path = dir.path().join(step);
        if step == API_TOKEN_FILE {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        } else {
            std::fs::write(path, [b'x'; 8192]).unwrap();
        }
        closed_first(step, dir.path(), || open(dir.path(), keys, |_| {}));
    }

    let dir = tempfile::tempdir().unwrap();
    closed_first("card keys", dir.path(), || {
        open(dir.path(), Failing::at(0), |c| {
            c.a2a_card_keys_file = Some(dir.path().join("missing.json"));
        })
    });

    let dir = tempfile::tempdir().unwrap();
    let keys = Failing::at(0);
    let node = open(dir.path(), Arc::clone(&keys), |_| {}).unwrap();
    let databases = node.databases().unwrap();
    databases
        .store()
        .transaction(|tx| crate::store::kv::set(tx, REST_TS_KEY, "not a number"))
        .unwrap();
    drop((databases, node));
    closed_first("the relay client's time", dir.path(), || {
        let failed = open(dir.path(), keys, |_| {});
        assert!(matches!(
            failed,
            Err(NodeError::Storage(StorageError::Corrupt(_)))
        ));
        failed
    });
}

/// Each source of randomness, from the core's client to the last field of
/// the node: they fail with both databases open.
#[tokio::test]
async fn failed_randomness_closes_the_databases_before_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    rng_fault::fail(0);
    drop(open(dir.path(), Failing::at(0), |_| {}).unwrap());
    let drawn = rng_fault::drawn();
    assert!(drawn >= 6, "{drawn}");
    for n in 1..=drawn {
        let dir = tempfile::tempdir().unwrap();
        rng_fault::fail(n);
        closed_first(&format!("randomness {n}"), dir.path(), || {
            open(dir.path(), Failing::at(0), |_| {})
        });
    }
}
