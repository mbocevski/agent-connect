//! A node keeps to the keystore its data directory chose at its first open
//! (`keystore-kind`): a keyring that comes and goes never moves it to the
//! key files, where it would start a second identity, and an explicit kind
//! that isn't the recorded one is refused.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use super::{Node, NodeError, Options};
use crate::config::Config;
use crate::data_dir::DataDirLock;
use crate::identity::Seeded;
use crate::platform::{
    Clock, FakeClock, KeyStore, KeyStoreError, MemoryKeyStore, NativeTransport, TokioTimer,
};

pub(super) type Native = Node<NativeTransport, TokioTimer>;

fn config(dir: &Path, keystore: &str) -> Config {
    let mut cfg = Config::from_tables(
        &serde_json::Map::new(),
        false,
        Path::new("/c/config.toml"),
        &std::collections::BTreeMap::new(),
    )
    .unwrap();
    dir.clone_into(&mut cfg.data_dir);
    cfg.relay_url = "ws://127.0.0.1:9".into();
    cfg.relay_host = "relay.test".into();
    cfg.keystore = keystore.into();
    cfg
}

/// Open the node on `dir` with `keystore` configured, a keyring usable or
/// not, and `keyring` standing in for the OS keyring.
pub(super) fn open(
    dir: &Path,
    keystore: &str,
    usable: bool,
    keyring: &Arc<MemoryKeyStore>,
) -> Result<Native, NodeError> {
    let ring = Arc::clone(keyring);
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    Node::open_configured_with(
        &config(dir, keystore),
        (
            clock,
            Arc::new(TokioTimer),
            Arc::new(NativeTransport::new().unwrap()),
        ),
        Options {
            testing: Some(Seeded::new(7)),
            ..Options::default()
        },
        usable,
        &move |_| Ok(Arc::clone(&ring) as Arc<dyn KeyStore>),
    )
}

fn has_key_files(dir: &Path) -> bool {
    std::fs::read_dir(dir.join("keys")).is_ok_and(|mut d| d.next().is_some())
}

/// `auto` with a keyring chooses it; when the keyring is gone at the next
/// open, the open fails and no identity is made in the key files.
#[tokio::test]
async fn a_keyring_that_goes_away_fails_the_open_rather_than_start_another_identity() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyStore::new());
    let node = open(dir.path(), "auto", true, &keyring).unwrap();
    let me = node.me();
    node.stop().await;
    assert!(keyring.get("identity").unwrap().is_some());
    let refused = open(dir.path(), "auto", false, &keyring).err().unwrap();
    assert!(
        matches!(&refused, NodeError::Keystore(KeyStoreError::Backend(m))
            if m == crate::platform::open_keystore::KEYRING_GONE),
        "{refused:?}"
    );
    assert!(
        !has_key_files(dir.path()),
        "no second identity in key files"
    );
    assert!(!DataDirLock::probe(dir.path()).unwrap().0, "released");
    // Back again, it is the same identity.
    let node = open(dir.path(), "auto", true, &keyring).unwrap();
    assert_eq!(node.me(), me);
    node.stop().await;
}

/// `auto` without a keyring chooses the key files and keeps to them once a
/// keyring is usable: nothing is made in the keyring.
#[tokio::test]
async fn a_recorded_file_choice_stays_when_a_keyring_comes() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyStore::new());
    let node = open(dir.path(), "auto", false, &keyring).unwrap();
    let me = node.me();
    node.stop().await;
    assert!(has_key_files(dir.path()));
    let node = open(dir.path(), "auto", true, &keyring).unwrap();
    assert_eq!(node.me(), me);
    node.stop().await;
    assert!(keyring.get("identity").unwrap().is_none());
}

/// An explicit kind that isn't the recorded one is refused, naming both,
/// whichever way round; the data directory is released.
#[tokio::test]
async fn an_explicit_kind_that_isnt_the_recorded_one_is_refused() {
    let keyring = Arc::new(MemoryKeyStore::new());
    for (first, then, kept) in [
        ("file", "keyring", "key files"),
        ("keyring", "file", "the OS keyring"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        open(dir.path(), first, true, &keyring)
            .unwrap()
            .stop()
            .await;
        let refused = open(dir.path(), then, true, &keyring).err().unwrap();
        let NodeError::Keystore(KeyStoreError::Backend(message)) = &refused else {
            panic!("{refused:?}");
        };
        assert!(
            message.starts_with(&format!(
                "daemon.keystore is {then}, but this data directory keeps its keys in {kept}"
            )),
            "{message}"
        );
        assert!(!DataDirLock::probe(dir.path()).unwrap().0, "released");
    }
}

/// Keys held in memory, as a test opens a node, neither read nor write the
/// record: a node switching between them and a configured keystore across
/// tests isn't held to either. Here the directory recorded the keyring, and
/// the node opens on its own keys held in memory with `file` configured,
/// no keyring usable: it opens, and the record is as it was.
#[tokio::test]
async fn volatile_keys_leave_the_record_alone() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyStore::new());
    let node = open(dir.path(), "keyring", true, &keyring).unwrap();
    let me = node.me();
    node.stop().await;
    let record = dir.path().join(crate::platform::keystore_record::RECORD);
    let before = std::fs::read(&record).unwrap();
    let volatile = Arc::new(MemoryKeyStore::new());
    for name in ["identity", "instance", crate::identity::DB_KEY] {
        let secret = keyring.get(name).unwrap().unwrap();
        volatile.put(name, &secret).unwrap();
    }
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let node: Native = Node::open(
        &config(dir.path(), "file"),
        volatile,
        clock,
        Arc::new(TokioTimer),
        Arc::new(NativeTransport::new().unwrap()),
        Options {
            testing: Some(Seeded::new(7)),
            ..Options::default()
        },
    )
    .unwrap();
    assert_eq!(node.me(), me);
    node.stop().await;
    assert_eq!(std::fs::read(&record).unwrap(), before);
    assert!(!has_key_files(dir.path()));
}

/// The open every host uses, with `file` configured: the keys go to the
/// data directory's key files, whether or not this machine has a keyring,
/// and the next open is the same identity.
#[tokio::test]
async fn the_configured_open_keeps_its_keys_in_the_files_it_was_told_to() {
    let dir = tempfile::tempdir().unwrap();
    let open = || -> Native {
        let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        Node::open_configured(
            &config(dir.path(), "file"),
            clock,
            Arc::new(TokioTimer),
            Arc::new(NativeTransport::new().unwrap()),
            Options {
                testing: Some(Seeded::new(7)),
                ..Options::default()
            },
        )
        .unwrap()
    };
    let node = open();
    let me = node.me();
    node.stop().await;
    assert!(has_key_files(dir.path()));
    assert_eq!(
        crate::platform::keystore_record::read(dir.path()).unwrap(),
        Some("file")
    );
    let node = open();
    assert_eq!(node.me(), me);
    node.stop().await;
}
