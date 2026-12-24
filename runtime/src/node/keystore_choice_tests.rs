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
use crate::identity::{IdentityError, Seeded};
use crate::platform::keystore_record::RECORD;
use crate::platform::{
    Clock, DirectoryKeys, FakeClock, FileKeyStore, KeyStore, KeyStoreError, MemoryKeyStore,
    NativeTransport, StorageError, TokioTimer,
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

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// What an import leaves: `identity` in one keystore, and no node yet.
fn put_identity(keys: &dyn KeyStore, seed: u64) -> String {
    let rng = agentconnect_core::rng::Rng::for_test(&format!("imported/{seed}"));
    let identity = agentconnect_core::Identity::generate(&rng).unwrap();
    keys.put("identity", &*identity.secret_bytes()).unwrap();
    identity.id().clone()
}

fn imported(
    dir: &Path,
    kind: &str,
    usable: bool,
    keyring: &Arc<MemoryKeyStore>,
) -> Result<String, KeyStoreError> {
    let keys = DirectoryKeys::open_with(kind, dir, usable, &|_| {
        Ok(Arc::clone(keyring) as Arc<dyn KeyStore>)
    })?;
    let store = keys.recorded()?;
    Ok(put_identity(store.as_ref(), 1))
}

fn said(refused: &NodeError) -> &str {
    match refused {
        NodeError::Keystore(KeyStoreError::Backend(m)) => m,
        _ => panic!("{refused:?}"),
    }
}

/// An import records its keystore, so the first start uses the same one:
/// imported without a keyring, it starts from the key files when one is there.
#[tokio::test]
async fn a_start_after_an_import_without_a_keyring_uses_the_key_files() {
    for first_config in ["auto", "file"] {
        let dir = tempfile::tempdir().unwrap();
        let keyring = Arc::new(MemoryKeyStore::new());
        let me = imported(dir.path(), first_config, false, &keyring).unwrap();
        let node = open(dir.path(), "auto", true, &keyring).unwrap();
        assert_eq!(node.me(), me);
        node.stop().await;
        assert!(keyring.get("identity").unwrap().is_none());
    }
}

/// The other way round: imported into the keyring, a start without one is
/// refused and makes nothing, and one with the keyring is the same identity.
#[tokio::test]
async fn a_start_after_an_import_into_the_keyring_needs_the_keyring() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyStore::new());
    let me = imported(dir.path(), "auto", true, &keyring).unwrap();
    let refused = open(dir.path(), "auto", false, &keyring).err().unwrap();
    assert_eq!(said(&refused), crate::platform::open_keystore::KEYRING_GONE);
    assert_eq!(names(dir.path()), ["daemon.lock", RECORD]);
    // So is an import cut short, finished in such a session.
    assert!(imported(dir.path(), "auto", false, &keyring).is_err());
    assert_eq!(names(dir.path()), ["daemon.lock", RECORD]);
    let node = open(dir.path(), "auto", true, &keyring).unwrap();
    assert_eq!(node.me(), me);
    node.stop().await;
}

/// Keys without a record: `auto` takes the place that holds the identity,
/// and a kind that names the other place is refused, with nothing made.
#[tokio::test]
async fn without_a_record_the_place_that_holds_the_identity_is_used() {
    // In key files, with a keyring usable.
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyStore::new());
    let files = FileKeyStore::open(&dir.path().join("keys")).unwrap();
    let me = put_identity(&files, 2);
    let refused = open(dir.path(), "keyring", true, &keyring).err().unwrap();
    assert!(said(&refused).contains("keeps its keys in key files"));
    assert!(keyring.get("identity").unwrap().is_none());
    assert_eq!(names(dir.path()), ["daemon.lock", "keys"]);
    let node = open(dir.path(), "auto", true, &keyring).unwrap();
    assert_eq!(node.me(), me);
    node.stop().await;
    // In the keyring.
    let dir = tempfile::tempdir().unwrap();
    let me = put_identity(keyring.as_ref(), 3);
    let node = open(dir.path(), "auto", true, &keyring).unwrap();
    assert_eq!(node.me(), me);
    node.stop().await;
    assert!(!has_key_files(dir.path()));
}

/// An identity in both places and no record: neither is guessed. Naming one
/// settles it.
#[tokio::test]
async fn an_identity_in_both_places_is_refused_until_one_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyStore::new());
    let files = FileKeyStore::open(&dir.path().join("keys")).unwrap();
    let (in_files, in_keyring) = (put_identity(&files, 4), put_identity(keyring.as_ref(), 5));
    assert_ne!(in_files, in_keyring);
    let refused = open(dir.path(), "auto", true, &keyring).err().unwrap();
    // Both by their fingerprints, and never a secret.
    let fingerprint = |keys: &dyn KeyStore| {
        let secret = keys.get("identity").unwrap().unwrap();
        agentconnect_core::Identity::from_secret_bytes(secret.as_slice().try_into().unwrap())
            .fingerprint()
    };
    for part in [
        format!(
            "the keyring's fingerprint is {}",
            fingerprint(keyring.as_ref())
        ),
        format!("the key files' is {}", fingerprint(&files)),
        "Set daemon.keystore to \"keyring\" or \"file\" in a config file".to_owned(),
    ] {
        assert!(said(&refused).contains(&part), "{refused:?}");
    }
    assert_eq!(names(dir.path()), ["daemon.lock", "keys"]);
    let node = open(dir.path(), "keyring", true, &keyring).unwrap();
    assert_eq!(node.me(), in_keyring);
    node.stop().await;
    // Recorded now: nobody needs to name it again.
    let node = open(dir.path(), "auto", true, &keyring).unwrap();
    assert_eq!(node.me(), in_keyring);
    node.stop().await;
}

/// A keyring that is there and fails, as a locked one does.
struct Locked;

impl KeyStore for Locked {
    fn get(&self, _: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, KeyStoreError> {
        Err(KeyStoreError::Backend("the keyring is locked".into()))
    }
    fn put(&self, _: &str, _: &[u8]) -> Result<(), KeyStoreError> {
        Err(KeyStoreError::Backend("the keyring is locked".into()))
    }
    fn put_new(&self, _: &str, _: &[u8]) -> Result<bool, KeyStoreError> {
        Err(KeyStoreError::Backend("the keyring is locked".into()))
    }
    fn delete(&self, _: &str) -> Result<bool, KeyStoreError> {
        Err(KeyStoreError::Backend("the keyring is locked".into()))
    }
}

/// A place that can't be read isn't one without an identity: the other place
/// isn't used instead, and nothing is written.
#[test]
fn a_place_that_cant_be_read_is_the_error() {
    let dir = tempfile::tempdir().unwrap();
    let files = FileKeyStore::open(&dir.path().join("keys")).unwrap();
    put_identity(&files, 7);
    for kind in ["auto", "keyring"] {
        let refused = DirectoryKeys::open_with(kind, dir.path(), true, &|_| Ok(Arc::new(Locked)));
        let KeyStoreError::Backend(said) = refused.err().unwrap() else {
            panic!("{kind}")
        };
        assert_eq!(said, "the keyring is locked", "{kind}");
    }
    assert_eq!(names(dir.path()), ["keys"]);
    // `keys` that isn't a directory, with the identity in the keyring.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("keys"), "").unwrap();
    let keyring = Arc::new(MemoryKeyStore::new());
    put_identity(keyring.as_ref(), 8);
    let refused = DirectoryKeys::open_with("auto", dir.path(), true, &|_| {
        Ok(Arc::clone(&keyring) as Arc<dyn KeyStore>)
    });
    assert!(refused.is_err());
    assert_eq!(names(dir.path()), ["keys"]);
}

/// An import cut after each of its writes goes on in the place it recorded:
/// refused while the keyring is out of reach, finished once it is back.
#[tokio::test]
async fn a_cut_import_goes_on_where_it_began() {
    for written in 0..=2 {
        let dir = tempfile::tempdir().unwrap();
        let keyring = Arc::new(MemoryKeyStore::new());
        let look = |usable: bool| {
            DirectoryKeys::open_with("auto", dir.path(), usable, &|_| {
                Ok(Arc::clone(&keyring) as Arc<dyn KeyStore>)
            })
        };
        let store = look(true).unwrap().recorded().unwrap();
        for name in ["identity", "instance"].into_iter().take(written) {
            store.put(name, b"placeholder").unwrap();
        }
        assert_eq!(names(dir.path()), [RECORD]);
        assert!(look(false).is_err(), "{written}");
        assert_eq!(names(dir.path()), [RECORD]);
        let again = look(true).unwrap();
        assert_eq!(again.kind(), "keyring");
        assert_eq!(again.get("identity").unwrap().is_some(), written >= 1);
        assert_eq!(again.get("instance").unwrap().is_some(), written >= 2);
    }
}

/// Databases whose key isn't where the start looks: refused before a record,
/// a key directory or an identity is made. With the keyring back, it opens.
#[tokio::test]
async fn databases_without_their_key_get_no_new_identity() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyStore::new());
    let node = open(dir.path(), "auto", true, &keyring).unwrap();
    let me = node.me();
    node.stop().await;
    std::fs::remove_file(dir.path().join(RECORD)).unwrap();
    let before = names(dir.path());
    for kind in ["auto", "file"] {
        let refused = open(dir.path(), kind, false, &keyring).err().unwrap();
        assert!(
            matches!(
                refused,
                NodeError::Storage(StorageError::RetiredKeys {
                    looked_in: "key files"
                })
            ),
            "{refused:?}"
        );
        assert_eq!(names(dir.path()), before, "{kind}");
    }
    let node = open(dir.path(), "auto", true, &keyring).unwrap();
    assert_eq!(node.me(), me);
    node.stop().await;
}

/// Either database with content needs the key; empty ones don't.
#[test]
fn either_database_with_content_needs_its_key() {
    use crate::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
    for db in [DAEMON_DB, MLS_DB] {
        let dir = tempfile::tempdir().unwrap();
        let look = || DirectoryKeys::open("file", dir.path()).unwrap();
        std::fs::write(dir.path().join(db), "").unwrap();
        assert!(!look().db_key_is_missing().unwrap(), "{db}");
        std::fs::write(dir.path().join(db), "x").unwrap();
        assert!(look().db_key_is_missing().unwrap(), "{db}");
        let files = FileKeyStore::open(&dir.path().join("keys")).unwrap();
        files.put(DB_KEY, b"placeholder").unwrap();
        assert!(!look().db_key_is_missing().unwrap(), "{db}");
    }
}

/// Looking at a directory's keys, as an export does, changes nothing in it.
#[test]
fn looking_at_the_keys_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyStore::new());
    let look = |kind: &str, usable: bool| {
        DirectoryKeys::open_with(kind, dir.path(), usable, &|_| {
            Ok(Arc::clone(&keyring) as Arc<dyn KeyStore>)
        })
    };
    for (kind, usable, picked) in [
        ("file", true, "file"),
        ("auto", false, "file"),
        ("auto", true, "keyring"),
    ] {
        let keys = look(kind, usable).unwrap();
        assert_eq!(keys.kind(), picked);
        assert!(keys.get("identity").unwrap().is_none());
    }
    assert_eq!(names(dir.path()), Vec::<String>::new());
    // A record made meanwhile is followed: a stale keyring entry of a
    // directory once at this path isn't taken for its identity.
    put_identity(keyring.as_ref(), 6);
    crate::platform::keystore_record::write(dir.path(), "file").unwrap();
    let keys = look("auto", true).unwrap();
    assert_eq!(keys.kind(), "file");
    assert!(keys.get("identity").unwrap().is_none());
    assert_eq!(names(dir.path()), [RECORD]);
}

/// Every file in `dir` but the lock, whose note names its last holder.
fn files(dir: &Path) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut found = std::collections::BTreeMap::new();
    let mut dirs = vec![dir.to_owned()];
    while let Some(at) = dirs.pop() {
        for entry in std::fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if !path.ends_with(crate::data_dir::LOCK_FILE) {
                found.insert(path.clone(), std::fs::read(path).unwrap());
            }
        }
    }
    found
}

/// The database of `dir`, whose key is in `keys`, at schema `version`, and
/// the directory without a keystore record: as 0.1.x left it.
fn as_an_old_release_left_it(dir: &Path, keys: &dyn KeyStore, version: i64) {
    let raw = keys.get(crate::data_dir::DB_KEY).unwrap().unwrap();
    let key = agentconnect_core::DbKey::from_bytes(&raw).unwrap();
    crate::platform::SqlCipherStorage::open(
        &dir.join(crate::data_dir::DAEMON_DB),
        &key.derive(agentconnect_core::db::DAEMON_DB_INFO),
    )
    .unwrap()
    .execute_batch(&format!("PRAGMA user_version = {version}"))
    .unwrap();
    std::fs::remove_file(dir.join(RECORD)).unwrap();
}

/// A data directory of 0.1.x is refused before anything is written: no
/// keystore record appears. 0.1.0a1 to a4 stamped no version (0).
#[tokio::test]
async fn an_old_releases_directory_is_refused_with_nothing_written() {
    for version in 0..4 {
        for (usable, kind) in [(false, "file"), (true, "auto")] {
            let dir = tempfile::tempdir().unwrap();
            let keyring = Arc::new(MemoryKeyStore::new());
            let node = open(dir.path(), kind, usable, &keyring).unwrap();
            node.stop().await;
            if usable {
                as_an_old_release_left_it(dir.path(), keyring.as_ref(), version);
            } else {
                let keys = crate::platform::FileKeyStore::open(&dir.path().join("keys")).unwrap();
                as_an_old_release_left_it(dir.path(), &keys, version);
            }
            let before = files(dir.path());
            let refused = open(dir.path(), kind, usable, &keyring).err().unwrap();
            assert!(
                matches!(refused, NodeError::Storage(StorageError::RetiredSchema { found }) if found == version),
                "{refused:?}"
            );
            assert_eq!(files(dir.path()), before, "{kind}, schema {version}");
        }
    }
}

/// Its keys in a keyring that this session can't reach: no second identity is
/// made in key files, which an export would then take for the real one.
#[tokio::test]
async fn an_old_directory_whose_keyring_is_out_of_reach_gets_no_new_identity() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyStore::new());
    let node = open(dir.path(), "auto", true, &keyring).unwrap();
    node.stop().await;
    as_an_old_release_left_it(dir.path(), keyring.as_ref(), 2);
    let before = files(dir.path());
    let refused = open(dir.path(), "auto", false, &keyring).err().unwrap();
    assert!(
        matches!(
            refused,
            NodeError::Storage(StorageError::RetiredKeys {
                looked_in: "key files"
            })
        ),
        "{refused:?}"
    );
    assert_eq!(files(dir.path()), before);
    assert!(!dir.path().join("keys").exists());
    // Within reach again, it is still recognised.
    let refused = open(dir.path(), "auto", true, &keyring).err().unwrap();
    assert!(
        matches!(
            refused,
            NodeError::Storage(StorageError::RetiredSchema { found: 2 })
        ),
        "{refused:?}"
    );
}

/// This version's own directory that lost its record is no old one: it opens
/// as the same identity, and the record is written again.
#[tokio::test]
async fn a_lost_record_is_written_again() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyStore::new());
    let node = open(dir.path(), "file", false, &keyring).unwrap();
    let me = node.me();
    node.stop().await;
    std::fs::remove_file(dir.path().join(RECORD)).unwrap();
    let node = open(dir.path(), "file", false, &keyring).unwrap();
    assert_eq!(node.me(), me);
    node.stop().await;
    assert!(dir.path().join(RECORD).exists());
}

/// A database whose key is gone from the recorded keystore: refused before an
/// identity is made beside it.
#[tokio::test]
async fn a_missing_database_key_makes_no_new_identity() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyStore::new());
    let node = open(dir.path(), "file", false, &keyring).unwrap();
    node.stop().await;
    std::fs::remove_dir_all(dir.path().join("keys")).unwrap();
    let refused = open(dir.path(), "file", false, &keyring).err().unwrap();
    assert!(
        matches!(refused, NodeError::Identity(IdentityError::DbKeyMissing)),
        "{refused:?}"
    );
    assert!(!has_key_files(dir.path()));
}
