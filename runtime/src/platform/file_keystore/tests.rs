use std::os::unix::fs::symlink;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::rng::Rng;

use super::*;
use crate::identity::{IDENTITY, IdentityError, Seeded, load_identity, load_instance};

fn secret(label: &str) -> [u8; 32] {
    Rng::for_test(label).array::<32>().unwrap()
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o777
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A secret is kept, replaced and forgotten, and nothing of it or of its
/// name shows in `Debug`.
#[test]
fn secrets_are_kept_replaced_and_forgotten_and_never_shown() {
    let dir = tempfile::tempdir().unwrap();
    let store = FileKeyStore::open(&dir.path().join("keys")).unwrap();
    let first = secret("file-keystore-first");
    assert_eq!(store.get("identity").unwrap(), None);
    store.put("identity", &first).unwrap();
    assert_eq!(
        store.get("identity").unwrap().as_deref(),
        Some(&first.to_vec())
    );
    store.put("identity", b"other").unwrap();
    assert_eq!(
        store.get("identity").unwrap().as_deref(),
        Some(&b"other".to_vec())
    );
    assert_eq!(format!("{store:?}"), "FileKeyStore(...)");
    assert!(store.delete("identity").unwrap());
    assert!(!store.delete("identity").unwrap());
    assert_eq!(store.get("identity").unwrap(), None);
}

/// `put_new` keeps a secret only where nothing is, and leaves no
/// temporary file either way; a symlink at the name counts as something.
#[test]
fn put_new_keeps_only_where_nothing_is() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    let store = FileKeyStore::open(&keys).unwrap();
    assert!(store.put_new("db_key", b"first").unwrap());
    assert!(!store.put_new("db_key", b"second").unwrap());
    assert_eq!(
        store.get("db_key").unwrap().as_deref(),
        Some(&b"first".to_vec())
    );
    assert_eq!(mode(&keys.join("db_key")), 0o600);
    let elsewhere = dir.path().join("elsewhere");
    fs::write(&elsewhere, b"not a key").unwrap();
    symlink(&elsewhere, keys.join("instance")).unwrap();
    assert!(!store.put_new("instance", b"x").unwrap());
    assert_eq!(fs::read(&elsewhere).unwrap(), b"not a key");
    let names: Vec<_> = fs::read_dir(&keys)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 2, "no temporary file: {names:?}");
}

/// A missing directory is made with its parents, 0700; a loose one is
/// tightened (`private_dir`).
#[test]
fn a_missing_directory_is_made_private_and_a_loose_one_tightened() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("data").join("keys");
    FileKeyStore::open(&keys).unwrap();
    assert_eq!(mode(&keys), 0o700);
    chmod(&keys, 0o755);
    FileKeyStore::open(&keys).unwrap();
    assert_eq!(mode(&keys), 0o700);
}

/// A key file readable by its group or by others is refused, never read,
/// and so is a symlink (not followed) and anything but a regular file.
#[test]
fn a_key_file_that_isnt_private_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    let store = FileKeyStore::open(&keys).unwrap();
    store
        .put("identity", &secret("file-keystore-loose"))
        .unwrap();
    for loose in [0o640, 0o604, 0o644] {
        chmod(&keys.join("identity"), loose);
        assert_eq!(
            store.get("identity"),
            Err(backend(PRIVATE_FIX)),
            "{loose:o}"
        );
    }
    let target = dir.path().join("target");
    fs::write(&target, secret("file-keystore-target")).unwrap();
    chmod(&target, 0o600);
    symlink(&target, keys.join("instance")).unwrap();
    assert_eq!(
        store.get("instance"),
        Err(backend("a key file is a symlink"))
    );
    fs::create_dir(keys.join("db_key")).unwrap();
    assert_eq!(
        store.get("db_key"),
        Err(backend("a key file is not a regular file"))
    );
}

/// A keystore directory that is a symlink, or isn't a directory, is
/// refused before anything is read or written through it.
#[test]
fn a_keystore_directory_that_is_a_symlink_or_a_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    let link = dir.path().join("keys");
    symlink(&real, &link).unwrap();
    assert_eq!(
        FileKeyStore::open(&link).err(),
        Some(backend("the keystore directory is a symlink"))
    );
    let file = dir.path().join("file");
    fs::write(&file, b"").unwrap();
    assert_eq!(
        FileKeyStore::open(&file).err(),
        Some(backend("the keystore directory is not a directory"))
    );
}

/// A failure says its kind only: no path, no name.
#[test]
fn a_failure_names_no_path() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    let store = FileKeyStore::open(&keys).unwrap();
    chmod(&keys, 0o500);
    let failed = store
        .put("invite/secret-name", b"x")
        .unwrap_err()
        .to_string();
    chmod(&keys, 0o700);
    assert!(failed.starts_with("keystore: key file: "), "{failed}");
    assert!(
        !failed.contains("secret-name") && !failed.contains(&*keys.to_string_lossy()),
        "{failed}"
    );
}

/// The file keystore holds bytes as they are, as the Python's does: a
/// truncated identity file reaches the identity's loader, which refuses
/// it; a tampered one loads another identity, whose instance then isn't
/// this one's, so the start stops there.
#[test]
fn a_truncated_or_tampered_identity_file_stops_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    let store = FileKeyStore::open(&keys).unwrap();
    let clock = FakeClock::new(std::time::Duration::from_hours(482_136));
    let testing = Some(Seeded::new(7));
    let identity = load_identity(&store, testing).unwrap();
    load_instance(&store, &identity, testing, &clock).unwrap();
    let stored = store.get(IDENTITY).unwrap().unwrap();
    store.put(IDENTITY, &stored[..31]).unwrap();
    assert!(matches!(
        load_identity(&store, testing),
        Err(IdentityError::MalformedIdentity)
    ));
    let mut tampered = stored.to_vec();
    tampered[0] ^= 1;
    store.put(IDENTITY, &tampered).unwrap();
    let other = load_identity(&store, testing).unwrap();
    assert!(matches!(
        load_instance(&store, &other, testing, &clock),
        Err(IdentityError::OtherIdentity)
    ));
}

/// The refusal of a key file that isn't private says what to fix, and
/// names no key.
#[test]
fn a_key_file_that_isnt_private_says_what_to_fix() {
    let text = backend(PRIVATE_FIX).to_string();
    assert!(
        text.contains("chmod 600") && text.contains("daemon's user"),
        "{text}"
    );
}

/// Failures the filesystem gives: a directory path through a file, a key
/// file this user can't read, a directory where a key file should be (to
/// replace or delete), each by its kind, the temporary file removed.
#[test]
fn the_filesystems_failures_are_reported_by_kind() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    fs::write(&file, b"").unwrap();
    assert!(matches!(
        FileKeyStore::open(&file.join("keys")),
        Err(KeyStoreError::Backend(why)) if why.starts_with("key file: ")
    ));
    let keys = dir.path().join("keys");
    let store = FileKeyStore::open(&keys).unwrap();
    store
        .put("identity", &secret("file-keystore-unreadable"))
        .unwrap();
    chmod(&keys.join("identity"), 0o000);
    assert!(
        matches!(store.get("identity"), Err(KeyStoreError::Backend(why)) if why.starts_with("key file: "))
    );
    fs::create_dir(keys.join("instance")).unwrap();
    fs::write(keys.join("instance").join("inside"), b"").unwrap();
    assert!(matches!(
        store.put("instance", b"x"),
        Err(KeyStoreError::Backend(_))
    ));
    assert!(matches!(
        store.delete("instance"),
        Err(KeyStoreError::Backend(_))
    ));
    let left: Vec<_> = fs::read_dir(&keys)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| {
            Path::new(n)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("tmp"))
        })
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// When every temporary name it would try is taken, a write gives up
/// rather than trying for ever. (Each test runs in its own process, so the
/// next names are known.)
#[test]
fn a_write_gives_up_when_no_temporary_name_is_free() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    let store = FileKeyStore::open(&keys).unwrap();
    let next = TMP.load(Ordering::Relaxed);
    for n in next..next + u64::from(TMP_TRIES) {
        fs::write(
            keys.join(format!(".db_key.{}-{n}.tmp", std::process::id())),
            b"",
        )
        .unwrap();
    }
    assert_eq!(
        store.put("db_key", b"x"),
        Err(backend("no temporary key file could be made"))
    );
    assert_eq!(store.get("db_key").unwrap(), None);
}

/// A FIFO planted at a key's name is refused at once, never waited on.
#[test]
fn a_fifo_at_a_key_name_is_refused_without_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    let store = FileKeyStore::open(&keys).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(keys.join("identity"))
        .status()
        .unwrap();
    assert!(made.success());
    assert_eq!(
        store.get("identity"),
        Err(backend("a key file is not a regular file"))
    );
}
