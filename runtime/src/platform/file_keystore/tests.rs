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

/// A key file this user may not read, or a `keys/` that isn't theirs to
/// change, says what to check, with no path and no key's name.
#[test]
fn a_key_file_this_user_may_not_read_says_what_to_check() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    let store = FileKeyStore::open(&keys).unwrap();
    store
        .put("identity", &secret("file-keystore-denied"))
        .unwrap();
    chmod(&keys.join("identity"), 0o000);
    let text = store.get("identity").unwrap_err().to_string();
    assert_eq!(
        text,
        "keystore: key file: PermissionDenied: check that keys/ (mode 0700) and each file in it \
         (mode 0600) belong to the daemon's user"
    );
    // Any other failure has its kind only: these aren't what to check.
    let other = io(ErrorKind::StorageFull.into()).to_string();
    assert_eq!(other, "keystore: key file: StorageFull");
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

/// A deletion counts only once it lasts across a power cut: with the
/// directory out of reach of a sync it is an error, and so is trying again,
/// although the file is gone by then. Regression: nothing synced it.
#[test]
fn a_deletion_that_cant_be_synced_is_an_error_until_it_can() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    let store = FileKeyStore::open(&keys).unwrap();
    store.put("instance", &secret("deleted")).unwrap();
    chmod(&keys, 0o300); // entries can go, but it can't be opened to sync
    for _ in 0..2 {
        assert!(matches!(
            store.delete("instance"),
            Err(KeyStoreError::Backend(why)) if why.starts_with("key file: ")
        ));
        assert!(!keys.join("instance").exists());
    }
    chmod(&keys, 0o700);
    assert!(!store.delete("instance").unwrap());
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

/// The names left in `keys`.
fn names(keys: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(keys)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// A crash between writing a secret's temporary file and putting it in place
/// leaves the secret there: the next start removes it, whatever the secret,
/// and keeps every key. Regression: nothing did.
#[test]
fn the_next_start_removes_temporary_files_a_crash_left() {
    use crate::platform::open_keystore;

    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    let (_, kind) = open_keystore("file", dir.path()).unwrap();
    assert_eq!(kind, "file");
    let store = FileKeyStore::open(&keys).unwrap();
    let id = agentconnect_core::encoding::b64(&secret("leftover-id")[..16]);
    let all = [
        "identity",
        "db_key",
        &format!("join/{id}"),
        &format!("invite/{id}"),
    ];
    for name in all {
        store.put(name, &secret(name)).unwrap();
        let path = store.path(name).unwrap();
        store.fresh(&path, &secret("leftover")).unwrap();
        store.fresh(&path, b"").unwrap(); // cut off before it was written
    }
    // Cut off between the link and the removal: the same file, twice.
    let linked = store.fresh(&store.path("instance").unwrap(), b"i").unwrap();
    fs::hard_link(&linked, keys.join("instance")).unwrap();
    assert_eq!(names(&keys).len(), 14);

    let (opened, _) = open_keystore("file", dir.path()).unwrap();
    assert_eq!(names(&keys).len(), 5, "{:?}", names(&keys));
    for name in all {
        assert_eq!(
            opened.get(name).unwrap().as_deref(),
            Some(&secret(name).to_vec())
        );
    }
    assert_eq!(
        opened.get("instance").unwrap().as_deref(),
        Some(&b"i".to_vec())
    );
}

/// `agentconnect identity import` writes the keys from Python, under random
/// temporary names: what one that was cut off left goes at the next start
/// too. Regression: the imported identity's secret stayed there.
#[test]
fn the_next_start_removes_what_a_cut_off_import_left() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    let store = FileKeyStore::open(&keys).unwrap();
    store.put("identity", &secret("import")).unwrap();
    for left in [".identity.a1b2c3d4.tmp", ".instance.x_0_9zqk.tmp"] {
        fs::write(keys.join(left), secret("import")).unwrap();
    }
    store.remove_leftovers();
    assert_eq!(names(&keys), ["identity"]);
}

/// Only what writes the key files makes goes: not a name that differs from the
/// pattern in anything, nor a symlink, what it points to, or a directory at
/// a name that matches.
#[test]
fn only_this_keystores_own_temporary_files_are_removed() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    let store = FileKeyStore::open(&keys).unwrap();
    let others = [
        "identity.12-0.tmp",
        ".identity.12-0.tmp.bak",
        ".identity.12-0",
        ".identity.12.tmp",
        ".identity.tmp",
        ".identity.12-.tmp",
        ".identity.-0.tmp",
        ".identity.012-0.tmp",
        ".identity.12-00.tmp",
        ".identity.+12-0.tmp",
        ".identity.12-0-0.tmp",
        ".identity.4294967296-0.tmp",
        ".identity.a1b2c3d.tmp",
        ".identity.a1b2c3d4e.tmp",
        ".identity.A1b2c3d4.tmp",
        ".identity.a1b2-3d4.tmp",
        ".my notes.a1b2c3d4.tmp",
        ".Identity.12-0.tmp",
        ".my notes.12-0.tmp",
        ".join__.12-0.tmp",
        "..12-0.tmp",
        ".12-0.tmp",
    ];
    for name in others {
        fs::write(keys.join(name), b"x").unwrap();
    }
    let elsewhere = dir.path().join("elsewhere");
    fs::write(&elsewhere, b"x").unwrap();
    symlink(&elsewhere, keys.join(".identity.12-1.tmp")).unwrap();
    fs::create_dir(keys.join(".identity.12-2.tmp")).unwrap();
    fs::write(keys.join(".identity.12-3.tmp"), b"x").unwrap();
    let mut left = names(&keys);
    left.retain(|n| n != ".identity.12-3.tmp");

    store.remove_leftovers();
    assert_eq!(names(&keys), left);
    assert_eq!(fs::read(&elsewhere).unwrap(), b"x");
}

/// A leftover that can't be removed doesn't stop the start, and what is
/// logged names neither the file nor its secret.
#[test]
fn a_leftover_that_cant_be_removed_is_logged_without_its_name() {
    use crate::log::{Collector, Record};
    use std::sync::{Arc, Mutex};

    let dir = tempfile::tempdir().unwrap();
    let store = FileKeyStore::open(&dir.path().join("keys")).unwrap();
    fs::remove_dir(dir.path().join("keys")).unwrap();
    let seen = Arc::new(Mutex::new(Vec::<Record>::new()));
    let sink = Arc::clone(&seen);
    let logging =
        tracing::subscriber::set_default(Collector::new(tracing::Level::WARN, move |r| {
            sink.lock().unwrap().push(r);
        }));
    store.remove_leftovers();
    drop(logging);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].event, "key_leftovers_not_removed");
    assert_eq!(
        seen[0].fields,
        [("error".to_owned(), serde_json::json!("NotFound"))]
    );
}
