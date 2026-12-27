use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::Value;

use super::*;

/// The OS keyring, in memory: what each `(service, user)` holds.
#[derive(Default)]
struct Memory {
    kept: Mutex<BTreeMap<(String, String), Zeroizing<String>>>,
}

impl Credentials for Memory {
    fn get(&self, service: &str, user: &str) -> Result<Option<Zeroizing<String>>, KeyStoreError> {
        let kept = self.kept.lock().unwrap();
        Ok(kept.get(&(service.to_owned(), user.to_owned())).cloned())
    }

    fn set(&self, service: &str, user: &str, password: &str) -> Result<(), KeyStoreError> {
        let mut kept = self.kept.lock().unwrap();
        kept.insert(
            (service.to_owned(), user.to_owned()),
            Zeroizing::new(password.to_owned()),
        );
        Ok(())
    }

    fn delete(&self, service: &str, user: &str) -> Result<bool, KeyStoreError> {
        let mut kept = self.kept.lock().unwrap();
        Ok(kept
            .remove(&(service.to_owned(), user.to_owned()))
            .is_some())
    }
}

/// A Keychain that holds entries this program may not read: every read is
/// refused, as `no_prompt` answers one that would ask; what is written is
/// counted.
#[derive(Default)]
struct Refusing {
    writes: Mutex<usize>,
}

impl Credentials for Refusing {
    fn get(&self, _: &str, _: &str) -> Result<Option<Zeroizing<String>>, KeyStoreError> {
        Err(KeyStoreError::Backend(format!("keyring: {ACCESS_REFUSED}")))
    }

    fn set(&self, _: &str, _: &str, _: &str) -> Result<(), KeyStoreError> {
        *self.writes.lock().unwrap() += 1;
        Ok(())
    }

    fn delete(&self, _: &str, _: &str) -> Result<bool, KeyStoreError> {
        Ok(false)
    }
}

/// Once the database key was seen, a keyring without it isn't the directory's:
/// nothing it says counts, and nothing is written to it. When the entries are
/// back, so are the answers.
#[test]
fn a_keyring_that_lost_our_keys_is_unavailable_not_empty() {
    let rng = agentconnect_core::rng::Rng::for_test("keyring-without-ours");
    let [db_key, secret] = [(); 2].map(|()| rng.array::<32>().unwrap());
    let (memory, store) = store("/var/lib/agentconnect");
    // A first start: no key was seen, so an empty keyring is one to use.
    assert_eq!(store.get("invite/a").unwrap(), None);
    assert!(!store.delete("invite/a").unwrap());
    assert!(store.put_new(DB_KEY, &db_key).unwrap());
    store.put("invite/a", &secret).unwrap();
    assert_eq!(store.get("invite/b").unwrap(), None);
    assert!(!store.delete("invite/b").unwrap());

    let kept = std::mem::take(&mut *memory.kept.lock().unwrap());
    let lost = |r: Result<(), KeyStoreError>| assert_eq!(r.unwrap_err(), backend(NOT_OURS));
    for name in [DB_KEY, "invite/a"] {
        lost(store.get(name).map(drop));
        lost(store.delete(name).map(drop));
        lost(store.put(name, &secret));
        lost(store.put_new(name, &secret).map(drop));
    }
    assert!(memory.kept.lock().unwrap().is_empty(), "nothing written");

    *memory.kept.lock().unwrap() = kept;
    assert_eq!(store.get("invite/a").unwrap().unwrap().as_slice(), secret);
    assert_eq!(store.get("invite/b").unwrap(), None);
    assert!(store.delete("invite/a").unwrap());

    // One opened on the directory's keys knows them once it read the key.
    let opened = KeyringKeyStore::with(
        scope("/var/lib/agentconnect"),
        Arc::clone(&memory) as Arc<dyn Credentials>,
    );
    assert_eq!(opened.get(DB_KEY).unwrap().unwrap().as_slice(), db_key);
    memory.kept.lock().unwrap().clear();
    lost(opened.get("invite/a").map(drop));
}

/// A read the Keychain refuses is a failure, never "no entry": the keys
/// are there, so the identity is never made again beside them, and nothing
/// is written. The start stops with what to do.
#[test]
fn a_refused_read_never_makes_new_keys() {
    let refusing = Arc::new(Refusing::default());
    let store = KeyringKeyStore::with(
        scope("/var/lib/agentconnect"),
        Arc::clone(&refusing) as Arc<dyn Credentials>,
    );
    let read = store.get(crate::identity::IDENTITY).unwrap_err();
    assert!(
        read.to_string().contains("a data directory of its own"),
        "{read}"
    );
    assert!(store.put_new(crate::identity::IDENTITY, b"new").is_err());
    let identity = crate::identity::load_identity(&store, None).unwrap_err();
    assert!(
        identity.to_string().contains("a data directory of its own"),
        "{identity}"
    );
    assert_eq!(*refusing.writes.lock().unwrap(), 0, "nothing written");
}

fn vectors() -> Value {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-keyring-keystore.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn store(scope_of: &str) -> (Arc<Memory>, KeyringKeyStore) {
    let memory = Arc::new(Memory::default());
    let store = KeyringKeyStore::with(scope(scope_of), Arc::clone(&memory) as Arc<dyn Credentials>);
    (memory, store)
}

/// Each data directory's path gives the Python's scope.
#[test]
fn a_data_directory_gives_the_pythons_scope() {
    for case in vectors()["scopes"].as_array().unwrap() {
        assert_eq!(case["service"], SERVICE);
        assert_eq!(
            scope(case["data_dir"].as_str().unwrap()),
            case["scope"].as_str().unwrap(),
            "{case}"
        );
    }
}

/// What the Python kept is read back as its secret, and what the Rust
/// keeps is what the Python would: the same users, the same password text.
#[test]
fn the_rust_keeps_and_reads_entries_as_the_python_does() {
    let v = vectors();
    let data_dir = v["scopes"][0]["data_dir"].as_str().unwrap();
    // The Python's entries, read by the Rust.
    let (memory, rust) = store(data_dir);
    for entry in v["entries"].as_array().unwrap() {
        if let Some(password) = entry["stored"].as_str() {
            memory
                .set(SERVICE, entry["user"].as_str().unwrap(), password)
                .unwrap();
        }
    }
    let mut kept = Vec::new();
    for entry in v["entries"].as_array().unwrap() {
        let name = entry["name"].as_str().unwrap();
        let got = rust.get(name).unwrap();
        match entry["stored"].as_str() {
            None => assert!(got.is_none(), "{name}"),
            Some(password) => {
                let secret = got.unwrap();
                assert_eq!(Base64::encode_string(&secret), password, "{name}");
                kept.push((name, secret));
            }
        }
    }
    // The same secrets kept by the Rust: the Python's users and text.
    let (memory, rust) = store(data_dir);
    for (name, secret) in &kept {
        rust.put(name, secret).unwrap();
    }
    for entry in v["entries"].as_array().unwrap() {
        let held = memory
            .get(SERVICE, entry["user"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            held.as_deref().map(String::as_str),
            entry["stored"].as_str(),
            "{entry}"
        );
    }
}

/// `put_new` keeps a secret only where nothing is.
#[test]
fn put_new_refuses_an_existing_entry() {
    let (_, store) = store("/var/lib/agentconnect");
    assert!(store.put_new("db_key", b"first").unwrap());
    assert!(!store.put_new("db_key", b"second").unwrap());
    assert_eq!(
        store.get("db_key").unwrap().as_deref(),
        Some(&b"first".to_vec())
    );
    assert!(store.delete("db_key").unwrap());
    assert!(!store.delete("db_key").unwrap());
}

/// A keyring failure is told by its kind alone: the bytes, the text and
/// the platform's own error it carries never reach the answer. Off macOS a
/// call runs as it is, with no prompt to turn off.
#[test]
fn a_keyring_failure_is_told_by_its_kind() {
    let leak = "user-and-secret-text";
    let platform = || -> keyring_core::Error { keyring_core::Error::PlatformFailure(leak.into()) };
    let cases = [
        (platform(), "the keyring failed"),
        (
            keyring_core::Error::NoStorageAccess(leak.into()),
            "the keyring is locked or unavailable",
        ),
        (
            keyring_core::Error::BadEncoding(leak.as_bytes().to_vec()),
            "an entry isn't text",
        ),
        (
            keyring_core::Error::Ambiguous(Vec::new()),
            "an entry is ambiguous",
        ),
        (keyring_core::Error::NoDefaultStore, "no usable keyring"),
        (
            keyring_core::Error::TooLong(leak.into(), 1),
            "the keyring refused the request",
        ),
    ];
    for (e, kind) in cases {
        let told = failed(e).to_string();
        assert_eq!(told, format!("keystore: keyring: {kind}"));
        assert!(!told.contains(leak), "{told}");
    }
    assert!(!access_refused(&platform()));
    assert_eq!(no_prompt(|| Ok(7)), Ok(7));
}

/// What the keyring answers, as the keystore takes it: a password read is
/// the password, nothing for no entry, or a failure by its kind; a deletion
/// says whether there was an entry.
#[test]
fn the_keyrings_answers_are_taken_by_kind() {
    let password = "cGFzc3dvcmQ=".to_owned();
    assert_eq!(
        got(Ok(password.clone())).unwrap().as_deref(),
        Some(&password)
    );
    assert_eq!(got(Err(keyring_core::Error::NoEntry)), Ok(None));
    assert_eq!(
        got(Err(keyring_core::Error::NoDefaultStore)),
        Err(KeyStoreError::Backend("keyring: no usable keyring".into()))
    );
    assert_eq!(deleted(Ok(())), Ok(true));
    assert_eq!(deleted(Err(keyring_core::Error::NoEntry)), Ok(false));
    assert_eq!(
        deleted(Err(keyring_core::Error::NoDefaultStore)),
        Err(KeyStoreError::Backend("keyring: no usable keyring".into()))
    );
}

/// Opening the keyring's keystore touches no entry: it takes the data
/// directory's scope, and a directory that can't be resolved, or whose path
/// isn't text, has none.
#[test]
fn opening_takes_the_scope_and_touches_no_entry() {
    let dir = tempfile::tempdir().unwrap();
    let store = KeyringKeyStore::open(dir.path()).unwrap();
    assert_eq!(store.scope, scope_of(dir.path()).unwrap());
    assert_eq!(
        KeyringKeyStore::open(&dir.path().join("gone")).unwrap_err(),
        KeyStoreError::Backend("the data directory can't be resolved".into())
    );
    // Only where the file system takes such a name: macOS (APFS) refuses it.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let odd = dir
            .path()
            .join(std::ffi::OsStr::from_bytes(b"not-\xff-text"));
        std::fs::create_dir(&odd).unwrap();
        assert_eq!(
            scope_of(&odd).unwrap_err(),
            KeyStoreError::Backend("the data directory's path isn't text".into())
        );
    }
}

/// A refused name touches no entry; an entry that isn't base64 is refused
/// by its kind; nothing names a user, a password or a secret.
#[test]
fn failures_name_no_entry() {
    let (memory, store) = store("/var/lib/agentconnect");
    for name in ["", "a__b", "name\n", "invite/a/b"] {
        assert_eq!(store.put(name, b"x"), Err(KeyStoreError::Name), "{name:?}");
    }
    assert!(memory.kept.lock().unwrap().is_empty());
    let user = format!("{}/identity", scope("/var/lib/agentconnect"));
    // Text that isn't base64 (`!` isn't in its alphabet), made from the
    // entry's user rather than written out.
    let not_base64 = format!("{user}!");
    memory.set(SERVICE, &user, &not_base64).unwrap();
    let failed = store.get("identity").unwrap_err().to_string();
    assert_eq!(failed, "keystore: keyring: an entry isn't base64");
    assert_eq!(format!("{store:?}"), "KeyringKeyStore(...)");
}

/// Deletes the entries the cross-runtime test writes, when it ends.
struct Cleanup<'s>(&'s KeyringKeyStore);

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        for name in ["identity", "instance"] {
            let _ = self.0.delete(name);
        }
    }
}

/// The real keyring, with the Python runtime on the other side: each
/// writes a secret the other reads. Only where a keyring is set up for it
/// (`AC_KEYRING_TEST=1`: CI's Secret Service and Keychain jobs).
#[test]
fn the_os_keyring_shares_entries_with_the_python_runtime() {
    if std::env::var_os("AC_KEYRING_TEST").is_none() {
        return;
    }
    assert!(
        keyring_usable(),
        "AC_KEYRING_TEST is set but no keyring is usable"
    );
    let dir = tempfile::tempdir().unwrap();
    let store = KeyringKeyStore::open(dir.path()).unwrap();
    // The entries this run writes go whatever happens, a failed assertion
    // included: they are under this run's own scope (its fresh directory).
    let _cleanup = Cleanup(&store);
    let secret = agentconnect_core::rng::Rng::for_test("keyring-cross")
        .array::<32>()
        .unwrap();
    let python = |code: &str| {
        let out = std::process::Command::new("uv")
            .args(["run", "--quiet", "--all-packages", "python", "-c", code])
            .arg(dir.path())
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let open = "import sys, pathlib; from agentconnect.keystore import open_keystore; \
                k = open_keystore('keyring', pathlib.Path(sys.argv[1]));";
    // The Python writes; the Rust reads.
    python(&format!(
        "{open} k.put('instance', bytes.fromhex('{}'))",
        agentconnect_core::encoding::hex(&secret)
    ));
    let read = store.get("instance");
    // On macOS an entry trusts only the program that wrote it, and the
    // Rust can't be asked whether to read the Python's: it is refused at
    // once, never waited on, and says what to do. The Python reading the
    // Rust's entry would wait on that prompt, so it isn't tried here.
    #[cfg(target_os = "macos")]
    {
        // The Python's entry goes first, by the Python: the Rust can't
        // delete it either, and it must go whatever the assertions find.
        python(&format!("{open} k.delete('instance')"));
        let refused = read.unwrap_err().to_string();
        assert!(refused.contains("a data directory of its own"), "{refused}");
        // Its own entries it reads and deletes as ever.
        store.put("identity", &secret).unwrap();
        assert_eq!(
            store.get("identity").unwrap().as_deref(),
            Some(&secret.to_vec())
        );
        assert!(store.delete("identity").unwrap());
    }
    // Elsewhere each reads the other's: the Rust deletes the Python's, and
    // the Python reads the Rust's.
    #[cfg(not(target_os = "macos"))]
    {
        assert_eq!(read.unwrap().as_deref(), Some(&secret.to_vec()));
        assert!(store.delete("instance").unwrap());
        store.put("identity", &secret).unwrap();
        let read = python(&format!("{open} print(k.get('identity').hex())"));
        assert_eq!(read.trim(), agentconnect_core::encoding::hex(&secret));
        assert!(store.delete("identity").unwrap());
        let gone = python(&format!("{open} print(k.get('instance'))"));
        assert_eq!(gone.trim(), "None");
    }
}

/// An entry as 0.2 files it in the Secret Service is found, overwritten where it
/// is and deleted, and a new one is filed in the same way: never a second one
/// beside it, which would make both unreadable. Only where a keyring is set up
/// for it, as for the test above.
#[cfg(target_os = "linux")]
#[test]
fn the_secret_services_entries_are_filed_as_0_2_filed_them() {
    if std::env::var_os("AC_KEYRING_TEST").is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let store = KeyringKeyStore::open(dir.path()).unwrap();
    let _cleanup = Cleanup(&store);
    let user = format!("{}/identity", scope_of(dir.path()).unwrap());
    let [first, second, third] = [1, 2, 3].map(|n| {
        agentconnect_core::rng::Rng::for_test(&format!("keyring-filed-{n}"))
            .array::<32>()
            .unwrap()
    });
    let python = |code: &str, args: &[&str]| {
        let open = "import sys, secretstorage; user = sys.argv[1]; \
                    c = secretstorage.get_default_collection(secretstorage.dbus_init()); \
                    a = {'service': 'agentconnect', 'username': user};";
        let out = std::process::Command::new("uv")
            .args(["run", "--quiet", "--all-packages", "python", "-c"])
            .arg(format!("{open} {code}"))
            .arg(&user)
            .args(args)
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{said}");
        String::from_utf8(out.stdout).unwrap()
    };
    // Each entry in the default collection: what it is called and filed under.
    let filed = |secret: &[u8]| {
        let listed = python(
            "[print(i.get_label(), sorted((k, v) for k, v in i.get_attributes().items() \
             if k != 'xdg:schema'), i.get_secret().decode()) for i in c.search_items(a)]",
            &[],
        );
        let password = Base64::encode_string(secret);
        let want = format!(
            "keyring:{user}@agentconnect \
             [('service', 'agentconnect'), ('username', '{user}')] {password}"
        );
        assert_eq!(listed.trim(), want);
    };
    python(
        "c.create_item(f'keyring:{user}@agentconnect', a, sys.argv[2].encode(), \
         content_type='application/octet-stream')",
        &[&Base64::encode_string(&first)],
    );
    filed(&first);
    assert_eq!(store.get("identity").unwrap().unwrap()[..], first);
    assert!(!store.put_new("identity", &second).unwrap());
    store.put("identity", &second).unwrap();
    filed(&second);
    assert!(store.delete("identity").unwrap());
    assert_eq!(store.get("identity").unwrap(), None);
    assert!(store.put_new("identity", &third).unwrap());
    filed(&third);
    // Two that match stay an error, never "no entry".
    python(
        "c.create_item('another', {**a, 'extra': 'x'}, b'eA==')",
        &[],
    );
    let refused = store.get("identity").unwrap_err().to_string();
    python("[i.delete() for i in list(c.search_items(a))]", &[]);
    assert_eq!(refused, "keystore: keyring: an entry is ambiguous");
}

/// The scope comes from the data directory's resolved path: opened through
/// a symlink, with a trailing slash or not, it is the real directory's, so the Python's entries are found
/// (and no second identity is made beside them).
#[test]
fn a_data_directory_opened_through_a_symlink_has_its_real_scope() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("data");
    std::fs::create_dir(&real).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let resolved = std::fs::canonicalize(&real).unwrap();
    let want = scope(resolved.to_str().unwrap());
    assert_eq!(scope_of(&real).unwrap(), want);
    assert_eq!(scope_of(&link).unwrap(), want);
    assert_eq!(scope_of(&link.join(".")).unwrap(), want);
    let trailing = std::path::PathBuf::from(format!("{}/", link.display()));
    assert_eq!(scope_of(&trailing).unwrap(), want);
    // `scope` is the Python's formula, pinned by the recorded scopes
    // (`a_data_directory_gives_the_pythons_scope`).
}

/// A keyring failure is reported by its kind: never the entry's bytes,
/// which some errors carry.
#[test]
fn a_keyring_failure_carries_none_of_the_entry() {
    let secret = agentconnect_core::rng::Rng::for_test("keyring-bad-encoding")
        .array::<32>()
        .unwrap();
    let text = failed(keyring_core::Error::BadEncoding(secret.to_vec())).to_string();
    assert_eq!(text, "keystore: keyring: an entry isn't text");
    assert_eq!(
        failed(keyring_core::Error::NoEntry).to_string(),
        "keystore: keyring: the keyring refused the request"
    );
}

/// Where no OS keyring can be used (a server with no Secret Service), each
/// call of the OS keystore says so, by its kind and with nothing of the
/// entry, and none of them keeps or finds anything: a read isn't "no entry",
/// so the daemon never goes on to make a second identity beside one it
/// couldn't look for.
///
/// The Secret Service is found through the session bus, so the calls run in
/// a copy of this test binary whose bus is an address nothing listens on:
/// whatever keyring the machine has, the test makes no entry in it and
/// always runs the failing path. (Where a keyring can be used, the
/// cross-runtime test above runs the same calls against it.)
#[cfg(target_os = "linux")]
#[test]
fn without_a_usable_keyring_every_call_fails_by_its_kind() {
    let name = module_path!()
        .split_once("::")
        .map(|(_, path)| format!("{path}::the_calls_with_no_session_bus"))
        .unwrap();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", &name])
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/nonexistent/agentconnect-no-bus",
        )
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(said.contains("1 passed"), "the calls didn't run: {said}");
}

/// What runs in the copy: not for a run of its own (it is ignored, and the
/// test above starts it with the bus unreachable).
#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by without_a_usable_keyring_every_call_fails_by_its_kind, with no session bus"]
fn the_calls_with_no_session_bus() {
    assert!(!keyring_usable(), "the copy must have no keyring");
    let dir = tempfile::tempdir().unwrap();
    let store = KeyringKeyStore::open(dir.path()).unwrap();
    let secret = agentconnect_core::rng::Rng::for_test("keyring-unusable")
        .array::<32>()
        .unwrap();
    let told = [
        store.get("identity").map(drop),
        store.put("identity", &secret),
        store.put_new("identity", &secret).map(drop),
        store.delete("identity").map(drop),
    ];
    for answer in told {
        let text = answer.unwrap_err().to_string();
        assert!(text.starts_with("keystore: keyring: "), "{text}");
        assert!(!text.contains("identity"), "{text}");
        assert!(!text.contains(&scope_of(dir.path()).unwrap()), "{text}");
    }
}

/// A stand-in for a keyring's connection.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Connection {
    ended: std::sync::atomic::AtomicBool,
}

#[cfg(target_os = "linux")]
fn ended() -> keyring_core::Error {
    keyring_core::Error::PlatformFailure("ended".into())
}

/// A store whose connection ended is opened again once, also for two calls
/// that find out at the same moment, and both work. Regression: it was opened
/// once in a process, so every later call failed.
#[cfg(target_os = "linux")]
#[test]
fn a_store_whose_connection_ended_is_opened_again() {
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static OPENED: AtomicUsize = AtomicUsize::new(0);
    let store = store::Reopened::new(|| {
        OPENED.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::new(Connection::default()))
    });
    let ask = |c: &Connection| {
        if c.ended.load(Ordering::SeqCst) {
            return Err(ended());
        }
        Ok(7)
    };
    assert_eq!(store.call(ask).unwrap(), 7);
    assert_eq!(store.call(ask).unwrap(), 7);
    assert_eq!(OPENED.load(Ordering::SeqCst), 1);

    store.get().unwrap().ended.store(true, Ordering::SeqCst);
    let both = Barrier::new(2);
    std::thread::scope(|s| {
        let calls = [(); 2].map(|()| {
            s.spawn(|| {
                let met = std::cell::Cell::new(false);
                store.call(|c| {
                    let answer = ask(c);
                    if !met.replace(true) {
                        both.wait();
                    }
                    answer
                })
            })
        });
        for call in calls {
            assert_eq!(call.join().unwrap().unwrap(), 7);
        }
    });
    assert_eq!(OPENED.load(Ordering::SeqCst), 2);
}

/// While the keyring is away each call fails, and tries to open it anew. What
/// a store answers with its connection intact is no reason to.
#[cfg(target_os = "linux")]
#[test]
fn only_a_failed_connection_opens_the_store_again() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    static AWAY: AtomicBool = AtomicBool::new(true);
    static TRIED: AtomicUsize = AtomicUsize::new(0);
    let store = store::Reopened::new(|| {
        TRIED.fetch_add(1, Ordering::SeqCst);
        if AWAY.load(Ordering::SeqCst) {
            return Err(ended());
        }
        Ok(Arc::new(Connection::default()))
    });
    let tried = || TRIED.swap(0, Ordering::SeqCst);
    let unusable = |r: keyring_core::Result<()>| {
        assert!(matches!(r, Err(keyring_core::Error::NoDefaultStore)));
    };
    unusable(store.call(|_| Ok(())));
    unusable(store.call(|_| Ok(())));
    assert_eq!(tried(), 2);
    AWAY.store(false, Ordering::SeqCst);
    store.call(|_| Ok(())).unwrap();
    assert_eq!(tried(), 1);

    let intact: [fn() -> keyring_core::Error; 3] = [
        || keyring_core::Error::NoEntry,
        || keyring_core::Error::NoStorageAccess("locked".into()),
        || keyring_core::Error::Ambiguous(Vec::new()),
    ];
    for answer in intact {
        let calls = std::cell::Cell::new(0);
        let failed = store.call(|_| {
            calls.set(calls.get() + 1);
            Err::<(), _>(answer())
        });
        assert_eq!(
            std::mem::discriminant(&failed.unwrap_err()),
            std::mem::discriminant(&answer())
        );
        assert_eq!((calls.get(), tried()), (1, 0));
    }

    // One that fails again after it was opened isn't held either.
    let failed = store.call(|_| Err::<(), _>(ended())).unwrap_err();
    assert!(matches!(failed, keyring_core::Error::PlatformFailure(_)));
    assert_eq!(tried(), 1);
    AWAY.store(true, Ordering::SeqCst);
    unusable(store.call(|_| Ok(())));
}

/// A Secret Service on a bus of its own, both ended with it. Its keyring is in
/// the home directory the environment names, unlocked with `password`.
#[cfg(target_os = "linux")]
struct PrivateBus {
    keyring: std::process::Child,
    bus: std::process::Child,
}

#[cfg(target_os = "linux")]
impl PrivateBus {
    fn start(dir: &Path, password: &str) -> Self {
        use std::io::BufRead as _;
        use std::process::{Command, Stdio};

        // No service directory: nothing but what is started here answers.
        let config = dir.join("bus.conf");
        let policy = "<policy context='default'><allow send_destination='*' eavesdrop='true'/>\
                      <allow eavesdrop='true'/><allow own='*'/></policy>";
        std::fs::write(
            &config,
            format!("<busconfig><type>session</type><listen>unix:path=/unused</listen>{policy}</busconfig>"),
        )
        .unwrap();
        let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap();
        let mut bus = Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--nopidfile", "--print-address"])
            .arg(format!("--address={address}"))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // It tells its address once it listens.
        let mut line = String::new();
        let told = bus.stdout.take().unwrap();
        std::io::BufReader::new(told).read_line(&mut line).unwrap();
        assert!(line.starts_with(&address), "{line}");
        let keyring = Self::keyring(dir, password);
        Self { keyring, bus }
    }

    /// Another keyring in the place of this one, on the same bus.
    fn restart_keyring(&mut self, dir: &Path, password: &str) {
        self.keyring.kill().unwrap();
        self.keyring.wait().unwrap();
        self.keyring = Self::keyring(dir, password);
    }

    fn keyring(dir: &Path, password: &str) -> std::process::Child {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let mut keyring = Command::new("gnome-keyring-daemon")
            .args(["--foreground", "--unlock", "--components=secrets"])
            .arg(format!(
                "--control-directory={}",
                dir.join("control").display()
            ))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = keyring.stdin.take().unwrap();
        stdin.write_all(password.as_bytes()).unwrap();
        keyring
    }
}

#[cfg(target_os = "linux")]
impl Drop for PrivateBus {
    fn drop(&mut self) {
        for child in [&mut self.keyring, &mut self.bus] {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The session bus ends and starts again, or only the keyring does: until then
/// each call fails, and a read isn't "no entry"; then an entry from before is
/// read by two calls at once, in the same process. A keyring that comes back
/// without its data fails too. In a copy of this test binary, on a bus and a
/// keyring of its own, and only where the tests above use a real one.
#[cfg(target_os = "linux")]
#[test]
fn the_keyring_works_again_after_the_bus_came_back() {
    if std::env::var_os("AC_KEYRING_TEST").is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let name = module_path!()
        .split_once("::")
        .map(|(_, path)| format!("{path}::the_calls_across_a_restart_of_the_bus"))
        .unwrap();
    let mut copy = std::process::Command::new(std::env::current_exe().unwrap());
    copy.args(["--ignored", "--exact", &name])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", dir.path().join("bus").display()),
        )
        .env(PRIVATE_DIR, dir.path());
    for home in [
        "HOME",
        "XDG_RUNTIME_DIR",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
    ] {
        copy.env(home, dir.path());
    }
    let out = copy.output().unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(said.contains("1 passed"), "the calls didn't run: {said}");
}

/// Names the directory of the bus and keyring that the copy may use.
#[cfg(target_os = "linux")]
const PRIVATE_DIR: &str = "AC_KEYRING_TEST_PRIVATE_DIR";

/// What runs in the copy, never by itself.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by the_keyring_works_again_after_the_bus_came_back, on a bus of its own"]
fn the_calls_across_a_restart_of_the_bus() {
    use std::time::{Duration, Instant};

    let Some(dir) = std::env::var_os(PRIVATE_DIR).map(PathBuf::from) else {
        return; // `--ignored` by hand: not on the machine's own keyring
    };
    let rng = agentconnect_core::rng::Rng::for_test("keyring-restart");
    let password = agentconnect_core::encoding::hex(&rng.array::<16>().unwrap());
    let secret = rng.array::<32>().unwrap();
    let ready = || {
        let until = Instant::now() + Duration::from_secs(20);
        while !keyring_usable() {
            assert!(Instant::now() < until, "the keyring didn't start");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    // The same without asking the store.
    let owned = || {
        let until = Instant::now() + Duration::from_secs(20);
        while !has_owner() {
            assert!(Instant::now() < until, "the keyring didn't start");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let data = tempfile::tempdir_in(&dir).unwrap();
    let store = KeyringKeyStore::open(data.path()).unwrap();
    let read = || store.get("identity").map(|kept| kept.map(|s| s.to_vec()));
    assert!(read().is_err());

    let bus = PrivateBus::start(&dir, &password);
    ready();
    assert_eq!(read(), Ok(None));
    store.put("identity", &secret).unwrap();
    assert_eq!(read(), Ok(Some(secret.to_vec())));

    drop(bus);
    assert!(read().is_err());
    assert!(store.put_new("identity", &secret).is_err());
    assert!(!keyring_usable());

    let both_read = || {
        std::thread::scope(|s| {
            for call in [(); 2].map(|()| s.spawn(read)) {
                assert_eq!(call.join().unwrap(), Ok(Some(secret.to_vec())));
            }
        });
    };
    let bus = PrivateBus::start(&dir, &password);
    ready();
    both_read();
    // Once more, with nothing asked in between: both calls still have the
    // connection that ended.
    drop(bus);
    let mut bus = PrivateBus::start(&dir, &password);
    owned();
    both_read();
    // The keyring alone: the connection is up, but knows no session.
    bus.restart_keyring(&dir, &password);
    owned();
    both_read();
    // From a task, as the node's calls come.
    bus.restart_keyring(&dir, &password);
    owned();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let kept = runtime.block_on(async { read() });
    assert_eq!(kept, Ok(Some(secret.to_vec())));

    // A keyring that comes back without its data is unavailable, whether it
    // restarted alone or with the bus.
    let data = dir.join("keyrings");
    let away = dir.join("away");
    store.put(DB_KEY, &secret).unwrap();
    let lost = || {
        owned();
        assert_eq!(read().unwrap_err(), backend(NOT_OURS));
        assert_eq!(store.delete("identity").unwrap_err(), backend(NOT_OURS));
        assert!(store.put_new("identity", &secret).is_err());
    };
    std::fs::rename(&data, &away).unwrap();
    bus.restart_keyring(&dir, &password);
    lost();
    drop(bus);
    let _ = std::fs::remove_dir_all(&data);
    let mut bus = PrivateBus::start(&dir, &password);
    lost();
    let _ = std::fs::remove_dir_all(&data);
    std::fs::rename(&away, &data).unwrap();
    bus.restart_keyring(&dir, &password);
    owned();
    both_read();
}

/// Whether a Secret Service is on the bus.
#[cfg(target_os = "linux")]
fn has_owner() -> bool {
    let out = std::process::Command::new("dbus-send")
        .args(["--session", "--print-reply", "--dest=org.freedesktop.DBus"])
        .args(["/", "org.freedesktop.DBus.NameHasOwner"])
        .arg("string:org.freedesktop.secrets")
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).contains("true")
}
