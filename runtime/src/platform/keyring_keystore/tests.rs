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
    // DIAGNOSTIC: no Keychain prompt in this process, so a call
    // that would wait for one fails at once; each step says where it is.
    #[cfg(target_os = "macos")]
    let _no_prompt =
        security_framework::os::macos::keychain::SecKeychain::disable_user_interaction().unwrap();
    let step = |what: &str| eprintln!("DIAG step: {what}");
    let dir = tempfile::tempdir().unwrap();
    let store = KeyringKeyStore::open(dir.path()).unwrap();
    // The entries this run writes go whatever happens, a failed assertion
    // included: they are under this run's own scope (its fresh directory).
    let _cleanup = Cleanup(&store);
    let secret = agentconnect_core::rng::Rng::for_test("keyring-cross")
        .array::<32>()
        .unwrap();
    // DIAGNOSTIC: a Python child that waits on a prompt is ended after 20 s
    // and named, rather than hold the test until nextest ends it.
    let python = |code: &str| {
        let mut child = std::process::Command::new("uv")
            .args(["run", "--quiet", "--all-packages", "python", "-c", code])
            .arg(dir.path())
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..200 {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if child.try_wait().unwrap().is_none() {
            let _ = child.kill();
            panic!("DIAG the Python child hung: {code}");
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let open = "import sys, pathlib; from agentconnect.keystore import open_keystore; \
                k = open_keystore('keyring', pathlib.Path(sys.argv[1]));";
    // DIAGNOSTIC, second run: the other direction first. The Python writes,
    // the Rust reads with no prompt allowed: what does the read answer?
    step("python put first");
    python(&format!(
        "{open} k.put('instance', bytes.fromhex('{}'))",
        agentconnect_core::encoding::hex(&secret)
    ));
    step("rust get first");
    let first = store.get("instance");
    eprintln!(
        "DIAG rust get of the Python's entry: {:?}",
        first.as_ref().map(Option::is_some)
    );
    // The Rust writes, the Python reads.
    step("rust put identity");
    let put = store.put("identity", &secret);
    eprintln!("DIAG rust put identity: {put:?}");
    put.unwrap();
    step("python get identity");
    let read = python(&format!("{open} print(k.get('identity').hex())"));
    assert_eq!(read.trim(), agentconnect_core::encoding::hex(&secret));
    // The Python writes, the Rust reads; the Rust deletes.
    step("python put instance");
    python(&format!(
        "{open} k.put('instance', bytes.fromhex('{}'))",
        agentconnect_core::encoding::hex(&secret)
    ));
    step("rust get instance");
    let got = store.get("instance");
    eprintln!(
        "DIAG rust get instance: {:?}",
        got.as_ref().map(Option::is_some)
    );
    assert_eq!(got.unwrap().as_deref(), Some(&secret.to_vec()));
    assert!(store.delete("instance").unwrap());
    assert!(store.delete("identity").unwrap());
    let gone = python(&format!("{open} print(k.get('instance'))"));
    assert_eq!(gone.trim(), "None");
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
    let text = failed(keyring::Error::BadEncoding(secret.to_vec())).to_string();
    assert_eq!(text, "keystore: keyring: an entry isn't text");
    assert_eq!(
        failed(keyring::Error::NoEntry).to_string(),
        "keystore: keyring: the keyring refused the request"
    );
}
