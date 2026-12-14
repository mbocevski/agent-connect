//! The file keystore as the Python keeps it (`testdata/runtime-file-keystore.json`,
//! `agentconnect.keystore.FileKeystore`): the Rust [`FileKeyStore`] reads
//! the files the Python wrote, and what it writes is what the Python would.
#![cfg(feature = "native")]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use agentconnect_core::clock::FakeClock;
use agentconnect_runtime::identity::{load_db_key, load_identity, load_instance};
use agentconnect_runtime::platform::{FileKeyStore, KeyStore, KeyStoreError};
use serde_json::Value;

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-file-keystore.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn mode(path: &Path) -> String {
    format!(
        "0o{:o}",
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    )
}

fn bytes(case: &Value) -> Vec<u8> {
    unhex(case["data"].as_str().unwrap())
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// Files the Python wrote, laid out as it lays them out, read back by name.
#[test]
fn the_rust_reads_what_the_python_kept() {
    let v = vectors();
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    std::fs::create_dir(&keys).unwrap();
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
    for case in v["cases"].as_array().unwrap() {
        if case.get("deleted").is_some() {
            continue;
        }
        let file = keys.join(case["file"].as_str().unwrap());
        std::fs::write(&file, bytes(case)).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let store = FileKeyStore::open(&keys).unwrap();
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let got = store.get(name).unwrap();
        if case.get("deleted").is_some() {
            assert!(got.is_none(), "{name}");
        } else {
            assert_eq!(
                got.as_deref().map(Vec::as_slice),
                Some(&bytes(case)[..]),
                "{name}"
            );
        }
    }
}

/// What the Rust keeps is the Python's layout: the same file names, the
/// same modes, the same bytes, and nothing else in the directory.
#[test]
fn the_rust_writes_what_the_python_would() {
    let v = vectors();
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("data").join("keys");
    let store = FileKeyStore::open(&keys).unwrap();
    // The Python's order of operations: every name kept, one kept again,
    // one deleted.
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        store.put(name, b"first").unwrap();
    }
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        if case.get("deleted").is_some() {
            assert!(store.delete(name).unwrap(), "{name}");
        } else {
            store.put(name, &bytes(case)).unwrap();
        }
    }
    assert!(!store.delete("never/kept").unwrap());
    assert_eq!(mode(&keys), v["dir_mode"].as_str().unwrap());
    let mut want: Vec<String> = Vec::new();
    for case in v["cases"].as_array().unwrap() {
        let file = keys.join(case["file"].as_str().unwrap());
        if case.get("deleted").is_some() {
            assert!(!file.exists(), "{file:?}");
            continue;
        }
        assert_eq!(std::fs::read(&file).unwrap(), bytes(case), "{file:?}");
        assert_eq!(mode(&file), case["mode"].as_str().unwrap(), "{file:?}");
        want.push(case["file"].as_str().unwrap().to_owned());
    }
    let mut files: Vec<String> = std::fs::read_dir(&keys)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    want.sort();
    assert_eq!(files, want, "no temporary file left behind");
}

/// A name the Python refuses is refused before a file is touched, as are a
/// trailing newline and a `__` before the `/`, which the Python's rule
/// lets through.
#[test]
fn a_name_the_rule_refuses_touches_no_file() {
    let v = vectors();
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    let store = FileKeyStore::open(&keys).unwrap();
    let mut refused: Vec<&str> = v["refused"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_str().unwrap())
        .collect();
    refused.push(v["newline"].as_str().unwrap());
    refused.extend(
        v["head_double_underscore"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_str().unwrap()),
    );
    for name in refused {
        assert_eq!(store.put(name, b"x"), Err(KeyStoreError::Name), "{name:?}");
        assert_eq!(
            store.put_new(name, b"x"),
            Err(KeyStoreError::Name),
            "{name:?}"
        );
        assert_eq!(store.get(name), Err(KeyStoreError::Name), "{name:?}");
        assert_eq!(store.delete(name), Err(KeyStoreError::Name), "{name:?}");
    }
    assert_eq!(std::fs::read_dir(&keys).unwrap().count(), 0);
}

/// A 0.1.x data directory's key files as the Python left them, modes
/// included, open with the identity, instance and database key they hold.
#[test]
fn the_keys_of_a_python_data_directory_open_as_they_are() {
    let v = &vectors()["data_dir"];
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("data").join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    let octal =
        |m: &Value| u32::from_str_radix(m.as_str().unwrap().trim_start_matches("0o"), 8).unwrap();
    std::fs::set_permissions(
        &keys,
        std::fs::Permissions::from_mode(octal(&v["dir_mode"])),
    )
    .unwrap();
    for file in v["files"].as_array().unwrap() {
        let path = keys.join(file["file"].as_str().unwrap());
        std::fs::write(&path, unhex(file["data"].as_str().unwrap())).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(octal(&file["mode"])))
            .unwrap();
    }
    let store = FileKeyStore::open(&keys).unwrap();
    let identity = load_identity(&store, None).unwrap();
    assert_eq!(identity.id(), v["identity"].as_str().unwrap());
    let clock = FakeClock::new(std::time::Duration::from_hours(482_136));
    let instance = load_instance(&store, &identity, None, &clock).unwrap();
    assert_eq!(
        instance.cert().instance_id_hex(),
        v["instance"].as_str().unwrap()
    );
    let db_key = load_db_key(&store, &[]).unwrap();
    let stored = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["file"] == "db_key")
        .unwrap();
    assert_eq!(&db_key[..], &unhex(stored["data"].as_str().unwrap())[..]);
    for file in v["files"].as_array().unwrap() {
        let name = file["file"].as_str().unwrap().replace("__", "/");
        assert_eq!(
            store.get(&name).unwrap().as_deref(),
            Some(&unhex(file["data"].as_str().unwrap())),
            "{name}"
        );
    }
}

/// Every pattern of name the Python runtime keeps is taken: 0.2.0 refuses
/// no secret 0.1.x wrote.
#[test]
fn every_name_the_python_runtime_keeps_is_taken() {
    let v = vectors();
    let dir = tempfile::tempdir().unwrap();
    let store = FileKeyStore::open(&dir.path().join("keys")).unwrap();
    for name in v["runtime_names"].as_array().unwrap() {
        let name = name.as_str().unwrap();
        store.put(name, b"x").unwrap();
        assert_eq!(
            store.get(name).unwrap().as_deref(),
            Some(&b"x".to_vec()),
            "{name}"
        );
        assert!(store.delete(name).unwrap(), "{name}");
    }
}
