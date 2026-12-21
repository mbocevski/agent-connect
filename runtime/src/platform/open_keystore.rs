//! Opening the keystore a data directory's config names
//! (`agentconnect.keystore.open_keystore`): `daemon.keystore` is `file`,
//! `keyring` or `auto`, and the keys live where it says, never in memory
//! instead.

#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
use std::path::Path;
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
use std::sync::Arc;

use super::keystore::KeyStoreError;
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
use super::{FileKeyStore, KeyStore, KeyringKeyStore, keyring_usable};

/// The key files in the data directory's `keys/` (`FileKeystore.kind`).
pub const FILE: &str = "file";

/// The OS keyring (`KeyringKeystore.kind`).
pub const KEYRING: &str = "keyring";

/// The keystore `kind` opens when a keyring is usable or not, as
/// `open_keystore` picks it: `file` is the key files; `keyring` the OS
/// keyring, refused when none is usable; `auto` the keyring when one is
/// usable, the key files otherwise.
///
/// # Errors
///
/// [`KeyStoreError::Backend`]: `no usable OS keyring` for `keyring` without
/// one, and `unknown keystore` naming any other kind.
pub fn pick_keystore(kind: &str, keyring_usable: bool) -> Result<&'static str, KeyStoreError> {
    match kind {
        "file" => Ok(FILE),
        "auto" if !keyring_usable => Ok(FILE),
        "keyring" | "auto" if keyring_usable => Ok(KEYRING),
        "keyring" => Err(KeyStoreError::Backend("no usable OS keyring".into())),
        // The kind is the config's text, never a secret.
        other => Err(KeyStoreError::Backend(format!(
            "unknown keystore {}",
            crate::config::py_repr(other)
        ))),
    }
}

/// Open the keystore `kind` names for the data directory `data_dir`
/// (`open_keystore`): the one [`pick_keystore`] picks, with whether the OS
/// keyring is usable as [`keyring_usable`] says, and the kind it opened.
/// Nothing else is ever opened in its place: a keystore that can't be
/// opened is the error, never another keystore or keys held in memory.
///
/// # Errors
///
/// [`pick_keystore`]'s refusals, and the opened keystore's own
/// ([`FileKeyStore::open`], [`KeyringKeyStore::open`]).
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
pub fn open_keystore(
    kind: &str,
    data_dir: &Path,
) -> Result<(Arc<dyn KeyStore>, &'static str), KeyStoreError> {
    let picked = pick_keystore(kind, keyring_usable())?;
    let store: Arc<dyn KeyStore> = if picked == KEYRING {
        Arc::new(KeyringKeyStore::open(data_dir)?)
    } else {
        Arc::new(FileKeyStore::open(&data_dir.join("keys"))?)
    };
    Ok((store, picked))
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    fn vectors() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/runtime-keystore-choice.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// Each kind, with a usable keyring and without one, picks what the
    /// Python's `open_keystore` opened, or is refused as it refused it.
    #[test]
    fn a_kind_picks_what_the_python_opens() {
        let v = vectors();
        let cases = v["cases"].as_array().unwrap();
        assert_ne!(cases.len(), 0);
        for case in cases {
            let kind = case["kind"].as_str().unwrap();
            let usable = case["usable"].as_bool().unwrap();
            let picked = pick_keystore(kind, usable);
            match (case.get("opened"), case.get("error")) {
                (Some(opened), None) => {
                    assert_eq!(picked, Ok(opened.as_str().unwrap()), "{case}");
                }
                (None, Some(error)) => {
                    let error = error.as_str().unwrap();
                    assert_eq!(
                        picked,
                        Err(KeyStoreError::Backend(error.to_owned())),
                        "{case}"
                    );
                }
                _ => panic!("{case}"),
            }
        }
    }

    /// `file` opens the key files in the data directory's `keys/`: a secret
    /// kept there is a file, and a second open reads it back.
    #[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn file_keeps_the_keys_in_the_data_directory() {
        let dir = tempfile::tempdir().unwrap();
        let (store, kind) = open_keystore("file", dir.path()).unwrap();
        assert_eq!(kind, FILE);
        let secret = agentconnect_core::rng::Rng::for_test("open-keystore/file")
            .array::<32>()
            .unwrap();
        store.put("db_key", &secret).unwrap();
        assert!(dir.path().join("keys").join("db_key").is_file());
        let (again, _) = open_keystore("file", dir.path()).unwrap();
        let read = again.get("db_key").unwrap().unwrap();
        assert_eq!(read.as_slice(), &secret[..]);
    }

    /// A keystore that can't be opened is the error: nothing is opened in
    /// its place, neither another keystore nor keys held in memory.
    #[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn a_keystore_that_cant_open_is_the_error() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), dir.path().join("keys")).unwrap();
        let refused = open_keystore("file", dir.path()).err().unwrap();
        assert!(matches!(refused, KeyStoreError::Backend(_)), "{refused:?}");
        let unknown = open_keystore("memory", dir.path()).err().unwrap();
        assert_eq!(
            unknown,
            KeyStoreError::Backend("unknown keystore 'memory'".into())
        );
    }
}
