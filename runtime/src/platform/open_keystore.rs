//! Opening the keystore a data directory's config names
//! (`agentconnect.keystore.open_keystore`): `daemon.keystore` is `file`,
//! `keyring` or `auto`, and the keys live where it says, never in memory
//! instead.

#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
use std::path::Path;
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
use std::sync::{Arc, OnceLock};

use super::keystore::KeyStoreError;
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
use super::{FileKeyStore, KeyStore, KeyringKeyStore, keyring_usable};

/// The key files in the data directory's `keys/` (`FileKeystore.kind`).
pub const FILE: &str = "file";

/// The OS keyring (`KeyringKeystore.kind`).
pub const KEYRING: &str = "keyring";

/// What a data directory whose keys are in the OS keyring is refused with
/// when no keyring is usable now: how to fix it, and that nothing else is
/// done in its place.
pub const KEYRING_GONE: &str = "this data directory keeps its keys in the OS keyring, and no OS \
     keyring is usable now: unlock or start it (a Secret Service on the session's D-Bus, or the \
     login Keychain) and start again; the node won't start a new identity in key files";

/// The refusal of a data directory that has no record while both places hold
/// an identity: neither is guessed. It names both by their fingerprints.
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
fn in_both(in_keyring: &str, in_files: &str) -> KeyStoreError {
    KeyStoreError::Backend(format!(
        "the OS keyring and the key files in keys/ each hold an identity for this data directory, \
         and it has no record of which one is its own: the keyring's fingerprint is {in_keyring}, \
         the key files' is {in_files}. Set daemon.keystore to \"keyring\" or \"file\" in a config \
         file with this data_dir, to name the right one, and pass that file (--config, or config= \
         in the SDK): the next start records it"
    ))
}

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

/// The keystore a data directory opens with: `kind` as the config names it,
/// the kind the directory recorded at its first open (`recorded`, if any),
/// and whether a keyring is usable now. Before any record it is
/// [`pick_keystore`]'s choice. Once there is one, `auto` keeps to it and
/// an explicit kind must match it: a node never moves to the other store,
/// where it would start a second identity.
///
/// # Errors
///
/// [`KeyStoreError::Backend`]: [`pick_keystore`]'s refusals; a recorded
/// keyring that isn't usable now; an explicit kind that isn't the recorded
/// one, naming both.
pub fn resolve_keystore(
    kind: &str,
    recorded: Option<&'static str>,
    keyring_usable: bool,
) -> Result<&'static str, KeyStoreError> {
    // An unknown kind, or a keyring asked for and missing with no record,
    // is refused as before.
    let picked = pick_keystore(kind, keyring_usable);
    let Some(recorded) = recorded else {
        return picked;
    };
    match kind {
        "file" | "keyring" if kind != recorded => return Err(another_place(kind, recorded)),
        "auto" | "file" | "keyring" => {}
        _ => return picked,
    }
    if recorded == KEYRING && !keyring_usable {
        return Err(KeyStoreError::Backend(KEYRING_GONE.into()));
    }
    Ok(recorded)
}

/// `kind` is configured, but the keys are in the keystore `actual`.
fn another_place(kind: &str, actual: &str) -> KeyStoreError {
    KeyStoreError::Backend(format!(
        "daemon.keystore is {kind}, but this data directory keeps its keys in {}: \
         set daemon.keystore to {actual} or auto",
        named(actual)
    ))
}

fn named(kind: &str) -> &'static str {
    if kind == KEYRING {
        "the OS keyring"
    } else {
        "key files"
    }
}

/// A data directory's keys, in the one keystore that every start, import and
/// export of it uses. Opening them decides which, and writes nothing.
///
/// The recorded keystore ([`resolve_keystore`]) is used. Without a record,
/// it is the one that holds the directory's identity already, and
/// [`pick_keystore`]'s choice when none does: never one that is empty while
/// the identity is in the other, where a start would make a second one.
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
pub struct DirectoryKeys {
    data_dir: std::path::PathBuf,
    kind: &'static str,
    recorded: bool,
    /// The store, or `None` for key files whose directory isn't made yet.
    found: Option<Arc<dyn KeyStore>>,
    /// The store once [`DirectoryKeys::recorded`] opened it for writing.
    writable: OnceLock<Arc<dyn KeyStore>>,
}

#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
impl std::fmt::Debug for DirectoryKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DirectoryKeys({})", self.kind)
    }
}

#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
impl DirectoryKeys {
    /// The keys of `data_dir` with `kind` configured. Call it holding the
    /// data directory's lock.
    ///
    /// # Errors
    ///
    /// [`resolve_keystore`]'s refusals; an identity in both places; a `kind` whose place has
    /// no identity while the other one has; and a keystore's own failure.
    pub fn open(kind: &str, data_dir: &Path) -> Result<Self, KeyStoreError> {
        let usable = usable_for(kind, keyring_usable);
        Self::open_with(kind, data_dir, usable, &|dir| {
            Ok(Arc::new(KeyringKeyStore::open(dir)?))
        })
    }

    /// [`DirectoryKeys::open`] with whether a keyring is usable, and how one
    /// is opened, given: the tests' seam for a keyring that comes and goes.
    pub(crate) fn open_with(
        kind: &str,
        data_dir: &Path,
        keyring_usable: bool,
        keyring: OpenKeyring<'_>,
    ) -> Result<Self, KeyStoreError> {
        let recorded = super::keystore_record::read(data_dir)?;
        let picked = resolve_keystore(kind, recorded, keyring_usable)?;
        let files = || -> Result<Option<Arc<dyn KeyStore>>, KeyStoreError> {
            let dir = data_dir.join("keys");
            // Opening it would make it.
            match std::fs::symlink_metadata(&dir) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                _ => Ok(Some(Arc::new(FileKeyStore::open(&dir)?))),
            }
        };
        // A keystore that fails is the error, never one without an identity.
        let identity = |store: &Option<Arc<dyn KeyStore>>| match store {
            Some(store) => store.get(crate::identity::IDENTITY),
            None => Ok(None),
        };
        let fingerprint = |secret: &[u8]| match secret.try_into() {
            Ok(secret) => agentconnect_core::Identity::from_secret_bytes(secret).fingerprint(),
            Err(_) => "not readable".to_owned(),
        };
        let (kind, found) = if recorded.is_some() || kind == FILE {
            // `file` never asks for a keyring, not even to look into it.
            let found = if picked == KEYRING {
                Some(keyring(data_dir)?)
            } else {
                files()?
            };
            (picked, found)
        } else {
            let in_files = files()?;
            let in_keyring = if keyring_usable {
                Some(keyring(data_dir)?)
            } else {
                None
            };
            match (identity(&in_keyring)?, identity(&in_files)?) {
                (Some(ring), Some(file)) if kind == "auto" => {
                    return Err(in_both(&fingerprint(&ring), &fingerprint(&file)));
                }
                (None, Some(_)) if kind == KEYRING => return Err(another_place(kind, FILE)),
                (None, Some(_)) => (FILE, in_files),
                _ if picked == KEYRING => (KEYRING, in_keyring),
                _ => (FILE, in_files),
            }
        };
        Ok(Self {
            data_dir: data_dir.to_owned(),
            kind,
            recorded: recorded.is_some(),
            found,
            writable: OnceLock::new(),
        })
    }

    /// Where the keys are: [`FILE`] or [`KEYRING`].
    #[must_use]
    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// [`DirectoryKeys::kind`] in words: `key files` or `the OS keyring`.
    pub(crate) fn place(&self) -> &'static str {
        named(self.kind)
    }

    /// Whether the data directory had a record when these keys were opened.
    pub(crate) fn is_recorded(&self) -> bool {
        self.recorded
    }

    /// The secret kept under `name`, if any. It writes nothing.
    ///
    /// # Errors
    ///
    /// The keystore's failure.
    pub fn get(&self, name: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, KeyStoreError> {
        match self.writable.get().or(self.found.as_ref()) {
            Some(store) => store.get(name),
            None => Ok(None),
        }
    }

    /// Whether a database of the directory has content while its key isn't
    /// among these keys: they aren't the directory's own, or not all of them.
    ///
    /// # Errors
    ///
    /// The keystore's failure.
    pub fn db_key_is_missing(&self) -> Result<bool, KeyStoreError> {
        let has_content = [crate::data_dir::MLS_DB, crate::data_dir::DAEMON_DB]
            .iter()
            .any(|db| std::fs::metadata(self.data_dir.join(db)).is_ok_and(|m| m.len() > 0));
        Ok(has_content && self.get(crate::identity::DB_KEY)?.is_none())
    }

    /// The keystore to write to. Its kind is recorded first, before any key
    /// is made in it, so whatever comes next finds the same one; temporary
    /// key files a crash left are removed.
    ///
    /// # Errors
    ///
    /// The record couldn't be written, or the keystore didn't open.
    pub fn recorded(&self) -> Result<Arc<dyn KeyStore>, KeyStoreError> {
        if let Some(store) = self.writable.get() {
            return Ok(Arc::clone(store));
        }
        let store: Arc<dyn KeyStore> = if let (Some(store), KEYRING) = (&self.found, self.kind) {
            Arc::clone(store)
        } else {
            let store = FileKeyStore::open(&self.data_dir.join("keys"))?;
            store.remove_leftovers();
            Arc::new(store)
        };
        if !self.recorded {
            super::keystore_record::write(&self.data_dir, self.kind)?;
        }
        Ok(Arc::clone(self.writable.get_or_init(|| store)))
    }
}

/// Open the keystore `kind` names for the data directory `data_dir`
/// (`open_keystore`), keeping to the one the directory recorded at its
/// first open ([`resolve_keystore`]), with whether the OS keyring is usable
/// as [`keyring_usable`] says: the store and the kind it opened. Nothing
/// else is ever opened in its place: a keystore that can't be opened is the
/// error, never another keystore or keys held in memory. A first open
/// records the kind before any key is read or made. Temporary key files a
/// crash left are removed. Call it holding the data directory's lock.
///
/// # Errors
///
/// [`resolve_keystore`]'s refusals, a record that can't be read or
/// written, and the opened keystore's own ([`FileKeyStore::open`],
/// [`KeyringKeyStore::open`]).
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
pub fn open_keystore(
    kind: &str,
    data_dir: &Path,
) -> Result<(Arc<dyn KeyStore>, &'static str), KeyStoreError> {
    let keys = DirectoryKeys::open(kind, data_dir)?;
    Ok((keys.recorded()?, keys.kind()))
}

/// Whether a keyring is usable, as `usable` says, for a node whose config
/// names `kind`: asked only for the kinds that may open one, so a node that
/// keeps key files doesn't reach the OS keyring at all (as the Python's
/// `open_keystore` doesn't).
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
pub(crate) fn usable_for(kind: &str, usable: impl FnOnce() -> bool) -> bool {
    matches!(kind, "auto" | "keyring") && usable()
}

/// A keyring opener: the store for a data directory.
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
pub(crate) type OpenKeyring<'a> = &'a dyn Fn(&Path) -> Result<Arc<dyn KeyStore>, KeyStoreError>;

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

    /// A node on key files never asks whether there is a keyring, nor does an
    /// unknown kind; the kinds that may open one take the answer.
    #[test]
    fn a_node_on_key_files_never_asks_for_a_keyring() {
        for kind in ["file", "memory"] {
            assert!(!usable_for(kind, || panic!("{kind} asked for the keyring")));
        }
        for kind in ["auto", "keyring"] {
            assert!(usable_for(kind, || true), "{kind}");
            assert!(!usable_for(kind, || false), "{kind}");
        }
    }

    /// Not asking changes no choice: every kind
    /// opens, or is refused, as it does when the keyring is always asked for,
    /// whatever the data directory recorded.
    #[test]
    fn not_asking_for_a_keyring_changes_no_choice() {
        for kind in ["auto", "keyring", "file", "memory"] {
            for recorded in [None, Some(FILE), Some(KEYRING)] {
                for usable in [true, false] {
                    assert_eq!(
                        resolve_keystore(kind, recorded, usable_for(kind, || usable)),
                        resolve_keystore(kind, recorded, usable),
                        "{kind}, recorded {recorded:?}, usable {usable}"
                    );
                }
            }
        }
    }

    /// A kind, the recorded one, whether a keyring is usable, and the choice.
    type Case = (
        &'static str,
        Option<&'static str>,
        bool,
        Result<&'static str, KeyStoreError>,
    );

    /// The choice for each kind, recorded kind and keyring state.
    #[test]
    fn a_recorded_choice_is_kept_and_never_switched() {
        let other = |a: &str, b: &str| {
            Err(KeyStoreError::Backend(format!(
                "daemon.keystore is {a}, but this data directory keeps its keys in {b}: set daemon.keystore to {} or auto",
                if b == "the OS keyring" {
                    "keyring"
                } else {
                    "file"
                }
            )))
        };
        let locked = Err(KeyStoreError::Backend(KEYRING_GONE.into()));
        let cases: [Case; 14] = [
            // No record: the Python's choice.
            ("auto", None, true, Ok(KEYRING)),
            ("auto", None, false, Ok(FILE)),
            ("file", None, true, Ok(FILE)),
            (
                "keyring",
                None,
                false,
                Err(KeyStoreError::Backend("no usable OS keyring".into())),
            ),
            // auto keeps to the record, whatever the keyring is now.
            ("auto", Some(FILE), true, Ok(FILE)),
            ("auto", Some(FILE), false, Ok(FILE)),
            ("auto", Some(KEYRING), true, Ok(KEYRING)),
            ("auto", Some(KEYRING), false, locked.clone()),
            // An explicit kind must be the recorded one.
            ("file", Some(FILE), false, Ok(FILE)),
            ("keyring", Some(KEYRING), true, Ok(KEYRING)),
            ("keyring", Some(KEYRING), false, locked),
            ("file", Some(KEYRING), true, other("file", "the OS keyring")),
            ("keyring", Some(FILE), true, other("keyring", "key files")),
            // An unknown kind is refused before the record matters.
            (
                "memory",
                Some(FILE),
                true,
                Err(KeyStoreError::Backend("unknown keystore 'memory'".into())),
            ),
        ];
        for message in [
            KEYRING_GONE,
            &other("file", "the OS keyring").unwrap_err().to_string(),
        ] {
            assert!(!message.contains("  "), "{message}");
        }
        for (kind, recorded, usable, want) in cases {
            assert_eq!(
                resolve_keystore(kind, recorded, usable),
                want,
                "{kind} {recorded:?} {usable}"
            );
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
