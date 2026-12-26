//! Secrets at rest: the database keys, `IK` and `SK` (ADR-002, ADR-003).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use zeroize::Zeroizing;

/// A keystore failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyStoreError {
    /// The backend failed (the keyring is locked, a file is unreadable).
    #[error("keystore: {0}")]
    Backend(String),
    /// A secret name the keystore refuses (`KeystoreNameError`): the
    /// name's, never the store's state.
    #[error("keystore: invalid secret name")]
    Name,
    /// The secret is forgotten, but its record is still stored: a keystore
    /// that writes behind says so of a deletion it has only begun. No fault,
    /// unless it says so again later.
    #[error("keystore: the deletion isn't written yet")]
    Unwritten,
}

/// Whether `name` is a secret name a keystore takes
/// (`agentconnect.keystore._check_name`): a lowercase letter, then up to 40
/// of `a-z0-9_.-`, then optionally `/` and 1 to 64 of `A-Za-z0-9_-`.
/// Stricter than the Python's rule: a trailing newline isn't let through,
/// and neither is `__` before the `/`, which the file keystore would keep
/// in the same file as the name with a `/` there (`a__b` and `a/b`).
///
/// # Errors
///
/// [`KeyStoreError::Name`].
#[cfg(all(feature = "native", unix))]
pub(crate) fn check_name(name: &str) -> Result<(), KeyStoreError> {
    let (head, tail) = match name.split_once('/') {
        Some((head, tail)) => (head, Some(tail)),
        None => (name, None),
    };
    let mut chars = head.chars();
    let head_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && head.len() <= 41
        && !head.contains("__")
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'));
    let tail_ok = tail.is_none_or(|t| {
        (1..=64).contains(&t.len())
            && t.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    });
    if head_ok && tail_ok {
        Ok(())
    } else {
        Err(KeyStoreError::Name)
    }
}

/// Where the host keeps the runtime's secrets. Secrets come back in
/// [`Zeroizing`] buffers and are never in `Debug` output.
pub trait KeyStore: Send + Sync {
    /// The secret named `name`, if there is one.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::Backend`].
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError>;

    /// Keep `secret` under `name`, replacing any earlier one.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::Backend`].
    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError>;

    /// Keep `secret` under `name` only if there is nothing there yet:
    /// `false` if there was, and nothing changes. Two writers that each make
    /// a key at once can't both keep theirs: the one that gets `false`
    /// reads the stored key instead. A file backend creates the entry in one
    /// step (a link, which refuses an existing name). The OS keyring has no
    /// create-only call, so a keyring backend reads, then writes: safe
    /// because every writer of a data directory's entries holds its
    /// exclusive lock (the runtimes, and the identity export and import).
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::Backend`].
    fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool, KeyStoreError>;

    /// Forget the secret named `name`; whether there was one.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::Backend`]; [`KeyStoreError::Unwritten`] of a keystore
    /// that writes behind, while an ended invite's or join's secret is still
    /// stored: it is asked again.
    fn delete(&self, name: &str) -> Result<bool, KeyStoreError>;

    /// Wait until every change made before this call is durable. The runtime
    /// asks before it tells anyone of what a secret is for. A keystore whose
    /// changes are durable when their call returns, as the native ones' are,
    /// has nothing to wait for; one that writes behind must implement this.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::Backend`]: a change may not be durable.
    fn durable(&self) -> crate::send::BoxFuture<'_, Result<(), KeyStoreError>> {
        Box::pin(std::future::ready(Ok(())))
    }
}

type Secrets = BTreeMap<String, Zeroizing<Vec<u8>>>;

/// [`KeyStore`] in memory, for tests.
#[derive(Default)]
pub struct MemoryKeyStore {
    secrets: Mutex<Secrets>,
}

impl MemoryKeyStore {
    /// An empty keystore.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn secrets(&self) -> Result<std::sync::MutexGuard<'_, Secrets>, KeyStoreError> {
        self.secrets
            .lock()
            .map_err(|_| KeyStoreError::Backend("lock poisoned".into()))
    }
}

impl fmt::Debug for MemoryKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<String> = self
            .secrets()
            .map_or_else(|_| Vec::new(), |s| s.keys().cloned().collect());
        f.debug_struct("MemoryKeyStore")
            .field("names", &names)
            .finish()
    }
}

impl KeyStore for MemoryKeyStore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
        Ok(self.secrets()?.get(name).cloned())
    }

    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        self.secrets()?
            .insert(name.to_owned(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool, KeyStoreError> {
        // One lock for the check and the insert.
        let mut secrets = self.secrets()?;
        if secrets.contains_key(name) {
            return Ok(false);
        }
        secrets.insert(name.to_owned(), Zeroizing::new(secret.to_vec()));
        Ok(true)
    }

    fn delete(&self, name: &str) -> Result<bool, KeyStoreError> {
        Ok(self.secrets()?.remove(name).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_kept_replaced_and_forgotten_and_never_shown() {
        let k = MemoryKeyStore::new();
        let secret = agentconnect_core::rng::Rng::for_test("keystore")
            .array::<32>()
            .unwrap();
        assert_eq!(k.get("identity").unwrap(), None);
        k.put("identity", &secret).unwrap();
        let read = |k: &MemoryKeyStore| k.get("identity").unwrap().map(|s| s.to_vec());
        assert_eq!(read(&k), Some(secret.to_vec()));
        k.put("identity", b"other").unwrap();
        assert_eq!(read(&k), Some(b"other".to_vec()));
        assert_eq!(
            format!("{k:?}"),
            r#"MemoryKeyStore { names: ["identity"] }"#
        );
        assert!(k.delete("identity").unwrap());
        assert!(!k.delete("identity").unwrap());
    }

    #[test]
    fn a_poisoned_lock_is_a_backend_error() {
        let k = std::sync::Arc::new(MemoryKeyStore::new());
        let held = std::sync::Arc::clone(&k);
        let died = std::thread::spawn(move || {
            let _guard = held.secrets.lock().unwrap();
            panic!("poisons the lock");
        })
        .join();
        assert!(died.is_err());
        assert!(matches!(k.get("x"), Err(KeyStoreError::Backend(_))));
        assert!(matches!(k.put("x", b"y"), Err(KeyStoreError::Backend(_))));
    }

    #[test]
    fn put_new_stores_only_where_nothing_is() {
        let k = MemoryKeyStore::new();
        assert!(k.put_new("db_key", b"first").unwrap());
        assert!(!k.put_new("db_key", b"second").unwrap());
        assert_eq!(
            k.get("db_key").unwrap().map(|s| s.to_vec()),
            Some(b"first".to_vec())
        );
    }
}
