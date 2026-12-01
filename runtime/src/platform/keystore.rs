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

    /// Forget the secret named `name`; whether there was one.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::Backend`].
    fn delete(&self, name: &str) -> Result<bool, KeyStoreError>;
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
}
