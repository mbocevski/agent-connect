//! The OS-keyring keystore (`agentconnect.keystore.KeyringKeystore`): the
//! Secret Service on Linux, the Keychain on macOS (Windows is not a
//! supported platform), so a 0.1.x data directory whose keys are in the
//! keyring opens with them.
//!
//! Entries are the Python's: service `agentconnect`, user
//! `<scope>/<name>`, where the scope is the first 16 hex digits of the
//! SHA-256 of the data directory's resolved path (several daemons on one
//! host don't share entries), and the password is the secret in standard
//! base64. Either runtime finds the other's entries.
//!
//! A failure says what kind it was, never a user name, a password or a
//! secret. The secret and its base64 are zeroized here; the copies the
//! `keyring` crate and the platform's client make on the way are theirs.
//!
//! A password is decoded strictly (padding, no whitespace, canonical
//! bits), where the Python's `b64decode` skips characters outside the
//! alphabet: both write canonical padded base64, so only an entry edited by
//! hand reads in one and not the other.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use base64ct::{Base64, Encoding as _};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::keystore::{KeyStore, KeyStoreError, check_name};

/// The keyring service every entry is under (`keystore.SERVICE`).
pub(crate) const SERVICE: &str = "agentconnect";

fn backend(why: &str) -> KeyStoreError {
    KeyStoreError::Backend(why.to_owned())
}

/// Passwords by service and user: the OS keyring, or a stand-in in tests.
pub(crate) trait Credentials: Send + Sync {
    /// The password kept for `(service, user)`, if any.
    fn get(&self, service: &str, user: &str) -> Result<Option<Zeroizing<String>>, KeyStoreError>;
    /// Keep `password` for `(service, user)`, replacing any earlier one.
    fn set(&self, service: &str, user: &str, password: &str) -> Result<(), KeyStoreError>;
    /// Forget the password for `(service, user)`; whether there was one.
    fn delete(&self, service: &str, user: &str) -> Result<bool, KeyStoreError>;
}

/// [`KeyStore`] over the OS keyring, as the Python keeps its entries.
pub struct KeyringKeyStore {
    /// The data directory's scope: 16 hex digits.
    scope: String,
    credentials: Arc<dyn Credentials>,
}

impl fmt::Debug for KeyringKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyringKeyStore(...)")
    }
}

/// The scope a data directory's path gives (`KeyringKeystore.__init__`):
/// the first 16 hex digits of the SHA-256 of `path`, which is the
/// directory's resolved path as the Python's `str()` writes it.
pub(crate) fn scope(path: &str) -> String {
    agentconnect_core::encoding::hex(&Sha256::digest(path.as_bytes())[..8])
}

/// The scope of the data directory `data_dir`: of its resolved path, as
/// the Python's `str(data_dir.resolve())` gives it, so a directory opened
/// through a symlink or a relative path has the scope its entries were
/// kept under.
///
/// # Errors
///
/// [`KeyStoreError::Backend`] when `data_dir` can't be resolved, or its
/// path isn't text.
pub(crate) fn scope_of(data_dir: &Path) -> Result<String, KeyStoreError> {
    let resolved = std::fs::canonicalize(data_dir)
        .map_err(|_| backend("the data directory can't be resolved"))?;
    let path = resolved
        .to_str()
        .ok_or_else(|| backend("the data directory's path isn't text"))?;
    Ok(scope(path))
}

impl KeyringKeyStore {
    /// The OS keyring's keystore for the data directory `data_dir`
    /// (`open_keystore`'s `KeyringKeystore(str(data_dir.resolve()))`).
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::Backend`] when `data_dir` can't be resolved, or its
    /// path isn't text.
    pub fn open(data_dir: &Path) -> Result<Self, KeyStoreError> {
        Ok(Self::with(scope_of(data_dir)?, Arc::new(Native)))
    }

    /// The keystore of `scope` over `credentials`.
    pub(crate) fn with(scope: String, credentials: Arc<dyn Credentials>) -> Self {
        Self { scope, credentials }
    }

    fn user(&self, name: &str) -> Result<String, KeyStoreError> {
        check_name(name)?;
        Ok(format!("{}/{name}", self.scope))
    }
}

impl KeyStore for KeyringKeyStore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
        let user = self.user(name)?;
        let Some(password) = self.credentials.get(SERVICE, &user)? else {
            return Ok(None);
        };
        // Into a zeroizing buffer, so a password that fails part way leaves
        // no piece of the secret behind.
        let mut secret = Zeroizing::new(vec![0; password.len()]);
        let len = Base64::decode(password.as_bytes(), &mut secret)
            .map_err(|_| backend("keyring: an entry isn't base64"))?
            .len();
        secret.truncate(len);
        Ok(Some(secret))
    }

    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        let user = self.user(name)?;
        let password = Zeroizing::new(Base64::encode_string(secret));
        self.credentials.set(SERVICE, &user, &password)
    }

    /// A read, then a write when nothing is there: the keyring has no
    /// create-only call. Nothing else writes this scope's entries
    /// meanwhile, since every writer holds the data directory's lock
    /// ([`KeyStore::put_new`]).
    fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool, KeyStoreError> {
        if self.get(name)?.is_some() {
            return Ok(false);
        }
        self.put(name, secret)?;
        Ok(true)
    }

    fn delete(&self, name: &str) -> Result<bool, KeyStoreError> {
        let user = self.user(name)?;
        self.credentials.delete(SERVICE, &user)
    }
}

/// Whether the OS keyring can be used (`keyring_usable`): its store opened.
#[must_use]
pub fn keyring_usable() -> bool {
    keyring::Entry::store_status().is_ok()
}

/// The OS keyring, through the `keyring` crate's platform store.
struct Native;

/// A keyring failure by its kind only: some carry the entry's bytes.
#[allow(clippy::needless_pass_by_value)] // a `map_err` callback
fn failed(e: keyring::Error) -> KeyStoreError {
    let kind = match e {
        keyring::Error::PlatformFailure(_) => "the keyring failed",
        keyring::Error::NoStorageAccess(_) => "the keyring is locked or unavailable",
        keyring::Error::BadEncoding(_) => "an entry isn't text",
        keyring::Error::Ambiguous(_) => "an entry is ambiguous",
        keyring::Error::NoDefaultStore => "no usable keyring",
        _ => "the keyring refused the request",
    };
    KeyStoreError::Backend(format!("keyring: {kind}"))
}

impl Credentials for Native {
    fn get(&self, service: &str, user: &str) -> Result<Option<Zeroizing<String>>, KeyStoreError> {
        let entry = keyring::Entry::new(service, user).map_err(failed)?;
        match entry.get_password() {
            Ok(password) => Ok(Some(Zeroizing::new(password))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(failed(e)),
        }
    }

    fn set(&self, service: &str, user: &str, password: &str) -> Result<(), KeyStoreError> {
        keyring::Entry::new(service, user)
            .and_then(|entry| entry.set_password(password))
            .map_err(failed)
    }

    fn delete(&self, service: &str, user: &str) -> Result<bool, KeyStoreError> {
        let entry = keyring::Entry::new(service, user).map_err(failed)?;
        match entry.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(failed(e)),
        }
    }
}

#[cfg(test)]
mod tests;
