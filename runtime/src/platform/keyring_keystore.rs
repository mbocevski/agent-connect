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
//! keyring crates and the platform's client make on the way are theirs.
//!
//! A password is decoded strictly (padding, no whitespace, canonical
//! bits), where the Python's `b64decode` skips characters outside the
//! alphabet: both write canonical padded base64, so only an entry edited by
//! hand reads in one and not the other.

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use base64ct::{Base64, Encoding as _};
use keyring_core::Entry;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::keystore::{KeyStore, KeyStoreError, check_name};
use crate::identity::DB_KEY;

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
    /// Whether this keystore has read or kept its database key, so the keyring
    /// that holds the directory's entries has one ([`Self::is_ours`]).
    knows_ours: AtomicBool,
}

/// What a call says of a keyring that lost the directory's keys.
const NOT_OURS: &str = "keyring: the keys of this data directory aren't in the keyring any more, \
     though they were: it may have restarted without its data, or be another one";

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
        Self {
            scope,
            credentials,
            knows_ours: AtomicBool::new(false),
        }
    }

    /// Fail if the keyring that answers now isn't the one whose database key
    /// this keystore knows. A keyring can restart without its data, or another
    /// one take its place, while the runtime runs. It holds none of the
    /// directory's entries, so what it says of one means nothing: neither that
    /// an invite's secret doesn't exist, nor that one is deleted. A keystore
    /// that has seen no database key yet, as at a first start, takes any
    /// keyring.
    fn is_ours(&self) -> Result<(), KeyStoreError> {
        if self.knows_ours.load(Ordering::SeqCst)
            && self
                .credentials
                .get(SERVICE, &self.user(DB_KEY)?)?
                .is_none()
        {
            return Err(backend(NOT_OURS));
        }
        Ok(())
    }

    fn saw(&self, name: &str) {
        if name == DB_KEY {
            self.knows_ours.store(true, Ordering::SeqCst);
        }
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
            self.is_ours()?;
            return Ok(None);
        };
        // Into a zeroizing buffer, so a password that fails part way leaves
        // no piece of the secret behind.
        let mut secret = Zeroizing::new(vec![0; password.len()]);
        let len = Base64::decode(password.as_bytes(), &mut secret)
            .map_err(|_| backend("keyring: an entry isn't base64"))?
            .len();
        secret.truncate(len);
        self.saw(name);
        Ok(Some(secret))
    }

    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        let user = self.user(name)?;
        self.is_ours()?;
        let password = Zeroizing::new(Base64::encode_string(secret));
        self.credentials.set(SERVICE, &user, &password)?;
        self.saw(name);
        Ok(())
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
        let deleted = self.credentials.delete(SERVICE, &user)?;
        if !deleted {
            self.is_ours()?;
        } else if name == DB_KEY {
            self.knows_ours.store(false, Ordering::SeqCst);
        }
        Ok(deleted)
    }
}

/// Whether the OS keyring can be used now (`keyring_usable`): its store is
/// open, or opens. A keystore that was opened on the keyring stays on it
/// whatever this says later: while the keyring is away its calls fail, and
/// they work again once it is back.
#[must_use]
pub fn keyring_usable() -> bool {
    store::usable()
}

/// The OS keyring, through its platform's store ([`store`]).
struct Native;

/// What a refused access to an entry says: the Keychain would ask the human
/// to allow this program to read an entry another program wrote, or to
/// unlock the Keychain, and it never gets to ask ([`no_prompt`]). So it
/// doesn't advise to answer that question.
const ACCESS_REFUSED: &str = "the Keychain refused this program access to the entry: \
     unlock the Keychain if it is locked; if another program made these keys, start with \
     that program, or give this one a data directory of its own \
     (the daemon configuration guide, The keyring on macOS)";

/// Run a keyring call with the Keychain's prompts off, so a call that
/// would wait on one fails at once (`errSecInteractionNotAllowed`) rather
/// than wait for ever: a daemon has nobody to answer it, under launchd or
/// on any headless Mac. A Keychain entry trusts the program that wrote it,
/// and any other program's read of it asks (the other runtime's, a moved
/// binary's).
///
/// The switch is the whole process's, and the guard turns prompts back on
/// when it is dropped, so calls take it one at a time: no call's guard ends
/// while another call runs. Being the process's, it also holds for any other
/// Keychain call made meanwhile: in a host that embeds this runtime beside
/// the Python keyring, a Python keyring call that comes while a Rust call
/// runs fails at once rather than prompt.
#[cfg(target_os = "macos")]
fn no_prompt<R>(call: impl FnOnce() -> Result<R, KeyStoreError>) -> Result<R, KeyStoreError> {
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _no_prompt =
        security_framework::os::macos::keychain::SecKeychain::disable_user_interaction()
            .map_err(|_| backend("keyring: the Keychain's prompts can't be turned off"))?;
    call()
}

/// Elsewhere the keyring never prompts: the call as it is.
#[cfg(not(target_os = "macos"))]
fn no_prompt<R>(call: impl FnOnce() -> Result<R, KeyStoreError>) -> Result<R, KeyStoreError> {
    call()
}

/// The Keychain's status code (`OSStatus`) a failure carries, if it is one
/// of the Keychain's: a number, never the entry's content.
#[cfg(target_os = "macos")]
fn keychain_status(e: &keyring_core::Error) -> Option<i32> {
    match e {
        keyring_core::Error::PlatformFailure(source)
        | keyring_core::Error::NoStorageAccess(source) => source
            .downcast_ref::<security_framework::base::Error>()
            .map(|e| e.code()),
        _ => None,
    }
}

#[cfg(not(target_os = "macos"))]
fn keychain_status(_: &keyring_core::Error) -> Option<i32> {
    None
}

/// The Keychain's answers to a call that would have asked the human, with
/// its prompts off: interaction not allowed (`errSecInteractionNotAllowed`),
/// interaction required (`errSecInteractionRequired`), or the
/// authorization it would have asked for not given (`errSecAuthFailed`).
const ASKS: [i32; 3] = [-25308, -25315, -25293];

/// Whether `e` is the Keychain refusing a call that would have asked the
/// human: to allow this program access to the entry, or to unlock it.
fn access_refused(e: &keyring_core::Error) -> bool {
    keychain_status(e).is_some_and(|code| ASKS.contains(&code))
}

/// A keyring failure by its kind only: some carry the entry's bytes.
#[allow(clippy::needless_pass_by_value)] // a `map_err` callback
fn failed(e: keyring_core::Error) -> KeyStoreError {
    if access_refused(&e) {
        return KeyStoreError::Backend(format!("keyring: {ACCESS_REFUSED}"));
    }
    if let Some(code) = keychain_status(&e) {
        return KeyStoreError::Backend(format!("keyring: the Keychain failed (OSStatus {code})"));
    }
    let kind = match e {
        keyring_core::Error::PlatformFailure(_) => "the keyring failed",
        keyring_core::Error::NoStorageAccess(_) => "the keyring is locked or unavailable",
        keyring_core::Error::BadEncoding(_) => "an entry isn't text",
        keyring_core::Error::Ambiguous(_) => "an entry is ambiguous",
        keyring_core::Error::NoDefaultStore => "no usable keyring",
        _ => "the keyring refused the request",
    };
    KeyStoreError::Backend(format!("keyring: {kind}"))
}

/// A password read, as the keystore takes it: none for no entry, a
/// failure by its kind.
fn got(read: keyring_core::Result<String>) -> Result<Option<Zeroizing<String>>, KeyStoreError> {
    match read {
        Ok(password) => Ok(Some(Zeroizing::new(password))),
        Err(keyring_core::Error::NoEntry) => Ok(None),
        Err(e) => Err(failed(e)),
    }
}

/// A deletion, as the keystore takes it: whether there was an entry, a
/// failure by its kind.
fn deleted(deletion: keyring_core::Result<()>) -> Result<bool, KeyStoreError> {
    match deletion {
        Ok(()) => Ok(true),
        Err(keyring_core::Error::NoEntry) => Ok(false),
        Err(e) => Err(failed(e)),
    }
}

/// Each call runs with no Keychain prompt ([`no_prompt`]).
impl Credentials for Native {
    fn get(&self, service: &str, user: &str) -> Result<Option<Zeroizing<String>>, KeyStoreError> {
        no_prompt(|| got(store::with_entry(service, user, Entry::get_password)))
    }

    fn set(&self, service: &str, user: &str, password: &str) -> Result<(), KeyStoreError> {
        no_prompt(|| {
            store::with_entry(service, user, |entry| entry.set_password(password)).map_err(failed)
        })
    }

    fn delete(&self, service: &str, user: &str) -> Result<bool, KeyStoreError> {
        no_prompt(|| deleted(store::with_entry(service, user, Entry::delete_credential)))
    }
}

mod store;

#[cfg(test)]
mod tests;
