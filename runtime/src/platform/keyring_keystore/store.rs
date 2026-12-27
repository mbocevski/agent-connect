//! The platform's keyring store, opened at the first use and again once its
//! connection has ended: the Secret Service on Linux, the Keychain on macOS.
//! They are linked directly: the crate `keyring`, which picks one of them,
//! takes a Secret Service store with zbus 5 (RUSTSEC-2026-0724).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[cfg(target_os = "macos")]
use apple_native_keyring_store::keychain::Store;
use keyring_core::api::CredentialStoreApi as _;
use keyring_core::{Entry, Error, Result};
#[cfg(target_os = "linux")]
use zbus_secret_service_keyring_store::Store;

static STORE: Reopened<Store> = Reopened::new(Store::new);

/// The content type that 0.2 gave an entry, which the store by itself no longer
/// does for a password.
#[cfg(target_os = "linux")]
const MODIFIERS: &[(&str, &str)] = &[("password-content-type", "application/octet-stream")];
#[cfg(target_os = "macos")]
const MODIFIERS: &[(&str, &str)] = &[];

/// Whether a store is open or can be opened now. An open one isn't asked
/// whether its connection still works: the next call finds out, and opens it
/// again or fails.
pub(super) fn usable() -> bool {
    STORE.get().is_ok()
}

/// `call` on the entry of `user` under `service`, whether it exists or not.
/// It may run twice, see [`Reopened::call`].
pub(super) fn with_entry<R>(
    service: &str,
    user: &str,
    call: impl Fn(&Entry) -> Result<R>,
) -> Result<R> {
    let modifiers: HashMap<_, _> = MODIFIERS.iter().copied().collect();
    STORE.call(|store| call(&store.build(service, user, Some(&modifiers))?))
}

/// Whether the connection to the Secret Service may have ended. Its store
/// tells that by the kind of other failures of the platform too, but not of a
/// locked keyring, a missing entry or an ambiguous one. The Keychain has no
/// connection.
fn connection_ended(e: &Error) -> bool {
    cfg!(target_os = "linux") && matches!(e, Error::PlatformFailure(_))
}

/// A store that is opened when a call needs it and none is held.
pub(super) struct Reopened<S> {
    held: Mutex<Option<Arc<S>>>,
    open: fn() -> Result<Arc<S>>,
}

impl<S> Reopened<S> {
    pub(super) const fn new(open: fn() -> Result<Arc<S>>) -> Self {
        let held = Mutex::new(None);
        Self { held, open }
    }

    fn held(&self) -> MutexGuard<'_, Option<Arc<S>>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The store that is held, or a new one. Calls that come meanwhile wait
    /// for it.
    pub(super) fn get(&self) -> Result<Arc<S>> {
        let mut held = self.held();
        if let Some(store) = &*held {
            return Ok(Arc::clone(store));
        }
        let store = (self.open)().map_err(|_| Error::NoDefaultStore)?;
        Ok(Arc::clone(held.insert(store)))
    }

    /// Hold `ended` no longer, if another call hasn't replaced it already.
    fn forget(&self, ended: &Arc<S>) {
        self.held().take_if(|held| Arc::ptr_eq(held, ended));
    }

    /// `call` on the store. If its connection may have ended, the store is
    /// opened again and `call` runs once more: each call of the keystore gives
    /// the same result when it has run before, but for a deletion, which may
    /// then say that there was nothing.
    ///
    /// # Errors
    ///
    /// `call`'s, or [`Error::NoDefaultStore`] if no store opens.
    pub(super) fn call<R>(&self, call: impl Fn(&S) -> Result<R>) -> Result<R> {
        let store = self.get()?;
        let first = call(&store);
        if !first.as_ref().is_err_and(connection_ended) {
            return first;
        }
        self.forget(&store);
        let again = self.get()?;
        let second = call(&again);
        if second.as_ref().is_err_and(connection_ended) {
            self.forget(&again);
        }
        second
    }
}
