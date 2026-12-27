//! The platform's keyring store, opened once per process: the Secret Service on
//! Linux, the Keychain on macOS. They are linked directly: the crate `keyring`,
//! which picks one of them, takes a Secret Service store with zbus 5
//! (RUSTSEC-2026-0724).

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

#[cfg(target_os = "macos")]
use apple_native_keyring_store::keychain::Store;
use keyring_core::api::CredentialStoreApi as _;
use keyring_core::{Entry, Error, Result};
#[cfg(target_os = "linux")]
use zbus_secret_service_keyring_store::Store;

/// The store, or why it didn't open: tried once, at the first use.
static STORE: LazyLock<Result<Arc<Store>>> = LazyLock::new(Store::new);

/// The content type that 0.2 gave an entry, which the store by itself no longer
/// does for a password.
#[cfg(target_os = "linux")]
const MODIFIERS: &[(&str, &str)] = &[("password-content-type", "application/octet-stream")];
#[cfg(target_os = "macos")]
const MODIFIERS: &[(&str, &str)] = &[];

/// Whether the store opened.
pub(super) fn usable() -> bool {
    STORE.is_ok()
}

/// The entry of `user` under `service`, whether it exists or not.
pub(super) fn entry(service: &str, user: &str) -> Result<Entry> {
    let store = STORE.as_ref().map_err(|_| Error::NoDefaultStore)?;
    let modifiers: HashMap<_, _> = MODIFIERS.iter().copied().collect();
    store.build(service, user, Some(&modifiers))
}
