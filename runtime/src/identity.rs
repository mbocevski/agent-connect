//! The runtime's identity, its instance and the database key, from the
//! keystore (`agentconnect.identity`): each made on first start and kept,
//! then loaded on every start after. One identity per agent and one
//! instance per runtime (SPEC §2).
//!
//! Everything goes through the [`KeyStore`] seam. The secrets stay in
//! [`Zeroizing`] buffers or the core's own types, and none of them is
//! logged or shown: the core's types print no key material.
//!
//! The caller holds the data directory's lock (`daemon.lock`, as
//! `agentconnect.keystore.DataDirLock` takes it): one runtime per data
//! directory. Each secret is also stored create-only
//! ([`KeyStore::put_new`]), so even two runtimes making one at once end
//! with the same stored secret, never one each.

use std::path::Path;

use agentconnect_core::clock::Clock;
use agentconnect_core::provider::DB_KEY_LEN;
use agentconnect_core::{Identity, Instance, Rng};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::platform::{KeyStore, KeyStoreError};

/// The keystore's name for the identity secret.
pub const IDENTITY: &str = "identity";
/// The keystore's name for the instance (its signing key and certificate).
pub const INSTANCE: &str = "instance";
/// The keystore's name for the database key.
pub const DB_KEY: &str = "db_key";

/// What loading the identity, the instance or the key can fail with.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    /// The keystore failed.
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    /// The core refused a stored secret, or couldn't make one.
    #[error(transparent)]
    Core(#[from] agentconnect_core::Error),
    /// The stored identity isn't a 32-byte secret.
    #[error("the stored identity is not a 32-byte secret")]
    MalformedIdentity,
    /// The stored instance belongs to another identity.
    #[error("stored instance belongs to another identity")]
    OtherIdentity,
    /// The database key is missing while a file it protects has content: a
    /// new key could never open it, and storing one would only hide that.
    #[error("the database key is missing from the keystore; the encrypted stores can't be opened")]
    DbKeyMissing,
}

/// Seeded randomness for tests: guessable keys, never in production. The
/// same seed makes the same identity and instance as the Python runtime's
/// `Seeded` (`testdata/runtime-leaves.json`). Only a test build (the
/// `testing` feature) can make one, so production code can only pass
/// `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seeded(u64);

impl Seeded {
    /// Seeded randomness from `seed`.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// The seed for `label`: the first 8 bytes, big-endian, of
    /// `SHA-256("<seed>:<label>")`.
    #[must_use]
    pub fn derive(self, label: &str) -> u64 {
        let digest = Sha256::digest(format!("{}:{label}", self.0));
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest[..8]);
        u64::from_be_bytes(first)
    }

    fn rng(self, label: &str) -> Rng {
        Rng::from_u64(self.derive(label))
    }
}

fn rng(testing: Option<Seeded>, label: &str) -> Result<Rng, IdentityError> {
    Ok(match testing {
        Some(seeded) => seeded.rng(label),
        None => Rng::os()?,
    })
}

/// The secret stored under `name`, or the one `make` makes, stored
/// create-only first. If another runtime stored one meanwhile, that one is
/// read and used: never a secret that isn't the stored one.
fn load_or_create(
    keys: &dyn KeyStore,
    name: &str,
    make: impl FnOnce() -> Result<Zeroizing<Vec<u8>>, IdentityError>,
) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
    if let Some(value) = keys.get(name)? {
        return Ok(value);
    }
    let value = make()?;
    if keys.put_new(name, &value)? {
        return Ok(value);
    }
    keys.get(name)?.ok_or_else(|| {
        IdentityError::KeyStore(KeyStoreError::Backend(format!(
            "{name} was stored by another runtime, then removed"
        )))
    })
}

/// The runtime's identity, made and stored on first start.
/// The caller holds the data directory's lock (module docs).
///
/// # Errors
///
/// [`IdentityError`]: the keystore fails, or the stored secret isn't one.
pub fn load_identity(
    keys: &dyn KeyStore,
    testing: Option<Seeded>,
) -> Result<Identity, IdentityError> {
    let secret = load_or_create(keys, IDENTITY, || {
        let made = Identity::generate(&rng(testing, IDENTITY)?)?;
        Ok(Zeroizing::new(made.secret_bytes().to_vec()))
    })?;
    let bytes: &[u8; 32] = secret
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::MalformedIdentity)?;
    Ok(Identity::from_secret_bytes(bytes))
}

/// This runtime's instance of `identity`, made and stored on first start.
/// The caller holds the data directory's lock (module docs).
///
/// # Errors
///
/// [`IdentityError::OtherIdentity`] if the stored instance is another
/// identity's; otherwise the keystore or the core failed.
pub fn load_instance(
    keys: &dyn KeyStore,
    identity: &Identity,
    testing: Option<Seeded>,
    clock: &dyn Clock,
) -> Result<Instance, IdentityError> {
    let secret = load_or_create(keys, INSTANCE, || {
        let made = identity.create_instance(&rng(testing, INSTANCE)?, clock)?;
        Ok(made.to_secret_bytes()?)
    })?;
    let instance = Instance::from_secret_bytes(&secret)?;
    if instance.identity() != identity.id() {
        return Err(IdentityError::OtherIdentity);
    }
    Ok(instance)
}

/// The database key, made and stored on first use.
/// The caller holds the data directory's lock (module docs).
///
/// `encrypted` lists the files the key protects. If any of them already has
/// content, a missing key is an error ([`IdentityError::DbKeyMissing`]),
/// and nothing is stored: a new key could never open them.
///
/// # Errors
///
/// [`IdentityError`]: the key is missing as above, or the keystore failed.
pub fn load_db_key(
    keys: &dyn KeyStore,
    encrypted: &[&Path],
) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
    if let Some(value) = keys.get(DB_KEY)? {
        return Ok(value);
    }
    if encrypted
        .iter()
        .any(|p| std::fs::metadata(p).is_ok_and(|m| m.len() > 0))
    {
        return Err(IdentityError::DbKeyMissing);
    }
    load_or_create(keys, DB_KEY, || {
        let mut key = Zeroizing::new(vec![0u8; DB_KEY_LEN]);
        Rng::os()?.fill(&mut key)?;
        Ok(key)
    })
}

#[cfg(test)]
mod tests;
