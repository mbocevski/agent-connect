use std::time::Duration;

use agentconnect_core::clock::FakeClock;

use super::*;
use crate::platform::MemoryKeyStore;

fn clock() -> FakeClock {
    FakeClock::new(Duration::from_hours(482_136))
}

#[test]
fn an_identity_is_made_once_then_loaded() {
    let keys = MemoryKeyStore::new();
    let made = load_identity(&keys, Some(Seeded::new(1))).unwrap();
    assert!(keys.get(IDENTITY).unwrap().is_some());
    // Another seed, or none, finds the stored one: it is never made again.
    assert_eq!(
        load_identity(&keys, Some(Seeded::new(2))).unwrap().id(),
        made.id()
    );
    assert_eq!(load_identity(&keys, None).unwrap().id(), made.id());
}

#[test]
fn without_a_seed_identities_differ() {
    let (a, b) = (MemoryKeyStore::new(), MemoryKeyStore::new());
    let one = load_identity(&a, None).unwrap();
    let two = load_identity(&b, None).unwrap();
    assert_ne!(one.id(), two.id());
}

#[test]
fn a_stored_identity_that_isnt_a_secret_is_refused() {
    let keys = MemoryKeyStore::new();
    keys.put(IDENTITY, &[7; 31]).unwrap();
    assert!(matches!(
        load_identity(&keys, None),
        Err(IdentityError::MalformedIdentity)
    ));
}

#[test]
fn an_instance_is_made_once_and_must_be_the_identitys() {
    let clock = clock();
    let keys = MemoryKeyStore::new();
    let identity = load_identity(&keys, Some(Seeded::new(3))).unwrap();
    let made = load_instance(&keys, &identity, Some(Seeded::new(3)), &clock).unwrap();
    assert_eq!(made.identity(), identity.id());
    let again = load_instance(&keys, &identity, None, &clock).unwrap();
    assert_eq!(
        again.cert().instance_id_hex(),
        made.cert().instance_id_hex()
    );
    // Another identity's instance, stored here, is refused.
    let other = MemoryKeyStore::new();
    let stranger = load_identity(&other, Some(Seeded::new(4))).unwrap();
    assert!(matches!(
        load_instance(&keys, &stranger, None, &clock),
        Err(IdentityError::OtherIdentity)
    ));
}

#[test]
fn a_db_key_is_made_only_while_nothing_it_would_protect_has_content() {
    let dir = tempfile::tempdir().unwrap();
    let (empty, full, missing) = (
        dir.path().join("empty"),
        dir.path().join("full"),
        dir.path().join("missing"),
    );
    std::fs::write(&empty, b"").unwrap();
    std::fs::write(&full, b"x").unwrap();

    let keys = MemoryKeyStore::new();
    let made = load_db_key(&keys, &[&empty, &missing]).unwrap();
    assert_eq!(made.len(), DB_KEY_LEN);
    assert_eq!(
        *load_db_key(&keys, &[&full]).unwrap(),
        *made,
        "a stored key is kept"
    );

    // A file with content and no key: refused, and no key is written.
    let fresh = MemoryKeyStore::new();
    assert!(matches!(
        load_db_key(&fresh, &[&empty, &full]),
        Err(IdentityError::DbKeyMissing)
    ));
    assert!(fresh.get(DB_KEY).unwrap().is_none());
}

#[test]
fn seeds_derive_per_label() {
    let s = Seeded::new(359);
    assert_ne!(s.derive(IDENTITY), s.derive(INSTANCE));
    assert_eq!(s.derive(IDENTITY), Seeded::new(359).derive(IDENTITY));
    assert_ne!(s.derive(IDENTITY), Seeded::new(360).derive(IDENTITY));
}

/// Two runtimes on one keystore, both starting for the first time at once:
/// both look before either stores. Each must end with the stored key, not
/// one of its own that a restart would never find.
#[test]
fn two_first_starts_at_once_end_with_the_stored_key() {
    struct BothMiss {
        inner: MemoryKeyStore,
        gate: std::sync::Barrier,
        first: std::sync::atomic::AtomicUsize,
    }
    impl KeyStore for BothMiss {
        fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
            let got = self.inner.get(name);
            // Each thread's first look waits for the other's.
            if self.first.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 2 {
                self.gate.wait();
            }
            got
        }
        fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
            self.inner.put(name, secret)
        }
        fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool, KeyStoreError> {
            self.inner.put_new(name, secret)
        }
        fn delete(&self, name: &str) -> Result<bool, KeyStoreError> {
            self.inner.delete(name)
        }
    }
    let race = || BothMiss {
        inner: MemoryKeyStore::new(),
        gate: std::sync::Barrier::new(2),
        first: std::sync::atomic::AtomicUsize::new(0),
    };

    let keys = race();
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| load_db_key(&keys, &[]).unwrap());
        let b = s.spawn(|| load_db_key(&keys, &[]).unwrap());
        (a.join().unwrap(), b.join().unwrap())
    });
    let stored = keys.inner.get(DB_KEY).unwrap().unwrap();
    assert_eq!(*a, *stored);
    assert_eq!(*b, *stored);

    let keys = race();
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| load_identity(&keys, None).unwrap().id());
        let b = s.spawn(|| load_identity(&keys, None).unwrap().id());
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_eq!(a, b);
    let stored = keys.inner.get(IDENTITY).unwrap().unwrap();
    let stored: &[u8; 32] = stored.as_slice().try_into().unwrap();
    assert_eq!(Identity::from_secret_bytes(stored).id(), a);
}

/// Another runtime stored the key between this one's look and its own
/// create-only store, then removed it before this one read it: an error,
/// never a key this runtime made but didn't store.
#[test]
fn a_key_stored_then_removed_by_another_runtime_is_an_error() {
    struct Vanishing;
    impl KeyStore for Vanishing {
        fn get(&self, _name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
            Ok(None)
        }
        fn put(&self, _name: &str, _secret: &[u8]) -> Result<(), KeyStoreError> {
            Ok(())
        }
        fn put_new(&self, _name: &str, _secret: &[u8]) -> Result<bool, KeyStoreError> {
            Ok(false)
        }
        fn delete(&self, _name: &str) -> Result<bool, KeyStoreError> {
            Ok(false)
        }
    }
    let err = load_identity(&Vanishing, Some(Seeded::new(7))).unwrap_err();
    assert!(
        matches!(&err, IdentityError::KeyStore(KeyStoreError::Backend(m)) if m.contains("then removed")),
        "{err:?}"
    );
}
