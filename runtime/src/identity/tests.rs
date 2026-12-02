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
    let made = load_identity(&keys, Some(Seeded(1))).unwrap();
    assert!(keys.get(IDENTITY).unwrap().is_some());
    // Another seed, or none, finds the stored one: it is never made again.
    assert_eq!(
        load_identity(&keys, Some(Seeded(2))).unwrap().id(),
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
    let identity = load_identity(&keys, Some(Seeded(3))).unwrap();
    let made = load_instance(&keys, &identity, Some(Seeded(3)), &clock).unwrap();
    assert_eq!(made.identity(), identity.id());
    let again = load_instance(&keys, &identity, None, &clock).unwrap();
    assert_eq!(
        again.cert().instance_id_hex(),
        made.cert().instance_id_hex()
    );
    // Another identity's instance, stored here, is refused.
    let other = MemoryKeyStore::new();
    let stranger = load_identity(&other, Some(Seeded(4))).unwrap();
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
    let s = Seeded(359);
    assert_ne!(s.derive(IDENTITY), s.derive(INSTANCE));
    assert_eq!(s.derive(IDENTITY), Seeded(359).derive(IDENTITY));
    assert_ne!(s.derive(IDENTITY), Seeded(360).derive(IDENTITY));
}
