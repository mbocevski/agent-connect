//! Which epochs' keys are in the store, over both stores and thousands of
//! epochs. That a group enters its epochs here is in `group`'s tests.

use proptest::prelude::*;

use super::*;
use crate::provider::sealed::Backend as _;
use crate::provider::{MemoryStore, SqliteStore};
use crate::rng::Rng;

const GID: &[u8] = b"group-id-16bytes";

fn key(epoch: u64) -> ResyncKey {
    ResyncKey::new(
        &Rng::for_test(&format!("resync-key-{epoch}"))
            .array()
            .unwrap(),
    )
}

/// Enters `epochs` one after the other, all with the same key, since drawing
/// one takes longer than storing it.
fn enter_all<S: Store>(store: &S, gid: &[u8], epochs: impl IntoIterator<Item = u64>) {
    let key = key(0);
    for epoch in epochs {
        enter(store, gid, epoch, &key).unwrap();
    }
}

fn kept_at(entered: impl IntoIterator<Item = u64>, current: u64) -> BTreeSet<u64> {
    entered.into_iter().filter(|e| keeps(*e, current)).collect()
}

#[test]
fn exactly_the_keys_the_rule_names_are_there() {
    for start in [0, 1003] {
        let store = MemoryStore::new();
        for epoch in start..=20_000 {
            enter_all(&store, GID, [epoch]);
            if epoch % 1499 == 0 {
                let kept = epochs(&store, GID).unwrap();
                assert_eq!(kept, kept_at(start..=epoch, epoch), "{epoch}");
            }
        }
        assert_eq!(first(&store, GID).unwrap(), Some(start));
    }
}

fn a_store<S: Store>(store: &S) {
    assert_eq!(first(store, GID).unwrap(), None);
    for epoch in 3..=5 {
        enter(store, GID, epoch, &key(epoch)).unwrap();
    }
    assert_eq!(first(store, GID).unwrap(), Some(3));
    assert_eq!(epochs(store, GID).unwrap(), BTreeSet::from([3, 4, 5]));
    let bytes = |e| get(store, GID, e).unwrap().map(|k| *k.as_bytes());
    assert_eq!(bytes(4), Some(*key(4).as_bytes()));
    assert_ne!(bytes(4), bytes(5));
    assert_eq!(bytes(6), None);
    let held = |e| holds(store, GID, e).unwrap();
    assert!(held(3) && held(5) && !held(2) && !held(6));
    // An epoch of the same number in another fork: its key takes the place.
    enter(store, GID, 5, &key(50)).unwrap();
    assert_eq!(bytes(5), Some(*key(50).as_bytes()));
    // After a gap everything that ended meanwhile goes: only 4 is kept for
    // four times as long.
    enter(store, GID, 5 + KEPT_EPOCHS, &key(0)).unwrap();
    let left = BTreeSet::from([4, 5 + KEPT_EPOCHS]);
    assert_eq!(epochs(store, GID).unwrap(), left);
    // Other groups', also one whose id begins with this one's.
    let longer = [GID, &[0; 8]].concat();
    let others = [b"group-id-16bytet".as_slice(), &longer];
    for gid in others {
        enter(store, gid, 7, &key(7)).unwrap();
    }
    assert_eq!(epochs(store, GID).unwrap(), left);
    delete(store, GID).unwrap();
    assert!(epochs(store, GID).unwrap().is_empty());
    assert_eq!(first(store, GID).unwrap(), None);
    for gid in others {
        assert_eq!(epochs(store, gid).unwrap(), BTreeSet::from([7]));
        assert_eq!(first(store, gid).unwrap(), Some(7));
    }
}

#[test]
fn both_stores_keep_find_and_delete_them() {
    a_store(&MemoryStore::new());
    a_store(&SqliteStore::open_in_memory().unwrap());
}

/// A damaged record is an error where it is used, and none where an epoch is
/// entered: that would keep the instance out of the group.
#[test]
fn a_damaged_record_stops_no_epoch() {
    let store = MemoryStore::new();
    enter_all(&store, GID, 0..3);
    store.put_record(&key_of(GID, 1), Some(b"short")).unwrap();
    store.put_record(&key_of(GID, 2), Some(b"short")).unwrap();
    store.put_record(&first_of(GID), Some(b"short")).unwrap();
    assert_eq!(get(&store, GID, 1).err(), Some(corrupt()));
    assert_eq!(first(&store, GID), Err(corrupt()));
    enter_all(&store, GID, 3..5);
    assert_eq!(
        epochs(&store, GID).unwrap(),
        BTreeSet::from([0, 1, 2, 3, 4])
    );
}

proptest! {
    /// What [`ending_at`] says of an epoch is what [`keeps`] does there.
    #[test]
    fn a_key_ends_where_the_rule_says(epoch in 1..=1u64 << 53, t in 0u32..41) {
        for ended in ending_at(epoch) {
            prop_assert!(keeps(ended, epoch - 1) && !keeps(ended, epoch), "{}", ended);
        }
        // And the other way round: an epoch 2^t divides ends once.
        let kept = (epoch >> t << t).max(1);
        let end = kept + (KEPT_EPOCHS << kept.trailing_zeros());
        prop_assert!(ending_at(end).any(|e| e == kept));
        prop_assert!(!ending_at(end - 1).any(|e| e == kept));
    }
}
