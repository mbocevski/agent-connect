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
        enter(store, gid, epoch, &key, None).unwrap();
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
        enter(store, GID, epoch, &key(epoch), None).unwrap();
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
    enter(store, GID, 5, &key(50), None).unwrap();
    assert_eq!(bytes(5), Some(*key(50).as_bytes()));
    // After a gap everything that ended meanwhile goes: only 4 is kept for
    // four times as long.
    enter(store, GID, 5 + KEPT_EPOCHS, &key(0), None).unwrap();
    let left = BTreeSet::from([4, 5 + KEPT_EPOCHS]);
    assert_eq!(epochs(store, GID).unwrap(), left);
    // Other groups', also one whose id begins with this one's.
    let longer = [GID, &[0; 8]].concat();
    let others = [b"group-id-16bytet".as_slice(), &longer];
    for gid in others {
        enter(store, gid, 7, &key(7), None).unwrap();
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
    /// What [`ending_at`] says of an epoch is what [`keeps`] does there. The key of
    /// an epoch that 2^52 divides ends in none that 64 bits can name.
    #[test]
    fn a_key_ends_where_the_rule_says(epoch in 1..1u64 << 52, t in 0u32..41) {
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

/// In an unconfirmed group the keys up to the last confirmed epoch stay as they
/// were in it, however far the group goes: a fork can have any length.
#[test]
fn an_unconfirmed_group_ends_no_confirmed_key() {
    let store = &MemoryStore::new();
    let gid = b"unconfirmed";
    let go = |epoch, confirmed| enter(store, gid, epoch, &key(epoch), confirmed).unwrap();
    for epoch in 0..=9 {
        go(epoch, None);
    }
    let old: BTreeSet<u64> = (0..=9).collect();
    // It came back in another epoch, and went on from there.
    let back = 12;
    for epoch in back..back + KEPT_EPOCHS + 3 {
        go(epoch, Some(9));
    }
    let now = back + KEPT_EPOCHS + 2;
    let held = epochs(store, gid).unwrap();
    assert!(held.is_superset(&old));
    // Those of the fork go by their age.
    assert!(!held.contains(&13) && held.contains(&12) && held.contains(&15));
    assert_eq!(first(store, gid).unwrap(), Some(0));
    // A second return far ahead.
    go(now + 2 * KEPT_EPOCHS, Some(9));
    assert!(epochs(store, gid).unwrap().is_superset(&old));

    confirm(store, gid, back, now).unwrap();
    assert_eq!(first(store, gid).unwrap(), Some(back));
    let held = epochs(store, gid).unwrap();
    assert!(
        held.iter().all(|e| keeps(*e, now)),
        "all go by their age again"
    );
    assert!(held.contains(&0) && !held.contains(&9));
}
