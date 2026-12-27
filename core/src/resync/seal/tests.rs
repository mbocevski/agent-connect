use std::collections::BTreeMap;

use proptest::prelude::*;

use super::*;
use crate::resync::MAX_LEAVES;
use crate::resync::tests::{Setup, refused, setup};
use crate::rng::Rng;

/// The epoch the requests here name.
const EPOCH: u64 = 7;

/// A request, its envelope's fields and the keys it is sealed for.
struct Sealed {
    s: Setup,
    request: ResyncRequest,
    sender: String,
    keys: Vec<(u64, ResyncKey)>,
    ct: Vec<u8>,
    /// No key may be asked for.
    no_lookup: bool,
}

fn new_key(rng: &Rng) -> ResyncKey {
    ResyncKey::new(&rng.array().unwrap())
}

fn sealed(label: &str) -> Sealed {
    let s = setup(label);
    let request = s.request();
    assert_eq!(request.epoch, EPOCH);
    let sender = s.instance.mailbox_id();
    let keys: Vec<_> = epochs_to_name(2, EPOCH, |_| true)
        .into_iter()
        .map(|epoch| (epoch, new_key(&s.rng)))
        .collect();
    assert_eq!(keys.len(), 6);
    let outer = Outer {
        group_id: &request.group_id,
        epoch: EPOCH,
        sender: &sender,
    };
    let ct = seal_request(&s.rng, &outer, &keys, &request).unwrap();
    Sealed {
        s,
        request,
        sender,
        keys,
        ct,
        no_lookup: false,
    }
}

impl Sealed {
    fn outer(&self) -> Outer<'_> {
        Outer {
            group_id: &self.request.group_id,
            epoch: EPOCH,
            sender: &self.sender,
        }
    }

    fn key_of(&self, epoch: u64) -> Option<ResyncKey> {
        assert!(!self.no_lookup, "asked for the key of {epoch}");
        let found = self.keys.iter().find(|(e, _)| *e == epoch);
        found.map(|(_, key)| key.clone())
    }

    fn open(&self, ct: &[u8]) -> Result<Option<ResyncRequest>> {
        open_request(&self.outer(), |e| self.key_of(e), ct)
    }
}

#[test]
fn whoever_shared_one_of_the_epochs_opens_it() {
    let t = sealed("seal-open");
    for (epoch, key) in &t.keys {
        let only = |e| (e == *epoch).then(|| key.clone());
        let read = open_request(&t.outer(), only, &t.ct).unwrap();
        assert_eq!(read.as_ref(), Some(&t.request), "epoch {epoch}");
    }
    // The keys of a fork, of other epochs, or none.
    let fork: BTreeMap<u64, _> = t
        .keys
        .iter()
        .map(|(e, _)| (*e, new_key(&t.s.rng)))
        .collect();
    assert_eq!(
        open_request(&t.outer(), |e| fork.get(&e).cloned(), &t.ct),
        Ok(None)
    );
    assert_eq!(open_request(&t.outer(), |_| None, &t.ct), Ok(None));
    // A member that was in the fork for a while still opens it with the
    // older ones.
    let mixed = |e| {
        if e > 3 {
            fork.get(&e).cloned()
        } else {
            t.key_of(e)
        }
    };
    assert_eq!(
        open_request(&t.outer(), mixed, &t.ct),
        Ok(Some(t.request.clone()))
    );
}

/// A key of one epoch doesn't open the entry of another.
#[test]
fn each_entry_is_of_its_own_epoch() {
    let t = sealed("seal-epochs");
    let next = |e| t.key_of(if e == 2 { EPOCH } else { e - 1 });
    assert_eq!(open_request(&t.outer(), next, &t.ct), Ok(None));
}

#[test]
fn another_group_epoch_or_sender_doesnt_open_it() {
    let t = sealed("seal-bound");
    let other_group = t.s.rng.array().unwrap();
    let clock = crate::clock::FakeClock::default();
    let other = t.s.identity.create_instance(&t.s.rng, &clock).unwrap();
    let other = other.mailbox_id();
    let key_of = |e| t.key_of(e);
    let group = Outer {
        group_id: &other_group,
        ..t.outer()
    };
    assert_eq!(open_request(&group, key_of, &t.ct), Ok(None));
    let sender = Outer {
        sender: &other,
        ..t.outer()
    };
    assert_eq!(open_request(&sender, key_of, &t.ct), Ok(None));
    for epoch in [EPOCH - 1, EPOCH + 1] {
        let outer = Outer { epoch, ..t.outer() };
        refused(open_request(&outer, key_of, &t.ct), "epochs");
    }
}

/// Each byte is bound: the version, the list of epochs, every sealed key and
/// the request. A changed entry spoils only itself.
#[test]
fn a_changed_byte_never_gives_another_request() {
    let t = sealed("seal-tamper");
    let entries = 2 + t.keys.len() * ENTRY_LEN;
    for at in (0..entries + 40).chain([t.ct.len() - 1]) {
        let mut ct = t.ct.clone();
        ct[at] ^= 1;
        let in_entry = at.checked_sub(2).map(|i| i % ENTRY_LEN);
        match t.open(&ct) {
            Err(Error::UnsupportedVersion) => assert_eq!(at, 0),
            Err(Error::InvalidResyncRequest("epochs")) => assert!(at < entries, "{at}"),
            Err(Error::InvalidResyncRequest("seal")) => assert!(at >= entries, "{at}"),
            Ok(Some(read)) => {
                assert_eq!(read, t.request);
                assert!(at < entries && in_entry.unwrap() >= 8, "{at}");
                // The entry itself is spoiled.
                let epoch = t.keys[(at - 2) / ENTRY_LEN].0;
                let only = |e| if e == epoch { t.key_of(e) } else { None };
                assert_eq!(open_request(&t.outer(), only, &ct), Ok(None), "{at}");
            }
            Ok(None) => assert!(at < entries && (at == 1 || in_entry.unwrap() < 8), "{at}"),
            Err(e) => panic!("{at}: {e:?}"),
        }
    }
}

/// A sender that seals nonsense for one epoch can't keep a member with that
/// key from reading the request with another.
#[test]
fn every_named_epoch_is_tried() {
    let t = sealed("seal-tried");
    let mut ct = t.ct.clone();
    let bound = t
        .outer()
        .bound(&t.keys.iter().map(|(e, _)| *e).collect::<Vec<_>>())
        .unwrap();
    // The first entry opens, to a key that isn't the request's.
    let nonce = t.s.rng.array().unwrap();
    let wrong: [u8; 32] = t.s.rng.array().unwrap();
    let entry = aead_seal(
        t.keys[0].1.0.as_bytes(),
        &nonce,
        &key_aad(&bound, EPOCH),
        &wrong,
    )
    .unwrap();
    ct[10..22].copy_from_slice(&nonce);
    ct[22..2 + ENTRY_LEN].copy_from_slice(&entry);
    assert_eq!(t.open(&ct), Ok(Some(t.request.clone())));
    // A member that has only that key knows that somebody cheated.
    let first = |e| (e == EPOCH).then(|| t.keys[0].1.clone());
    refused(open_request(&t.outer(), first, &ct), "seal");
    // With a wrong key in every entry it is a bad request for everybody.
    for (i, (epoch, key)) in t.keys.iter().enumerate() {
        let entry = aead_seal(key.0.as_bytes(), &nonce, &key_aad(&bound, *epoch), &wrong).unwrap();
        let at = 2 + i * ENTRY_LEN + 8;
        ct[at..at + NONCE_LEN].copy_from_slice(&nonce);
        ct[at + NONCE_LEN..at + ENTRY_LEN - 8].copy_from_slice(&entry);
    }
    refused(t.open(&ct), "seal");
}

/// After a fork in which both sides went on, both have epochs of the same
/// numbers with different keys: the ones from before it still open it.
#[test]
fn a_fork_in_which_both_sides_went_on() {
    let t = sealed("seal-two-sided-fork");
    for fork in [1, 8, 100, 1000] {
        let (first, shared) = (5000, 3);
        let epoch = first + shared - 1 + fork;
        let request = t.s.with(|f| f.epoch = epoch);
        let named = epochs_to_name(first, epoch, |e| keeps(e, epoch));
        let keys: Vec<_> = named.iter().map(|e| (*e, new_key(&t.s.rng))).collect();
        let outer = Outer { epoch, ..t.outer() };
        let ct = seal_request(&t.s.rng, &outer, &keys, &request).unwrap();
        let honest: BTreeMap<u64, ResyncKey> = keys
            .iter()
            .map(|(e, key)| {
                let shared_epoch = *e < first + shared;
                let key = if shared_epoch {
                    key.clone()
                } else {
                    new_key(&t.s.rng)
                };
                (*e, key)
            })
            .collect();
        let read = open_request(&outer, |e| honest.get(&e).cloned(), &ct);
        assert_eq!(read, Ok(Some(request)), "a fork of {fork}");
        let later = |e| {
            if e < first + shared {
                None
            } else {
                honest.get(&e).cloned()
            }
        };
        assert_eq!(
            open_request(&outer, later, &ct),
            Ok(None),
            "a fork of {fork}"
        );
    }
}

/// Whoever can open a request can seal it again. It stays one request: its
/// digest is of what is inside.
#[test]
fn sealed_again_it_is_the_same_request() {
    let t = sealed("seal-again");
    let clock = crate::clock::FakeClock::default();
    let mut sealed = std::collections::BTreeSet::new();
    let mut digests = std::collections::BTreeSet::new();
    for i in 0..5 {
        let other = t.s.identity.create_instance(&t.s.rng, &clock).unwrap();
        let mailbox = other.mailbox_id();
        let outer = Outer {
            sender: if i < 2 { &t.sender } else { &mailbox },
            ..t.outer()
        };
        let ct = seal_request(&t.s.rng, &outer, &t.keys, &t.request).unwrap();
        let read = open_request(&outer, |e| t.key_of(e), &ct).unwrap().unwrap();
        sealed.insert(ct);
        digests.insert(read.digest());
    }
    assert_eq!((sealed.len(), digests.len()), (5, 1));
}

#[test]
fn entries_cant_be_taken_out_or_put_in() {
    let t = sealed("seal-entries");
    // Without the last entry, the count changed with it.
    let mut fewer = t.ct.clone();
    fewer[1] -= 1;
    let last = 2 + (t.keys.len() - 1) * ENTRY_LEN;
    fewer.drain(last..last + ENTRY_LEN);
    fewer.resize(t.ct.len(), 0);
    assert_eq!(t.open(&fewer), Ok(None));
    // The same request sealed again: an entry of the one in the other.
    let again = seal_request(&t.s.rng, &t.outer(), &t.keys, &t.request).unwrap();
    let mut mixed = again.clone();
    mixed[2..2 + ENTRY_LEN].copy_from_slice(&t.ct[2..2 + ENTRY_LEN]);
    let first = |e| (e == EPOCH).then(|| t.keys[0].1.clone());
    refused(open_request(&t.outer(), first, &mixed), "seal");
}

/// The list of epochs is bound as a whole: a change to one that the member
/// has no key for, in an order that is still right, is seen too.
#[test]
fn the_list_of_epochs_is_bound() {
    let t = sealed("seal-list");
    let request = t.s.with(|f| f.epoch = 100);
    let keys = [100, 60, 20].map(|e| (e, new_key(&t.s.rng)));
    let outer = Outer {
        epoch: 100,
        ..t.outer()
    };
    let ct = seal_request(&t.s.rng, &outer, &keys, &request).unwrap();
    let first = |e| (e == 100).then(|| keys[0].1.clone());
    assert_eq!(open_request(&outer, first, &ct), Ok(Some(request)));
    let mut moved = ct;
    let at = 2 + ENTRY_LEN + 7;
    assert_eq!(moved[at], 60);
    moved[at] = 61;
    assert_eq!(open_request(&outer, first, &moved), Ok(None));
}

#[test]
fn every_seal_has_nonces_of_its_own() {
    let t = sealed("seal-nonces");
    let again = seal_request(&t.s.rng, &t.outer(), &t.keys, &t.request).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for ct in [&t.ct, &again] {
        for i in 0..t.keys.len() {
            let at = 2 + i * ENTRY_LEN + 8;
            assert!(seen.insert(ct[at..at + NONCE_LEN].to_vec()));
        }
        let at = 2 + t.keys.len() * ENTRY_LEN;
        assert!(seen.insert(ct[at..at + NONCE_LEN].to_vec()));
    }
    assert_eq!(seen.len(), 2 * (t.keys.len() + 1));
    let commit = |rng: &Rng| {
        let key = &t.keys[0].1;
        seal_for_commit(rng, t.outer().group_id, 9, key, &t.request).unwrap()
    };
    assert_ne!(
        commit(&t.s.rng)[1..=NONCE_LEN],
        commit(&t.s.rng)[1..=NONCE_LEN]
    );
}

/// The relay sees neither who asks nor how many leaves it may have.
#[test]
fn a_sealed_request_shows_a_size_of_two_and_no_identity() {
    let t = sealed("seal-size");
    let named: Vec<_> = (0..MAX_EPOCHS as u64)
        .rev()
        .map(|e| (e, new_key(&t.s.rng)))
        .collect();
    let seal = |request: &ResyncRequest, keys: &[(u64, ResyncKey)]| {
        let outer = Outer {
            epoch: request.epoch,
            ..t.outer()
        };
        let ct = seal_request(&t.s.rng, &outer, keys, request).unwrap();
        let commit = seal_for_commit(&t.s.rng, outer.group_id, 99, &keys[0].1, request).unwrap();
        for sealed in [&ct, &commit] {
            for secret in [
                request.key_package.as_slice(),
                t.s.identity.id().as_bytes(),
                b64_of(&t.s.sig_key).as_bytes(),
                &t.s.sig_key,
                b"key_package",
            ] {
                assert!(!sealed.windows(secret.len()).any(|w| w == secret));
            }
        }
        (ct.len(), commit.len())
    };
    // An ordinary request fits the smaller size with every epoch named.
    let ordinary = t.s.with(|f| f.epoch = 47);
    assert_eq!(seal(&ordinary, &named), (8192, 8192));
    assert_eq!(seal(&t.request, &t.keys), (8192, 8192));
    // The largest fits the other.
    let full = t.s.with(|f| {
        f.epoch = 47;
        f.leaves
            .resize_with(MAX_LEAVES, || t.s.rng.array().unwrap());
    });
    assert_eq!(full.leaves.len(), MAX_LEAVES);
    assert_eq!(seal(&full, &named), (24576, 24576));
}

fn b64_of(bytes: &[u8]) -> String {
    crate::encoding::b64(bytes)
}

#[test]
fn a_size_is_used_to_its_last_byte() {
    let t = sealed("seal-edges");
    let overhead = 2 + t.keys.len() * ENTRY_LEN + NONCE_LEN + TAG_LEN + 4;
    for (len, size) in [
        (SIZES[0] - overhead, Some(SIZES[0])),
        (SIZES[0] - overhead + 1, Some(SIZES[1])),
        (SIZES[1] - overhead, Some(SIZES[1])),
        (SIZES[1] - overhead + 1, None),
    ] {
        let made = seal_bytes(&t.s.rng, &t.outer(), &t.keys, &vec![b'x'; len]);
        match size {
            Some(size) => assert_eq!(made.unwrap().len(), size),
            None => refused(made, "too long"),
        }
    }
}

/// A request of a wrong form costs no decryption: no key is even looked up.
#[test]
fn the_form_of_a_ct() {
    let mut t = sealed("seal-form");
    t.no_lookup = true;
    for ct in [
        &[][..],
        &[0],
        &t.ct[..t.ct.len() - 1],
        &[&t.ct[..], &[0]].concat(),
    ] {
        refused(t.open(ct), "sealed form");
    }
    let count = |n| {
        let mut ct = t.ct.clone();
        ct[1] = n;
        ct
    };
    for n in [0, 49, 255] {
        refused(t.open(&count(n)), "epochs");
    }
    let swapped = {
        let mut ct = t.ct.clone();
        let (a, b) = ct[2..].split_at_mut(ENTRY_LEN);
        a.swap_with_slice(&mut b[..ENTRY_LEN]);
        ct
    };
    refused(t.open(&swapped), "epochs");
    let twice = {
        let mut ct = t.ct.clone();
        ct.copy_within(2..2 + ENTRY_LEN, 2 + ENTRY_LEN);
        ct
    };
    refused(t.open(&twice), "epochs");
    // The same lists are refused when a request is sealed.
    let mut keys = t.keys.clone();
    keys.swap(1, 2);
    for keys in [&keys[..], &t.keys[1..], &[]] {
        let made = seal_request(&t.s.rng, &t.outer(), keys, &t.request);
        refused(made, "epochs");
    }
    let long: Vec<_> = (0..49).rev().map(|e| (e, new_key(&t.s.rng))).collect();
    let outer = Outer {
        epoch: 48,
        ..t.outer()
    };
    let request = t.s.with(|f| f.epoch = 48);
    refused(seal_request(&t.s.rng, &outer, &long, &request), "epochs");
    let bad_sender = Outer {
        sender: "no mailbox",
        ..t.outer()
    };
    assert!(seal_request(&t.s.rng, &bad_sender, &t.keys, &t.request).is_err());
}

/// Whoever has a key can seal what it likes.
#[test]
fn what_is_inside_is_checked_too() {
    let t = sealed("seal-inside");
    let inside = |bytes: &[u8]| t.open(&seal_bytes(&t.s.rng, &t.outer(), &t.keys, bytes).unwrap());
    refused(inside(b"{}"), "fields");
    refused(
        inside(&t.s.with(|f| f.epoch -= 1).to_json()),
        "not the envelope's",
    );
    let other = t.s.rng.array().unwrap();
    refused(
        inside(&t.s.with(|f| f.group_id = other).to_json()),
        "not the envelope's",
    );
    let foreign = t.s.with(|f| f.epoch -= 1);
    refused(
        seal_request(&t.s.rng, &t.outer(), &t.keys, &foreign),
        "not the envelope's",
    );
}

#[test]
fn a_commit_carries_it_under_its_own_epochs_key() {
    let t = sealed("seal-commit");
    let (group, key) = (*t.outer().group_id, new_key(&t.s.rng));
    let made = seal_for_commit(&t.s.rng, &group, 9, &key, &t.request).unwrap();
    assert_eq!(
        open_from_commit(&group, 9, &key, &made),
        Ok(t.request.clone())
    );
    let other = t.s.rng.array().unwrap();
    refused(open_from_commit(&other, 9, &key, &made), "seal");
    refused(open_from_commit(&group, 8, &key, &made), "seal");
    refused(
        open_from_commit(&group, 9, &new_key(&t.s.rng), &made),
        "seal",
    );
    for at in [1, 1 + NONCE_LEN, made.len() - 1] {
        let mut changed = made.clone();
        changed[at] ^= 1;
        refused(open_from_commit(&group, 9, &key, &changed), "seal");
    }
    let mut version = made.clone();
    version[0] = 1;
    let read = open_from_commit(&group, 9, &key, &version);
    assert_eq!(read, Err(Error::UnsupportedVersion));
    for sealed in [&[][..], &made[..made.len() - 1]] {
        refused(open_from_commit(&group, 9, &key, sealed), "sealed form");
    }
    // The envelope's `ct` is no such seal, nor the other way round, even
    // under the same key.
    let first = &t.keys[0].1;
    refused(open_from_commit(&group, EPOCH, first, &t.ct), "seal");
    let made = seal_for_commit(&t.s.rng, &group, EPOCH, first, &t.request).unwrap();
    assert!(!matches!(t.open(&made), Ok(Some(_))));
}

#[test]
fn a_key_isnt_shown() {
    let key = new_key(&Rng::for_test("seal-debug"));
    assert_eq!(format!("{key:?}"), "ResyncKey(EpochKey { .. })");
}

#[test]
fn which_keys_are_kept() {
    for (epoch, last) in [
        (1, 4096),
        (2, 2 + 8191),
        (3, 3 + 4095),
        (8, 8 + 8 * 4096 - 1),
        (4096, 4096 + 4096 * 4096 - 1),
    ] {
        assert!(keeps(epoch, epoch) && keeps(epoch, last), "{epoch}");
        assert!(!keeps(epoch, last + 1), "{epoch}");
    }
    assert!(keeps(0, u64::MAX));
    assert!(keeps(1 << 63, u64::MAX));
}

#[test]
fn which_epochs_are_named() {
    let all = |first, epoch| epochs_to_name(first, epoch, |_| true);
    assert_eq!(all(0, 0), [0]);
    assert_eq!(all(5, 5), [5]);
    assert_eq!(all(3, 9), [9, 8, 7, 6, 5, 4, 3]);
    assert_eq!(
        all(37, 1000),
        [
            1000, 999, 998, 997, 996, 995, 994, 993, 992, 976, 960, 896, 768, 512, 256, 128, 64,
            48, 40, 38, 37
        ]
    );
    // The founder's: 0 is a multiple of everything, and doesn't stand for the
    // epochs after it.
    assert_eq!(
        all(0, 1300)[8..],
        [
            1288, 1280, 1248, 1216, 1152, 1024, 512, 256, 128, 64, 32, 16, 8, 4, 2, 1, 0
        ]
    );
    let some = epochs_to_name(37, 1000, |e| e % 2 == 0);
    assert!(some.contains(&40) && !some.contains(&37) && !some.contains(&999));
    // Far more epochs than a group ever has: the newest come first.
    let many = all(1, (1 << 53) - 1);
    assert_eq!(many.len(), MAX_EPOCHS);
    // The first epoch always stays, and the least round ones after it go.
    assert_eq!(many.last(), Some(&1));
    let long = all(1_000_001, 1 << 31);
    assert_eq!(long.len(), MAX_EPOCHS);
    assert!(long.contains(&1_000_001) && !long.contains(&1_000_002));
    assert!(many.is_sorted_by(|a, b| a > b));
    assert_eq!(
        many[..8],
        [0, 1, 2, 3, 4, 5, 6, 7].map(|b| (1 << 53) - 1 - b)
    );
    let _ = all(u64::MAX - 1, u64::MAX);
}

/// An instance that joined in epoch 100 and began to keep keys in 1003: the
/// first epochs it has a key for are named only if they are counted from
/// there.
#[test]
fn the_first_epoch_is_that_of_the_first_key() {
    let named = |first| epochs_to_name(first, 5000, |e| e >= 1003 && keeps(e, 5000));
    let oldest = [1003, 1004, 1008];
    assert!(oldest.iter().all(|e| named(1003).contains(e)));
    assert!(!oldest.iter().any(|e| named(100).contains(e)));
}

/// Whether a member that shared the epochs `from..=until` with the asking
/// instance, and has come to `current` since, has a key the request names.
fn in_common(first: u64, epoch: u64, from: u64, until: u64, current: u64) -> bool {
    epochs_to_name(first, epoch, |e| keeps(e, epoch))
        .iter()
        .any(|e| (from..=until).contains(e) && keeps(*e, current))
}

proptest! {
    /// Without a fork, a member that shared the last `shared` epochs can
    /// open the request until the group is 4,095 · 2^k epochs past it, with
    /// 2^k the largest power of two up to `shared`.
    #[test]
    fn keeping_and_naming_meet(
        epoch in 0u64..2_000_000,
        before in 0u64..100_000,
        shared in 1u64..5_000,
        far in 0.0f64..=1.0,
    ) {
        let first = epoch.saturating_sub(before);
        let from = (epoch + 1).saturating_sub(shared).max(first);
        let shared = epoch - from + 1;
        let reach = 4095 * (1u64 << shared.ilog2());
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss, clippy::cast_precision_loss)]
        let past = (far * reach as f64) as u64;
        for past in [0, past, reach] {
            prop_assert!(in_common(first, epoch, from, epoch, epoch + past), "past {past}");
        }
    }

    /// At most 48, newest first, each held, and `epoch` among them.
    #[test]
    fn the_list_is_what_a_seal_takes(epoch in 0u64..(1 << 53), before in 0u64..(1 << 53)) {
        let first = epoch.saturating_sub(before);
        let named = epochs_to_name(first, epoch, |e| keeps(e, epoch));
        prop_assert_eq!(named[0], epoch);
        prop_assert!(named.len() <= MAX_EPOCHS && named.is_sorted_by(|a, b| a > b));
        prop_assert!(named.iter().all(|e| *e >= first && keeps(*e, epoch)));
    }
}

/// The founder was alone in epoch 0, and so was one who added others only in
/// a round epoch: the others know none of the first epoch's keys.
#[test]
fn after_a_fork_the_others_can_open_the_first_members_request() {
    for first in [0, 1, 1024, 4096] {
        for joined in 1..=4 {
            for fork_at in 10..=300 {
                for fork in [8, 100, 1000, 5000] {
                    let (from, until) = (first + joined, first + fork_at - 1);
                    let epoch = until + fork;
                    assert!(
                        in_common(first, epoch, from, until, epoch),
                        "first {first}, joined {joined} later, a fork of {fork} at {fork_at}"
                    );
                }
            }
        }
    }
}

/// An instance that shared only its first epochs with the others before it
/// was led into a fork.
#[test]
fn after_a_fork_the_first_epochs_are_in_common() {
    for shared in [1, 3, 20, 300] {
        for fork in [1, 8, 100, 1000] {
            let first = 5000;
            let last_shared = first + shared - 1;
            let epoch = last_shared + fork;
            for past in [0, 100, 2000] {
                assert!(
                    in_common(first, epoch, first, last_shared, epoch + past),
                    "{shared} shared, a fork of {fork}, {past} past"
                );
            }
        }
    }
}
