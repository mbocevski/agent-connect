//! The `resync_key`s an instance keeps: one for each epoch it entered, for as
//! long as [`keeps`] says (SPEC §9.6), and the first epoch it has derived one
//! in. They are `core`'s own records, one for each epoch, so that entering an
//! epoch writes one key and not all of them.

use std::collections::BTreeSet;

use zeroize::Zeroizing;

use super::seal::{KEPT_EPOCHS, ResyncKey, keeps};
use crate::error::{Error, Result};
use crate::provider::Store;
use crate::records::group_key;

const CORRUPT: &str = "corrupt re-sync key";

/// The record of the key of `epoch`. The big-endian epoch comes last, so a
/// group's records are one range.
fn key_of(group_id: &[u8], epoch: u64) -> Vec<u8> {
    let mut key = group_key("resync-key", group_id);
    key.extend(epoch.to_be_bytes());
    key
}

fn first_of(group_id: &[u8]) -> Vec<u8> {
    group_key("resync-first", group_id)
}

/// Keeps `key`, of the epoch the instance has entered, and deletes the ones
/// that end with it. The first time for a group, `epoch` is its first.
///
/// While the group is unconfirmed, `confirmed` is the last epoch that was: the
/// keys up to it stay as they were in it.
pub(crate) fn enter<S: Store>(
    store: &S,
    group_id: &[u8],
    epoch: u64,
    key: &ResyncKey,
    confirmed: Option<u64>,
) -> Result<()> {
    store.put_record(&key_of(group_id, epoch), Some(key.as_bytes()))?;
    // Not read, so that a damaged one can't stop a merge.
    if store.get_record(&first_of(group_id))?.is_none() {
        return store.put_record(&first_of(group_id), Some(&epoch.to_be_bytes()));
    }
    let next = match epoch.checked_sub(1) {
        Some(before) => holds(store, group_id, before)?,
        None => false,
    };
    let frozen = |e: u64| confirmed.is_some_and(|c| e <= c);
    if next {
        for ended in ending_at(epoch).filter(|e| !frozen(*e)) {
            store.put_record(&key_of(group_id, ended), None)?;
        }
        return Ok(());
    }
    // Epochs were skipped, and what ended in them is still there.
    sweep(store, group_id, epoch, frozen)
}

/// Deletes the keys that aren't kept in `epoch`, but for the `frozen` ones.
fn sweep<S: Store>(
    store: &S,
    group_id: &[u8],
    epoch: u64,
    frozen: impl Fn(u64) -> bool,
) -> Result<()> {
    for kept in epochs(store, group_id)? {
        if !keeps(kept, epoch) && !frozen(kept) {
            store.put_record(&key_of(group_id, kept), None)?;
        }
    }
    Ok(())
}

/// The instance is about to come back into the group. The keys after the last
/// `confirmed` epoch are of the state it replaces.
pub(crate) fn come_back<S: Store>(store: &S, group_id: &[u8], confirmed: u64) -> Result<()> {
    for replaced in epochs(store, group_id)? {
        if replaced > confirmed {
            store.put_record(&key_of(group_id, replaced), None)?;
        }
    }
    Ok(())
}

/// The group in which the instance came back in epoch `first` is confirmed,
/// and now in `epoch`. That is the first epoch the members of today are known
/// to share, and the older keys go by their age again.
pub(crate) fn confirm<S: Store>(store: &S, group_id: &[u8], first: u64, epoch: u64) -> Result<()> {
    store.put_record(&first_of(group_id), Some(&first.to_be_bytes()))?;
    sweep(store, group_id, epoch, |_| false)
}

/// The epochs whose keys are kept until `epoch` and not in it: those
/// 4,096 · 2^t before it that 2^t is the largest power of two to divide.
fn ending_at(epoch: u64) -> impl Iterator<Item = u64> {
    (0..64)
        .map_while(move |t| epoch.checked_sub(KEPT_EPOCHS.checked_shl(t)?).zip(Some(t)))
        // Never epoch 0, which every power of two divides.
        .filter(|(ended, t)| ended.trailing_zeros() == *t)
        .map(|(ended, _)| ended)
}

/// Whether the key of `epoch` is kept. It isn't read, so that a damaged one
/// can't stop a merge.
pub(crate) fn holds<S: Store>(store: &S, group_id: &[u8], epoch: u64) -> Result<bool> {
    let raw = store.get_record(&key_of(group_id, epoch))?;
    Ok(raw.map(Zeroizing::new).is_some())
}

/// The kept key of `epoch`.
pub(crate) fn get<S: Store>(store: &S, group_id: &[u8], epoch: u64) -> Result<Option<ResyncKey>> {
    let Some(raw) = store
        .get_record(&key_of(group_id, epoch))?
        .map(Zeroizing::new)
    else {
        return Ok(None);
    };
    let bytes: &[u8; 32] = raw.as_slice().try_into().map_err(|_| corrupt())?;
    Ok(Some(ResyncKey::new(bytes)))
}

/// The epochs whose keys are kept.
pub(crate) fn epochs<S: Store>(store: &S, group_id: &[u8]) -> Result<BTreeSet<u64>> {
    let (first, last) = (key_of(group_id, 0), key_of(group_id, u64::MAX));
    let keys = store.record_keys(&first, &last)?;
    Ok(keys
        .iter()
        // The range can hold a group's whose longer id begins with this one.
        .filter(|key| key.len() == first.len())
        .filter_map(|key| key.last_chunk().map(|e| u64::from_be_bytes(*e)))
        .collect())
}

/// The first epoch the instance has derived a key in, if any.
pub(crate) fn first<S: Store>(store: &S, group_id: &[u8]) -> Result<Option<u64>> {
    store
        .get_record(&first_of(group_id))?
        .map(|raw| {
            raw.try_into()
                .map(u64::from_be_bytes)
                .map_err(|_| corrupt())
        })
        .transpose()
}

/// Deletes all of a group's keys, and its first epoch.
pub(crate) fn delete<S: Store>(store: &S, group_id: &[u8]) -> Result<()> {
    for epoch in epochs(store, group_id)? {
        store.put_record(&key_of(group_id, epoch), None)?;
    }
    store.put_record(&first_of(group_id), None)
}

fn corrupt() -> Error {
    Error::Storage(CORRUPT.into())
}

#[cfg(test)]
mod tests;
