//! The seal around a [`ResyncRequest`] (ADR-014, SPEC §9.6): the relay
//! carries a request, and the commit that answers it, without learning whose
//! it is.
//!
//! The members have no key in common with an instance that missed a commit,
//! except those of epochs they were in together. So each instance keeps one
//! exporter key per epoch for this alone. [`keeps`] says for how long and
//! [`epochs_to_name`] which of them a request is sealed for. The two only
//! work together: change neither without the other.

use zeroize::Zeroizing;

use super::{ResyncRequest, bad};
use crate::error::{Error, Result};
use crate::identity::is_mailbox_id;
use crate::rng::Rng;
use crate::sealed::{
    self, EpochKey, NONCE_LEN, Place, SealError, TAG_LEN, aead_open, aead_seal, pad, unpad,
};

const KEY_LABEL: &[u8] = b"agentconnect/v0/resync-key";
const BODY_LABEL: &[u8] = b"agentconnect/v0/resync-body";
const COMMIT_LABEL: &[u8] = b"agentconnect/v0/resync-commit";

const VERSION: u8 = 0;
/// An epoch, a nonce and the sealed key.
const ENTRY_LEN: usize = 8 + NONCE_LEN + 32 + TAG_LEN;

/// The most epochs a request is sealed for.
pub const MAX_EPOCHS: usize = 48;
/// The sizes of a sealed request, in the envelope as in the commit: the
/// first that it fits.
pub const SIZES: [usize; 2] = [8 * 1024, 24 * 1024];
/// How many epochs a key is kept, times the largest power of two that
/// divides its epoch.
pub(super) const KEPT_EPOCHS: u64 = 4096;

/// The key of one epoch, `MLS-Exporter("agentconnect/v0/resync", group_id,
/// 32)`. It opens re-sync requests, and no message.
#[derive(Clone, Debug)]
pub struct ResyncKey(EpochKey);

impl ResyncKey {
    /// The key with these bytes.
    #[must_use]
    pub fn new(bytes: &[u8; 32]) -> Self {
        Self(EpochKey::new(bytes))
    }

    pub(crate) fn of(key: EpochKey) -> Self {
        Self(key)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

/// `e` as this module names it.
fn refused(e: SealError) -> Error {
    match e {
        SealError::Version => Error::UnsupportedVersion,
        SealError::Form => bad("sealed form"),
        SealError::Seal => bad("seal"),
        SealError::Padding => bad("padding"),
        SealError::TooLong => bad("too long"),
        SealError::Internal(e) => e,
    }
}

/// The outer fields of the envelope that carries a request, which its seal
/// is bound to.
#[derive(Clone, Copy, Debug)]
pub struct Outer<'a> {
    /// The group.
    pub group_id: &'a [u8; 16],
    /// The epoch the request names.
    pub epoch: u64,
    /// The sender's mailbox id.
    pub sender: &'a str,
}

/// Whether a member at epoch `current` still keeps the key of `epoch`: until
/// the group is 4,096 · 2^t epochs past it, with 2^t the largest power of two
/// that divides `epoch`; that of epoch 0 for good. Every member keeps the
/// same ones, whenever it joined.
#[must_use]
pub const fn keeps(epoch: u64, current: u64) -> bool {
    epoch == 0 || (current.saturating_sub(epoch) >> epoch.trailing_zeros()) < KEPT_EPOCHS
}

/// The epochs to seal a request for, newest first: of an instance that shared
/// `epoch` last and has the keys `held` says. `first` is the first epoch it
/// derived a key in: the one it joined in, or the one it was in when it began
/// to keep keys. It stays the same when keys are erased. They are, up to
/// [`MAX_EPOCHS`] in this order,
///
/// - `epoch` and the 7 before it, and `first`;
/// - for each power of two from 8 on, its two newest multiples up to `epoch`;
/// - for each power of two, from the largest down, its first multiple after
///   `first`.
///
/// The limit is reached only past some ten million epochs.
#[must_use]
pub fn epochs_to_name(first: u64, epoch: u64, held: impl Fn(u64) -> bool) -> Vec<u64> {
    let powers = |from: u32| (from..64).map(|k| 1u64 << k).take_while(|p| *p <= epoch);
    let newest = (0..8).filter_map(|back| epoch.checked_sub(back));
    let round = powers(3).flat_map(|p| {
        let last = epoch - epoch % p;
        [Some(last), last.checked_sub(p)].into_iter().flatten()
    });
    // From the largest power down: the rounder an epoch, the longer its key
    // is kept.
    let oldest = (0..64)
        .rev()
        .filter_map(|k| first.checked_add(1)?.checked_next_multiple_of(1u64 << k));
    let mut named = Vec::with_capacity(MAX_EPOCHS);
    for e in newest.chain([first]).chain(round).chain(oldest) {
        if named.len() == MAX_EPOCHS {
            break;
        }
        if (first..=epoch).contains(&e) && !named.contains(&e) && held(e) {
            named.push(e);
        }
    }
    named.sort_unstable_by(|a, b| b.cmp(a));
    named
}

impl Outer<'_> {
    /// What the seal of the key and of the request have in common: `group_id
    /// ‖ epoch ‖ sender ‖ n ‖ each epoch`, the sender as its 22 characters.
    fn bound(&self, epochs: &[u64]) -> Result<Vec<u8>> {
        if !is_mailbox_id(self.sender) {
            return Err(Error::Malformed("sender"));
        }
        let n = u8::try_from(epochs.len()).map_err(|_| bad("epochs"))?;
        let mut out = [
            self.group_id.as_slice(),
            &self.epoch.to_be_bytes(),
            self.sender.as_bytes(),
            &[n],
        ]
        .concat();
        for epoch in epochs {
            out.extend(epoch.to_be_bytes());
        }
        Ok(out)
    }
}

/// `resync-key ‖ bound ‖ epoch`.
fn key_aad(bound: &[u8], epoch: u64) -> Vec<u8> {
    [KEY_LABEL, bound, &epoch.to_be_bytes()].concat()
}

/// Seals `request` for the envelope with the fields `outer`: under a key of
/// its own, which is sealed under the key of each epoch in `keys`, the one
/// of `outer.epoch` first and the others from new to old
/// ([`epochs_to_name`]). Every nonce is random.
///
/// # Errors
///
/// [`Error::InvalidResyncRequest`]: `epochs` for a list that isn't that or
/// is over [`MAX_EPOCHS`], `not the envelope's` for a request of another
/// group or epoch, `too long` for one that doesn't fit the larger of
/// [`SIZES`]; [`Error::Rng`], or an AEAD failure.
pub fn seal_request(
    rng: &Rng,
    outer: &Outer<'_>,
    keys: &[(u64, ResyncKey)],
    request: &ResyncRequest,
) -> Result<Vec<u8>> {
    of_envelope(request, outer)?;
    seal_bytes(rng, outer, keys, &request.to_json())
}

fn seal_bytes(
    rng: &Rng,
    outer: &Outer<'_>,
    keys: &[(u64, ResyncKey)],
    request: &[u8],
) -> Result<Vec<u8>> {
    let epochs: Vec<u64> = keys.iter().map(|(epoch, _)| *epoch).collect();
    check_epochs(&epochs, outer)?;
    let bound = outer.bound(&epochs)?;
    let own = Zeroizing::new(rng.array::<32>()?);
    let mut out = vec![VERSION];
    out.push(u8::try_from(keys.len()).map_err(|_| bad("epochs"))?);
    for (epoch, key) in keys {
        let nonce = rng.array()?;
        out.extend(epoch.to_be_bytes());
        out.extend(nonce);
        out.extend(aead_seal(
            key.0.as_bytes(),
            &nonce,
            &key_aad(&bound, *epoch),
            own.as_slice(),
        )?);
    }
    let padded = pad(request, out.len() + NONCE_LEN + TAG_LEN, &SIZES).map_err(refused)?;
    let nonce = rng.array()?;
    out.extend(nonce);
    out.extend(aead_seal(
        &own,
        &nonce,
        &[BODY_LABEL, &bound].concat(),
        &padded,
    )?);
    Ok(out)
}

/// The envelope's epoch first, then older ones, each once.
fn check_epochs(epochs: &[u64], outer: &Outer<'_>) -> Result<()> {
    let fine = epochs.len() <= MAX_EPOCHS
        && epochs.first() == Some(&outer.epoch)
        && epochs.is_sorted_by(|a, b| a > b);
    fine.then_some(()).ok_or(bad("epochs"))
}

fn of_envelope(request: &ResyncRequest, outer: &Outer<'_>) -> Result<()> {
    let same = request.group_id == *outer.group_id && request.epoch == outer.epoch;
    same.then_some(()).ok_or(bad("not the envelope's"))
}

/// Opens the `ct` of an envelope with the fields `outer`, with the keys that
/// `key_of` has. It tries every epoch the request is sealed for: after a
/// fork both sides have epochs of the same number with different keys. `None`
/// if none of the keys opens anything, which is no fault of the sender: after
/// a fork an honest instance has no key in common with some members.
/// Whatever fails once a key has opened is one. The form is checked before
/// anything is decrypted.
///
/// The seal says nothing about who made the request, as whoever has one of
/// the keys can seal: [`ResyncRequest::check`] does. Nor do all members
/// have to read the same: a sender can make one `ct` that opens to different
/// requests under different keys. What counts for the group is the request in
/// the commit ([`open_from_commit`]).
///
/// # Errors
///
/// [`Error::InvalidResyncRequest`]: `sealed form` for a `ct` that isn't of
/// this form, `epochs` for its list of epochs, `seal` if the key opens and
/// the request doesn't, `padding` or `not the envelope's` for what is inside,
/// or as [`ResyncRequest::from_json`];
/// [`Error::UnsupportedVersion`].
pub fn open_request(
    outer: &Outer<'_>,
    key_of: impl Fn(u64) -> Option<ResyncKey>,
    ct: &[u8],
) -> Result<Option<ResyncRequest>> {
    let form = || bad("sealed form");
    let (&version, rest) = ct.split_first().ok_or_else(form)?;
    if version != VERSION {
        return Err(Error::UnsupportedVersion);
    }
    if !SIZES.contains(&ct.len()) {
        return Err(form());
    }
    let (&n, rest) = rest.split_first().ok_or_else(form)?;
    if usize::from(n) > MAX_EPOCHS {
        return Err(bad("epochs"));
    }
    let (entries, body) = rest
        .split_at_checked(usize::from(n) * ENTRY_LEN)
        .ok_or_else(form)?;
    let entries: Vec<(u64, &[u8])> = entries
        .as_chunks::<ENTRY_LEN>()
        .0
        .iter()
        .filter_map(|entry| {
            let (epoch, sealed) = entry.split_first_chunk()?;
            Some((u64::from_be_bytes(*epoch), sealed))
        })
        .collect();
    let epochs: Vec<u64> = entries.iter().map(|(epoch, _)| *epoch).collect();
    check_epochs(&epochs, outer)?;
    let bound = outer.bound(&epochs)?;
    let body_aad = [BODY_LABEL, &bound].concat();
    let mut opened = false;
    for (epoch, sealed) in entries {
        let Some(key) = key_of(epoch) else { continue };
        let Some(own) = aead_open(key.0.as_bytes(), &key_aad(&bound, epoch), sealed)? else {
            continue;
        };
        opened = true;
        let own: &[u8; 32] = own.as_slice().try_into().map_err(|_| form())?;
        if let Some(padded) = aead_open(own, &body_aad, body)? {
            let request = ResyncRequest::from_json(unpad(&padded).map_err(refused)?)?;
            of_envelope(&request, outer)?;
            return Ok(Some(request));
        }
    }
    if opened {
        return Err(bad("seal"));
    }
    Ok(None)
}

fn place(group_id: &[u8; 16], epoch: u64) -> Place<'_> {
    Place {
        label: COMMIT_LABEL,
        group_id,
        epoch,
        sizes: &SIZES,
    }
}

/// Seals `request` for the commit that answers it, made in `commit_epoch`:
/// under that epoch's key, derived from the group. Every member that processes
/// the commit can derive it.
/// MLS doesn't encrypt what a commit carries beside its proposals.
///
/// # Errors
///
/// [`Error::InvalidResyncRequest`] (`too long`), [`Error::Rng`], or an AEAD
/// failure.
pub fn seal_for_commit(
    rng: &Rng,
    group_id: &[u8; 16],
    commit_epoch: u64,
    key: &ResyncKey,
    request: &ResyncRequest,
) -> Result<Vec<u8>> {
    let place = place(group_id, commit_epoch);
    sealed::seal(rng, &key.0, &place, &request.to_json()).map_err(refused)
}

/// Opens what [`seal_for_commit`] made. `key` has to be derived from the group
/// as the commit is checked, not looked up among the kept ones: a member may
/// have kept none for this epoch, and would then refuse a commit that the
/// others take.
///
/// # Errors
///
/// [`Error::InvalidResyncRequest`]: `sealed form`, `seal` if it doesn't
/// open, `padding`, or as [`ResyncRequest::from_json`];
/// [`Error::UnsupportedVersion`].
pub fn open_from_commit(
    group_id: &[u8; 16],
    commit_epoch: u64,
    key: &ResyncKey,
    sealed: &[u8],
) -> Result<ResyncRequest> {
    let place = place(group_id, commit_epoch);
    let request = sealed::open(&key.0, &place, sealed).map_err(refused)?;
    ResyncRequest::from_json(&request)
}

#[cfg(test)]
mod tests;
