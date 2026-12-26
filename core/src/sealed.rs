//! What a commit carries beside its proposals, sealed (SPEC §9.2): MLS signs a
//! commit's `authenticated_data` but doesn't encrypt it, so the relay could
//! read it.
//!
//! Two rules for whoever uses this:
//!
//! - Derive the key from the group as the commit is checked, never from a kept
//!   one: a member that kept none would refuse a commit that the others take.
//! - Every label has one fixed list of sizes, since the size shows in the clear.

use std::fmt;

use openmls_libcrux_crypto::CryptoProvider;
use openmls_traits::crypto::OpenMlsCrypto as _;
use openmls_traits::types::AeadType;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::rng::Rng;

const VERSION: u8 = 0;
pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const TAG_LEN: usize = 16;
/// The length of the text, before it.
const LEN_LEN: usize = 4;

/// `MLS-Exporter(label, group_id, 32)` of one epoch.
#[derive(Clone)]
pub(crate) struct EpochKey(Zeroizing<[u8; 32]>);

impl EpochKey {
    pub(crate) fn new(bytes: &[u8; 32]) -> Self {
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(bytes);
        Self(key)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for EpochKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpochKey").finish_non_exhaustive()
    }
}

/// Where a seal belongs: it opens nowhere else.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Place<'a> {
    /// What is sealed.
    pub label: &'static [u8],
    pub group_id: &'a [u8; 16],
    /// The epoch the commit is made in.
    pub epoch: u64,
    /// The sizes a seal under this label may have, ascending.
    pub sizes: &'static [usize],
}

impl Place<'_> {
    fn aad(&self) -> Vec<u8> {
        [self.label, self.group_id, &self.epoch.to_be_bytes()].concat()
    }
}

/// Why a seal was refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SealError {
    /// Not of this form, or not one of the sizes.
    Form,
    Version,
    /// It doesn't open: another key, group or epoch, or changed bytes.
    Seal,
    /// The padding isn't zeros, or the length runs over.
    Padding,
    /// The text fits none of the sizes.
    TooLong,
    /// The random source or the AEAD failed.
    Internal(Error),
}

impl SealError {
    /// `refused`, unless this side failed: that says nothing about the seal.
    pub(crate) fn or(self, refused: Error) -> Error {
        match self {
            Self::Internal(e) => e,
            _ => refused,
        }
    }
}

impl From<Error> for SealError {
    fn from(e: Error) -> Self {
        Self::Internal(e)
    }
}

pub(crate) fn aead_seal(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    text: &[u8],
) -> Result<Vec<u8>> {
    CryptoProvider::new()
        .map_err(|_| Error::Rng)?
        .aead_encrypt(AeadType::ChaCha20Poly1305, key, text, nonce, aad)
        .map_err(|_| Error::Internal("AEAD encryption failed"))
}

/// The text, or `None` if `sealed` (`nonce ‖ ciphertext`) doesn't open.
pub(crate) fn aead_open(
    key: &[u8; 32],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let Some((nonce, ct)) = sealed.split_at_checked(NONCE_LEN) else {
        return Ok(None);
    };
    let crypto = CryptoProvider::new().map_err(|_| Error::Rng)?;
    Ok(crypto
        .aead_decrypt(AeadType::ChaCha20Poly1305, key, ct, nonce, aad)
        .ok()
        .map(Zeroizing::new))
}

/// `length ‖ text ‖ zeros`, so that the whole with `overhead` bytes more has
/// the first of `sizes` that it fits.
pub(crate) fn pad(
    text: &[u8],
    overhead: usize,
    sizes: &[usize],
) -> std::result::Result<Zeroizing<Vec<u8>>, SealError> {
    let needed = LEN_LEN + text.len();
    let size = sizes
        .iter()
        .find(|size| needed + overhead <= **size)
        .ok_or(SealError::TooLong)?;
    let len = u32::try_from(text.len()).map_err(|_| SealError::TooLong)?;
    let mut padded = Zeroizing::new(Vec::with_capacity(size - overhead));
    padded.extend(len.to_be_bytes());
    padded.extend(text);
    padded.resize(size - overhead, 0);
    Ok(padded)
}

pub(crate) fn unpad(padded: &[u8]) -> std::result::Result<&[u8], SealError> {
    let (len, rest) = padded
        .split_first_chunk::<LEN_LEN>()
        .ok_or(SealError::Padding)?;
    let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| SealError::Padding)?;
    let (text, zeros) = rest.split_at_checked(len).ok_or(SealError::Padding)?;
    if zeros.iter().any(|b| *b != 0) {
        return Err(SealError::Padding);
    }
    Ok(text)
}

/// `version(0) ‖ nonce(12) ‖ ChaCha20-Poly1305(key, nonce, label ‖ group_id ‖
/// epoch, padded)`.
pub(crate) fn seal(
    rng: &Rng,
    key: &EpochKey,
    place: &Place<'_>,
    text: &[u8],
) -> std::result::Result<Vec<u8>, SealError> {
    let padded = pad(text, 1 + NONCE_LEN + TAG_LEN, place.sizes)?;
    let nonce = rng.array()?;
    let ct = aead_seal(key.as_bytes(), &nonce, &place.aad(), &padded)?;
    Ok([&[VERSION], nonce.as_slice(), &ct].concat())
}

/// Opens what [`seal`] made for the same place.
pub(crate) fn open(
    key: &EpochKey,
    place: &Place<'_>,
    sealed: &[u8],
) -> std::result::Result<Zeroizing<Vec<u8>>, SealError> {
    let (&version, rest) = sealed.split_first().ok_or(SealError::Form)?;
    if version != VERSION {
        return Err(SealError::Version);
    }
    if !place.sizes.contains(&sealed.len()) {
        return Err(SealError::Form);
    }
    let padded = aead_open(key.as_bytes(), &place.aad(), rest)?.ok_or(SealError::Seal)?;
    Ok(Zeroizing::new(unpad(&padded)?.to_vec()))
}

#[cfg(test)]
mod tests;
