//! The request of an instance that fell out of sync to be let back into its
//! group (ADR-014, SPEC §9.6): a statement signed with the instance's `SK`
//! that names the leaves the group may hold for it, with a fresh KeyPackage
//! for the leaf to replace the old one.
//!
//! This module is the format and the checks that need only the request and
//! three facts about the leaf it would replace. [`ResyncRequest::check`] uses
//! no clock, so that every member gives the same answer whenever it runs it.
//! Whether the KeyPackage was used before needs a member's store, and whether
//! the request has expired is for the member that answers: neither is checked
//! here.

pub(crate) mod keys;
pub mod seal;
pub(crate) mod standing;

use std::fmt;

use openmls::group::LeafNodeLifetimePolicy;
use openmls_libcrux_crypto::CryptoProvider;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::encoding::{MAX_SAFE_INTEGER, b64, b64_decode, b64_decode_array};
use crate::error::{Error, Result};
use crate::identity::Instance;
use crate::mls::{instance_cert_bytes, leaf_key_hash, validate_key_package_with};

const REQUEST_LABEL: &[u8] = b"agentconnect/v0/resync-request";

/// The longest a request may be valid: `expires_at − issued_at`, 7 days.
pub const MAX_REQUEST_SECS: u64 = 7 * 24 * 3600;
/// How long after `expires_at` the KeyPackage's lifetime must still run at
/// least, 28 days.
pub const KEY_PACKAGE_SECS_AFTER: u64 = 28 * 24 * 3600;
/// The most leaves a request names.
pub const MAX_LEAVES: usize = 256;
/// The longest request that is read, in bytes: the relay's limit for its `ct`.
pub const MAX_REQUEST_LEN: usize = 32 * 1024;

const fn bad(what: &'static str) -> Error {
    Error::InvalidResyncRequest(what)
}

/// A signed request to be let back into a group.
#[derive(Clone, PartialEq, Eq)]
pub struct ResyncRequest {
    /// The group the request is for.
    pub group_id: [u8; 16],
    /// The last epoch the instance shared with another member.
    pub epoch: u64,
    /// The latest epoch the instance sent or committed in, 0 if none.
    pub last_sent: u64,
    /// The SHA-256 of the `encryption_key` of each leaf the group may hold
    /// for the instance: 1 to [`MAX_LEAVES`], in ascending order.
    pub leaves: Vec<[u8; 32]>,
    /// The TLS bytes of the KeyPackage for the new leaf.
    pub key_package: Vec<u8>,
    /// The instance's clock, Unix seconds.
    pub issued_at: u64,
    /// At most [`MAX_REQUEST_SECS`] after `issued_at`.
    pub expires_at: u64,
    /// Ed25519 by the instance's `SK`.
    pub sig: [u8; 64],
}

/// What a request says, for [`ResyncRequest::sign`].
#[derive(Clone, Debug)]
pub struct RequestFields {
    /// See [`ResyncRequest::group_id`].
    pub group_id: [u8; 16],
    /// See [`ResyncRequest::epoch`].
    pub epoch: u64,
    /// See [`ResyncRequest::last_sent`].
    pub last_sent: u64,
    /// See [`ResyncRequest::leaves`]; in any order, repeats included.
    pub leaves: Vec<[u8; 32]>,
    /// See [`ResyncRequest::key_package`].
    pub key_package: Vec<u8>,
    /// See [`ResyncRequest::issued_at`].
    pub issued_at: u64,
    /// From `issued_at` to `expires_at`: 1 s to [`MAX_REQUEST_SECS`].
    pub lifetime_secs: u64,
}

/// The leaf that a request would replace, as the group's tree holds it.
#[derive(Clone, Copy, Debug)]
pub struct ReplacedLeaf<'a> {
    /// Its `ac_instance_cert` extension, byte for byte.
    pub cert: &'a [u8],
    /// Its `signature_key`.
    pub sig_key: &'a [u8; 32],
    /// The SHA-256 of its `encryption_key`.
    pub key_hash: &'a [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestIn<'a> {
    v: u64,
    group_id: &'a str,
    epoch: u64,
    last_sent: u64,
    leaves: Vec<&'a str>,
    key_package: &'a str,
    issued_at: u64,
    expires_at: u64,
    sig: &'a str,
}

impl ResyncRequest {
    /// A request by `instance`. Its KeyPackage must be one `instance` made,
    /// and the result passes every check of [`Self::check`] that doesn't
    /// need the group.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidResyncRequest`] for a field out of its range or a
    /// KeyPackage of another instance; the KeyPackage's own
    /// error if it fails SPEC §6.2 step 3.
    pub fn sign(instance: &Instance, fields: RequestFields) -> Result<Self> {
        let mut leaves = fields.leaves;
        leaves.sort_unstable();
        leaves.dedup();
        let mut request = Self {
            group_id: fields.group_id,
            epoch: fields.epoch,
            last_sent: fields.last_sent,
            leaves,
            key_package: fields.key_package,
            issued_at: fields.issued_at,
            expires_at: fields.issued_at.saturating_add(fields.lifetime_secs),
            sig: [0; 64],
        };
        request.check_ranges()?;
        request.check_key_package(&instance.cert().to_json()?)?;
        request.sig = instance.sign(&request.signing_input());
        Ok(request)
    }

    /// The numbers, the lifetime and the list of leaves.
    fn check_ranges(&self) -> Result<()> {
        let (from, until) = (self.issued_at, self.expires_at);
        if [self.epoch, self.last_sent, from, until]
            .iter()
            .any(|&n| n > MAX_SAFE_INTEGER)
        {
            return Err(bad("number out of range"));
        }
        if until <= from || until - from > MAX_REQUEST_SECS {
            return Err(bad("lifetime"));
        }
        if self.leaves.is_empty() || self.leaves.len() > MAX_LEAVES {
            return Err(bad("number of leaves"));
        }
        if !self.leaves.is_sorted_by(|a, b| a < b) {
            return Err(bad("order of leaves"));
        }
        Ok(())
    }

    /// The KeyPackage passes SPEC §6.2 step 3 but for its lifetime against
    /// the clock and its use, carries `cert`, isn't of a leaf the request
    /// names, and is valid from [`Self::issued_at`] at the latest until at
    /// least [`KEY_PACKAGE_SECS_AFTER`] beyond the request.
    fn check_key_package(&self, cert: &[u8]) -> Result<()> {
        let crypto = CryptoProvider::new().map_err(|_| Error::Rng)?;
        let (key_package, _) =
            validate_key_package_with(&crypto, &self.key_package, LeafNodeLifetimePolicy::Skip)?;
        let leaf = key_package.leaf_node();
        if instance_cert_bytes(leaf) != Some(cert) {
            return Err(bad("certificate"));
        }
        if self.leaves.binary_search(&leaf_key_hash(leaf)?).is_ok() {
            return Err(bad("names its own key package"));
        }
        let lifetime = key_package.life_time();
        if lifetime.not_before() > self.issued_at {
            return Err(bad("key package starts too late"));
        }
        let needed = self.expires_at.saturating_add(KEY_PACKAGE_SECS_AFTER);
        if lifetime.not_after() < needed {
            return Err(bad("key package ends too soon"));
        }
        Ok(())
    }

    /// The JCS form, with or without `sig`. The keys and every value are
    /// ASCII with nothing to escape, so this is the RFC 8785 form.
    fn write(&self, with_sig: bool) -> Vec<u8> {
        let leaves: Vec<String> = self
            .leaves
            .iter()
            .map(|leaf| format!("\"{}\"", b64(leaf)))
            .collect();
        let sig = if with_sig {
            format!("\"sig\":\"{}\",", b64(&self.sig))
        } else {
            String::new()
        };
        format!(
            "{{\"epoch\":{},\"expires_at\":{},\"group_id\":\"{}\",\"issued_at\":{},\
             \"key_package\":\"{}\",\"last_sent\":{},\"leaves\":[{}],{sig}\"v\":0}}",
            self.epoch,
            self.expires_at,
            b64(&self.group_id),
            self.issued_at,
            b64(&self.key_package),
            self.last_sent,
            leaves.join(","),
        )
        .into_bytes()
    }

    /// The canonical JCS form.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        self.write(true)
    }

    /// `"agentconnect/v0/resync-request" ‖ JCS(request without "sig")`.
    #[must_use]
    pub fn signing_input(&self) -> Vec<u8> {
        [REQUEST_LABEL, &self.write(false)].concat()
    }

    /// The SHA-256 of [`Self::to_json`], which names the request, however
    /// often and by whomever it was sealed.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.to_json()).into()
    }

    /// Parses a request: canonical JCS of at most [`MAX_REQUEST_LEN`] bytes
    /// with exactly its fields, each in its form and range. Checks neither
    /// the signature nor the KeyPackage.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidResyncRequest`] or [`Error::UnsupportedVersion`].
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_REQUEST_LEN {
            return Err(bad("too long"));
        }
        let raw: RequestIn<'_> = serde_json::from_slice(bytes).map_err(|_| bad("fields"))?;
        if raw.v != 0 {
            return Err(Error::UnsupportedVersion);
        }
        let leaves = raw
            .leaves
            .iter()
            .map(|leaf| b64_decode_array(leaf, "leaves").map_err(|_| bad("leaves")))
            .collect::<Result<Vec<_>>>()?;
        let request = Self {
            group_id: b64_decode_array(raw.group_id, "group_id").map_err(|_| bad("group_id"))?,
            epoch: raw.epoch,
            last_sent: raw.last_sent,
            leaves,
            key_package: b64_decode(raw.key_package, "key_package")
                .map_err(|_| bad("key_package"))?,
            issued_at: raw.issued_at,
            expires_at: raw.expires_at,
            sig: b64_decode_array(raw.sig, "sig").map_err(|_| bad("sig"))?,
        };
        request.check_ranges()?;
        if request.write(true) != bytes {
            return Err(bad("not canonical"));
        }
        Ok(request)
    }

    /// Strict Ed25519 verification of `sig` under `sig_key`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidResyncRequest`] if it doesn't verify.
    fn verify_signature(&self, sig_key: &[u8; 32]) -> Result<()> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(sig_key).map_err(|_| bad("signature"))?;
        key.verify_strict(
            &self.signing_input(),
            &ed25519_dalek::Signature::from_bytes(&self.sig),
        )
        .map_err(|_| bad("signature"))
    }

    /// The checks that use no clock (ADR-014), in order, for a commit made in
    /// `commit_epoch` of the group `group_id` that would replace `leaf`: the
    /// group, an epoch before the commit's, the leaf named, the
    /// signature under the leaf's key, and the KeyPackage (SPEC §6.2 step 3
    /// but for the clock and its use; the leaf's certificate; not a leaf the
    /// request names; its lifetime). The first failure is the error.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidResyncRequest`]: `group_id`, `epoch`, `leaf not
    /// named`, `signature`, `certificate`, `names its own key package`, `key
    /// package starts too late` or `key package ends too soon`; or the
    /// KeyPackage's own error.
    pub fn check(&self, group_id: &[u8], commit_epoch: u64, leaf: &ReplacedLeaf<'_>) -> Result<()> {
        if self.group_id.as_slice() != group_id {
            return Err(bad("group_id"));
        }
        if self.epoch >= commit_epoch {
            return Err(bad("epoch"));
        }
        if self.leaves.binary_search(leaf.key_hash).is_err() {
            return Err(bad("leaf not named"));
        }
        // Before the KeyPackage's parser sees any of it.
        self.verify_signature(leaf.sig_key)?;
        self.check_key_package(leaf.cert)
    }
}

impl fmt::Debug for ResyncRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResyncRequest")
            .field("group_id", &b64(&self.group_id))
            .field("epoch", &self.epoch)
            .field("last_sent", &self.last_sent)
            .field("leaves", &self.leaves.len())
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) mod tests;
