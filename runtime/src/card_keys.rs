//! The Agent Card signing keys a user pinned (`a2a.card_keys_file`, SPEC
//! §10.5), and a received card's signatures checked against them, as the
//! Python runtime checks them (`agentconnect.a2a_adapter.cards`,
//! `a2a.utils.signing` and `PyJWT` 2.15, which it runs on).
//!
//! [`CardKeys::load`] reads the JWKS document as `cards.load_jwks` does: a
//! key is kept by its `kid` with the algorithm `PyJWT`'s `PyJWK` binds it to;
//! a symmetric key, an entry that isn't a key, and one `PyJWK` can't build
//! are left out; a later key of the same `kid` wins. What makes the Python's
//! loader raise (and so its daemon not start) is an error here too.
//!
//! Deliberately stricter than the Python, which starts and checks no card's
//! signature: a document that isn't an object with a `keys` list, or that
//! gives no key this runtime can verify with, is an error. Next to a usable
//! key, each entry that isn't used is logged ([`Unused`]).
//!
//! [`CardKeys::status`] is `cards.signature_status`: `unsigned`,
//! `unverified` (no signature names a pinned key), `verified` (one checks
//! out) or `invalid`. A signature is checked as a2a's verifier and `PyJWT`'s
//! `jwt.decode` check it: its protected header decoded (one that can't be
//! is skipped), its `kid` pinned, its `alg` in the allowlist and the pinned
//! key's own, `crit` and `b64` as `PyJWT` reads them, then the signature over
//! the card's canonical form ([`crate::agent_card::Card::canonical`]).
//!
//! The keys verify with `aws-lc-rs`, which has no Ed448: a pinned Ed448 key
//! is kept (so a card it signed is `invalid`, never `unverified`) but never
//! verifies, and nor does an RSA key under 2048 bits or over 8192, or with an
//! exponent over 33 bits, which the Python accepts. A key file holding private
//! key material (`d`) is refused. Those differences are deliberate, and each
//! fails closed. An Ed25519 key of small order verifies in neither runtime.

use std::collections::BTreeMap;

use aws_lc_rs::signature::{
    self, ParsedPublicKey, RsaParameters, RsaPublicKeyComponents, VerificationAlgorithm,
};
use ed25519_dalek::VerifyingKey;
use serde_json::Value;

use crate::agent_card::Card;
use crate::schemas::MAX_SIGNATURES;

/// A JWK's private members: a pinned-keys file never holds one.
const PRIVATE: [&str; 7] = ["d", "p", "q", "dp", "dq", "qi", "k"];

/// a2a's allowlist (`cards.ALGORITHMS`): asymmetric only.
pub const ALGORITHMS: [&str; 9] = [
    "ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "EdDSA",
];

/// The longest RSA exponent `aws-lc` verifies with: it refuses a longer one,
/// which would let a key make each check slow.
const MAX_EXPONENT_BITS: usize = 33;

/// `PyJWT`'s default algorithms (`get_default_algorithms`, with
/// `cryptography`): a `PyJWK` names one of these, or isn't built.
const PYJWT: [&str; 16] = [
    "none", "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES256K", "ES384",
    "ES521", "ES512", "PS256", "PS384", "PS512", "EdDSA",
];

/// Why the keys file can't be used: the Python's loader raises on it, or
/// would pin nothing with it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeysError {
    /// The file can't be read, or isn't UTF-8.
    #[error("it can't be read: {0}")]
    Unreadable(String),
    /// The file isn't JSON.
    #[error("it isn't JSON")]
    NotJson,
    /// The document isn't an object.
    #[error("it isn't a JSON object with a `keys` list")]
    NotAnObject,
    /// It has no `keys`.
    #[error("it has no `keys` list")]
    NoKeys,
    /// Its `keys` isn't a list.
    #[error("its `keys` isn't a list")]
    NotAList,
    /// Its `keys` has no entry.
    #[error("its `keys` list is empty")]
    Empty,
    /// None of its entries is a key this runtime can verify with: the first
    /// one, and why.
    #[error("it holds no usable key ({0})")]
    NoUsableKey(Unused),
    /// A key names an algorithm `PyJWT` can't build a key for at all.
    #[error("a card key's `alg` can't be used: {0}")]
    BadAlgorithm(String),
    /// A key carries private key material (`d`, RSA's `p`, `q`, `dp`, `dq`,
    /// `qi`, or a symmetric `k`), which the file must not hold: named by
    /// its `kid` and the member, never the material.
    #[error("card key {kid}: holds private key material (`{member}`): pin public keys only")]
    PrivateKey {
        /// The key's `kid`, or `(no kid)`.
        kid: String,
        /// The private member found.
        member: &'static str,
    },
}

/// An entry of the file that no card's signature is verified with. It says
/// where it is and why, and nothing the entry holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("entry {entry}: {reason}")]
pub struct Unused {
    /// Its place in `keys`, counted from 1.
    pub entry: usize,
    /// Why it isn't used.
    pub reason: &'static str,
}

/// Why a kept key is unusable: its algorithm or size.
const UNSUPPORTED: &str = "its algorithm or size isn't supported";
/// Why a kept key is unusable: its point.
const BAD_POINT: &str = "its `x` is no Ed25519 key that is safe to use";

/// A pinned key: the algorithm `PyJWK` bound it to, and how this runtime
/// verifies with it, or why it can't.
#[derive(Debug)]
struct Pinned {
    alg: String,
    verifier: Result<Verifier, &'static str>,
}

/// A key `PyJWK` builds: one this runtime verifies with, or one it keeps
/// (so a card it signed is `invalid`) but can't verify with, and why.
type Loaded = Result<Verifier, &'static str>;

/// How a usable pinned key verifies.
enum Verifier {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// An EC or Ed25519 key, parsed (so checked) when loaded.
    Parsed(ParsedPublicKey),
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Rsa { .. } => "Rsa",
            Self::Parsed(_) => "Parsed",
        })
    }
}

/// A card's signature status (`cards.signature_status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// No signature.
    Unsigned,
    /// Signed, but no signature names a pinned key.
    Unverified,
    /// A signature checks out with a pinned key.
    Verified,
    /// Signed with a pinned key, and no signature checks out.
    Invalid,
}

/// The pinned card-signing keys, by `kid`.
#[derive(Debug, Default)]
pub struct CardKeys {
    keys: BTreeMap<String, Pinned>,
    unused: Vec<Unused>,
}

impl CardKeys {
    /// The keys of the file at `path` (`cards.load_jwks`). Each entry that
    /// isn't used is logged.
    ///
    /// # Errors
    ///
    /// [`KeysError`]: what makes the Python's loader raise, a private key, and
    /// a file without a usable key.
    pub fn load(path: &std::path::Path) -> Result<Self, KeysError> {
        let text = std::fs::read(path).map_err(|e| KeysError::Unreadable(e.kind().to_string()))?;
        let text =
            std::str::from_utf8(&text).map_err(|_| KeysError::Unreadable("not UTF-8".into()))?;
        let keys = Self::parse(text)?;
        for Unused { entry, reason } in &keys.unused {
            tracing::warn!(position = entry, reason, "card_key_not_used");
        }
        Ok(keys)
    }

    /// The keys of the JWKS document `text`.
    ///
    /// # Errors
    ///
    /// [`KeysError`].
    pub fn parse(text: &str) -> Result<Self, KeysError> {
        let data: Value = serde_json::from_str(text).map_err(|_| KeysError::NotJson)?;
        let Value::Object(data) = data else {
            return Err(KeysError::NotAnObject);
        };
        let entries = match data.get("keys") {
            Some(Value::Array(items)) => items,
            None => return Err(KeysError::NoKeys),
            Some(_) => return Err(KeysError::NotAList),
        };
        // Each `kid`'s key with the entry it came from.
        let mut keys: BTreeMap<String, (usize, Pinned)> = BTreeMap::new();
        let mut unused = Vec::new();
        for (entry, jwk) in (1..).zip(entries) {
            let mut skip = |entry, reason| unused.push(Unused { entry, reason });
            let Value::Object(jwk) = jwk else {
                skip(entry, "it isn't an object");
                continue;
            };
            // Before anything else: a file for verifying holds no private
            // key material, whatever the key (deliberately stricter than
            // the Python, which uses an EC or OKP key's public half).
            if let Some(member) = PRIVATE.iter().find(|m| jwk.contains_key(**m)) {
                let kid = jwk.get("kid").and_then(Value::as_str).unwrap_or("(no kid)");
                return Err(KeysError::PrivateKey {
                    kid: kid.to_owned(),
                    member,
                });
            }
            let Some(Value::String(kid)) = jwk.get("kid") else {
                skip(entry, "it has no `kid`");
                continue;
            };
            if jwk.get("kty").and_then(Value::as_str) == Some("oct") {
                // Refused, see ALGORITHMS.
                skip(entry, "it is a symmetric key");
                continue;
            }
            let Some(pinned) = pyjwk(jwk)? else {
                skip(entry, "it isn't a public key that can be read");
                continue;
            };
            if let Some((earlier, _)) = keys.insert(kid.clone(), (entry, pinned)) {
                skip(earlier, "a later entry has the same `kid`");
            }
        }
        // Kept all the same: a card one of these signed is refused, never
        // taken for one signed with a key that isn't pinned.
        unused.extend(keys.values().filter_map(|(entry, pinned)| {
            let reason = pinned.verifier.as_ref().err()?;
            Some(Unused {
                entry: *entry,
                reason,
            })
        }));
        unused.sort_by_key(|u| u.entry);
        if keys.values().all(|(_, pinned)| pinned.verifier.is_err()) {
            return Err(unused
                .first()
                .map_or(KeysError::Empty, |first| KeysError::NoUsableKey(*first)));
        }
        let keys = keys.into_iter().map(|(kid, (_, key))| (kid, key)).collect();
        Ok(Self { keys, unused })
    }

    /// The entries no card's signature is verified with, in the file's order.
    #[must_use]
    pub fn unused(&self) -> &[Unused] {
        &self.unused
    }

    /// Whether no key is pinned: then no card's signature is checked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Every pinned `kid` with its algorithm.
    pub fn algorithms(&self) -> impl Iterator<Item = (&str, &str)> {
        self.keys
            .iter()
            .map(|(kid, k)| (kid.as_str(), k.alg.as_str()))
    }

    /// `cards.signature_status(card, keys)`: a card with more than
    /// [`MAX_SIGNATURES`] signatures, one naming a pinned key, is
    /// invalid with none of them verified.
    #[must_use]
    pub fn status(&self, card: &Card) -> Status {
        let signatures = card.signatures();
        if signatures.is_empty() {
            return Status::Unsigned;
        }
        let pinned = signatures
            .iter()
            .filter_map(|(protected, _)| kid_of(protected))
            .any(|kid| self.keys.contains_key(&kid));
        if !pinned {
            return Status::Unverified;
        }
        // A card the content check (SPEC 10.2) would refuse for its
        // signatures is never verified: each one checked hashes the whole
        // card again.
        if signatures.len() > MAX_SIGNATURES {
            return Status::Invalid;
        }
        let Some(canonical) = card.canonical() else {
            return Status::Invalid;
        };
        // A signature whose `kid` is a list or an object (which the
        // Python's `kid not in keys` can't hash, and raises on) is the
        // sender's own bytes failing: the card is invalid, so dropped as
        // bad_signature, whatever the order of its other signatures.
        if signatures
            .iter()
            .any(|(protected, _)| unhashable_kid(protected))
        {
            return Status::Invalid;
        }
        let payload = b64url(canonical.as_bytes());
        let checked = signatures.iter().any(|(protected, signature)| {
            self.checks_out(protected, &payload, signature, canonical.as_bytes())
        });
        if checked {
            Status::Verified
        } else {
            Status::Invalid
        }
    }

    /// Whether one signature checks out, as a2a's verifier checks it.
    fn checks_out(&self, protected: &str, payload: &str, signature: &str, body: &[u8]) -> bool {
        // a2a: the header decoded as UTF-8 JSON, or the signature skipped.
        let Some(header) = header(protected) else {
            return false;
        };
        // `key_for(kid, jku)`: a pinned kid's key, or a PyJWKError.
        let Some(Value::String(kid)) = header.get("kid") else {
            return false;
        };
        let Some(key) = self.keys.get(kid) else {
            return false;
        };
        // `jwt.decode`: `PyJWT`'s checks of the header, then the signature.
        if !crit_ok(&header) || header.get("b64") == Some(&Value::Bool(false)) {
            return false;
        }
        let Some(Value::String(alg)) = header.get("alg") else {
            return false;
        };
        if alg.is_empty() || !ALGORITHMS.contains(&alg.as_str()) || *alg != key.alg {
            return false;
        }
        let Ok(verifier) = &key.verifier else {
            return false;
        };
        let Some(sig) = py_b64url(signature.as_bytes()) else {
            return false;
        };
        let signing_input = format!("{protected}.{payload}");
        let good = match verifier {
            Verifier::Rsa { n, e } => {
                let Some(params) = rsa_params(alg) else {
                    return false;
                };
                RsaPublicKeyComponents {
                    n: n.as_slice(),
                    e: e.as_slice(),
                }
                .verify(params, signing_input.as_bytes(), &sig)
                .is_ok()
            }
            Verifier::Parsed(parsed) => parsed.verify_sig(signing_input.as_bytes(), &sig).is_ok(),
        };
        // `api_jwt`: the payload must be a JSON object (the empty card's
        // canonical form is `null`).
        good && body.first() == Some(&b'{')
    }
}

/// A protected header as a2a's verifier decodes it: base64url, UTF-8,
/// JSON, an object; `None` (the signature skipped) otherwise.
fn header(protected: &str) -> Option<serde_json::Map<String, Value>> {
    let bytes = py_b64url(protected.as_bytes())?;
    let text = std::str::from_utf8(&bytes).ok()?;
    match serde_json::from_str::<Value>(text).ok()? {
        Value::Object(header) => Some(header),
        _ => None,
    }
}

/// Whether a signature's `kid` is a list or an object.
fn unhashable_kid(protected: &str) -> bool {
    header(protected)
        .is_some_and(|h| matches!(h.get("kid"), Some(Value::Array(_) | Value::Object(_))))
}

/// The card's problem under `keys` (`Engine._card_problem` past the parse):
/// `bad_signature` when keys are pinned and its signatures are `invalid`.
#[must_use]
pub fn problem(keys: &CardKeys, card: &Card) -> &'static str {
    if !keys.is_empty() && keys.status(card) == Status::Invalid {
        "bad_signature"
    } else {
        ""
    }
}

/// `PyJWT`'s `crit` check: absent, or a non-empty list of strings, each a
/// supported extension (`b64`) the header has.
fn crit_ok(header: &serde_json::Map<String, Value>) -> bool {
    match header.get("crit") {
        None => true,
        Some(Value::Array(exts)) if !exts.is_empty() => exts.iter().all(|e| {
            e.as_str()
                .is_some_and(|e| e == "b64" && header.contains_key(e))
        }),
        Some(_) => false,
    }
}

/// `_kids`'s reading of one signature's `kid`: the protected header as
/// ASCII base64url, then JSON with the daemon's limits, an object whose
/// `kid` is a string.
fn kid_of(protected: &str) -> Option<String> {
    if !protected.is_ascii() {
        return None;
    }
    let bytes = py_b64url(protected.as_bytes())?;
    let header: Value = crate::limits::loads(&bytes, crate::limits::MAX_PAYLOAD_DEPTH).ok()?;
    header.get("kid")?.as_str().map(str::to_owned)
}

/// The RSA parameters for `alg`, past `PyJWT`'s choice of padding and hash.
fn rsa_params(alg: &str) -> Option<&'static RsaParameters> {
    Some(match alg {
        "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
        "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
        "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
        "PS256" => &signature::RSA_PSS_2048_8192_SHA256,
        "PS384" => &signature::RSA_PSS_2048_8192_SHA384,
        _ => return None,
    })
}

/// `PyJWK(jwk)`: the key and the algorithm it is bound to, or `None` when
/// `PyJWK` raises a `PyJWTError` (the loader leaves the key out).
///
/// # Errors
///
/// What `PyJWK` raises past its own errors: an `alg` that is a list or an
/// object (`TypeError`), or `none` (`NotImplementedError`).
fn pyjwk(jwk: &serde_json::Map<String, Value>) -> Result<Option<Pinned>, KeysError> {
    if !truthy(jwk.get("kty")) {
        return Ok(None);
    }
    let alg = match jwk.get("alg") {
        Some(a) if truthy(Some(a)) => match a {
            Value::String(a) => a.clone(),
            Value::Array(_) | Value::Object(_) => {
                return Err(KeysError::BadAlgorithm("not a string".into()));
            }
            _ => return Ok(None), // hashable, never a PyJWT algorithm's name
        },
        _ => match inferred(jwk) {
            Some(a) => a.to_owned(),
            None => return Ok(None),
        },
    };
    if !PYJWT.contains(&alg.as_str()) {
        return Ok(None);
    }
    if alg == "none" {
        return Err(KeysError::BadAlgorithm("none".into()));
    }
    let kty = jwk.get("kty").and_then(Value::as_str);
    let verifier = match alg.as_str() {
        "HS256" | "HS384" | "HS512" => return Ok(None), // kty must be oct, refused above
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
            if kty != Some("RSA") {
                return Ok(None);
            }
            match rsa(jwk) {
                // PS512 isn't in the allowlist: no card's signature is
                // checked with it.
                Some(_) if !ALGORITHMS.contains(&alg.as_str()) => Err(UNSUPPORTED),
                Some(loaded) => loaded,
                None => return Ok(None),
            }
        }
        "ES256" | "ES256K" | "ES384" | "ES512" | "ES521" => {
            if kty != Some("EC") {
                return Ok(None);
            }
            match ec(jwk, &alg) {
                Some(loaded) => loaded,
                None => return Ok(None),
            }
        }
        _ => {
            // EdDSA
            if kty != Some("OKP") {
                return Ok(None);
            }
            match okp(jwk) {
                Some(loaded) => loaded,
                None => return Ok(None),
            }
        }
    };
    Ok(Some(Pinned { alg, verifier }))
}

/// The algorithm `PyJWK` infers from `kty` and `crv` when `alg` is absent.
fn inferred(jwk: &serde_json::Map<String, Value>) -> Option<&'static str> {
    let crv = jwk.get("crv");
    match jwk.get("kty").and_then(Value::as_str)? {
        "EC" => match crv {
            c if !truthy(c) => Some("ES256"),
            Some(Value::String(c)) => match c.as_str() {
                "P-256" => Some("ES256"),
                "P-384" => Some("ES384"),
                "P-521" => Some("ES512"),
                "secp256k1" => Some("ES256K"),
                _ => None,
            },
            _ => None,
        },
        "RSA" => Some("RS256"),
        "oct" => Some("HS256"),
        "OKP" => match crv {
            Some(Value::String(c)) if c == "Ed25519" => Some("EdDSA"),
            _ => None,
        },
        _ => None,
    }
}

/// An RSA public key as `cryptography` takes its numbers (`e` at least 3,
/// below `n`, odd; `n` odd); usable here only from 2048 to 8192 bits, with
/// an exponent of at most [`MAX_EXPONENT_BITS`].
/// `None` when `PyJWT` can't build it; `Some(None)` when it can but this
/// runtime can't verify with it.
fn rsa(jwk: &serde_json::Map<String, Value>) -> Option<Loaded> {
    let (Some(n), Some(e)) = (jwk.get("n"), jwk.get("e")) else {
        return None;
    };
    let n = strip(py_b64url(n.as_str()?.as_bytes())?);
    let e = strip(py_b64url(e.as_str()?.as_bytes())?);
    // Big-endian, leading zeros stripped: a longer one is the larger.
    let less = |a: &[u8], b: &[u8]| a.len() < b.len() || (a.len() == b.len() && a < b);
    let odd = |v: &[u8]| v.last().is_some_and(|b| b & 1 == 1);
    if less(&e, &[3]) || !less(&e, &n) || !odd(&e) || !odd(&n) {
        return None;
    }
    let bits = |v: &[u8]| v.len() * 8 - v.first().map_or(8, |b| b.leading_zeros() as usize);
    if !(2048..=8192).contains(&bits(&n)) || bits(&e) > MAX_EXPONENT_BITS {
        return Some(Err(UNSUPPORTED));
    }
    Some(Ok(Verifier::Rsa { n, e }))
}

/// An EC public key as `PyJWT` reads it (its `crv` and coordinate lengths,
/// the point on its curve), usable for `alg` only on that algorithm's curve.
fn ec(jwk: &serde_json::Map<String, Value>, alg: &str) -> Option<Loaded> {
    let (Some(x), Some(y)) = (jwk.get("x"), jwk.get("y")) else {
        return None;
    };
    let x = py_b64url(x.as_str()?.as_bytes())?;
    let y = py_b64url(y.as_str()?.as_bytes())?;
    let (len, verify, curve_alg): (usize, &'static dyn VerificationAlgorithm, &str) =
        match jwk.get("crv").and_then(Value::as_str)? {
            "P-256" => (32, &signature::ECDSA_P256_SHA256_FIXED, "ES256"),
            "P-384" => (48, &signature::ECDSA_P384_SHA384_FIXED, "ES384"),
            "P-521" => (66, &signature::ECDSA_P521_SHA512_FIXED, "ES512"),
            "secp256k1" => (32, &signature::ECDSA_P256K1_SHA256_FIXED, "ES256K"),
            _ => return None,
        };
    if x.len() != len || y.len() != len {
        return None;
    }
    let point = [&[4u8][..], &x, &y].concat();
    let parsed = ParsedPublicKey::new(verify, &point).ok()?;
    // A key on another curve than its alg's fails at `PyJWT`'s prepare_key,
    // and only ES256/384/512 are allowed.
    Some(if curve_alg == alg && ALGORITHMS.contains(&alg) {
        Ok(Verifier::Parsed(parsed))
    } else {
        Err(UNSUPPORTED)
    })
}

/// An OKP public key: Ed25519 (32 bytes) verifies here; Ed448 (57 bytes)
/// loads, as the Python's does, but never verifies here. Nor does an Ed25519
/// key that is no point of the curve, which `aws-lc` finds out only when it
/// verifies, or one of small order, which takes signatures made without any
/// key.
fn okp(jwk: &serde_json::Map<String, Value>) -> Option<Loaded> {
    let crv = jwk.get("crv").and_then(Value::as_str)?;
    let x = py_b64url(jwk.get("x")?.as_str()?.as_bytes())?;
    match crv {
        "Ed25519" if x.len() == 32 => {
            let point = VerifyingKey::try_from(x.as_slice());
            if !point.is_ok_and(|key| !key.is_weak()) {
                return Some(Err(BAD_POINT));
            }
            let parsed = ParsedPublicKey::new(&signature::ED25519, &x).ok()?;
            Some(Ok(Verifier::Parsed(parsed)))
        }
        "Ed448" if x.len() == 57 => Some(Err(UNSUPPORTED)),
        _ => None,
    }
}

fn strip(mut v: Vec<u8>) -> Vec<u8> {
    let zeros = v.iter().take_while(|b| **b == 0).count();
    v.drain(..zeros);
    v
}

/// The low byte of `v`.
fn byte(v: u32) -> u8 {
    v.to_be_bytes()[3]
}

/// Python's truthiness of a JSON value (`None` for absent).
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null | Value::Bool(false)) => false,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(Value::Bool(true)) => true,
    }
}

/// Base64url without padding.
fn b64url(data: &[u8]) -> String {
    agentconnect_core::encoding::b64(data)
}

/// `PyJWT`'s `base64url_decode`: padded to a multiple of four, then
/// `binascii.a2b_base64` without strict mode: characters outside the
/// alphabet are skipped, decoding stops once padding completes a quad, and
/// a lone character left over, or a quad short of its padding, fails.
fn py_b64url(input: &[u8]) -> Option<Vec<u8>> {
    let mut padded = input.to_vec();
    let rem = padded.len() % 4;
    if rem > 0 {
        padded.extend(std::iter::repeat_n(b'=', 4 - rem));
    }
    let value = |c: u8| -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        }))
    };
    let (mut out, mut quad, mut acc, mut pads) = (Vec::new(), 0u32, 0u32, 0u32);
    for c in padded {
        if c == b'=' {
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    // The quad's leftover bits: one byte from two
                    // characters, two from three.
                    if quad == 2 {
                        out.push(byte(acc >> 4));
                    } else {
                        out.extend_from_slice(&[byte(acc >> 10), byte(acc >> 2)]);
                    }
                    return Some(out);
                }
            }
            continue;
        }
        let Some(v) = value(c) else { continue };
        pads = 0;
        acc = (acc << 6) | v;
        quad += 1;
        if quad == 4 {
            out.extend_from_slice(&[byte(acc >> 16), byte(acc >> 8), byte(acc)]);
            (quad, acc) = (0, 0);
        }
    }
    (quad == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A value for a key member, from the per-run seed: never key material
    /// written in.
    fn filler(label: &str) -> String {
        let bytes: [u8; 32] = agentconnect_core::Rng::for_test(label).array().unwrap();
        b64url(&bytes)
    }

    /// Each key type with each of its private members is refused, naming
    /// its kid and the member, never the material; the same key without
    /// them isn't refused for that.
    #[test]
    fn a_key_with_private_members_is_refused_whatever_its_type() {
        let public: [(&str, Value); 4] = [
            ("RSA", json!({"kty": "RSA", "n": filler("n"), "e": "AQAB"})),
            (
                "EC",
                json!({"kty": "EC", "crv": "P-256", "x": filler("x"), "y": filler("y")}),
            ),
            (
                "OKP",
                json!({"kty": "OKP", "crv": "Ed25519", "x": filler("x")}),
            ),
            ("oct", json!({"kty": "oct"})),
        ];
        for (kty, key) in public {
            let mut key = key.as_object().unwrap().clone();
            key.insert("kid".into(), json!(format!("{kty}-1")));
            let doc = |key: &serde_json::Map<String, Value>| json!({"keys": [key]}).to_string();
            assert!(
                !matches!(
                    CardKeys::parse(&doc(&key)),
                    Err(KeysError::PrivateKey { .. })
                ),
                "{kty}: public only"
            );
            let members: &[&'static str] = match kty {
                "RSA" => &["d", "p", "q", "dp", "dq", "qi"],
                "oct" => &["k"],
                _ => &["d"],
            };
            for member in members {
                let mut private = key.clone();
                let material = filler(member);
                private.insert((*member).into(), json!(material));
                let refused = CardKeys::parse(&doc(&private)).unwrap_err();
                assert_eq!(
                    refused,
                    KeysError::PrivateKey {
                        kid: format!("{kty}-1"),
                        member,
                    },
                    "{kty}.{member}"
                );
                let said = refused.to_string();
                assert!(said.contains(&format!("{kty}-1")) && said.contains(member));
                assert!(!said.contains(&material), "{kty}.{member}: no material");
            }
        }
        // Without a kid, the refusal still names none of its material.
        let refused =
            CardKeys::parse(&json!({"keys": [{"kty": "OKP", "d": filler("d")}]}).to_string());
        assert_eq!(
            refused.unwrap_err(),
            KeysError::PrivateKey {
                kid: "(no kid)".into(),
                member: "d",
            }
        );
    }

    /// A file with a usable key says of each entry that isn't used where it
    /// is and why, in the file's order: one replaced by a later key of its
    /// `kid`, and one kept that this runtime can't verify with, too.
    #[test]
    fn each_entry_that_isnt_used_is_told_with_its_place_and_reason() {
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
        let key = |label: &str, kid: &str| {
            let seed: [u8; 32] = agentconnect_core::Rng::for_test(label).array().unwrap();
            let ed = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
            json!({"kty": "OKP", "crv": "Ed25519", "kid": kid,
                "x": b64url(ed.public_key().as_ref())})
        };
        // Built by the Python, and too short to verify with here.
        let short = |kid: &str| {
            let n = b64url(&[&[0x81_u8][..], &[1; 31]].concat());
            json!({"kty": "RSA", "kid": kid, "n": n, "e": "AQAB"})
        };
        let doc = json!({"keys": [
            key("old", "twice"),
            short("short"),
            {"kty": "oct", "kid": "hs"},
            key("new", "twice"),
            {"kty": "XYZ", "kid": "unknown"},
        ]});
        let keys = CardKeys::parse(&doc.to_string()).unwrap();
        let unused = [
            (1, "a later entry has the same `kid`"),
            (2, "its algorithm or size isn't supported"),
            (3, "it is a symmetric key"),
            (5, "it isn't a public key that can be read"),
        ];
        assert_eq!(
            keys.unused,
            unused.map(|(entry, reason)| Unused { entry, reason })
        );
        let pinned: Vec<_> = keys.algorithms().map(|(kid, _)| kid).collect();
        assert_eq!(pinned, ["short", "twice"]);

        // The last key of a `kid` counts: a usable one it replaced doesn't.
        let doc = json!({"keys": [key("old", "twice"), short("twice")]});
        assert_eq!(
            CardKeys::parse(&doc.to_string()).unwrap_err(),
            KeysError::NoUsableKey(Unused {
                entry: 1,
                reason: "a later entry has the same `kid`"
            })
        );
    }

    /// An RSA key bound to an algorithm outside the allowlist can't verify any
    /// card, however good the key: alone in a file, it is no usable key. The
    /// same key is one under each RSA algorithm of the allowlist.
    #[test]
    fn a_key_for_an_algorithm_no_card_may_use_isnt_usable() {
        let n = b64url(&[&[0x81_u8][..], &[1; 255]].concat());
        for alg in PYJWT.iter().filter(|a| a.starts_with(['R', 'P'])) {
            let doc = json!({"keys": [
                {"kty": "RSA", "kid": "k", "alg": alg, "n": n, "e": "AQAB"},
            ]});
            let refused = CardKeys::parse(&doc.to_string()).err();
            let expected = (!ALGORITHMS.contains(alg)).then_some(KeysError::NoUsableKey(Unused {
                entry: 1,
                reason: "its algorithm or size isn't supported",
            }));
            assert_eq!(refused, expected, "{alg}");
        }
        assert!(!ALGORITHMS.contains(&"PS512"), "one of them is refused");
    }

    /// The keys' debug output names their algorithms, never their material.
    #[test]
    fn the_keys_debug_output_carries_no_key_material() {
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
        let seed: [u8; 32] = agentconnect_core::Rng::for_test("debug-key")
            .array()
            .unwrap();
        let ed = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let x = b64url(ed.public_key().as_ref());
        let n = filler("n");
        let doc = json!({"keys": [
            {"kty": "OKP", "crv": "Ed25519", "kid": "ed", "x": x},
        ]});
        let keys = CardKeys::parse(&doc.to_string()).unwrap();
        let shown = format!("{keys:?}");
        assert!(
            shown.contains("EdDSA") && shown.contains("Parsed"),
            "{shown}"
        );
        assert!(!shown.contains(&x) && !shown.contains(&n));
        let rsa = Verifier::Rsa {
            n: vec![1],
            e: vec![3],
        };
        assert_eq!(format!("{rsa:?}"), "Rsa");
    }

    /// The algorithm `PyJWK` infers when a key names none: from its `kty`,
    /// and for EC and OKP its `crv`; none for what `PyJWK` can't name.
    #[test]
    fn a_keys_algorithm_is_inferred_as_pyjwk_infers_it() {
        let of = |key: Value| inferred(key.as_object().unwrap());
        assert_eq!(of(json!({"kty": "RSA"})), Some("RS256"));
        assert_eq!(of(json!({"kty": "oct"})), Some("HS256"));
        assert_eq!(of(json!({"kty": "EC"})), Some("ES256"), "no curve");
        assert_eq!(of(json!({"kty": "EC", "crv": ""})), Some("ES256"));
        for (crv, alg) in [
            ("P-256", "ES256"),
            ("P-384", "ES384"),
            ("P-521", "ES512"),
            ("secp256k1", "ES256K"),
        ] {
            assert_eq!(of(json!({"kty": "EC", "crv": crv})), Some(alg), "{crv}");
        }
        assert_eq!(of(json!({"kty": "EC", "crv": "P-999"})), None);
        assert_eq!(of(json!({"kty": "EC", "crv": 7})), None);
        assert_eq!(of(json!({"kty": "OKP", "crv": "Ed25519"})), Some("EdDSA"));
        assert_eq!(of(json!({"kty": "OKP", "crv": "Ed448"})), None);
        assert_eq!(of(json!({"kty": "XYZ"})), None);
        assert_eq!(of(json!({})), None);
    }

    /// `PyJWT`'s lenient base64url: characters outside the alphabet skipped,
    /// the quad's leftover bits kept, a lone leftover character refused.
    #[test]
    fn base64url_decodes_as_pyjwt_does() {
        assert_eq!(py_b64url(b"QUJD"), Some(b"ABC".to_vec()));
        assert_eq!(py_b64url(b"QUI"), Some(b"AB".to_vec()));
        assert_eq!(py_b64url(b"QQ"), Some(b"A".to_vec()));
        assert_eq!(py_b64url(b"Q!U!I"), Some(b"AB".to_vec()));
        assert_eq!(py_b64url(b"Q"), None);
        assert_eq!(py_b64url(b""), Some(Vec::new()));
    }
}
