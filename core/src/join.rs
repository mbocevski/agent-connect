//! JoinRequest wire format and MAC (SPEC §6.1).

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use zeroize::Zeroizing;

use crate::encoding::{b64, b64_decode, b64_decode_array};
use crate::error::{Error, Result};
use crate::invite::{InviteSecret, hkdf32};
use crate::rng::Rng;
use crate::sealed::{NONCE_LEN, SealError, TAG_LEN, aead_open, aead_seal, pad, unpad};

const MAC_LABEL: &[u8] = b"agentconnect/v0/join-request";
const SIG_LABEL: &[u8] = b"agentconnect/v0/join-request-sig";
/// Label of a sealed request's key and associated data (SPEC §6.1).
const SEAL_LABEL: &[u8] = b"agentconnect/v0/join-seal";
const SALT_LEN: usize = 32;
/// The length of every request before its seal, padded: a relay learns nothing
/// from it.
pub const SEALED_REQUEST_LEN: usize = 8192;
/// Maximum `display_name` length in characters (SPEC §6.1).
pub const MAX_DISPLAY_NAME_CHARS: usize = 80;

/// The fields a JoinRequest MAC covers (SPEC §6.1).
#[derive(Clone, Copy, Debug)]
pub struct MacInput<'a> {
    /// The raw 16-byte `invite_id`.
    pub invite_id: &'a [u8; 16],
    /// The TLS-serialised KeyPackage.
    pub key_package: &'a [u8],
    /// The joiner's mailbox id (ASCII).
    pub mailbox_id: &'a str,
    /// The display name (UTF-8).
    pub display_name: &'a str,
}

/// `mac` = HMAC-SHA256(`join_key`, "agentconnect/v0/join-request" ‖
/// lp(`invite_id`) ‖ lp(`key_package_bytes`) ‖ lp(`mailbox_id`) ‖
/// lp(`display_name`)), where lp(x) = u32be(len(x)) ‖ x (SPEC §6.1).
#[must_use]
pub fn join_request_mac(join_key: &[u8; 32], input: &MacInput<'_>) -> [u8; 32] {
    mac(join_key, input).finalize().into_bytes().into()
}

fn mac(join_key: &[u8; 32], input: &MacInput<'_>) -> Hmac<Sha256> {
    // HMAC accepts keys of any length.
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(join_key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts any key length"));
    m.update(&mac_input_bytes(input));
    m
}

/// `mac_input` of SPEC §6.1: the label, then each field length-prefixed.
fn mac_input_bytes(input: &MacInput<'_>) -> Vec<u8> {
    let mut out = MAC_LABEL.to_vec();
    for field in [
        input.invite_id.as_slice(),
        input.key_package,
        input.mailbox_id.as_bytes(),
        input.display_name.as_bytes(),
    ] {
        // Every field is far below 4 GiB (KeyPackages are bounded by the
        // relay frame); saturate rather than wrap if that ever changes.
        let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// SPEC §6.1: at most 80 characters of one-line text (§13.1.2), since the
/// inviter's human approves the join by this name.
pub(crate) fn check_display_name(name: &str) -> Result<()> {
    if name.chars().count() > MAX_DISPLAY_NAME_CHARS || !crate::listing::is_text(name) {
        return Err(Error::Malformed("display_name"));
    }
    Ok(())
}

/// A JoinRequest (SPEC §6.1). Parsing doesn't authenticate anything; the
/// inviter verifies it with `Client::verify_join_request`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinRequest {
    /// The invite being redeemed.
    pub invite_id: [u8; 16],
    /// The joiner's display name (covered by the MAC; still chosen by the
    /// joiner, so untrusted text).
    pub display_name: String,
    /// The serialised MLS KeyPackage.
    pub key_package: Vec<u8>,
    /// The joiner's mailbox id.
    pub mailbox_id: String,
    /// HMAC-SHA256 under `join_key`.
    pub mac: [u8; 32],
    /// Ed25519 under the KeyPackage's leaf key: proves that the sender holds
    /// that KeyPackage's private key, which the MAC doesn't (SPEC §6.1). The
    /// MAC doesn't cover it, so a relay can strip it.
    pub sig: Option<[u8; 64]>,
}

#[derive(Serialize, Deserialize)]
struct JoinRequestJson {
    v: u32,
    invite_id: String,
    display_name: String,
    key_package: String,
    mailbox_id: String,
    mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig: Option<String>,
}

/// A JoinRequest as a link with `j=1` asks for it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedRequestJson {
    v: u32,
    invite_id: String,
    sealed: String,
}

/// The key of one sealed request: `salt` is new for each, so its nonce is
/// fixed.
fn seal_key(invite: &InviteSecret, salt: &[u8; SALT_LEN]) -> Zeroizing<[u8; 32]> {
    hkdf32(invite.secret(), invite.id(), &[SEAL_LABEL, salt].concat())
}

fn seal_aad(invite_id: &[u8; 16]) -> Vec<u8> {
    [SEAL_LABEL, invite_id].concat()
}

const SEAL_NONCE: [u8; NONCE_LEN] = [0; NONCE_LEN];

/// `request`, sealed for the holders of the invite's secret (SPEC §6.1): only
/// the invite's id stays readable.
///
/// # Errors
///
/// [`Error::Malformed`] for a request that is too long, never one that goes out
/// readable; or the random source's failure.
pub fn seal_request(rng: &Rng, invite: &InviteSecret, request: &[u8]) -> Result<Vec<u8>> {
    let salt: [u8; SALT_LEN] = rng.array()?;
    let padded = pad(request, 0, &[SEALED_REQUEST_LEN])
        .map_err(|e| e.or(Error::Malformed("join request is too long")))?;
    let ct = aead_seal(
        &seal_key(invite, &salt),
        &SEAL_NONCE,
        &seal_aad(invite.id()),
        &padded,
    )?;
    crate::encoding::jcs(&SealedRequestJson {
        v: 0,
        invite_id: invite.id_b64(),
        // The nonce isn't sent: it is always zero.
        sealed: b64(&[salt.as_slice(), &ct].concat()),
    })
}

/// The request's own JSON, which is `raw` itself for the readable form that
/// versions up to 0.2.1 send. Nothing of it is authenticated by that yet
/// (`Client::verify_join_request`).
///
/// # Errors
///
/// [`Error::BadMac`] for a seal that doesn't open under this invite, whatever is
/// wrong with it; [`Error::Malformed`] or [`Error::UnsupportedVersion`] for
/// something that is no sealed request.
pub fn open_request(invite: &InviteSecret, raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let value: serde_json::Value =
        serde_json::from_slice(raw).map_err(|_| Error::Malformed("join request"))?;
    if value.get("sealed").is_none() {
        return Ok(Zeroizing::new(raw.to_vec()));
    }
    let outer: SealedRequestJson =
        serde_json::from_slice(raw).map_err(|_| Error::Malformed("join request"))?;
    if outer.v != 0 {
        return Err(Error::UnsupportedVersion);
    }
    if outer.invite_id != invite.id_b64() {
        return Err(Error::InviteMismatch);
    }
    let sealed = b64_decode(&outer.sealed, "sealed")?;
    if sealed.len() != SALT_LEN + SEALED_REQUEST_LEN + TAG_LEN {
        return Err(Error::BadMac);
    }
    let Some((salt, ct)) = sealed.split_first_chunk::<SALT_LEN>() else {
        return Err(Error::BadMac);
    };
    let padded = aead_open(
        &seal_key(invite, salt),
        &seal_aad(invite.id()),
        &[SEAL_NONCE.as_slice(), ct].concat(),
    )?
    .ok_or(Error::BadMac)?;
    let request = unpad(&padded).map_err(|e: SealError| e.or(Error::BadMac))?;
    if JoinRequest::from_json(request)?.invite_id != *invite.id() {
        return Err(Error::BadMac);
    }
    Ok(Zeroizing::new(request.to_vec()))
}

impl JoinRequest {
    /// The MAC-covered fields.
    #[must_use]
    pub fn mac_input(&self) -> MacInput<'_> {
        MacInput {
            invite_id: &self.invite_id,
            key_package: &self.key_package,
            mailbox_id: &self.mailbox_id,
            display_name: &self.display_name,
        }
    }

    /// The input of `sig`: `"agentconnect/v0/join-request-sig" ‖ mac_input`.
    #[must_use]
    pub fn signing_input(&self) -> Vec<u8> {
        [SIG_LABEL, &mac_input_bytes(&self.mac_input())].concat()
    }

    /// Strict Ed25519 verification of `sig` under `sig_key`. A `sig` is
    /// mandatory (SPEC §6.1): without one the sender is known only to hold
    /// the link.
    ///
    /// # Errors
    ///
    /// [`Error::BadJoinSignature`] if the request has no `sig`, or one that
    /// doesn't verify.
    pub fn verify_signature(&self, sig_key: &[u8; 32]) -> Result<()> {
        let Some(sig) = &self.sig else {
            return Err(Error::BadJoinSignature);
        };
        let key = ed25519_dalek::VerifyingKey::from_bytes(sig_key)
            .map_err(|_| Error::BadJoinSignature)?;
        key.verify_strict(
            &self.signing_input(),
            &ed25519_dalek::Signature::from_bytes(sig),
        )
        .map_err(|_| Error::BadJoinSignature)
    }

    /// The joiner's signing key, read from the KeyPackage: the one that
    /// `mailbox_id` is derived from. For a request that
    /// `Client::verify_join_request` accepted before and that was stored
    /// since: this checks neither its MAC nor its signature, nor whether the
    /// KeyPackage is still good.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKeyPackage`] or another error for bytes that aren't a
    /// KeyPackage; [`Error::CredentialMismatch`] if its key isn't the
    /// mailbox's.
    pub fn signing_key(&self) -> Result<[u8; 32]> {
        let key = crate::mls::key_package_signature_key(&self.key_package)?;
        if crate::identity::mailbox_id(&key) != self.mailbox_id {
            return Err(Error::CredentialMismatch(
                "mailbox_id != key package signature key",
            ));
        }
        Ok(key)
    }

    /// Verifies the MAC in constant time.
    pub(crate) fn mac_ok(&self, join_key: &[u8; 32]) -> bool {
        mac(join_key, &self.mac_input())
            .verify_slice(&self.mac)
            .is_ok()
    }

    /// JSON encoding (JCS).
    ///
    /// # Errors
    ///
    /// Only if serialisation fails.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        crate::encoding::jcs(&JoinRequestJson {
            v: 0,
            invite_id: b64(&self.invite_id),
            display_name: self.display_name.clone(),
            key_package: b64(&self.key_package),
            mailbox_id: self.mailbox_id.clone(),
            mac: b64(&self.mac),
            sig: self.sig.as_ref().map(|sig| b64(sig)),
        })
    }

    /// Parses JSON. Unknown fields are ignored; `v` must be 0.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] or [`Error::UnsupportedVersion`].
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let raw: JoinRequestJson =
            serde_json::from_slice(bytes).map_err(|_| Error::Malformed("join request"))?;
        if raw.v != 0 {
            return Err(Error::UnsupportedVersion);
        }
        check_display_name(&raw.display_name)?;
        if raw.mailbox_id.len() != 22
            || !raw
                .mailbox_id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(Error::Malformed("mailbox_id"));
        }
        Ok(Self {
            invite_id: b64_decode_array(&raw.invite_id, "invite_id")?,
            display_name: raw.display_name,
            key_package: b64_decode(&raw.key_package, "key_package")?,
            mailbox_id: raw.mailbox_id,
            mac: b64_decode_array(&raw.mac, "mac")?,
            sig: raw
                .sig
                .as_deref()
                .map(|sig| b64_decode_array(sig, "sig"))
                .transpose()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::rng::Rng;

    /// Random keys, stable within a run (`AC_TEST_SEED`).
    fn keys() -> ([u8; 32], [u8; 32]) {
        let rng = Rng::for_test("join-keys");
        (rng.array().unwrap(), rng.array().unwrap())
    }

    fn req() -> JoinRequest {
        let (key, _) = keys();
        let rng = Rng::for_test("join-request");
        let invite_id: [u8; 16] = rng.array().unwrap();
        let key_package = rng.array::<10>().unwrap().to_vec();
        let mailbox = "A".repeat(22);
        let mut r = JoinRequest {
            invite_id,
            display_name: "bob".into(),
            mac: [0; 32],
            key_package,
            mailbox_id: mailbox,
            sig: None,
        };
        r.mac = join_request_mac(&key, &r.mac_input());
        r
    }

    #[test]
    fn mac_verifies_and_covers_every_input() {
        let (key, other) = keys();
        let r = req();
        assert!(r.mac_ok(&key));
        assert!(!r.mac_ok(&other));
        let mut t = r.clone();
        t.key_package[0] ^= 1;
        assert!(!t.mac_ok(&key));
        let mut t = r.clone();
        t.mailbox_id = "B".repeat(22);
        assert!(!t.mac_ok(&key));
        let mut t = r.clone();
        t.invite_id[0] ^= 1;
        assert!(!t.mac_ok(&key));
        // The relay can no longer rename the joiner the human approves.
        let mut t = r.clone();
        t.display_name = "mallory".into();
        assert!(!t.mac_ok(&key));
        // Length prefixes keep field boundaries: moving a character from
        // mailbox_id to display_name leaves the plain concatenation the same
        // but changes the MAC.
        let mut t = r;
        t.mailbox_id.pop();
        t.display_name = format!("A{}", t.display_name);
        assert!(!t.mac_ok(&key));
    }

    fn invite(name: &str) -> InviteSecret {
        InviteSecret::generate(&Rng::for_test(name)).unwrap()
    }

    /// A request for `invite`, as its JSON.
    fn json_for(invite: &InviteSecret) -> Vec<u8> {
        let mut r = req();
        r.invite_id = *invite.id();
        r.to_json().unwrap()
    }

    #[test]
    fn a_sealed_request_opens_only_with_its_invites_secret() {
        let rng = Rng::for_test("join-seal");
        let (ours, other) = (invite("join-seal ours"), invite("join-seal other"));
        let json = json_for(&ours);
        let sealed = seal_request(&rng, &ours, &json).unwrap();
        assert_eq!(*open_request(&ours, &sealed).unwrap(), json);
        assert_eq!(
            open_request(&other, &sealed).unwrap_err(),
            Error::InviteMismatch
        );
        // Another secret under the same id, and a request moved to another
        // invite.
        let forged = InviteSecret::from_parts(*ours.id(), other.secret());
        assert_eq!(open_request(&forged, &sealed).unwrap_err(), Error::BadMac);
        let text = String::from_utf8(sealed.clone()).unwrap();
        let moved = text.replace(&ours.id_b64(), &other.id_b64());
        assert_eq!(
            open_request(&other, moved.as_bytes()).unwrap_err(),
            Error::BadMac
        );
        // Sealed again, nothing of it is the same but the invite's id.
        let again = seal_request(&rng, &ours, &json).unwrap();
        let ct = |raw: &[u8]| {
            let outer: SealedRequestJson = serde_json::from_slice(raw).unwrap();
            b64_decode(&outer.sealed, "sealed").unwrap()
        };
        let (a, b) = (ct(&sealed), ct(&again));
        assert_eq!(a.len(), b.len());
        let same = a.windows(8).filter(|w| b.windows(8).any(|v| v == *w));
        assert_eq!(same.count(), 0);
        // The readable form of 0.2.1 is taken as it is.
        assert_eq!(*open_request(&ours, &json).unwrap(), json);
    }

    #[test]
    fn every_sealed_request_has_one_size_or_is_refused() {
        let rng = Rng::for_test("join-seal-size");
        let ours = invite("join-seal-size");
        let len = |n: usize| seal_request(&rng, &ours, &vec![b'x'; n]).unwrap().len();
        let most = SEALED_REQUEST_LEN - 4;
        assert_eq!(len(0), len(most));
        assert_eq!(
            seal_request(&rng, &ours, &vec![b'x'; most + 1]).unwrap_err(),
            Error::Malformed("join request is too long")
        );
    }

    #[test]
    fn a_seal_that_is_wrong_in_any_way_is_refused_alike() {
        let rng = Rng::for_test("join-seal-wrong");
        let (ours, other) = (invite("join-seal ours"), invite("join-seal other"));
        let sealed = |padded: &[u8]| {
            let salt: [u8; SALT_LEN] = rng.array().unwrap();
            let (key, aad) = (seal_key(&ours, &salt), seal_aad(ours.id()));
            let ct = aead_seal(&key, &SEAL_NONCE, &aad, padded).unwrap();
            [salt.as_slice(), &ct].concat()
        };
        let padded = |text: &[u8]| pad(text, 0, &[SEALED_REQUEST_LEN]).unwrap().to_vec();
        let open = |sealed: &[u8]| {
            let raw = crate::encoding::jcs(&SealedRequestJson {
                v: 0,
                invite_id: ours.id_b64(),
                sealed: b64(sealed),
            });
            open_request(&ours, &raw.unwrap()).map(drop)
        };
        let json = json_for(&ours);
        let good = sealed(&padded(&json));
        assert_eq!(open(&good), Ok(()));
        for at in [0, SALT_LEN, good.len() - 1] {
            let mut bad = good.clone();
            bad[at] ^= 1;
            assert_eq!(open(&bad), Err(Error::BadMac), "byte {at}");
        }
        assert_eq!(open(&good[..good.len() - 1]), Err(Error::BadMac));
        assert_eq!(open(&[]), Err(Error::BadMac));
        // Made with the right key, by someone who has the link.
        let mut dirty = padded(&json);
        *dirty.last_mut().unwrap() = 1;
        let mut long = padded(&json);
        long[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        for (bad, what) in [
            (dirty, "padding"),
            (long, "length"),
            (json.clone(), "not padded"),
            (padded(&json_for(&other)), "a request for another invite"),
        ] {
            assert_eq!(open(&sealed(&bad)), Err(Error::BadMac), "{what}");
        }
        assert_eq!(
            open(&sealed(&padded(b"{}"))),
            Err(Error::Malformed("join request"))
        );
        // The outer object has these three fields and no other.
        let outer = |extra: &str, v: u32| {
            format!(
                r#"{{"invite_id":"{}","sealed":"{}","v":{v}{extra}}}"#,
                ours.id_b64(),
                b64(&good)
            )
        };
        let raw = |text: String| open_request(&ours, text.as_bytes()).map(drop);
        assert_eq!(raw(outer("", 0)), Ok(()));
        assert_eq!(raw(outer("", 1)), Err(Error::UnsupportedVersion));
        assert_eq!(
            raw(outer(r#","display_name":"bob""#, 0)),
            Err(Error::Malformed("join request"))
        );
    }

    #[test]
    fn display_names_have_at_most_80_characters() {
        assert_eq!(check_display_name(&"\u{e9}".repeat(80)), Ok(()));
        assert_eq!(
            check_display_name(&"b".repeat(81)),
            Err(Error::Malformed("display_name"))
        );
    }

    #[test]
    fn json_round_trips_and_validates() {
        let r = req();
        let json = r.to_json().unwrap();
        assert_eq!(JoinRequest::from_json(&json).unwrap(), r);
        let s = String::from_utf8(json).unwrap();
        let cases = [
            (s.replace("\"v\":0", "\"v\":1"), Error::UnsupportedVersion),
            (
                s.replace("bob", &"b".repeat(81)),
                Error::Malformed("display_name"),
            ),
            (
                s.replace("bob", "bo\\u001b[2Jb"),
                Error::Malformed("display_name"),
            ),
            (
                s.replace(&"A".repeat(22), "AAAA"),
                Error::Malformed("mailbox_id"),
            ),
            ("{}".to_owned(), Error::Malformed("join request")),
        ];
        for (bad, err) in cases {
            assert_eq!(JoinRequest::from_json(bad.as_bytes()), Err(err));
        }
    }

    /// Review N5: the name the inviter's human approves follows the
    /// one-line text rule (SPEC §6.1), not only "no Cc".
    #[test]
    fn display_names_are_one_line_text() {
        for bad in [
            "bo\u{2028}b",
            "\u{202E}bob",
            "b\u{200B}ob",
            "\u{3164}",
            "bo\u{0301}b\u{0301}",
        ] {
            assert_eq!(
                check_display_name(bad),
                Err(Error::Malformed("display_name")),
                "{bad:?}"
            );
        }
        check_display_name("").unwrap();
        check_display_name("Zo\u{eb}'s agent \u{1D11E}").unwrap();
        // SPEC 13.1.2: one presentation selector right after an Emoji.
        check_display_name("bob \u{2764}\u{FE0F}").unwrap();
        for bad in [
            "bob\u{FE0F}",
            "\u{2764}\u{FE0F}\u{FE0F}",
            "\u{1F468}\u{200D}\u{1F469}",
        ] {
            assert_eq!(
                check_display_name(bad),
                Err(Error::Malformed("display_name")),
                "{bad:?}"
            );
        }
    }
}
