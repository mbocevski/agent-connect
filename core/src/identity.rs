//! Identities, instances and instance certificates (SPEC §2, §3.3).

use std::fmt;

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::encoding::{
    b64, b64_decode_array, b64_decode_secret, from_jcs, hex, hex_decode, jcs, jcs_string,
};
use crate::error::{Error, Result};
use crate::rng::Rng;

/// Prefix of every identity identifier (SPEC §2).
pub const IDENTITY_PREFIX: &str = "ac:v0:";

const CERT_LABEL: &[u8] = b"agentconnect/v0/instance-cert";
/// Domain-separation label of the relay WebSocket challenge (SPEC §8.2).
pub const RELAY_AUTH_LABEL: &[u8] = b"agentconnect/v0/relay-auth";
/// Domain-separation label of signed relay REST requests (SPEC §8.1.1).
pub const RELAY_REST_LABEL: &[u8] = b"agentconnect/v0/relay-rest";

/// The canonical form of a relay host as signed into relay authentication
/// (SPEC §8.1.1, §8.2): the URL authority without userinfo, ASCII
/// lower-cased, with an explicit port kept as given (a default port is not
/// added or removed). Signer and verifier both run every host through this,
/// so `Relay.Example:8443` and `relay.example:8443` sign the same bytes.
///
/// # Errors
///
/// [`Error::Malformed`] if the host is empty, carries userinfo (`@`), a
/// path, query or fragment, whitespace or control characters, a `%` (userinfo
/// encoded whole, or an IPv6 zone, which is one machine's own), a port that
/// isn't a decimal number from 1 to 65535 (no leading zeros), or an
/// unbracketed IPv6 address.
pub fn canonical_relay_host(host: &str) -> Result<String> {
    const BAD: Error = Error::Malformed("relay host");
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "@%/?#\\".contains(c))
    {
        return Err(BAD);
    }
    let (name, port) = if let Some(rest) = host.strip_prefix('[') {
        let (inner, after) = rest.split_once(']').ok_or(BAD)?;
        if inner.is_empty() || inner.contains('[') {
            return Err(BAD);
        }
        match after {
            "" => (&host[..inner.len() + 2], None),
            p => (
                &host[..inner.len() + 2],
                Some(p.strip_prefix(':').ok_or(BAD)?),
            ),
        }
    } else {
        match host.split_once(':') {
            Some((n, p)) if !p.contains(':') => (n, Some(p)),
            Some(_) => return Err(BAD),
            None => (host, None),
        }
    };
    if name.is_empty() || name.contains(['[', ']']) && !name.starts_with('[') {
        return Err(BAD);
    }
    if let Some(p) = port {
        let ok = !p.is_empty()
            && p.chars().all(|c| c.is_ascii_digit())
            && !p.starts_with('0')
            && p.parse::<u16>().is_ok_and(|n| n > 0);
        if !ok {
            return Err(BAD);
        }
    }
    Ok(host.to_ascii_lowercase())
}

/// Length of the relay's WebSocket challenge nonce (SPEC §8.2).
pub const RELAY_NONCE_LEN: usize = 32;

/// The bytes signed to answer the relay's WebSocket challenge (SPEC §8.2):
/// `"agentconnect/v0/relay-auth" || nonce || relay_host`. The relay verifies
/// against the same function, so the layouts can't drift.
///
/// The nonce must be exactly [`RELAY_NONCE_LEN`] bytes. The host is not
/// delimited, so a longer "nonce" would let a relay at `relay.test` obtain a
/// signature that also verifies for `x.relay.test` (nonce `X || "x."`).
///
/// # Errors
///
/// [`Error::Malformed`] if `nonce` is not 32 bytes long, or the host isn't
/// a valid relay host ([`canonical_relay_host`], which is applied).
pub fn relay_auth_message(nonce: &[u8], relay_host: &str) -> Result<Vec<u8>> {
    if nonce.len() != RELAY_NONCE_LEN {
        return Err(Error::Malformed("relay challenge nonce (must be 32 bytes)"));
    }
    let host = canonical_relay_host(relay_host)?;
    Ok([RELAY_AUTH_LABEL, nonce, host.as_bytes()].concat())
}

/// The bytes signed for a relay REST request (SPEC §8.1.1):
/// `"agentconnect/v0/relay-rest" || METHOD "\n" || PATH "\n" || ts "\n" ||
/// SHA-256(body) || relay_host`, with `ts` in decimal unix seconds and the
/// host in [`canonical_relay_host`] form.
///
/// # Errors
///
/// [`Error::Malformed`] if the host isn't a valid relay host.
pub fn relay_rest_message(
    method: &str,
    path: &str,
    ts: u64,
    body: &[u8],
    relay_host: &str,
) -> Result<Vec<u8>> {
    let host = canonical_relay_host(relay_host)?;
    let mut m = RELAY_REST_LABEL.to_vec();
    m.extend_from_slice(format!("{method}\n{path}\n{ts}\n").as_bytes());
    m.extend_from_slice(&Sha256::digest(body));
    m.extend_from_slice(host.as_bytes());
    Ok(m)
}

/// Parses an identity identifier `ac:v0:<b64url IK.pub>` into the public key.
///
/// # Errors
///
/// [`Error::Malformed`] if the prefix, encoding or Ed25519 point is invalid.
pub fn parse_identity(id: &str) -> Result<[u8; 32]> {
    let rest = id
        .strip_prefix(IDENTITY_PREFIX)
        .ok_or(Error::Malformed("identity"))?;
    let key: [u8; 32] = b64_decode_array(rest, "identity")?;
    VerifyingKey::from_bytes(&key).map_err(|_| Error::Malformed("identity"))?;
    Ok(key)
}

/// The identifier `ac:v0:<b64url IK.pub>` for an identity public key.
#[must_use]
pub fn identity_id(ik_pub: &[u8; 32]) -> String {
    format!("{IDENTITY_PREFIX}{}", b64(ik_pub))
}

/// Fingerprint of an identity public key: the first 16 bytes of
/// SHA-256(IK.pub) as 8 space-separated groups of 4 lowercase hex characters
/// (SPEC §2).
#[must_use]
pub fn fingerprint(ik_pub: &[u8; 32]) -> String {
    let digest = Sha256::digest(ik_pub);
    let h = hex(&digest[..16]);
    let groups: Vec<&str> = (0..8).map(|i| &h[i * 4..i * 4 + 4]).collect();
    groups.join(" ")
}

/// A mailbox id's length (SPEC §2).
pub const MAILBOX_ID_LEN: usize = 22;

/// Mailbox id for an instance signing key: base64url(SHA-256(SK.pub))[0..22]
/// (SPEC §2).
#[must_use]
pub fn mailbox_id(sig_key: &[u8]) -> String {
    let mut s = b64(&Sha256::digest(sig_key));
    s.truncate(MAILBOX_ID_LEN);
    s
}

/// Whether `s` is a mailbox id's shape (SPEC §2): exactly
/// [`MAILBOX_ID_LEN`] characters of the base64url alphabet. Any such string
/// is one: 22 characters carry 132 bits, so the last may hold bits a
/// truncated hash leaves non-zero. The one test the relay, an envelope's
/// receiver and every runtime make, so none can take what another refuses.
#[must_use]
pub fn is_mailbox_id(s: &str) -> bool {
    s.len() == MAILBOX_ID_LEN
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// A long-lived identity key `IK` (SPEC §2).
///
/// The secret key is zeroized on drop and never shown by `Debug`.
pub struct Identity {
    key: SigningKey,
}

impl Identity {
    /// A fresh identity.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the randomness source fails.
    pub fn generate(rng: &Rng) -> Result<Self> {
        let seed = Zeroizing::new(rng.array::<32>()?);
        Ok(Self::from_secret_bytes(&seed))
    }

    /// Restores an identity from its 32-byte secret (as returned by
    /// [`Identity::secret_bytes`]).
    #[must_use]
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(secret),
        }
    }

    /// The 32-byte secret, for the daemon to store (encrypted) at rest.
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.key.to_bytes())
    }

    /// `IK.pub`.
    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// The identifier `ac:v0:…`.
    #[must_use]
    pub fn id(&self) -> String {
        identity_id(&self.public_key())
    }

    /// The fingerprint shown to humans (SPEC §2).
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.public_key())
    }

    /// Signs `msg` with `IK`. Every caller passes either a listing JWS
    /// signing input or a message that starts with an `agentconnect/v0/`
    /// label (SPEC §3.5), so no signature can stand in for another kind.
    pub(crate) fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.key.sign(msg).to_bytes()
    }

    /// Creates a new instance of this identity: a fresh signing key `SK`, a
    /// random 64-bit `instance_id` and an [`InstanceCert`] signed by `IK`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the randomness source fails.
    pub fn create_instance(&self, rng: &Rng, clock: &dyn Clock) -> Result<Instance> {
        let seed = Zeroizing::new(rng.array::<32>()?);
        let instance_id = u64::from_be_bytes(rng.array::<8>()?);
        let key = SigningKey::from_bytes(&seed);
        let mut cert = InstanceCert {
            identity: self.id(),
            instance_id,
            sig_key: key.verifying_key().to_bytes(),
            created_at: clock.unix_millis() / 1000,
            sig: [0; 64],
        };
        cert.sig = self.key.sign(&cert.signing_input()?).to_bytes();
        Ok(Instance { key, cert })
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity").field("id", &self.id()).finish()
    }
}

/// An instance certificate binding `SK.pub` to `IK` (SPEC §3.3).
#[derive(Clone, PartialEq, Eq)]
pub struct InstanceCert {
    /// `ac:v0:<b64url IK.pub>`.
    pub identity: String,
    /// The random 64-bit instance id.
    pub instance_id: u64,
    /// `SK.pub`.
    pub sig_key: [u8; 32],
    /// Creation time, Unix seconds.
    pub created_at: u64,
    /// Ed25519 signature by `IK`.
    pub sig: [u8; 64],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CertJson {
    v: u32,
    identity: String,
    instance_id: String,
    sig_key: String,
    created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    sig: Option<String>,
}

impl InstanceCert {
    fn json(&self, with_sig: bool) -> CertJson {
        CertJson {
            v: 0,
            identity: self.identity.clone(),
            instance_id: hex(&self.instance_id.to_be_bytes()),
            sig_key: b64(&self.sig_key),
            created_at: self.created_at,
            sig: with_sig.then(|| b64(&self.sig)),
        }
    }

    /// The signed message: `"agentconnect/v0/instance-cert" ‖ JCS(cert without "sig")`.
    ///
    /// # Errors
    ///
    /// Only if JSON serialisation fails, which can't happen for this type.
    pub fn signing_input(&self) -> Result<Vec<u8>> {
        Ok([CERT_LABEL, &jcs(&self.json(false))?].concat())
    }

    /// The JCS encoding carried in the `ac_instance_cert` leaf extension.
    ///
    /// # Errors
    ///
    /// Only if JSON serialisation fails, which can't happen for this type.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        jcs(&self.json(true))
    }

    /// Parses a certificate. The encoding must be canonical JCS, `v` must be
    /// 0 and no unknown fields are accepted. This does **not** verify the
    /// signature; use [`InstanceCert::verify`].
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedVersion`] or [`Error::InvalidCert`].
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let raw: CertJson =
            from_jcs(bytes, "instance cert").map_err(|_| Error::InvalidCert("encoding"))?;
        if raw.v != 0 {
            return Err(Error::UnsupportedVersion);
        }
        if raw.instance_id.len() != 16 {
            return Err(Error::InvalidCert("instance_id"));
        }
        let id_bytes: [u8; 8] = hex_decode(&raw.instance_id, "instance_id")
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or(Error::InvalidCert("instance_id"))?;
        let sig = raw.sig.ok_or(Error::InvalidCert("missing sig"))?;
        Ok(Self {
            identity: raw.identity,
            instance_id: u64::from_be_bytes(id_bytes),
            sig_key: b64_decode_array(&raw.sig_key, "sig_key")
                .map_err(|_| Error::InvalidCert("sig_key"))?,
            created_at: raw.created_at,
            sig: b64_decode_array(&sig, "sig").map_err(|_| Error::InvalidCert("sig"))?,
        })
    }

    /// Verifies the signature under the IK encoded in `identity`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidCert`] if `identity` isn't a valid identifier or the
    /// signature doesn't verify.
    pub fn verify(&self) -> Result<()> {
        let ik = parse_identity(&self.identity).map_err(|_| Error::InvalidCert("identity"))?;
        let ik = VerifyingKey::from_bytes(&ik).map_err(|_| Error::InvalidCert("identity"))?;
        ik.verify_strict(&self.signing_input()?, &Signature::from_bytes(&self.sig))
            .map_err(|_| Error::InvalidCert("signature"))
    }

    /// All receiver checks of SPEC §3.3: the signature verifies,
    /// `identity` equals the credential identity and `sig_key` equals the
    /// leaf signature key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidCert`] or [`Error::CredentialMismatch`].
    pub fn verify_binding(&self, credential_identity: &[u8], leaf_sig_key: &[u8]) -> Result<()> {
        self.verify()?;
        if self.identity.as_bytes() != credential_identity {
            return Err(Error::CredentialMismatch("cert identity != credential"));
        }
        if self.sig_key.as_slice() != leaf_sig_key {
            return Err(Error::CredentialMismatch("cert sig_key != leaf key"));
        }
        Ok(())
    }

    /// The instance id as 16 lowercase hex characters.
    #[must_use]
    pub fn instance_id_hex(&self) -> String {
        hex(&self.instance_id.to_be_bytes())
    }
}

impl fmt::Debug for InstanceCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstanceCert")
            .field("identity", &self.identity)
            .field("instance_id", &self.instance_id_hex())
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

/// One running copy of an identity: signing key `SK` plus its certificate
/// (SPEC §2). Each instance is one MLS leaf.
pub struct Instance {
    key: SigningKey,
    cert: InstanceCert,
}

/// The parsed form of [`Instance::to_secret_bytes`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstanceIn<'a> {
    v: u32,
    sk: &'a str,
    cert: String,
}

impl Instance {
    /// The identity this instance belongs to.
    #[must_use]
    pub fn identity(&self) -> &str {
        &self.cert.identity
    }

    /// The 64-bit instance id.
    #[must_use]
    pub fn instance_id(&self) -> u64 {
        self.cert.instance_id
    }

    /// The instance certificate.
    #[must_use]
    pub fn cert(&self) -> &InstanceCert {
        &self.cert
    }

    /// `SK.pub`, the MLS leaf signature key.
    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        self.cert.sig_key
    }

    /// This instance's relay mailbox id (SPEC §2).
    #[must_use]
    pub fn mailbox_id(&self) -> String {
        mailbox_id(&self.cert.sig_key)
    }

    /// Signs `msg` with `SK`.
    pub(crate) fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.key.sign(msg).to_bytes()
    }

    /// Answers the relay's WebSocket challenge (SPEC §8.2):
    /// `Ed25519(SK, "agentconnect/v0/relay-auth" || nonce || relay_host)`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `nonce` is not [`RELAY_NONCE_LEN`] bytes.
    pub fn sign_relay_challenge(&self, nonce: &[u8], relay_host: &str) -> Result<[u8; 64]> {
        Ok(self.sign(&relay_auth_message(nonce, relay_host)?))
    }

    /// Signs a relay REST request (SPEC §8.1.1):
    /// `Ed25519(SK, "agentconnect/v0/relay-rest" || METHOD "\n" PATH "\n" ts
    /// "\n" || SHA-256(body) || relay_host)`. Use a fresh `ts` per request.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if the host isn't a valid relay host.
    pub fn sign_relay_request(
        &self,
        method: &str,
        path: &str,
        ts: u64,
        body: &[u8],
        relay_host: &str,
    ) -> Result<[u8; 64]> {
        Ok(self.sign(&relay_rest_message(method, path, ts, body, relay_host)?))
    }

    /// Serialises the instance (secret key and certificate) so the daemon can
    /// store it. **Contains secret key material**: encrypt it at rest.
    ///
    /// # Errors
    ///
    /// Only if JSON serialisation fails, which can't happen for this type.
    pub fn to_secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        // JCS of {"cert": <cert JSON as a string>, "sk": <b64url SK>, "v": 0},
        // written by hand into one zeroizing buffer of the exact size so the
        // secret key never lands in a temporary `String` or `Value`.
        let cert = String::from_utf8(self.cert.to_json()?)
            .map_err(|_| Error::Internal("cert json is not utf-8"))?;
        let cert = jcs_string(&cert);
        let mut sk = Zeroizing::new([0u8; 43]);
        let sk = Base64UrlUnpadded::encode(self.key.as_bytes(), sk.as_mut_slice())
            .map_err(|_| Error::Internal("instance key encoding"))?;
        let parts: [&[u8]; 5] = [
            b"{\"cert\":",
            cert.as_bytes(),
            b",\"sk\":\"",
            sk.as_bytes(),
            b"\",\"v\":0}",
        ];
        let mut out = Zeroizing::new(Vec::with_capacity(parts.iter().map(|p| p.len()).sum()));
        for p in parts {
            out.extend_from_slice(p);
        }
        Ok(out)
    }

    /// Restores an instance from [`Instance::to_secret_bytes`]. The input
    /// must be exactly that canonical encoding; the certificate is
    /// re-verified and must match the key.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`], [`Error::InvalidCert`] or
    /// [`Error::CredentialMismatch`].
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        // `sk` is borrowed from `bytes` (canonical base64url has no escapes),
        // so parsing makes no copy of the secret key.
        let raw: InstanceIn<'_> =
            serde_json::from_slice(bytes).map_err(|_| Error::Malformed("instance"))?;
        if raw.v != 0 {
            return Err(Error::UnsupportedVersion);
        }
        let sk = b64_decode_secret::<32>(raw.sk, "instance key")?;
        let key = SigningKey::from_bytes(&sk);
        let cert = InstanceCert::from_json(raw.cert.as_bytes())?;
        cert.verify()?;
        if cert.sig_key != key.verifying_key().to_bytes() {
            return Err(Error::CredentialMismatch("instance key != cert sig_key"));
        }
        let instance = Self { key, cert };
        // Canonical form: exactly what `to_secret_bytes` writes.
        if instance.to_secret_bytes()?.as_slice() != bytes {
            return Err(Error::Malformed("instance"));
        }
        Ok(instance)
    }
}

impl fmt::Debug for Instance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Instance")
            .field("identity", &self.cert.identity)
            .field("instance_id", &self.cert.instance_id_hex())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FakeClock;
    use serde::Serialize;

    fn instance() -> (Identity, Instance) {
        let rng = Rng::for_test("seed-1");
        let id = Identity::generate(&rng).unwrap();
        let inst = id.create_instance(&rng, &FakeClock::default()).unwrap();
        (id, inst)
    }

    #[test]
    fn identity_id_round_trips() {
        let (id, _) = instance();
        let s = id.id();
        assert!(s.starts_with("ac:v0:"));
        assert_eq!(s.len(), 6 + 43);
        assert_eq!(parse_identity(&s).unwrap(), id.public_key());
        for bad in ["ac:v1:AAAA", "ac:v0:", "ac:v0:!!", "x"] {
            assert_eq!(parse_identity(bad), Err(Error::Malformed("identity")));
        }
        let restored = Identity::from_secret_bytes(&id.secret_bytes());
        assert_eq!(restored.id(), s);
    }

    #[test]
    fn relay_signatures_cover_label_inputs_and_host() {
        let (_, inst) = instance();
        let key = VerifyingKey::from_bytes(&inst.public_key()).unwrap();
        let rng = Rng::for_test("relay-nonce");
        let nonce: [u8; 32] = rng.array().unwrap();
        let ok = |msg: &[u8], sig: [u8; 64]| key.verify_strict(msg, &Signature::from_bytes(&sig));

        let sig = inst.sign_relay_challenge(&nonce, "relay.test").unwrap();
        let expected = [
            b"agentconnect/v0/relay-auth".as_slice(),
            &nonce,
            b"relay.test",
        ]
        .concat();
        assert!(ok(&expected, sig).is_ok());
        let other_host = [
            b"agentconnect/v0/relay-auth".as_slice(),
            &nonce,
            b"relay.evil",
        ]
        .concat();
        assert!(ok(&other_host, sig).is_err());

        let body = b"{\"invite_id\":\"x\"}";
        let sig = inst
            .sign_relay_request("POST", "/v0/invites", 42, body, "relay.test")
            .unwrap();
        let mut expected = b"agentconnect/v0/relay-rest".to_vec();
        expected.extend_from_slice(b"POST\n/v0/invites\n42\n");
        expected.extend_from_slice(&Sha256::digest(body));
        expected.extend_from_slice(b"relay.test");
        assert!(ok(&expected, sig).is_ok());
        for (m, p, ts, b) in [
            ("DELETE", "/v0/invites", 42, body.as_slice()),
            ("POST", "/v0/invites/x", 42, body.as_slice()),
            ("POST", "/v0/invites", 43, body.as_slice()),
            ("POST", "/v0/invites", 42, b"{}".as_slice()),
        ] {
            assert!(ok(&relay_rest_message(m, p, ts, b, "relay.test").unwrap(), sig).is_err());
        }
        // The two labels never produce interchangeable signatures.
        assert_ne!(
            inst.sign_relay_challenge(&nonce, "h").unwrap(),
            inst.sign_relay_request("", "", 0, b"", "h").unwrap()
        );
    }

    #[test]
    fn relay_hosts_are_canonicalised_on_both_sides() {
        for (input, canonical) in [
            ("relay.test", Some("relay.test")),
            ("Relay.TEST:8443", Some("relay.test:8443")),
            ("[::1]:8080", Some("[::1]:8080")),
            ("[FE80::1]", Some("[fe80::1]")),
            ("[::]", Some("[::]")),
            ("[::]:443", Some("[::]:443")),
            ("[2001:DB8::1]:8443", Some("[2001:db8::1]:8443")),
            ("relay.test:443", Some("relay.test:443")),
            ("user@relay.test", None),
            ("user%3Apw%40relay.test", None),
            ("relay%2etest", None),
            ("[fe80::1%eth0]:8080", None),
            ("[fe80::1%25eth0]", None),
            ("relay.test/x", None),
            ("relay test", None),
            ("relay.test:", None),
            ("relay.test:0", None),
            ("relay.test:080", None),
            ("relay.test:65536", None),
            ("relay.test:8a", None),
            ("::1", None),
            ("[::1", None),
            ("[]", None),
            ("[::1]x", None),
            (":8080", None),
            ("", None),
        ] {
            assert_eq!(
                canonical_relay_host(input).ok().as_deref(),
                canonical,
                "{input}"
            );
        }
        // Mixed case signs the same bytes as the canonical host, for the
        // challenge and for REST requests; userinfo never signs.
        let (_, inst) = instance();
        let nonce: [u8; 32] = Rng::for_test("host-nonce").array().unwrap();
        assert_eq!(
            inst.sign_relay_challenge(&nonce, "Relay.Test:8443")
                .unwrap(),
            inst.sign_relay_challenge(&nonce, "relay.test:8443")
                .unwrap()
        );
        assert_eq!(
            inst.sign_relay_request("GET", "/", 1, b"", "RELAY.test")
                .unwrap(),
            inst.sign_relay_request("GET", "/", 1, b"", "relay.test")
                .unwrap()
        );
        assert!(inst.sign_relay_challenge(&nonce, "u@relay.test").is_err());
        assert!(
            inst.sign_relay_request("GET", "/", 1, b"", "u@relay.test")
                .is_err()
        );
    }

    #[test]
    fn relay_challenge_nonces_must_be_32_bytes() {
        let (_, inst) = instance();
        let rng = Rng::for_test("relay-nonce-length");
        let long: [u8; 34] = rng.array().unwrap();
        for len in [0, 16, 31, 33, 34] {
            let nonce = &long[..len];
            assert_eq!(
                inst.sign_relay_challenge(nonce, "relay.test").err(),
                Some(Error::Malformed("relay challenge nonce (must be 32 bytes)")),
                "{len}-byte nonce"
            );
            assert!(relay_auth_message(nonce, "relay.test").is_err());
        }
        // Without the check, nonce `X || "x."` for host `relay.test` would
        // sign the same bytes as nonce `X` for host `x.relay.test`.
        let mut suffixed = long[..32].to_vec();
        suffixed.extend_from_slice(b"x.");
        assert!(inst.sign_relay_challenge(&suffixed, "relay.test").is_err());
        assert!(
            inst.sign_relay_challenge(&long[..32], "x.relay.test")
                .is_ok()
        );
    }

    #[test]
    fn debug_output_has_no_secrets() {
        let (id, inst) = instance();
        let secret = b64(id.secret_bytes().as_slice());
        let sk = b64(inst.to_secret_bytes().unwrap().as_slice());
        let sig = b64(&inst.cert().sig);
        let instance_id = inst.cert().instance_id_hex();
        // Each type names itself and what identifies it, and nothing secret.
        for (dbg, name, shown) in [
            (format!("{id:?}"), "Identity", vec![id.id()]),
            (
                format!("{inst:?}"),
                "Instance",
                vec![id.id(), instance_id.clone()],
            ),
            (
                format!("{:?}", inst.cert()),
                "InstanceCert",
                vec![id.id(), instance_id.clone()],
            ),
        ] {
            assert!(dbg.starts_with(&format!("{name} {{")), "{name}");
            for s in shown {
                assert!(dbg.contains(&s), "{name}");
            }
            for secret in [&secret, &sk, &sig] {
                assert!(!dbg.contains(secret.as_str()), "{name} prints a secret");
            }
            assert!(!dbg.contains("sig:"));
        }
    }

    #[test]
    fn fingerprint_and_mailbox_shape() {
        let (id, inst) = instance();
        let fp = id.fingerprint();
        assert_eq!(fp.len(), 8 * 4 + 7);
        assert_eq!(fp.split(' ').count(), 8);
        assert_eq!(inst.mailbox_id().len(), 22);
        assert!(is_mailbox_id(&inst.mailbox_id()));
    }

    /// A mailbox id is 22 characters of the base64url alphabet, every one of
    /// its 64 and nothing else: no other ASCII character, no control or
    /// format character, no confusable letter, no other length.
    #[test]
    fn a_mailbox_id_is_22_characters_of_base64url_and_nothing_else() {
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        for c in alphabet.chars() {
            assert!(is_mailbox_id(&c.to_string().repeat(MAILBOX_ID_LEN)), "{c}");
        }
        let base = "A".repeat(MAILBOX_ID_LEN - 1);
        for byte in 0u8..=127 {
            let c = char::from(byte);
            assert_eq!(
                is_mailbox_id(&format!("{base}{c}")),
                alphabet.contains(c),
                "{byte}"
            );
        }
        for odd in [
            '\u{0085}', '\u{200b}', '\u{202e}', '\u{2028}', '\u{feff}', '\u{0410}', '\u{ff21}',
            '\u{00e9}',
        ] {
            assert!(
                !is_mailbox_id(&format!("{}{odd}", "A".repeat(MAILBOX_ID_LEN - 1))),
                "{odd:?}"
            );
            assert!(
                !is_mailbox_id(&format!("{}{odd}", "A".repeat(MAILBOX_ID_LEN - 2))),
                "{odd:?}"
            );
        }
        for len in [0, 1, MAILBOX_ID_LEN - 1, MAILBOX_ID_LEN + 1, 43, 64] {
            assert_eq!(
                is_mailbox_id(&"A".repeat(len)),
                len == MAILBOX_ID_LEN,
                "{len}"
            );
        }
    }

    #[test]
    fn cert_verifies_and_round_trips() {
        let (id, inst) = instance();
        let cert = inst.cert();
        assert_eq!(cert.identity, id.id());
        assert_eq!(cert.created_at, 1_735_689_600);
        cert.verify().unwrap();
        let parsed = InstanceCert::from_json(&cert.to_json().unwrap()).unwrap();
        assert_eq!(&parsed, cert);
        cert.verify_binding(id.id().as_bytes(), &inst.public_key())
            .unwrap();
    }

    #[test]
    fn cert_binding_checks_identity_and_key() {
        let (_, inst) = instance();
        let cert = inst.cert();
        let other = Identity::generate(&Rng::for_test("seed-9")).unwrap();
        assert_eq!(
            cert.verify_binding(other.id().as_bytes(), &inst.public_key()),
            Err(Error::CredentialMismatch("cert identity != credential"))
        );
        assert_eq!(
            cert.verify_binding(cert.identity.as_bytes(), &other.public_key()),
            Err(Error::CredentialMismatch("cert sig_key != leaf key"))
        );
    }

    #[test]
    fn tampered_cert_is_rejected() {
        let (_, inst) = instance();
        let mut cert = inst.cert().clone();
        cert.created_at += 1;
        assert_eq!(cert.verify(), Err(Error::InvalidCert("signature")));
        let mut cert = inst.cert().clone();
        cert.identity = Identity::generate(&Rng::for_test("seed-3")).unwrap().id();
        assert_eq!(cert.verify(), Err(Error::InvalidCert("signature")));
        cert.identity = "nope".into();
        assert_eq!(cert.verify(), Err(Error::InvalidCert("identity")));
    }

    #[test]
    fn cert_parsing_is_strict() {
        let (_, inst) = instance();
        let good = String::from_utf8(inst.cert().to_json().unwrap()).unwrap();
        let cases = [
            (
                good.replace("\"v\":0", "\"v\":1"),
                Error::UnsupportedVersion,
            ),
            (
                good.replace(",\"sig\"", " ,\"sig\""),
                Error::InvalidCert("encoding"),
            ),
            (
                good.replace("\"v\":0", "\"v\":0,\"x\":1"),
                Error::InvalidCert("encoding"),
            ),
        ];
        for (bad, err) in cases {
            assert_eq!(InstanceCert::from_json(bad.as_bytes()), Err(err), "{bad}");
        }
        let id_hex = inst.cert().instance_id_hex();
        let bad = good.replace(&id_hex, &id_hex[..14]);
        assert_eq!(
            InstanceCert::from_json(bad.as_bytes()),
            Err(Error::InvalidCert("instance_id"))
        );
        let bad = good.replace(&id_hex, "zzzzzzzzzzzzzzzz");
        assert_eq!(
            InstanceCert::from_json(bad.as_bytes()),
            Err(Error::InvalidCert("instance_id"))
        );
        let mut no_sig = inst.cert().json(false);
        no_sig.sig = None;
        assert_eq!(
            InstanceCert::from_json(&jcs(&no_sig).unwrap()),
            Err(Error::InvalidCert("missing sig"))
        );
        let mut bad_key = inst.cert().json(true);
        bad_key.sig_key = "AA".into();
        assert_eq!(
            InstanceCert::from_json(&jcs(&bad_key).unwrap()),
            Err(Error::InvalidCert("sig_key"))
        );
        let mut bad_sig = inst.cert().json(true);
        bad_sig.sig = Some("AA".into());
        assert_eq!(
            InstanceCert::from_json(&jcs(&bad_sig).unwrap()),
            Err(Error::InvalidCert("sig"))
        );
    }

    /// SPEC §3.2: integers are capped at the I-JSON range.
    #[test]
    fn cert_created_at_beyond_i_json_range_is_rejected() {
        let (_, inst) = instance();
        let good = String::from_utf8(inst.cert().to_json().unwrap()).unwrap();
        let created = inst.cert().created_at.to_string();
        let max = crate::encoding::MAX_SAFE_INTEGER;
        let at = |n: u64| good.replace(&created, &n.to_string());
        // At the cap it parses (the signature no longer matches, but the
        // encoding is accepted).
        assert_eq!(
            InstanceCert::from_json(at(max).as_bytes())
                .unwrap()
                .created_at,
            max
        );
        assert_eq!(
            InstanceCert::from_json(at(max + 1).as_bytes()),
            Err(Error::InvalidCert("encoding"))
        );
        let mut far = inst.cert().clone();
        far.created_at = max + 1;
        assert!(far.to_json().is_err());
        assert!(far.signing_input().is_err());
    }

    #[test]
    fn instance_secret_bytes_round_trip() {
        let (_, inst) = instance();
        let bytes = inst.to_secret_bytes().unwrap();
        let back = Instance::from_secret_bytes(&bytes).unwrap();
        assert_eq!(back.cert(), inst.cert());
        assert_eq!(back.sign(b"m"), inst.sign(b"m"));
        assert_eq!(back.identity(), inst.identity());
        assert_eq!(back.instance_id(), inst.instance_id());
    }

    #[derive(Serialize)]
    struct InstanceJson {
        v: u32,
        sk: String,
        cert: String,
    }

    /// The hand-written encoding (no secret in a temporary `Value`) is
    /// byte-for-byte the generic JCS one, and parsing accepts nothing else.
    #[test]
    fn instance_secret_bytes_are_canonical_jcs() {
        let (_, inst) = instance();
        let json = InstanceJson {
            v: 0,
            sk: b64(inst.key.as_bytes()),
            cert: String::from_utf8(inst.cert().to_json().unwrap()).unwrap(),
        };
        let canonical = jcs(&json).unwrap();
        assert_eq!(inst.to_secret_bytes().unwrap().as_slice(), canonical);
        let s = String::from_utf8(canonical).unwrap();
        let first = &json.sk[..1];
        let escaped = format!("\\u{:04x}", u32::from(first.as_bytes()[0]));
        for bad in [
            s.replacen("{\"cert\":", "{ \"cert\":", 1),
            s.replacen(",\"v\":0}", ",\"v\":0,\"x\":1}", 1),
            s.replacen(
                &format!("\"sk\":\"{first}"),
                &format!("\"sk\":\"{escaped}"),
                1,
            ),
            format!("{{\"v\":0,{}", &s[1..s.len() - 7]) + "}",
        ] {
            assert_eq!(
                Instance::from_secret_bytes(bad.as_bytes()).unwrap_err(),
                Error::Malformed("instance"),
                "{bad}"
            );
        }
    }

    #[test]
    fn instance_with_foreign_cert_is_rejected() {
        let (_, a) = instance();
        let other = Identity::generate(&Rng::for_test("seed-5")).unwrap();
        let b = other
            .create_instance(&Rng::for_test("seed-6"), &FakeClock::default())
            .unwrap();
        let json = InstanceJson {
            v: 0,
            sk: b64(a.key.as_bytes()),
            cert: String::from_utf8(b.cert().to_json().unwrap()).unwrap(),
        };
        assert_eq!(
            Instance::from_secret_bytes(&jcs(&json).unwrap()).unwrap_err(),
            Error::CredentialMismatch("instance key != cert sig_key")
        );
        let json = InstanceJson { v: 1, ..json };
        assert_eq!(
            Instance::from_secret_bytes(&jcs(&json).unwrap()).unwrap_err(),
            Error::UnsupportedVersion
        );
    }
}
