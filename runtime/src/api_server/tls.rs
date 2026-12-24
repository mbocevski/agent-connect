//! TLS for the local API on loopback TCP, with a pinned certificate (SR-08),
//! as `agentconnect.api_tls` keeps it.
//!
//! On TCP any local user can bind the port while the node is down, so the
//! clients authenticate the node before sending anything. The node keeps a
//! self-signed certificate and its key in the data directory, with the
//! certificate's SHA-256 next to the API tokens:
//!
//! * [`CERT_FILE`]: the certificate (ECDSA P-256, `127.0.0.1` and
//!   `localhost`), PEM;
//! * [`KEY_FILE`]: its private key, PKCS#8 PEM;
//! * [`FINGERPRINT_FILE`]: the certificate's SHA-256 (of the DER), in hex.
//!
//! All three are 0600 and this user's; a looser one stops the start, as a
//! loose token file does. The certificate is valid for [`LIFETIME`] and
//! replaced [`RENEW_BEFORE`] its expiry; it is also replaced when a file is
//! missing or damaged, or when the key, certificate and fingerprint don't
//! belong together. The clients (Python's `api_tls.read_pin` and
//! `check_peer`) read the certificate and fingerprint on every connection
//! and trust only that certificate.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::KeyPair as _;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use base64ct::Encoding as _;
use rcgen::{CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, SanType};
use sha2::{Digest as _, Sha256};
use x509_parser::prelude::{FromDer as _, X509Certificate};
use zeroize::Zeroizing;

/// The certificate, PEM.
pub const CERT_FILE: &str = "api-tls.crt";
/// Its private key, PKCS#8 PEM.
pub const KEY_FILE: &str = "api-tls.key";
/// The certificate's SHA-256 over its DER, lowercase hex and a newline.
pub const FINGERPRINT_FILE: &str = "api-tls.sha256";
/// How long a certificate is valid from when it is made.
pub const LIFETIME: Duration = Duration::from_hours(90 * 24);
/// How long before its expiry a certificate is replaced.
pub const RENEW_BEFORE: Duration = Duration::from_hours(30 * 24);
/// Valid from a little before it was made, for clocks slightly behind.
const BACKDATE: Duration = Duration::from_hours(1);
const COMMON_NAME: &str = "agentconnectd";

/// The node's certificate, as it is on disk.
pub struct ServerCert {
    /// The certificate, DER.
    pub cert_der: Vec<u8>,
    /// Its private key, PKCS#8 DER.
    key_der: Zeroizing<Vec<u8>>,
    /// The certificate's SHA-256, lowercase hex.
    pub fingerprint: String,
    /// When it expires.
    pub not_after: SystemTime,
}

impl std::fmt::Debug for ServerCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the key.
        f.debug_struct("ServerCert")
            .field("fingerprint", &self.fingerprint)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl ServerCert {
    /// When it is replaced: [`RENEW_BEFORE`] its expiry.
    #[must_use]
    pub fn renew_at(&self) -> SystemTime {
        self.not_after
            .checked_sub(RENEW_BEFORE)
            .unwrap_or(UNIX_EPOCH)
    }

    /// Its private key, PKCS#8 DER, for the listener's TLS context.
    #[must_use]
    pub fn key_der(&self) -> &[u8] {
        &self.key_der
    }
}

/// Why a certificate was made: none was there, or the one there couldn't
/// be trusted or is due (`api_tls_certificate`'s `reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Made {
    /// None of the three files.
    Missing,
    /// Some of them only.
    Incomplete,
    /// One that doesn't parse, or a certificate whose own signature fails.
    Unreadable,
    /// A key that isn't the certificate's.
    KeyMismatch,
    /// A fingerprint that isn't the certificate's.
    FingerprintMismatch,
    /// One past its renewal time.
    Renewal,
    /// One past its expiry.
    Expired,
}

impl Made {
    /// As the log line names it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Incomplete => "incomplete",
            Self::Unreadable => "unreadable",
            Self::KeyMismatch => "key_mismatch",
            Self::FingerprintMismatch => "fingerprint_mismatch",
            Self::Renewal => "renewal",
            Self::Expired => "expired",
        }
    }
}

/// Why the certificate couldn't be kept or made.
#[derive(Debug, thiserror::Error)]
pub enum CertError {
    /// A file that isn't a regular file of this user's with mode 0600.
    #[error("{0} must be a file owned by this user with mode 0600")]
    NotPrivate(String),
    /// Reading or writing failed.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// Making the key or the certificate failed.
    #[error("the certificate couldn't be made")]
    Make,
}

/// The node's certificate, created or replaced when it is missing, damaged,
/// mismatched, or due for renewal at `now` (`ensure_certificate`); with why
/// it was made, or `None` for the one kept.
///
/// # Errors
///
/// [`CertError::NotPrivate`] for a file that isn't private; else reading or
/// writing the files, or making the certificate.
pub fn ensure(data_dir: &Path, now: SystemTime) -> Result<(ServerCert, Option<Made>), CertError> {
    let why = match load(data_dir)? {
        Ok(current) if now < current.renew_at() => return Ok((current, None)),
        Ok(current) if now >= current.not_after => Made::Expired,
        Ok(_) => Made::Renewal,
        Err(why) => why,
    };
    let made = create(data_dir, now)?;
    // One of `Made`'s fixed names, and a time.
    let (reason, not_after): (&'static str, u64) = (why.as_str(), unix(made.not_after));
    tracing::info!(reason, not_after, "api_tls_certificate");
    Ok((made, Some(why)))
}

fn unix(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn paths(data_dir: &Path) -> [PathBuf; 3] {
    [CERT_FILE, KEY_FILE, FINGERPRINT_FILE].map(|n| data_dir.join(n))
}

/// A present file's bytes, read from the one handle its privacy is
/// checked on (`_check_private`, then the read): opened without following
/// a link and without blocking, then a regular file of `me`'s (this user) with
/// no group or other bits, by `fstat` on that handle. So the file checked is
/// the file read, whatever replaces the name meanwhile. `None` for no file.
fn read_private(path: &Path, me: u32) -> Result<Option<Zeroizing<Vec<u8>>>, CertError> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let refused = || {
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        CertError::NotPrivate(name)
    };
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        // A link in the name: `O_NOFOLLOW` refuses it.
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(refused()),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.mode() & 0o077 != 0 || meta.uid() != me {
        return Err(refused());
    }
    // Zeroized whichever file it is: the key's among them.
    let mut bytes = Zeroizing::new(Vec::new());
    file.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

/// The certificate on disk if its three files are present and belong
/// together; else why not (`_load`).
fn load(data_dir: &Path) -> Result<Result<ServerCert, Made>, CertError> {
    // Each file checked and read on one handle; every present one is
    // checked, so a loose one stops the start even beside a missing one.
    let me = rustix::process::geteuid().as_raw();
    let [cert, key, pinned] = paths(data_dir).map(|path| read_private(&path, me));
    let (cert, key, pinned) = (cert?, key?, pinned?);
    match (cert, key, pinned) {
        (Some(cert), Some(key), Some(pinned)) => Ok(read(&cert, &key, &pinned)),
        (None, None, None) => Ok(Err(Made::Missing)),
        _ => Ok(Err(Made::Incomplete)),
    }
}

/// The three files' contents as a certificate, or why they aren't one.
fn read(cert_pem: &[u8], key_pem: &[u8], pinned: &[u8]) -> Result<ServerCert, Made> {
    let Ok(pinned) = std::str::from_utf8(pinned) else {
        return Err(Made::Unreadable);
    };
    let cert_der = pem_block(cert_pem, "CERTIFICATE").ok_or(Made::Unreadable)?;
    let key_der = Zeroizing::new(pem_block(key_pem, "PRIVATE KEY").ok_or(Made::Unreadable)?);
    let Ok((rest, cert)) = X509Certificate::from_der(&cert_der) else {
        return Err(Made::Unreadable);
    };
    if !rest.is_empty() {
        return Err(Made::Unreadable);
    }
    let Ok(key) = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &key_der,
    ) else {
        return Err(Made::KeyMismatch);
    };
    if key.public_key().as_ref() != cert.public_key().subject_public_key.data.as_ref() {
        return Err(Made::KeyMismatch);
    }
    if cert.verify_signature(None).is_err() {
        return Err(Made::Unreadable);
    }
    let found = hex(&Sha256::digest(&cert_der));
    if aws_lc_rs::constant_time::verify_slices_are_equal(found.as_bytes(), pinned.trim().as_bytes())
        .is_err()
    {
        return Err(Made::FingerprintMismatch);
    }
    let not_after = u64::try_from(cert.validity().not_after.timestamp())
        .map_or(UNIX_EPOCH, |s| UNIX_EPOCH + Duration::from_secs(s));
    Ok(ServerCert {
        cert_der,
        key_der,
        fingerprint: found,
        not_after,
    })
}

/// The one PEM block of `label` in `text`, decoded; `None` for anything
/// else.
fn pem_block(text: &[u8], label: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(text).ok()?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let body = text.trim().strip_prefix(&begin)?.strip_suffix(&end)?;
    // The key's base64 too is a copy of it: zeroized with the rest.
    let joined: Zeroizing<String> = Zeroizing::new(body.split_whitespace().collect());
    base64ct::Base64::decode_vec(&joined).ok()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn pem(label: &str, der: &[u8]) -> Zeroizing<String> {
    use std::fmt::Write as _;
    // The key's base64 is a copy of it: zeroized, and so is what is made.
    let encoded = Zeroizing::new(base64ct::Base64::encode_string(der));
    let mut out = Zeroizing::new(format!("-----BEGIN {label}-----\n"));
    for line in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

/// The certificate's key as rcgen signs with it: aws-lc's own, so no copy
/// of the private key is kept outside it and the zeroized PKCS#8.
struct Signer {
    key: EcdsaKeyPair,
    rng: SystemRandom,
}

impl rcgen::PublicKeyData for Signer {
    fn der_bytes(&self) -> &[u8] {
        self.key.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for Signer {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.key
            .sign(&self.rng, msg)
            .map(|s| s.as_ref().to_vec())
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

fn offset(at: SystemTime) -> Result<time::OffsetDateTime, CertError> {
    let secs = i64::try_from(unix(at)).map_err(|_| CertError::Make)?;
    time::OffsetDateTime::from_unix_timestamp(secs).map_err(|_| CertError::Make)
}

/// A new certificate and key, valid from [`BACKDATE`] before `now` for
/// [`LIFETIME`], written key first and fingerprint last (`_create`).
fn create(data_dir: &Path, now: SystemTime) -> Result<ServerCert, CertError> {
    let rng = SystemRandom::new();
    // aws-lc's PKCS#8 document zeroizes itself; the key is read from it.
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| CertError::Make)?;
    let key_der = Zeroizing::new(pkcs8.as_ref().to_vec());
    let key = Signer {
        key: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_der)
            .map_err(|_| CertError::Make)?,
        rng,
    };
    let mut params = CertificateParams::default();
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, COMMON_NAME);
    params.distinguished_name = name;
    params.subject_alt_names = vec![
        SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        SanType::DnsName("localhost".try_into().map_err(|_| CertError::Make)?),
    ];
    params.is_ca = IsCa::ExplicitNoCa;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    let not_after = now + LIFETIME;
    params.not_before = offset(now.checked_sub(BACKDATE).unwrap_or(UNIX_EPOCH))?;
    params.not_after = offset(not_after)?;
    let cert = params.self_signed(&key).map_err(|_| CertError::Make)?;
    let cert_der = cert.der().to_vec();
    let fingerprint = hex(&Sha256::digest(&cert_der));
    // The key first and the fingerprint last: a client that reads in
    // between sees a certificate that doesn't match the old fingerprint and
    // refuses that one connection; it never trusts a mismatched pair.
    let [cert_file, key_file, fp_file] = paths(data_dir);
    let key_pem = pem("PRIVATE KEY", &key_der);
    crate::tokens::write_private(&key_file, key_pem.as_bytes())?;
    crate::tokens::write_private(&cert_file, pem("CERTIFICATE", &cert_der).as_bytes())?;
    crate::tokens::write_private(&fp_file, format!("{fingerprint}\n").as_bytes())?;
    // Read back as a client will: what was written is what is served.
    // Each read on the handle it is checked on, as the loader reads them.
    let me = rustix::process::geteuid().as_raw();
    let read_back = |path: &Path| read_private(path, me)?.ok_or(CertError::Make);
    let served = read(
        &read_back(&cert_file)?,
        &read_back(&key_file)?,
        &read_back(&fp_file)?,
    )
    .map_err(|_| CertError::Make)?;
    debug_assert_eq!(unix(served.not_after), unix(not_after));
    Ok(served)
}

#[cfg(test)]
mod tests;
