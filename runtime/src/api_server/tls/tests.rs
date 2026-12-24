//! The certificate as `agentconnect.api_tls` keeps it: made when missing,
//! kept while valid, replaced for each reason it can't be trusted or is
//! due, refused when a file isn't private, and the certificate's fields.

use std::os::unix::fs::PermissionsExt as _;

use x509_parser::extensions::{GeneralName, ParsedExtension};

use super::*;

/// A time well inside the certificate's dates: the run's own.
fn start() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_766_000_000)
}

fn dir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn read_file(dir: &Path, name: &str) -> Vec<u8> {
    std::fs::read(dir.join(name)).unwrap()
}

fn write(dir: &Path, name: &str, data: &[u8]) {
    let path = dir.join(name);
    std::fs::write(&path, data).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// None there: made, and kept on the next start.
#[test]
fn a_certificate_is_made_when_missing_and_kept_while_valid() {
    let d = dir();
    let (made, why) = ensure(d.path(), start()).unwrap();
    assert_eq!(why, Some(Made::Missing));
    assert_eq!(made.not_after, start() + LIFETIME);
    for name in [CERT_FILE, KEY_FILE, FINGERPRINT_FILE] {
        let bits = std::fs::metadata(d.path().join(name)).unwrap().mode();
        assert_eq!(bits & 0o777, 0o600, "{name}");
    }
    assert_eq!(
        read_file(d.path(), FINGERPRINT_FILE),
        format!("{}\n", made.fingerprint).into_bytes()
    );
    let (kept, why) = ensure(d.path(), start() + Duration::from_hours(24)).unwrap();
    assert_eq!(why, None);
    assert_eq!(kept.fingerprint, made.fingerprint);
    assert_eq!(kept.cert_der, made.cert_der);
}

/// What it is: ECDSA P-256 over SHA-256, self-signed as `agentconnectd`,
/// for `127.0.0.1` and `localhost`, a server's and no CA, valid from an
/// hour before it was made for 90 days; its fingerprint the DER's SHA-256.
#[test]
fn the_certificate_is_the_pythons() {
    let d = dir();
    let (made, _) = ensure(d.path(), start()).unwrap();
    let (_, cert) = X509Certificate::from_der(&made.cert_der).unwrap();
    assert_eq!(cert.subject().to_string(), "CN=agentconnectd");
    assert_eq!(cert.issuer().to_string(), "CN=agentconnectd");
    assert_eq!(
        cert.signature_algorithm.algorithm,
        x509_parser::oid_registry::OID_SIG_ECDSA_WITH_SHA256
    );
    assert_eq!(
        cert.public_key().algorithm.algorithm,
        x509_parser::oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY
    );
    cert.verify_signature(None).unwrap();
    assert_eq!(
        cert.validity().not_before.timestamp(),
        i64::try_from(unix(start()) - 3600).unwrap()
    );
    assert_eq!(
        cert.validity().not_after.timestamp(),
        i64::try_from(unix(start() + LIFETIME)).unwrap()
    );
    let mut seen = Vec::new();
    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::BasicConstraints(bc) => {
                assert!(ext.critical);
                assert!(!bc.ca);
                seen.push("basic");
            }
            ParsedExtension::SubjectAlternativeName(san) => {
                assert_eq!(
                    san.general_names,
                    vec![
                        GeneralName::IPAddress(&[127, 0, 0, 1]),
                        GeneralName::DNSName("localhost"),
                    ]
                );
                seen.push("san");
            }
            ParsedExtension::ExtendedKeyUsage(eku) => {
                assert!(eku.server_auth);
                assert!(eku.other.is_empty() && !eku.client_auth);
                seen.push("eku");
            }
            ParsedExtension::SubjectKeyIdentifier(_) => seen.push("ski"),
            ParsedExtension::AuthorityKeyIdentifier(_) => seen.push("aki"),
            _ => {}
        }
    }
    seen.sort_unstable();
    assert_eq!(seen, ["aki", "basic", "eku", "san", "ski"]);
    assert_eq!(made.fingerprint, hex(&Sha256::digest(&made.cert_der)));
    assert!(
        String::from_utf8(read_file(d.path(), KEY_FILE))
            .unwrap()
            .starts_with("-----BEGIN PRIVATE KEY-----\n")
    );
}

/// Replaced at its renewal time, and past its expiry, each naming why.
#[test]
fn a_certificate_is_replaced_once_due() {
    let d = dir();
    let (first, _) = ensure(d.path(), start()).unwrap();
    let (renewed, why) = ensure(d.path(), first.renew_at()).unwrap();
    assert_eq!(why, Some(Made::Renewal));
    assert_ne!(renewed.fingerprint, first.fingerprint);
    let (expired, why) = ensure(d.path(), renewed.not_after).unwrap();
    assert_eq!(why, Some(Made::Expired));
    assert_ne!(expired.fingerprint, renewed.fingerprint);
}

/// Each way the files can't be trusted replaces them, never serves them.
/// How a case spoils the files in `d`, from another certificate's in `o`.
type Spoil = fn(&Path, &Path);

#[test]
fn files_that_dont_belong_together_are_replaced() {
    let other = dir();
    let (theirs, _) = ensure(other.path(), start()).unwrap();
    let cases: [(&str, Spoil, Made); 7] = [
        (
            "one file only",
            |d, _| std::fs::remove_file(d.join(KEY_FILE)).unwrap(),
            Made::Incomplete,
        ),
        (
            "a certificate that isn't PEM",
            |d, _| write(d, CERT_FILE, b"not a certificate"),
            Made::Unreadable,
        ),
        (
            "a key that isn't PEM",
            |d, _| write(d, KEY_FILE, b"not a key"),
            Made::Unreadable,
        ),
        (
            "a fingerprint that isn't text",
            |d, _| write(d, FINGERPRINT_FILE, &[0xff, 0xfe]),
            Made::Unreadable,
        ),
        (
            "another certificate's key",
            |d, o| write(d, KEY_FILE, &std::fs::read(o.join(KEY_FILE)).unwrap()),
            Made::KeyMismatch,
        ),
        (
            "another fingerprint",
            |d, o| {
                write(
                    d,
                    FINGERPRINT_FILE,
                    &std::fs::read(o.join(FINGERPRINT_FILE)).unwrap(),
                );
            },
            Made::FingerprintMismatch,
        ),
        (
            "another certificate with its own fingerprint, this key",
            |d, o| {
                write(d, CERT_FILE, &std::fs::read(o.join(CERT_FILE)).unwrap());
                write(
                    d,
                    FINGERPRINT_FILE,
                    &std::fs::read(o.join(FINGERPRINT_FILE)).unwrap(),
                );
            },
            Made::KeyMismatch,
        ),
    ];
    for (label, spoil, want) in cases {
        let d = dir();
        let (first, _) = ensure(d.path(), start()).unwrap();
        spoil(d.path(), other.path());
        let (made, why) = ensure(d.path(), start()).unwrap();
        assert_eq!(why, Some(want), "{label}");
        assert_ne!(made.fingerprint, first.fingerprint, "{label}");
        assert_ne!(made.fingerprint, theirs.fingerprint, "{label}");
    }
}

/// A certificate whose own signature doesn't verify is unreadable: one
/// byte of the signature changed, its fingerprint made to match.
#[test]
fn a_certificate_whose_signature_fails_is_replaced() {
    let d = dir();
    let (first, _) = ensure(d.path(), start()).unwrap();
    let mut der = first.cert_der.clone();
    let last = der.len() - 1;
    der[last] ^= 0x01;
    write(d.path(), CERT_FILE, pem("CERTIFICATE", &der).as_bytes());
    write(
        d.path(),
        FINGERPRINT_FILE,
        format!("{}\n", hex(&Sha256::digest(&der))).as_bytes(),
    );
    let (made, why) = ensure(d.path(), start()).unwrap();
    assert_eq!(why, Some(Made::Unreadable));
    assert_ne!(made.fingerprint, first.fingerprint);
}

/// A certificate followed by anything more in its DER is unreadable: what
/// is served is exactly what is pinned.
#[test]
fn a_certificate_with_bytes_past_its_der_is_replaced() {
    let d = dir();
    let (first, _) = ensure(d.path(), start()).unwrap();
    let mut der = first.cert_der.clone();
    der.push(0);
    write(d.path(), CERT_FILE, pem("CERTIFICATE", &der).as_bytes());
    write(
        d.path(),
        FINGERPRINT_FILE,
        format!("{}\n", hex(&Sha256::digest(&der))).as_bytes(),
    );
    let (made, why) = ensure(d.path(), start()).unwrap();
    assert_eq!(why, Some(Made::Unreadable));
    assert_ne!(made.fingerprint, first.fingerprint);
}

/// A PEM certificate block that holds no certificate is unreadable, and
/// a well-formed key of another kind (Ed25519, not P-256) isn't the
/// certificate's: each is replaced, as the Python's loader replaces them.
#[test]
fn a_block_that_isnt_a_certificate_or_a_p256_key_is_replaced() {
    use aws_lc_rs::signature::Ed25519KeyPair;
    let d = dir();
    let (first, _) = ensure(d.path(), start()).unwrap();
    write(
        d.path(),
        CERT_FILE,
        pem("CERTIFICATE", b"not a certificate").as_bytes(),
    );
    let (made, why) = ensure(d.path(), start()).unwrap();
    assert_eq!(why, Some(Made::Unreadable));
    assert_ne!(made.fingerprint, first.fingerprint);
    let other = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    write(
        d.path(),
        KEY_FILE,
        pem("PRIVATE KEY", other.as_ref()).as_bytes(),
    );
    let (replaced, why) = ensure(d.path(), start()).unwrap();
    assert_eq!(why, Some(Made::KeyMismatch));
    assert_ne!(replaced.fingerprint, made.fingerprint);
}

/// A file this user can't open (mode 000) stops the start as the read's
/// error: it is neither served nor replaced.
#[test]
fn a_file_that_cant_be_opened_stops_the_start() {
    if rustix::process::geteuid().is_root() {
        return; // root opens it anyway
    }
    let d = dir();
    ensure(d.path(), start()).unwrap();
    let key = d.path().join(KEY_FILE);
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o000)).unwrap();
    let e = ensure(d.path(), start()).unwrap_err();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        matches!(e, CertError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied),
        "{e}"
    );
}

/// A file with any group or other bit, or a link, stops the start: it is
/// neither served nor replaced.
#[test]
fn a_file_that_isnt_private_stops_the_start() {
    for name in [CERT_FILE, KEY_FILE, FINGERPRINT_FILE] {
        let d = dir();
        ensure(d.path(), start()).unwrap();
        let path = d.path().join(name);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let before = std::fs::read(&path).unwrap();
        let e = ensure(d.path(), start()).unwrap_err();
        assert!(
            matches!(e, CertError::NotPrivate(ref n) if n == name),
            "{e}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
    // A link, even to a private file of this user's.
    for name in [CERT_FILE, KEY_FILE, FINGERPRINT_FILE] {
        let d = dir();
        ensure(d.path(), start()).unwrap();
        let target = d.path().join("elsewhere");
        std::fs::rename(d.path().join(name), &target).unwrap();
        std::os::unix::fs::symlink(&target, d.path().join(name)).unwrap();
        let e = ensure(d.path(), start()).unwrap_err();
        assert!(
            matches!(e, CertError::NotPrivate(ref n) if n == name),
            "{e}"
        );
    }
}

/// A file of another user's is refused, however private it is: whoever owns it
/// could have chosen the key.
#[test]
fn a_file_of_another_users_is_refused() {
    let d = dir();
    ensure(d.path(), start()).unwrap();
    let me = rustix::process::geteuid().as_raw();
    for (path, name) in paths(d.path())
        .iter()
        .zip([CERT_FILE, KEY_FILE, FINGERPRINT_FILE])
    {
        assert!(read_private(path, me).unwrap().is_some(), "{name}");
        let e = read_private(path, me + 1).unwrap_err();
        assert!(
            matches!(e, CertError::NotPrivate(ref n) if n == name),
            "{e}"
        );
    }
}

/// What a name opens to is what is checked, on one handle: a FIFO in a
/// file's place, private by its mode and owner, is refused at once rather
/// than read (which would wait for a writer). A check by name, then a read
/// by name, would pass it and block.
#[test]
fn a_file_is_checked_on_the_handle_it_is_read_from() {
    for name in [CERT_FILE, KEY_FILE, FINGERPRINT_FILE] {
        let d = dir();
        ensure(d.path(), start()).unwrap();
        let path = d.path().join(name);
        std::fs::remove_file(&path).unwrap();
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let dir_path = d.path().to_owned();
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tell.send(ensure(&dir_path, start()).map(|_| ()));
        });
        // A regression would block on the FIFO: failed, not hung.
        let refused = told
            .recv_timeout(Duration::from_secs(10))
            .expect("the FIFO was read");
        assert!(
            matches!(refused, Err(CertError::NotPrivate(ref n)) if n == name),
            "{name}: {refused:?}"
        );
    }
}

/// The key never shows in the certificate's `Debug`.
#[test]
fn the_key_stays_out_of_debug() {
    let d = dir();
    let (made, _) = ensure(d.path(), start()).unwrap();
    let shown = format!("{made:?}");
    assert!(shown.contains(&made.fingerprint));
    assert!(!shown.contains("key"), "{shown}");
}
