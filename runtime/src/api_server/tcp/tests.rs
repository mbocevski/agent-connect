//! The local API on loopback TCP, on the manual timer: a client that pins
//! the certificate gets its answer; a browser's request, or one naming
//! another host, is refused; a handshake that never comes, or one that gives
//! way, is closed without a byte; the certificate is renewed while running,
//! and a renewal that fails keeps the old one and is tried again.

use std::os::unix::fs::PermissionsExt as _;
use std::time::UNIX_EPOCH;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::super::gate::OpenGate;
use super::super::pending::{EVICT_AFTER_MS, MAX_PENDING};
use super::*;
use crate::platform::{FakeClock, ManualTimer};
use crate::pyjson::Json;
use crate::send::BoxFuture;

/// Answers every request 200 with its target.
struct Echo;

impl Routes for Echo {
    type Route = String;

    fn route(&self, head: &Head, _: &Conn) -> Result<Self::Route, Answer> {
        Ok(head.target.clone())
    }

    fn run(&self, target: Self::Route, _: Vec<u8>) -> BoxFuture<'_, Answer> {
        Box::pin(async move {
            Answer {
                status: 200,
                payload: Json::String(target),
            }
        })
    }
}

/// Trusts the one certificate whose SHA-256 is `pin`, as Python's
/// `check_peer` does, and checks the handshake's signatures.
#[derive(Debug)]
struct Pinned {
    pin: Vec<u8>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if Sha256::digest(end_entity.as_ref()).as_slice() == self.pin.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("not the pinned certificate".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct Up {
    _dir: tempfile::TempDir,
    data: PathBuf,
    server: Server,
    timer: Arc<ManualTimer>,
    port: u16,
}

fn up() -> Up {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
    let clock = Arc::new(FakeClock::new(Duration::from_secs(1_766_000_000)));
    let timer = Arc::new(ManualTimer::new(clock));
    let server = Server::start_tcp(0, &data, Echo, Arc::new(OpenGate), Arc::clone(&timer)).unwrap();
    let port = server
        .address()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    Up {
        _dir: dir,
        data,
        server,
        timer,
        port,
    }
}

/// The pin a client reads: the fingerprint file's.
fn pin(data: &Path) -> Vec<u8> {
    let text = std::fs::read_to_string(data.join(tls::FINGERPRINT_FILE)).unwrap();
    let text = text.trim();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// A TLS connection to the server, trusting only the certificate `pin`
/// names.
async fn connect(
    port: u16,
    pin: Vec<u8>,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned { pin }))
        .with_no_client_auth();
    let tcp = TcpStream::connect((HOST, port)).await?;
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(HOST).unwrap(), tcp)
        .await
}

/// `head` sent on a pinned connection, and the whole answer read.
async fn ask(up: &Up, head: &str) -> String {
    let mut tls = connect(up.port, pin(&up.data)).await.unwrap();
    tls.write_all(head.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    String::from_utf8(answer).unwrap()
}

fn status(answer: &str) -> &str {
    answer.split(' ').nth(1).unwrap_or("")
}

/// A pinned client is answered, naming this listener either way.
#[tokio::test(flavor = "current_thread")]
async fn a_pinned_client_is_answered() {
    let up = up();
    assert!(up.server.address().starts_with("https://127.0.0.1:"));
    assert_eq!(up.server.path(), Path::new(""));
    for host in [
        format!("127.0.0.1:{}", up.port),
        format!("localhost:{}", up.port),
    ] {
        let answer = ask(
            &up,
            &format!("GET /v0/status HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        )
        .await;
        assert_eq!(status(&answer), "200", "{answer}");
        assert!(answer.ends_with("\"/v0/status\""), "{answer}");
    }
    up.server.stop().await;
}

/// A browser's request, and one whose `Host` names anything but this
/// listener, are refused before routing, as the Python server refuses them.
#[tokio::test(flavor = "current_thread")]
async fn a_browser_or_another_host_is_refused() {
    let up = up();
    let port = up.port;
    let cases = [
        (
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://example.org\r\n\r\n"
            ),
            "browser requests are not accepted",
        ),
        (
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: \r\n\r\n"),
            "browser requests are not accepted",
        ),
        (
            "GET / HTTP/1.1\r\nHost: evil.example.org\r\n\r\n".to_owned(),
            "unexpected Host header",
        ),
        (
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                port.wrapping_add(1)
            ),
            "unexpected Host header",
        ),
        (
            "GET / HTTP/1.1\r\n\r\n".to_owned(),
            "unexpected Host header",
        ),
        (
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}".to_owned(),
            "unexpected Host header",
        ),
    ];
    for (head, message) in cases {
        let answer = ask(&up, &head).await;
        assert_eq!(status(&answer), "403", "{head:?}: {answer}");
        assert!(
            answer.ends_with(&format!(
                "{{\"code\": \"forbidden\", \"message\": \"{message}\"}}"
            )),
            "{answer}"
        );
    }
    up.server.stop().await;
}

/// A client that never starts its handshake is closed at the head's
/// deadline with nothing written: no plaintext answer on a TLS port.
#[tokio::test(flavor = "current_thread")]
async fn a_handshake_that_never_comes_is_closed_silently() {
    let up = up();
    let mut raw = TcpStream::connect((HOST, up.port)).await.unwrap();
    // The renewal's sleep, and this connection's deadline.
    while up.timer.waiting() < 2 {
        tokio::task::yield_now().await;
    }
    up.timer.advance(Duration::from_millis(HEADER_TIMEOUT_MS));
    let mut got = Vec::new();
    let _ = raw.read_to_end(&mut got).await;
    assert!(got.is_empty(), "{got:?}");
    up.server.stop().await;
}

/// A connection still in its handshake when a newer one makes it give way
/// is closed without a byte; the newer one is served.
#[tokio::test(flavor = "current_thread")]
async fn a_connection_evicted_in_its_handshake_is_closed_silently() {
    let up = up();
    let mut held = Vec::new();
    for _ in 0..MAX_PENDING {
        held.push(TcpStream::connect((HOST, up.port)).await.unwrap());
    }
    // The renewal's sleep, and each connection's deadline.
    while up.timer.waiting() < MAX_PENDING + 1 {
        tokio::task::yield_now().await;
    }
    up.timer.advance(Duration::from_millis(EVICT_AFTER_MS));
    let answer = ask(
        &up,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", up.port),
    )
    .await;
    assert_eq!(status(&answer), "200", "{answer}");
    let mut oldest = held.remove(0);
    let mut got = Vec::new();
    let _ = oldest.read_to_end(&mut got).await;
    assert!(got.is_empty(), "{got:?}");
    drop(held);
    up.server.stop().await;
}

/// At its renewal time the certificate is replaced, and a new connection
/// is served the new one; the old pin no longer connects.
#[tokio::test(flavor = "current_thread")]
async fn the_certificate_is_renewed_while_running() {
    let up = up();
    let before = pin(&up.data);
    let renew_at = tls::ensure(&up.data, up.timer.now()).unwrap().0.renew_at();
    let to = renew_at.duration_since(up.timer.now()).unwrap();
    up.timer.advance(to);
    while pin(&up.data) == before {
        tokio::task::yield_now().await;
    }
    // The renewal's sleep is armed again: it has swapped the served one.
    while up.timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    assert!(connect(up.port, before).await.is_err());
    let answer = ask(
        &up,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", up.port),
    )
    .await;
    assert_eq!(status(&answer), "200", "{answer}");
    up.server.stop().await;
}

/// A renewal that fails (a file that isn't private) keeps the old
/// certificate served, and is tried again an hour later.
#[tokio::test(flavor = "current_thread")]
async fn a_failed_renewal_keeps_the_old_and_is_tried_again() {
    let up = up();
    let before = pin(&up.data);
    let renew_at = tls::ensure(&up.data, up.timer.now()).unwrap().0.renew_at();
    let key = up.data.join(tls::KEY_FILE);
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();
    up.timer
        .advance(renew_at.duration_since(up.timer.now()).unwrap());
    // Failed, and asleep until the retry.
    let retry_at = up.timer.now() + RENEW_RETRY;
    while up.timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    assert_eq!(pin(&up.data), before);
    assert!(connect(up.port, before.clone()).await.is_ok());
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    up.timer
        .advance(retry_at.duration_since(up.timer.now()).unwrap());
    while pin(&up.data) == before {
        tokio::task::yield_now().await;
    }
    while up.timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    assert!(connect(up.port, before).await.is_err());
    up.server.stop().await;
}

/// The stop waits for the renewal and the connections, and leaves nothing
/// in the data directory but the certificate's files.
#[tokio::test(flavor = "current_thread")]
async fn the_stop_ends_the_renewal_and_keeps_the_files() {
    let up = up();
    let data = up.data.clone();
    up.server.stop().await;
    let mut names: Vec<String> = std::fs::read_dir(&data)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [tls::CERT_FILE, tls::KEY_FILE, tls::FINGERPRINT_FILE]
            .map(str::to_owned)
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    let _ = UNIX_EPOCH;
}
