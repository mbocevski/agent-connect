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

use super::super::Watch;
use super::super::gate::{OpenGate, PeerCred};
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

    fn run(&self, target: Self::Route, _: Vec<u8>, _: Watch) -> BoxFuture<'_, Option<Answer>> {
        Box::pin(async move {
            Some(Answer {
                status: 200,
                payload: Json::String(target),
            })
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
    up_with(Arc::new(OpenGate))
}

fn data_dir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
    (dir, data)
}

fn timer() -> Arc<ManualTimer> {
    let clock = Arc::new(FakeClock::new(Duration::from_secs(1_766_000_000)));
    Arc::new(ManualTimer::new(clock))
}

fn up_with(gate: Arc<dyn Gate>) -> Up {
    let (dir, data) = data_dir();
    let timer = timer();
    let server = Server::start_tcp(0, &data, Echo, gate, Arc::clone(&timer)).unwrap();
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
    connect_with(port, pin, rustls::DEFAULT_VERSIONS).await
}

/// [`connect`], offering only `versions`.
async fn connect_with(
    port: u16,
    pin: Vec<u8>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(versions)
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
    assert!(got.is_empty(), "{} bytes answered", got.len());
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
    assert!(got.is_empty(), "{} bytes answered", got.len());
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

/// A client that offers TLS 1.2 only is served: 1.2 or later, as the
/// Python server's context allows.
#[tokio::test(flavor = "current_thread")]
async fn a_tls12_client_is_served() {
    let up = up();
    let mut tls = connect_with(up.port, pin(&up.data), &[&rustls::version::TLS12])
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2)
    );
    let head = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", up.port);
    tls.write_all(head.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    assert_eq!(status(&String::from_utf8(answer).unwrap()), "200");
    up.server.stop().await;
}

/// Refuses every connection.
struct Closed;

impl Gate for Closed {
    fn admit(&self, _: Option<PeerCred>, _: bool) -> Option<super::super::gate::Admitted> {
        None
    }

    fn restricted_socket(&self) -> Option<PathBuf> {
        None
    }

    fn publish(&self, _: &Path) -> std::io::Result<()> {
        Ok(())
    }

    fn publish_restricted(&self, _: &Path) -> std::io::Result<()> {
        Ok(())
    }
}

/// A connection the gate refuses is closed with nothing written: no
/// plaintext refusal on the TLS port.
#[tokio::test(flavor = "current_thread")]
async fn a_refused_connection_is_closed_silently() {
    let up = up_with(Arc::new(Closed));
    let mut raw = TcpStream::connect((HOST, up.port)).await.unwrap();
    let mut got = Vec::new();
    let _ = raw.read_to_end(&mut got).await;
    assert!(got.is_empty(), "{} bytes answered", got.len());
    up.server.stop().await;
}

/// A certificate file that isn't private stops the start, as the
/// permission it is: nothing listens.
#[tokio::test(flavor = "current_thread")]
async fn a_loose_certificate_file_stops_the_start() {
    let (_dir, data) = data_dir();
    tls::ensure(&data, timer().now()).unwrap();
    let key = data.join(tls::KEY_FILE);
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let e = Server::start_tcp(0, &data, Echo, Arc::new(OpenGate), timer())
        .err()
        .unwrap();
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
}

/// A certificate that can't be written (a data directory it can't write
/// in) fails the start as the write's error.
#[tokio::test(flavor = "current_thread")]
async fn a_certificate_that_cant_be_written_stops_the_start() {
    let (_dir, data) = data_dir();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o500)).unwrap();
    let e = Server::start_tcp(0, &data, Echo, Arc::new(OpenGate), timer()).err();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
    // Root writes anyway: nothing to check then.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let e = e.unwrap();
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
}

/// A port another listener holds fails the start.
#[tokio::test(flavor = "current_thread")]
async fn a_port_in_use_stops_the_start() {
    let held = std::net::TcpListener::bind((HOST, 0)).unwrap();
    let port = held.local_addr().unwrap().port();
    let (_dir, data) = data_dir();
    let e = Server::start_tcp(port, &data, Echo, Arc::new(OpenGate), timer())
        .err()
        .unwrap();
    assert_eq!(e.kind(), std::io::ErrorKind::AddrInUse, "{e}");
}

/// A renewal whose files can't be written keeps the old certificate and
/// is tried again an hour later, as for any other failure.
#[tokio::test(flavor = "current_thread")]
async fn a_renewal_that_cant_write_is_tried_again() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let up = up();
    let before = pin(&up.data);
    let renew_at = tls::ensure(&up.data, up.timer.now()).unwrap().0.renew_at();
    std::fs::set_permissions(&up.data, std::fs::Permissions::from_mode(0o500)).unwrap();
    up.timer
        .advance(renew_at.duration_since(up.timer.now()).unwrap());
    let retry_at = up.timer.now() + RENEW_RETRY;
    while up.timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    assert_eq!(pin(&up.data), before);
    std::fs::set_permissions(&up.data, std::fs::Permissions::from_mode(0o700)).unwrap();
    up.timer
        .advance(retry_at.duration_since(up.timer.now()).unwrap());
    while pin(&up.data) == before {
        tokio::task::yield_now().await;
    }
    up.server.stop().await;
}

/// A plaintext request on the TLS port fails the handshake: it is never
/// answered in HTTP, the sign a client would take for a server that
/// doesn't speak TLS.
#[tokio::test(flavor = "current_thread")]
async fn a_plaintext_request_gets_no_http_answer() {
    let up = up();
    let mut raw = TcpStream::connect((HOST, up.port)).await.unwrap();
    let head = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", up.port);
    raw.write_all(head.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    let _ = raw.read_to_end(&mut got).await;
    assert!(!got.starts_with(b"HTTP/"), "{} bytes, HTTP", got.len());
    up.server.stop().await;
}

/// Stopping the server while a connection is still in its handshake
/// closes it with nothing written, and the stop doesn't wait for it.
#[tokio::test(flavor = "current_thread")]
async fn a_stop_closes_a_connection_in_its_handshake_silently() {
    let up = up();
    let mut raw = TcpStream::connect((HOST, up.port)).await.unwrap();
    // The renewal's sleep, and this connection's deadline.
    while up.timer.waiting() < 2 {
        tokio::task::yield_now().await;
    }
    up.server.stop().await;
    let mut got = Vec::new();
    let _ = raw.read_to_end(&mut got).await;
    assert!(got.is_empty(), "{} bytes answered", got.len());
}

/// Hands every request a stream of four 8 MiB frames: more than a client
/// that stops reading lets through, so a write is always waiting.
struct Flood;

struct Big(u32);

impl super::super::Frames for Big {
    fn next(&mut self) -> BoxFuture<'_, Option<Vec<u8>>> {
        Box::pin(async move {
            if self.0 == 0 {
                std::future::pending::<()>().await;
            }
            self.0 -= 1;
            Some(vec![b'x'; 8 << 20])
        })
    }
}

impl Routes for Flood {
    type Route = ();

    fn route(&self, _: &Head, _: &Conn) -> Result<Self::Route, Answer> {
        Ok(())
    }

    fn run(&self, (): (), _: Vec<u8>, watch: Watch) -> BoxFuture<'_, Option<Answer>> {
        Box::pin(async move {
            watch.stream(Box::new(Big(4)));
            Some(Answer {
                status: 500,
                payload: Json::Null,
            })
        })
    }
}

/// Answers every request 16 MiB of JSON: more than a client that stops
/// reading lets through, so the reply's write is always waiting.
struct Huge;

impl Routes for Huge {
    type Route = ();

    fn route(&self, _: &Head, _: &Conn) -> Result<Self::Route, Answer> {
        Ok(())
    }

    fn run(&self, (): (), _: Vec<u8>, _: Watch) -> BoxFuture<'_, Option<Answer>> {
        Box::pin(async move {
            Some(Answer {
                status: 200,
                payload: Json::String("x".repeat(16 << 20)),
            })
        })
    }
}

/// A pinned client that sends `request`, reads 64 bytes of the answer and
/// then stops reading, its connection kept open.
async fn stalled(
    server: &Server,
    data: &Path,
    request: &str,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let port: u16 = server
        .address()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let mut tls = connect(port, pin(data)).await.unwrap();
    tls.write_all(request.replace("{port}", &port.to_string()).as_bytes())
        .await
        .unwrap();
    let mut first = [0u8; 64];
    tls.read_exact(&mut first).await.unwrap();
    tls
}

/// The server's stop completes while a TLS stream's client isn't reading:
/// it ends the frame's write, and the TLS close that follows, which can't
/// flush to that client, doesn't hold it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stop_completes_with_a_tls_stream_its_client_isnt_reading() {
    let (_dir, data) = data_dir();
    let timer = timer();
    let server =
        Server::start_tcp(0, &data, Flood, Arc::new(OpenGate), Arc::clone(&timer)).unwrap();
    let request = format!("GET /v0/events HTTP/1.1\r\nHost: {HOST}:{{port}}\r\n\r\n");
    let client = stalled(&server, &data, &request).await;
    // A frame's write is under way: its deadline waits on the timer.
    while timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    server.stop().await;
    drop(client);
}

/// The server's stop completes while an ordinary answer's client over TLS
/// isn't reading it: past the stop's grace its write and close are
/// given up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stop_completes_with_a_tls_answer_its_client_isnt_reading() {
    let (_dir, data) = data_dir();
    let timer = timer();
    let server = Server::start_tcp(0, &data, Huge, Arc::new(OpenGate), Arc::clone(&timer)).unwrap();
    let request = format!("GET /v0/x HTTP/1.1\r\nHost: {HOST}:{{port}}\r\n\r\n");
    let client = stalled(&server, &data, &request).await;
    let grace = Duration::from_millis(super::super::STOP_GRACE_MS);
    let stopping = tokio::spawn(server.stop());
    // Once the connection has seen the stop, its grace is the earliest wait
    // on the timer (the certificate's renewal is days away): one jump past
    // it, and the answer is given up.
    while timer.next_due().is_none_or(|due| due > timer.now() + grace) {
        tokio::task::yield_now().await;
    }
    timer.advance(grace);
    stopping.await.unwrap();
    drop(client);
}
