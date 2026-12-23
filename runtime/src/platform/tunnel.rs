//! A connection to the relay through an HTTP proxy: `CONNECT host:port`
//! (RFC 9110 §9.3.6), over TCP to an `http://` proxy or TLS to an
//! `https://` one, as `websockets` and `httpx` open theirs. What is opened is
//! the relay's own TLS and protocol, inside the tunnel.
//!
//! Bounds: the TCP connection to the proxy takes at most
//! [`CONNECT_TIMEOUT`]; the proxy's TLS, `CONNECT` and its answer at most
//! the caller's handshake time, the Python client's ([`WS_HANDSHAKE`],
//! [`REST_HANDSHAKE`]), so a proxy that never answers can't hold the
//! connection. Its callers bound all of it besides, as in the Python
//! runtime: the relay link's `OPEN_TIMEOUT` and the REST client's
//! `REQUEST_TIMEOUT`. The proxy's answer head is read to at most
//! [`MAX_HEAD`] bytes. A proxy that can't be
//! used is an error of the connection, never a direct connection instead.
//! No error carries the proxy's credentials: it names the proxy by its
//! origin ([`Proxy::origin`]).

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use super::proxy::Proxy;
use super::transport::TransportError;

/// How long the TCP connection to the proxy may take to open (the
/// transport's own connect timeout).
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the WebSocket's tunnel may take, once the proxy's TCP is
/// open, to be answered: `websockets`' `open_timeout`, which bounds the
/// Python's whole opening.
pub(super) const WS_HANDSHAKE: Duration = Duration::from_secs(10);

/// How long a REST request's tunnel may take to be answered: `httpx`'s
/// timeout (`REQUEST_TIMEOUT`), which bounds the Python's read of it.
pub(super) const REST_HANDSHAKE: Duration = Duration::from_secs(30);

/// The most the proxy's answer to `CONNECT` may hold before its end.
pub(super) const MAX_HEAD: usize = 8 * 1024;

/// A byte stream: TCP, or TLS over one.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// The stream a tunnel gives.
pub type Stream = Box<dyn Io>;

/// A tunnel through `proxy` to `host:port`, once the proxy answered 2xx.
///
/// # Errors
///
/// [`TransportError::Connection`], naming the proxy by its origin: a SOCKS
/// proxy, one that can't be reached or whose TLS fails, or an answer that
/// isn't a 2xx, comes too long or doesn't come.
pub(super) async fn open(
    proxy: &Proxy,
    host: &str,
    port: u16,
    tls: &Arc<rustls::ClientConfig>,
    handshake: Duration,
) -> Result<Stream, TransportError> {
    if proxy.socks() {
        // Neither Python client has its SOCKS library installed.
        return Err(failed(proxy, "a SOCKS proxy isn't supported"));
    }
    let tcp = bounded(
        proxy,
        CONNECT_TIMEOUT,
        "timed out connecting",
        TcpStream::connect((proxy.host.as_str(), proxy.port)),
    )
    .await?
    .map_err(|e| failed(proxy, &e.to_string()))?;
    // As the direct connection: a small frame isn't held back.
    tcp.set_nodelay(true)
        .map_err(|e| failed(proxy, &e.to_string()))?;
    handshaken(proxy, Box::new(tcp), host, port, tls, handshake).await
}

/// An error of the connection through `proxy`, naming it by its origin.
fn failed(proxy: &Proxy, why: &str) -> TransportError {
    TransportError::Connection(format!("proxy {}: {why}", proxy.origin()))
}

/// `step`, failed as `late` once `limit` is up.
async fn bounded<T>(
    proxy: &Proxy,
    limit: Duration,
    late: &str,
    step: impl Future<Output = T>,
) -> Result<T, TransportError> {
    tokio::time::timeout(limit, step)
        .await
        .map_err(|_| failed(proxy, late))
}

/// [`through`], bounded by `handshake`.
async fn handshaken(
    proxy: &Proxy,
    io: Stream,
    host: &str,
    port: u16,
    tls: &Arc<rustls::ClientConfig>,
    handshake: Duration,
) -> Result<Stream, TransportError> {
    bounded(
        proxy,
        handshake,
        "timed out waiting for its answer",
        through(proxy, io, host, port, tls),
    )
    .await?
}

/// `CONNECT` over `io` to the proxy, TLS first to an `https://` one.
async fn through(
    proxy: &Proxy,
    io: Stream,
    host: &str,
    port: u16,
    tls: &Arc<rustls::ClientConfig>,
) -> Result<Stream, TransportError> {
    let mut io: Stream = if proxy.scheme == "https" {
        let name =
            ServerName::try_from(proxy.host.clone()).map_err(|e| failed(proxy, &e.to_string()))?;
        let stream = tokio_rustls::TlsConnector::from(Arc::clone(tls))
            .connect(name, io)
            .await
            .map_err(|e| failed(proxy, &e.to_string()))?;
        Box::new(stream)
    } else {
        io
    };
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut head = Zeroizing::new(format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
    ));
    if let Some(auth) = &proxy.auth {
        head.push_str("Proxy-Authorization: ");
        head.push_str(auth);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let status = exchange(&mut io, &head)
        .await
        .map_err(|e| failed(proxy, &e.to_string()))?;
    if !(200..300).contains(&status) {
        return Err(failed(proxy, &format!("answered {status}")));
    }
    Ok(io)
}

/// `head` written to the proxy, and the status of its answer: its head
/// read to its end and no further, as what follows is the relay's.
async fn exchange(io: &mut Stream, head: &str) -> std::io::Result<u16> {
    io.write_all(head.as_bytes()).await?;
    io.flush().await?;
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n\r\n") {
        if answer.len() >= MAX_HEAD {
            return Err(std::io::Error::other("its answer is too long"));
        }
        let mut byte = [0u8; 1];
        if io.read(&mut byte).await? == 0 {
            return Err(std::io::Error::other("it closed before answering"));
        }
        answer.push(byte[0]);
    }
    status(&answer).ok_or_else(|| std::io::Error::other("its answer isn't HTTP"))
}

/// `HTTP/1.x NNN …`'s `NNN`.
fn status(head: &[u8]) -> Option<u16> {
    let line = head.split(|&b| b == b'\r').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let mut words = line.split(' ');
    let version = words.next()?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let code = words.next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{REST_HANDSHAKE, WS_HANDSHAKE, handshaken, status};
    use crate::platform::proxy::{Env, ws_proxy};

    /// A proxy that never answers `CONNECT` fails the tunnel once the
    /// client's handshake time is up: 10 s for the WebSocket, 30 s for REST,
    /// the Python clients' own.
    #[tokio::test(start_paused = true)]
    async fn a_proxy_that_never_answers_fails_once_the_handshake_time_is_up() {
        let env = Env::of([("HTTPS_PROXY", "http://proxy.example.org:3128")]);
        let proxy = ws_proxy(&env, "wss://relay.example.org")
            .proxy()
            .expect("a proxy");
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        );
        for (bound, secs) in [(WS_HANDSHAKE, 10), (REST_HANDSHAKE, 30)] {
            // The proxy's side is kept and never written to.
            let (ours, _silent) = tokio::io::duplex(1024);
            let started = tokio::time::Instant::now();
            let e = handshaken(
                &proxy,
                Box::new(ours),
                "relay.example.org",
                443,
                &tls,
                bound,
            )
            .await
            .err()
            .expect("no answer, no tunnel");
            assert_eq!(started.elapsed(), std::time::Duration::from_secs(secs));
            assert_eq!(
                e.to_string(),
                "connection: proxy http://proxy.example.org:3128: timed out waiting for its answer"
            );
        }
    }

    #[test]
    fn a_status_line_is_read_as_http_1() {
        assert_eq!(
            status(b"HTTP/1.1 200 Connection established\r\n\r\n"),
            Some(200)
        );
        assert_eq!(
            status(b"HTTP/1.0 407 Proxy Authentication Required\r\n\r\n"),
            Some(407)
        );
        assert_eq!(status(b"HTTP/1.1 200\r\n\r\n"), Some(200));
        for odd in [
            &b"HTTP/2 200\r\n\r\n"[..],
            b"HTTP/1.1 20\r\n\r\n",
            b"HTTP/1.1 2000\r\n\r\n",
            b"HTTP/1.1 2x0\r\n\r\n",
            b"SSH-2.0\r\n\r\n",
            b"\xff\r\n\r\n",
        ] {
            assert_eq!(status(odd), None, "{odd:?}");
        }
    }
}
