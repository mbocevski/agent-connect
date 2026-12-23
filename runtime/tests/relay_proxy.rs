//! The native transport through an HTTP proxy, against a proxy and a relay
//! in this process (no network): the relay is reached under a name off
//! loopback (`relay.example.org`, whose certificate the test's roots trust),
//! which only the proxy resolves, to the relay's local port.
#![cfg(feature = "native")]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentconnect_runtime::platform::proxy::Env;
use agentconnect_runtime::platform::{
    CertificateRefusal, Connection as _, HttpRequest, NativeTransport, PinnedTransport as _,
    Transport as _, TransportError,
};
use futures_util::{SinkExt as _, StreamExt as _};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

const RELAY: &str = "relay.example.org";

/// A TLS server identity for `names`, made for this run, and roots that
/// trust it.
fn identity(names: &[&str]) -> (Arc<ServerConfig>, RootCertStore) {
    let key = rcgen::generate_simple_self_signed(
        names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>(),
    )
    .unwrap();
    let cert = key.cert.der().clone();
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()));
    let server = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], der)
    .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    (Arc::new(server), roots)
}

/// A proxy's credentials, drawn for this run.
fn credentials(label: &str) -> (String, String) {
    let bytes: [u8; 12] = agentconnect_core::Rng::for_test(label).array().unwrap();
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    (format!("u{}", &hex[..8]), format!("p{}", &hex[8..]))
}

/// The relay in this process: TLS, then a WebSocket that echoes text, or
/// one HTTP request answered `{}` with what it was asked recorded.
struct Relay {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

async fn relay(tls: Arc<ServerConfig>) -> Relay {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut first = [0u8; 4];
                if tls.read_exact(&mut first).await.is_err() {
                    return;
                }
                let head = read_head(&mut tls, first.to_vec()).await;
                log.lock().unwrap().push(head.clone());
                if head.to_ascii_lowercase().contains("upgrade: websocket") {
                    let stream = Prefixed {
                        head: head.into_bytes(),
                        at: 0,
                        io: tls,
                    };
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    while let Some(Ok(Message::Text(t))) = ws.next().await {
                        let _ = ws.send(Message::text(format!("echo {t}"))).await;
                    }
                } else if head.starts_with("GET /close") {
                    let _ = tls.shutdown().await;
                } else {
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}")
                        .await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    Relay { port, seen }
}

/// A head read to its blank line, after the bytes already read.
async fn read_head<S: AsyncRead + Unpin>(io: &mut S, mut head: Vec<u8>) -> String {
    while !head.ends_with(b"\r\n\r\n") && head.len() < 64 * 1024 {
        let mut b = [0u8; 1];
        if io.read(&mut b).await.unwrap_or(0) == 0 {
            break;
        }
        head.push(b[0]);
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// A stream whose first bytes were read already, given back first.
struct Prefixed<S> {
    head: Vec<u8>,
    at: usize,
    io: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.at < self.head.len() {
            let n = buf.remaining().min(self.head.len() - self.at);
            let at = self.at;
            buf.put_slice(&self.head[at..at + n]);
            self.at += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// How the proxy answers `CONNECT`.
#[derive(Clone, Copy)]
enum Answer {
    /// 200, then the tunnel to the relay.
    Tunnel,
    /// This status, and nothing more.
    Status(u16),
    /// A head longer than any proxy's.
    Endless,
    /// It hangs up without a word.
    Close,
}

/// The proxy in this process: what it was asked, in order.
struct Proxy {
    port: u16,
    asked: Arc<Mutex<Vec<String>>>,
}

async fn proxy(answer: Answer, relay_port: u16, tls: Option<Arc<ServerConfig>>) -> Proxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    Some(tls) => {
                        if let Ok(s) = tokio_rustls::TlsAcceptor::from(tls).accept(tcp).await {
                            serve(s, answer, relay_port, log).await;
                        }
                    }
                    None => serve(tcp, answer, relay_port, log).await,
                }
            });
        }
    });
    Proxy { port, asked }
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut client: S,
    answer: Answer,
    relay_port: u16,
    log: Arc<Mutex<Vec<String>>>,
) {
    let head = read_head(&mut client, Vec::new()).await;
    log.lock().unwrap().push(head);
    match answer {
        Answer::Tunnel => {
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            let mut relay = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut relay).await;
        }
        Answer::Status(code) => {
            let _ = client
                .write_all(format!("HTTP/1.1 {code} No\r\ncontent-length: 0\r\n\r\n").as_bytes())
                .await;
        }
        Answer::Close => {}
        Answer::Endless => {
            let _ = client.write_all(b"HTTP/1.1 200 OK\r\n").await;
            let line = format!("x-filler: {}\r\n", "a".repeat(1000));
            for _ in 0..20 {
                if client.write_all(line.as_bytes()).await.is_err() {
                    return;
                }
            }
        }
    }
}

struct World {
    relay: Relay,
    proxy: Proxy,
    transport: NativeTransport,
    user: String,
    password: String,
}

/// A relay, a proxy that answers `answer`, and a transport whose
/// environment sends the relay through it (with credentials) under
/// `variable`.
async fn world(answer: Answer, variable: &str) -> World {
    let (relay_tls, roots) = identity(&[RELAY]);
    let relay = relay(relay_tls).await;
    let proxy = proxy(answer, relay.port, None).await;
    let (user, password) = credentials(variable);
    let transport = NativeTransport::with_roots(roots).with_proxy_env(Env::of([(
        variable,
        format!("http://{user}:{password}@127.0.0.1:{}", proxy.port),
    )]));
    World {
        relay,
        proxy,
        transport,
        user,
        password,
    }
}

fn get(path: &str) -> HttpRequest {
    HttpRequest {
        method: "GET".into(),
        url: format!("https://{RELAY}{path}"),
        headers: Vec::new(),
        body: Vec::new(),
    }
}

fn basic(user: &str, password: &str) -> String {
    use base64::Engine as _;
    format!(
        "Proxy-Authorization: Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

/// The WebSocket goes through `HTTPS_PROXY`'s `CONNECT`, with the proxy's
/// credentials, and talks to the relay over TLS inside it.
#[tokio::test]
async fn the_relays_websocket_goes_through_the_proxy() {
    let w = world(Answer::Tunnel, "HTTPS_PROXY").await;
    let mut conn = w
        .transport
        .connect(&format!("wss://{RELAY}"))
        .await
        .unwrap();
    assert!(format!("{conn:?}").contains("ws: Proxied"));
    conn.send("hello".into()).await.unwrap();
    assert_eq!(conn.recv().await.unwrap().as_deref(), Some("echo hello"));
    let asked = w.proxy.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert!(
        asked[0].starts_with(&format!(
            "CONNECT {RELAY}:443 HTTP/1.1\r\nHost: {RELAY}:443\r\n"
        )),
        "{}",
        asked[0]
    );
    assert!(
        asked[0].contains(&basic(&w.user, &w.password)),
        "{}",
        asked[0]
    );
    let seen = w.relay.seen.lock().unwrap().clone();
    assert!(seen[0].starts_with("GET / HTTP/1.1"), "{seen:?}");
}

/// A REST request goes through the proxy too: the request in origin form,
/// its `Host` the relay's, and the answer read back.
#[tokio::test]
async fn a_rest_request_goes_through_the_proxy() {
    let w = world(Answer::Tunnel, "https_proxy").await;
    let answer = w.transport.request(get("/v0/x?y=1")).await.unwrap();
    assert_eq!((answer.status, answer.body.as_slice()), (200, &b"{}"[..]));
    let asked = w.proxy.asked.lock().unwrap().clone();
    assert!(
        asked[0].starts_with(&format!("CONNECT {RELAY}:443 HTTP/1.1\r\n")),
        "{}",
        asked[0]
    );
    assert!(asked[0].contains(&basic(&w.user, &w.password)));
    let seen = w.relay.seen.lock().unwrap().clone();
    assert!(
        seen[0].starts_with("GET /v0/x?y=1 HTTP/1.1\r\n"),
        "{seen:?}"
    );
    assert!(
        seen[0]
            .to_ascii_lowercase()
            .contains(&format!("host: {RELAY}\r\n")),
        "{seen:?}"
    );
    // A `Host` the caller set is kept, as the pooled client keeps it.
    let mut named = get("/v0/y");
    named.headers.push(("host".into(), format!("{RELAY}:443")));
    assert_eq!(w.transport.request(named).await.unwrap().status, 200);
    let seen = w.relay.seen.lock().unwrap().clone();
    assert!(
        seen[1]
            .to_ascii_lowercase()
            .contains(&format!("host: {RELAY}:443\r\n")),
        "{seen:?}"
    );
}

/// A proxy that refuses, hangs up, or answers without end is
/// an error naming it by its origin, never its credentials, and the relay
/// is never reached directly instead.
#[tokio::test]
async fn a_proxy_that_cant_tunnel_fails_the_connection_without_going_direct() {
    for (answer, expect) in [
        (Answer::Status(407), "answered 407"),
        (Answer::Status(502), "answered 502"),
        (Answer::Endless, "its answer is too long"),
        (Answer::Close, "it closed before answering"),
    ] {
        let w = world(answer, "HTTPS_PROXY").await;
        let origin = format!("proxy http://127.0.0.1:{}", w.proxy.port);
        let ws = w
            .transport
            .connect(&format!("wss://{RELAY}"))
            .await
            .unwrap_err()
            .to_string();
        let rest = w
            .transport
            .request(get("/v0/x"))
            .await
            .unwrap_err()
            .to_string();
        for e in [&ws, &rest] {
            assert!(e.contains(&origin) && e.contains(expect), "{e}");
            assert!(!e.contains(&w.user) && !e.contains(&w.password), "{e}");
        }
        assert_eq!(w.relay.seen.lock().unwrap().len(), 0);
    }
}

/// A proxy that is down fails the connection the same way.
#[tokio::test]
async fn a_proxy_that_is_down_fails_the_connection() {
    let (_, roots) = identity(&[RELAY]);
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let transport = NativeTransport::with_roots(roots).with_proxy_env(Env::of([(
        "HTTPS_PROXY",
        format!("http://127.0.0.1:{port}"),
    )]));
    let e = transport
        .connect(&format!("wss://{RELAY}"))
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains(&format!("proxy http://127.0.0.1:{port}")), "{e}");
}

/// A relay's certificate that is refused inside the tunnel is told as one,
/// and not as the proxy's failure.
#[tokio::test]
async fn a_relays_certificate_refused_through_a_proxy_is_told() {
    let (relay_tls, _) = identity(&[RELAY]);
    let relay = relay(relay_tls).await;
    let proxy = proxy(Answer::Tunnel, relay.port, None).await;
    let (_, other_roots) = identity(&["other.example.org"]);
    let transport = NativeTransport::with_roots(other_roots).with_proxy_env(Env::of([(
        "HTTPS_PROXY",
        format!("http://127.0.0.1:{}", proxy.port),
    )]));
    let refused = TransportError::Certificate(CertificateRefusal::UnknownIssuer);
    let ws = transport.connect(&format!("wss://{RELAY}")).await;
    assert_eq!(ws.unwrap_err(), refused);
    assert_eq!(transport.request(get("/v0/x")).await.unwrap_err(), refused);
}

/// A SOCKS proxy, or one the client's parser refuses, fails the connection
/// before anything is dialled.
#[tokio::test]
async fn a_proxy_the_client_cant_use_fails_the_connection() {
    let (_, roots) = identity(&[RELAY]);
    for (value, ws_expect, rest_expect) in [
        (
            "socks5://127.0.0.1:9",
            "proxy socks5://127.0.0.1:9: a SOCKS proxy isn't supported",
            "the proxy the environment names can't be used (ImportError)",
        ),
        (
            "ftp://127.0.0.1:9",
            "the proxy the environment names can't be used (InvalidProxy)",
            "the proxy the environment names can't be used (ValueError)",
        ),
    ] {
        let transport = NativeTransport::with_roots(roots.clone())
            .with_proxy_env(Env::of([("HTTPS_PROXY", value)]));
        let ws = transport
            .connect(&format!("wss://{RELAY}"))
            .await
            .unwrap_err();
        let rest = transport.request(get("/v0/x")).await.unwrap_err();
        assert_eq!(ws.to_string(), format!("connection: {ws_expect}"));
        assert_eq!(rest.to_string(), format!("connection: {rest_expect}"));
    }
}

/// An `https://` proxy is reached over TLS, checked against the transport's
/// roots, and the relay's TLS runs inside it.
#[tokio::test]
async fn an_https_proxy_is_reached_over_tls() {
    let key =
        rcgen::generate_simple_self_signed(vec![RELAY.to_owned(), "localhost".to_owned()]).unwrap();
    let cert = key.cert.der().clone();
    let der = || PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()));
    let server = || {
        Arc::new(
            ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], der())
            .unwrap(),
        )
    };
    let relay = relay(server()).await;
    let proxy = proxy(Answer::Tunnel, relay.port, Some(server())).await;
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let transport = NativeTransport::with_roots(roots).with_proxy_env(Env::of([(
        "HTTPS_PROXY",
        format!("https://localhost:{}", proxy.port),
    )]));
    let answer = transport.request(get("/v0/x")).await.unwrap();
    assert_eq!(answer.status, 200);
    assert!(proxy.asked.lock().unwrap()[0].starts_with("CONNECT "));
    // A proxy whose certificate the roots don't trust is refused.
    let (_, other_roots) = identity(&[RELAY]);
    let untrusting = NativeTransport::with_roots(other_roots).with_proxy_env(Env::of([(
        "HTTPS_PROXY",
        format!("https://localhost:{}", proxy.port),
    )]));
    let e = untrusting
        .request(get("/v0/x"))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.contains(&format!("proxy https://localhost:{}", proxy.port)),
        "{e}"
    );
    assert_eq!(proxy.asked.lock().unwrap().len(), 1);
}

/// A relay on loopback is reached directly, its WebSocket and its REST
/// requests alike, whatever the environment says.
#[tokio::test]
async fn a_loopback_relay_never_goes_through_the_proxy() {
    let (relay_tls, roots) = identity(&["127.0.0.1"]);
    let relay = relay(relay_tls).await;
    let proxy = proxy(Answer::Tunnel, relay.port, None).await;
    let address = format!("http://127.0.0.1:{}", proxy.port);
    let transport = NativeTransport::with_roots(roots).with_proxy_env(Env::of([
        ("HTTPS_PROXY", address.as_str()),
        ("WSS_PROXY", address.as_str()),
        ("ALL_PROXY", address.as_str()),
    ]));
    let mut conn = transport
        .connect(&format!("wss://127.0.0.1:{}", relay.port))
        .await
        .unwrap();
    assert!(format!("{conn:?}").contains("ws: Direct"));
    conn.send("hi".into()).await.unwrap();
    assert_eq!(conn.recv().await.unwrap().as_deref(), Some("echo hi"));
    let mut request = get("/v0/x");
    request.url = format!("https://127.0.0.1:{}/v0/x", relay.port);
    assert_eq!(transport.request(request).await.unwrap().status, 200);
    assert_eq!(proxy.asked.lock().unwrap().len(), 0);
    assert_eq!(relay.seen.lock().unwrap().len(), 2);
}

/// The pinned transport (owner files, the directory) ignores every proxy
/// variable, as the Python's `trust_env=False` clients do.
#[tokio::test]
async fn the_pinned_transport_ignores_every_proxy_variable() {
    let (relay_tls, roots) = identity(&[RELAY]);
    let relay = relay(relay_tls).await;
    let proxy = proxy(Answer::Tunnel, relay.port, None).await;
    let address = format!("http://127.0.0.1:{}", proxy.port);
    let mut vars = Vec::new();
    for name in ["http", "https", "ws", "wss", "socks", "all"] {
        vars.push((format!("{name}_proxy"), address.clone()));
        vars.push((format!("{}_PROXY", name.to_uppercase()), address.clone()));
    }
    let transport = NativeTransport::with_roots(roots).with_proxy_env(Env::of(vars));
    let mut request = get("/owner.json");
    request.url = format!("https://{RELAY}:{}/owner.json", relay.port);
    let answer = transport
        .request_to(
            request,
            "127.0.0.1".parse().unwrap(),
            1024,
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(answer.status, 200);
    assert_eq!(proxy.asked.lock().unwrap().len(), 0);
    assert_eq!(relay.seen.lock().unwrap().len(), 1);
}

/// The relay's own TLS inside the tunnel is checked as a direct one is: a
/// relay whose certificate the roots don't trust is refused, by the
/// WebSocket and the REST client alike.
#[tokio::test]
async fn the_relays_certificate_is_checked_inside_the_tunnel() {
    let (relay_tls, _) = identity(&[RELAY]);
    let (_, other_roots) = identity(&[RELAY]);
    let relay = relay(relay_tls).await;
    let proxy = proxy(Answer::Tunnel, relay.port, None).await;
    let transport = NativeTransport::with_roots(other_roots).with_proxy_env(Env::of([(
        "HTTPS_PROXY",
        format!("http://127.0.0.1:{}", proxy.port),
    )]));
    let ws = transport
        .connect(&format!("wss://{RELAY}"))
        .await
        .unwrap_err();
    let rest = transport.request(get("/v0/x")).await.unwrap_err();
    for e in [ws.to_string(), rest.to_string()] {
        assert!(e.to_lowercase().contains("certificate"), "{e}");
    }
    assert_eq!(proxy.asked.lock().unwrap().len(), 2);
    assert_eq!(relay.seen.lock().unwrap().len(), 0);
}

/// An IPv6 relay on a port of its own: `CONNECT` and `Host` bracket the
/// address and carry the port.
#[tokio::test]
async fn an_ipv6_relay_on_its_own_port_is_named_as_http_names_it() {
    let address = "2001:db8::5";
    let (relay_tls, roots) = identity(&[address]);
    let relay = relay(relay_tls).await;
    let proxy = proxy(Answer::Tunnel, relay.port, None).await;
    let transport = NativeTransport::with_roots(roots).with_proxy_env(Env::of([(
        "HTTPS_PROXY",
        format!("http://127.0.0.1:{}", proxy.port),
    )]));
    let mut request = get("/v0/x");
    request.url = format!("https://[{address}]:8443/v0/x");
    assert_eq!(transport.request(request).await.unwrap().status, 200);
    let asked = proxy.asked.lock().unwrap().clone();
    assert!(
        asked[0].starts_with(&format!(
            "CONNECT [{address}]:8443 HTTP/1.1\r\nHost: [{address}]:8443\r\n"
        )),
        "{}",
        asked[0]
    );
    let seen = relay.seen.lock().unwrap().clone();
    assert!(
        seen[0]
            .to_ascii_lowercase()
            .contains(&format!("host: [{address}]:8443\r\n")),
        "{seen:?}"
    );
}

/// A relay that closes the tunnel without answering is an error of the
/// request; a plain `http://` URL never goes through a proxy.
#[tokio::test]
async fn a_request_the_relay_leaves_unanswered_or_a_plain_one_fails() {
    let w = world(Answer::Tunnel, "HTTPS_PROXY").await;
    let e = w.transport.request(get("/close")).await.unwrap_err();
    assert!(e.to_string().starts_with("request: "), "{e}");
    let plain = NativeTransport::with_roots(RootCertStore::empty()).with_proxy_env(Env::of([(
        "HTTP_PROXY",
        format!("http://127.0.0.1:{}", w.proxy.port),
    )]));
    let mut request = get("/v0/x");
    request.url = format!("http://{RELAY}/v0/x");
    let e = plain.request(request).await.unwrap_err();
    assert_eq!(e.to_string(), "request: only https:// goes through a proxy");
}

/// Without any root certificate a plain `ws://` relay can still be dialled,
/// but not through an `https://` proxy: its certificate is refused, and it is
/// never asked for anything.
#[tokio::test]
async fn without_roots_an_https_proxy_is_refused_for_a_plain_relay() {
    let (tls, _) = identity(&["localhost"]);
    let proxy = proxy(Answer::Tunnel, 1, Some(tls)).await;
    let transport =
        NativeTransport::with_roots(RootCertStore::empty()).with_proxy_env(Env::of([(
            "WS_PROXY",
            format!("https://localhost:{}", proxy.port),
        )]));
    let connected = transport.connect("ws://relay.example.org/").await;
    let e = connected.map(drop).unwrap_err().to_string();
    assert!(e.contains("UnknownIssuer"), "{e}");
    assert!(proxy.asked.lock().unwrap().is_empty());
}
