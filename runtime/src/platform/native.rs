//! The native [`Transport`] and [`PinnedTransport`]: `tokio-tungstenite`
//! for the relay's WebSocket and `hyper` for HTTP, both over rustls with the
//! OS's root certificates, and the system resolver.
//!
//! Trust: the Python runtime's WebSocket (`websockets`) trusts the OS's
//! store too; its REST client (`httpx`) trusts certifi's copy of Mozilla's
//! list. Here both use the OS's store, which a host can extend for a relay
//! behind a private CA; the Rust copy of Mozilla's list (`webpki-roots`) is
//! under a licence the workspace doesn't take. Frames and bodies stop at
//! [`MAX_BODY`] (HTTP) and [`MAX_WS_MESSAGE`] (WebSocket); the Python link's
//! `max_size` is 4 MiB. Plain `ws://` and
//! `http://` reach only a relay on this machine
//! ([`crate::relay::check_relay_url`]).
//!
//! Off loopback, the relay's WebSocket and REST requests go through the
//! HTTP proxy the environment names, by each Python client's own rules
//! ([`super::proxy`]), over a `CONNECT` tunnel ([`super::tunnel`]). The
//! pinned transport ([`PinnedTransport`]: owner files, the directory) never
//! takes one, as the Python's `trust_env=False` clients don't.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

use super::pinned::PinnedTransport;
use super::proxy::{self, Choice, Env, Proxy};
use super::transport::{
    CertificateRefusal, Connection, HttpRequest, HttpResponse, MAX_BODY, MAX_WS_MESSAGE, Traffic,
    Transport, TransportError,
};
use super::tunnel::{self, Stream};
/// How long a TCP connection may take to open.
const CONNECT_TIMEOUT: Duration = tunnel::CONNECT_TIMEOUT;

type Https = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// The network through the host's own sockets.
#[derive(Debug, Clone)]
pub struct NativeTransport {
    http: Https,
    /// The one TLS configuration, on the aws-lc-rs provider, for the WebSocket
    /// and HTTP alike: never the process's default provider, which another
    /// crate linking aws-lc would make ambiguous.
    tls: Arc<rustls::ClientConfig>,
    /// Whether [`Self::tls`] trusts any root. Without one no certificate
    /// passes, and a TLS connection is refused before it is dialled, with the
    /// reason.
    has_roots: bool,
    /// The proxy variables, as they were when the transport was made. Never
    /// the process's at the time of a connection: this runs on threads of
    /// its own, and while another thread sets a variable (a Python host's
    /// `os.environ[…] = …`) the C library may move the array of them. glibc
    /// before 2.41 frees the old one, and a reader still in it crashes.
    proxy_env: Env,
}

/// The TLS configuration every connection starts from: on the aws-lc-rs
/// provider, never the process's default provider, which another crate
/// linking aws-lc would make ambiguous. That provider has every safe
/// protocol version, so this can't fail.
fn tls_builder() -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("the aws-lc-rs provider has the safe default protocol versions")
}

/// `e` and every error under it, so a failure says why ("client error
/// (Connect): … certificate …"), not only that it failed.
fn chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        let more = cause.to_string();
        if !text.contains(&more) {
            text.push_str(": ");
            text.push_str(&more);
        }
        source = cause.source();
    }
    text
}

/// Why the server's certificate was refused, if `e` or an error under it says
/// that it was.
fn refused_certificate(e: &(dyn std::error::Error + 'static)) -> Option<CertificateRefusal> {
    if let Some(rustls::Error::InvalidCertificate(why)) = e.downcast_ref() {
        return Some(refusal(why));
    }
    // An I/O error's source is what is under the error it wraps, not that
    // error, and rustls' is the one it wraps.
    let wrapped = e.downcast_ref::<io::Error>().and_then(io::Error::get_ref);
    match wrapped {
        Some(inner) => refused_certificate(inner),
        None => refused_certificate(e.source()?),
    }
}

fn refusal(why: &rustls::CertificateError) -> CertificateRefusal {
    use rustls::CertificateError as E;

    match why {
        // A bad signature: the trusted issuer of that name has another key, as
        // after a private CA was made again.
        E::UnknownIssuer | E::BadSignature => CertificateRefusal::UnknownIssuer,
        E::Expired | E::ExpiredContext { .. } => CertificateRefusal::Expired,
        E::NotValidYet | E::NotValidYetContext { .. } => CertificateRefusal::NotValidYet,
        E::NotValidForName | E::NotValidForNameContext { .. } => CertificateRefusal::WrongHost,
        // rustls has no name of its own for it and passes the verifier's
        // error on: its type is of a crate this one doesn't depend on, so it
        // is told by its variant's name (tests/relay_certificate.rs has one).
        E::Other(e) if format!("{:?}", e.0) == "CaUsedAsEndEntity" => {
            CertificateRefusal::CaAsServer
        }
        _ => CertificateRefusal::Other,
    }
}

/// A TLS connection to the relay that failed: over its certificate, or as
/// `other` words it.
fn relay_failed(
    e: &(dyn std::error::Error + 'static),
    other: fn(String) -> TransportError,
) -> TransportError {
    refused_certificate(e).map_or_else(|| other(chain(e)), TransportError::Certificate)
}

impl NativeTransport {
    /// The TLS configuration every connection of this transport uses, so a
    /// test can handshake with exactly what ships.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn tls_config(&self) -> Arc<rustls::ClientConfig> {
        Arc::clone(&self.tls)
    }

    /// The same transport with its proxy variables taken from `env`.
    #[must_use]
    pub fn with_proxy_env(mut self, env: Env) -> Self {
        self.proxy_env = env;
        self
    }

    /// A transport that trusts `roots` only, for a test's own certificates.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn with_roots(roots: rustls::RootCertStore) -> Self {
        Self::trusting(roots)
    }

    fn trusting(roots: rustls::RootCertStore) -> Self {
        let has_roots = !roots.is_empty();
        let tls = tls_builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self::of(Arc::new(tls), has_roots)
    }

    /// The transport of a node whose relay is `relay_url`, reached through
    /// the proxy `env` names, if any: [`Self::new`], but a system without root certificates is refused only when the relay
    /// needs them. With a plain `ws://` relay (loopback only,
    /// [`crate::relay::check_relay_url`]) the transport makes no TLS
    /// connection there: each one asked of it fails with
    /// [`TransportError::NoRoots`].
    ///
    /// # Errors
    ///
    /// [`TransportError::NoRoots`].
    pub fn for_relay(relay_url: &str, env: Env) -> Result<Self, TransportError> {
        let made = match Self::new() {
            Err(TransportError::NoRoots) if !needs_tls(relay_url) => {
                tracing::warn!("no_ca_certificates");
                Ok(Self::trusting(rustls::RootCertStore::empty()))
            }
            made => made,
        };
        made.map(|transport| transport.with_proxy_env(env))
    }

    /// Refuse `url` when it needs TLS and there is no root to trust.
    fn check_trust(&self, url: &str) -> Result<(), TransportError> {
        if self.has_roots || !needs_tls(url) {
            Ok(())
        } else {
            Err(TransportError::NoRoots)
        }
    }

    /// A transport with the OS's root certificates, which uses no proxy
    /// ([`Self::with_proxy_env`]).
    ///
    /// # Errors
    ///
    /// [`TransportError::NoRoots`] if no root certificate can be loaded.
    pub fn new() -> Result<Self, TransportError> {
        use hyper_rustls::ConfigBuilderExt as _;

        let tls = tls_builder()
            .with_native_roots()
            .map_err(|_| TransportError::NoRoots)?
            .with_no_client_auth();
        Ok(Self::of(Arc::new(tls), true))
    }

    fn of(tls: Arc<rustls::ClientConfig>, has_roots: bool) -> Self {
        let mut tcp = HttpConnector::new();
        tcp.enforce_http(false);
        tcp.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config((*tls).clone())
            .https_or_http()
            .enable_http1()
            .wrap_connector(tcp);
        Self {
            // No connection is kept for the next request, as in the Python
            // runtime: one whose network went away meanwhile looks open, and
            // the request on it would wait for its whole timeout.
            http: Client::builder(TokioExecutor::new())
                .pool_max_idle_per_host(0)
                .build(https),
            tls,
            has_roots,
            proxy_env: Env::default(),
        }
    }
}

/// Whether `url` is anything but plain `ws://` or `http://`.
fn needs_tls(url: &str) -> bool {
    !(url.starts_with("ws://") || url.starts_with("http://"))
}

/// A WebSocket the native transport opened.
#[derive(Debug)]
pub struct NativeConnection {
    ws: Ws,
    traffic: Traffic,
}

/// A stream that counts the bytes passing through it. It sits under the
/// relay's TLS and the WebSocket, so a message still arriving counts, and so
/// does a pong the library answers for itself.
struct Counted<S> {
    io: S,
    traffic: Traffic,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        self.traffic.add_received(buf.filled().len() - before);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let taken = ready!(Pin::new(&mut self.io).poll_write(cx, buf))?;
        self.traffic.add_written(taken);
        Poll::Ready(Ok(taken))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let taken = ready!(Pin::new(&mut self.io).poll_write_vectored(cx, bufs))?;
        self.traffic.add_written(taken);
        Poll::Ready(Ok(taken))
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The WebSocket, over TCP to the relay or through a proxy's tunnel.
enum Ws {
    Direct(WebSocketStream<MaybeTlsStream<Counted<TcpStream>>>),
    Proxied(WebSocketStream<MaybeTlsStream<Counted<Stream>>>),
}

impl std::fmt::Debug for Ws {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Direct(_) => "Direct",
            Self::Proxied(_) => "Proxied",
        })
    }
}

async fn send<S>(ws: &mut WebSocketStream<S>, message: Message) -> Result<(), TransportError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    ws.send(message)
        .await
        .map_err(|e| TransportError::Connection(chain(&e)))
}

/// Cancel-safe: `next` takes nothing from the stream until it yields.
async fn recv<S>(
    ws: &mut WebSocketStream<S>,
    traffic: &Traffic,
) -> Result<Option<String>, TransportError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    loop {
        match ws.next().await {
            None | Some(Ok(Message::Close(_))) => return Ok(None),
            Some(Ok(Message::Text(text))) => return Ok(Some(text.as_str().to_owned())),
            // It holds what the ping held: the ping's number.
            Some(Ok(Message::Pong(number))) => {
                if let Ok(number) = <[u8; 8]>::try_from(number.as_ref()) {
                    traffic.answered_up_to(u64::from_be_bytes(number));
                }
            }
            // Pings are answered by the library; the relay sends no
            // binary frames (SPEC §8.2).
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(TransportError::Connection(chain(&e))),
        }
    }
}

impl Connection for NativeConnection {
    async fn send(&mut self, frame: String) -> Result<(), TransportError> {
        self.write(Message::text(frame)).await
    }

    /// Cancel-safe: `next` takes nothing from the stream until it yields.
    async fn recv(&mut self) -> Result<Option<String>, TransportError> {
        match &mut self.ws {
            Ws::Direct(ws) => recv(ws, &self.traffic).await,
            Ws::Proxied(ws) => recv(ws, &self.traffic).await,
        }
    }

    fn traffic(&self) -> Option<Traffic> {
        Some(self.traffic.clone())
    }

    async fn ping(&mut self) -> Result<(), TransportError> {
        self.traffic.add_ping();
        let number = self.traffic.pings().to_be_bytes();
        self.write(Message::Ping(Bytes::copy_from_slice(&number)))
            .await
    }
}

impl NativeConnection {
    async fn write(&mut self, message: Message) -> Result<(), TransportError> {
        match &mut self.ws {
            Ws::Direct(ws) => send(ws, message).await,
            Ws::Proxied(ws) => send(ws, message).await,
        }
    }
}

/// A URL's host (an IPv6 literal without its brackets) and port, the
/// scheme's default when it names none.
fn target(uri: &hyper::Uri) -> Result<(String, u16), TransportError> {
    let host = uri
        .host()
        .ok_or_else(|| TransportError::Request("the URL names no host".into()))?;
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
        Some("https" | "wss") => 443,
        _ => 80,
    });
    Ok((host, port))
}

/// Where the environment would send a connection the client can't make:
/// the proxy it names is one the client's parser refuses.
fn unusable(raised: &str) -> TransportError {
    TransportError::Connection(format!(
        "the proxy the environment names can't be used ({raised})"
    ))
}

impl Transport for NativeTransport {
    type Conn = NativeConnection;

    fn connect(
        &self,
        url: &str,
    ) -> impl Future<Output = Result<Self::Conn, TransportError>> + Send {
        let url = url.to_owned();
        let tls = Arc::clone(&self.tls);
        let trust = self.check_trust(&url);
        let choice = proxy::ws_proxy(&self.proxy_env, &url);
        async move {
            trust?;
            let config = WebSocketConfig::default()
                .max_message_size(Some(MAX_WS_MESSAGE))
                .max_frame_size(Some(MAX_WS_MESSAGE));
            let connector = Connector::Rustls(Arc::clone(&tls));
            let traffic = Traffic::default();
            let uri: hyper::Uri = url.parse().map_err(|e| failed(&e))?;
            let (host, port) = target(&uri)?;
            let ws = match choice {
                Choice::Direct => {
                    let connected = async {
                        let tcp = TcpStream::connect((host.as_str(), port)).await?;
                        tcp.set_nodelay(true)?;
                        io::Result::Ok(tcp)
                    };
                    let io = connected
                        .await
                        .map_err(|e| TransportError::Connection(chain(&e)))?;
                    let (ws, _) = tokio_tungstenite::client_async_tls_with_config(
                        url,
                        Counted {
                            io,
                            traffic: traffic.clone(),
                        },
                        Some(config),
                        Some(connector),
                    )
                    .await
                    .map_err(|e| relay_failed(&e, TransportError::Connection))?;
                    Ws::Direct(ws)
                }
                Choice::Refused(raised) => return Err(unusable(raised)),
                Choice::Proxy(proxy) => {
                    let io = tunnel::open(&proxy, &host, port, &tls, tunnel::WS_HANDSHAKE).await?;
                    let (ws, _) = tokio_tungstenite::client_async_tls_with_config(
                        url,
                        Counted {
                            io,
                            traffic: traffic.clone(),
                        },
                        Some(config),
                        Some(connector),
                    )
                    .await
                    .map_err(|e| relay_failed(&e, TransportError::Connection))?;
                    Ws::Proxied(ws)
                }
            };
            Ok(NativeConnection { ws, traffic })
        }
    }

    fn request(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
        let http = self.http.clone();
        let tls = Arc::clone(&self.tls);
        let trust = self.check_trust(&request.url);
        let choice = proxy::rest_proxy(&self.proxy_env, &request.url);
        async move {
            trust?;
            let response = match choice {
                Choice::Direct => http
                    .request(hyper_request(request)?)
                    .await
                    .map_err(|e| relay_failed(&e, TransportError::Request))?,
                Choice::Refused(raised) => return Err(unusable(raised)),
                Choice::Proxy(proxy) => proxied(&proxy, &tls, request).await?,
            };
            let status = response.status().as_u16();
            let headers = headers_of(&response);
            let body = Limited::new(response.into_body(), MAX_BODY)
                .collect()
                .await
                .map_err(|e| failed(&*e))?
                .to_bytes()
                .to_vec();
            Ok(HttpResponse {
                status,
                headers,
                body,
            })
        }
    }
}

/// One request through `proxy`'s tunnel: TLS to the relay inside it, then
/// HTTP/1.1, the request in origin form with its `Host`.
async fn proxied(
    proxy: &Proxy,
    tls: &Arc<rustls::ClientConfig>,
    request: HttpRequest,
) -> Result<hyper::Response<hyper::body::Incoming>, TransportError> {
    let uri: hyper::Uri = request.url.parse().map_err(|e| failed(&e))?;
    if uri.scheme_str() != Some("https") {
        // A relay off loopback is https:// only (check_relay_url).
        return Err(TransportError::Request(
            "only https:// goes through a proxy".into(),
        ));
    }
    let (host, port) = target(&uri)?;
    let stream = tunnel::open(proxy, &host, port, tls, tunnel::REST_HANDSHAKE).await?;
    let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| failed(&e))?;
    let stream = tokio_rustls::TlsConnector::from(Arc::clone(tls))
        .connect(name, stream)
        .await
        .map_err(|e| relay_failed(&e, TransportError::Request))?;
    // `Host`: the host, and the port unless it is https's; never userinfo.
    let bracketed = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let authority = if port == 443 {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    };
    let mut req = hyper_request(request)?;
    let path = uri
        .path_and_query()
        .map_or("/", hyper::http::uri::PathAndQuery::as_str);
    *req.uri_mut() = path.parse().map_err(|e| failed(&e))?;
    if !req.headers().contains_key(hyper::header::HOST) {
        req.headers_mut().insert(
            hyper::header::HOST,
            authority.parse().map_err(|e| failed(&e))?,
        );
    }
    http1(stream, req).await.map_err(|e| failed(&e))
}

/// One request over `io`, HTTP/1.1. The connection runs on its own while
/// the answer and its body are read, and ends when they are: one request
/// per tunnel, as the Python's client per call.
async fn http1(
    io: tokio_rustls::client::TlsStream<Stream>,
    req: hyper::Request<Full<Bytes>>,
) -> Result<hyper::Response<hyper::body::Incoming>, hyper::Error> {
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(io)).await?;
    tokio::spawn(connection);
    sender.send_request(req).await
}

impl PinnedTransport for NativeTransport {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = Result<Vec<IpAddr>, TransportError>> + Send {
        let host = host.to_owned();
        async move {
            let found = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|e| failed(&e))?;
            Ok(found.map(|a| a.ip()).collect())
        }
    }

    /// `hyper`'s connector with a resolver that answers `address` whatever
    /// the name, as the Python runtime's `PinnedBackend` dials the vetted
    /// address whatever host the request names: the URL's host still goes
    /// to TLS (SNI, the certificate check) and the `Host` header. The
    /// connector skips its resolver for an IP literal, so a literal that
    /// isn't `address` is refused before anything is dialled. A client of
    /// its own, dropped with its connection when the call ends, so none is
    /// reused. `timeout` is `tokio`'s, around all of it.
    fn request_to(
        &self,
        request: HttpRequest,
        address: IpAddr,
        max_body: usize,
        timeout: Duration,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
        let tls = Arc::clone(&self.tls);
        let trust = self.check_trust(&request.url);
        async move {
            trust?;
            tokio::time::timeout(timeout, exchange(&tls, request, address, max_body))
                .await
                .map_err(|_| TransportError::TimedOut)?
        }
    }
}

/// One request to `address` and its answer, the body cut past `max_body`.
async fn exchange(
    tls: &rustls::ClientConfig,
    request: HttpRequest,
    address: IpAddr,
    max_body: usize,
) -> Result<HttpResponse, TransportError> {
    let uri: hyper::Uri = request.url.parse().map_err(|e| failed(&e))?;
    let host = uri.host().unwrap_or_default();
    let literal = host.trim_start_matches('[').trim_end_matches(']');
    if literal.parse::<IpAddr>().is_ok_and(|ip| ip != address) {
        return Err(TransportError::Request(
            "the URL names another address".into(),
        ));
    }
    let pinned = tower::service_fn(move |_: Name| async move {
        Ok::<_, std::io::Error>(std::iter::once(SocketAddr::new(address, 0)))
    });
    let mut tcp = HttpConnector::new_with_resolver(pinned);
    tcp.enforce_http(false);
    tcp.set_connect_timeout(Some(CONNECT_TIMEOUT));
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls.clone())
        .https_or_http()
        .enable_http1()
        .wrap_connector(tcp);
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build(https);
    let response = client
        .request(hyper_request(request)?)
        .await
        .map_err(|e| failed(&e))?;
    let status = response.status().as_u16();
    let headers = headers_of(&response);
    let mut stream = response.into_body();
    let mut body = Vec::new();
    while body.len() <= max_body {
        let Some(frame) = stream.frame().await else {
            break;
        };
        if let Ok(data) = frame.map_err(|e| failed(&e))?.into_data() {
            body.extend_from_slice(&data);
        }
    }
    body.truncate(max_body.saturating_add(1));
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn failed(e: &(dyn std::error::Error + 'static)) -> TransportError {
    TransportError::Request(chain(e))
}

fn hyper_request(request: HttpRequest) -> Result<hyper::Request<Full<Bytes>>, TransportError> {
    let mut builder = hyper::Request::builder()
        .method(request.method.as_str())
        .uri(request.url.as_str());
    for (name, value) in &request.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
        .body(Full::new(Bytes::from(request.body)))
        .map_err(|e| failed(&e))
}

fn headers_of<B>(response: &hyper::Response<B>) -> Vec<(String, String)> {
    response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), header_text(value.as_bytes())))
        .collect()
}

/// A header value as text: UTF-8, else Latin-1 byte for byte (`hyper`'s
/// names are lowercase ASCII already). `httpx` picks one of the two for all
/// of a response's headers at once, so a response that mixes them reads
/// differently there; only values compared with ASCII words are read, and a
/// value with a byte past ASCII matches none of them either way.
fn header_text(value: &[u8]) -> String {
    String::from_utf8(value.to_vec())
        .unwrap_or_else(|_| value.iter().map(|&b| char::from(b)).collect())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWrite as _, AsyncWriteExt as _};

    use super::{Counted, Traffic, TransportError, refusal, target};

    /// The counting stream is its inner one in all but the counts: it writes
    /// several buffers at once where that does, and its end is the other
    /// side's end.
    #[tokio::test]
    async fn a_counted_stream_passes_on_what_it_isnt_there_to_count() {
        let (io, mut other) = tokio::io::duplex(64);
        assert!(io.is_write_vectored());
        let traffic = Traffic::default();
        let mut counted = Counted {
            io,
            traffic: traffic.clone(),
        };
        assert!(counted.is_write_vectored());
        counted.write_all(b"last").await.unwrap();
        counted.shutdown().await.unwrap();
        let mut got = Vec::new();
        other.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"last");
        assert_eq!((traffic.written(), traffic.received()), (4, 0));
    }

    /// A certificate refused in a way of its own has no reason beyond that:
    /// nothing of what the check said is passed on.
    #[test]
    fn any_other_refusal_of_a_certificate_is_only_that() {
        let other = refusal(&rustls::CertificateError::BadEncoding);
        assert_eq!(other.reason(), "other");
        assert_eq!(
            TransportError::Certificate(other).to_string(),
            "the server's certificate was refused: it failed the check"
        );
    }

    /// A URL's host and port, the scheme's default when it names none; an
    /// IPv6 literal without brackets; no host, a refusal.
    #[test]
    fn a_urls_target_is_its_host_and_port() {
        let of = |url: &str| target(&url.parse().unwrap());
        assert_eq!(
            of("wss://relay.example.org").unwrap(),
            ("relay.example.org".into(), 443)
        );
        assert_eq!(
            of("ws://relay.example.org").unwrap(),
            ("relay.example.org".into(), 80)
        );
        assert_eq!(
            of("https://[2001:db8::1]:8443/x").unwrap(),
            ("2001:db8::1".into(), 8443)
        );
        assert_eq!(
            of("/v0/x").unwrap_err().to_string(),
            "request: the URL names no host"
        );
    }
}
