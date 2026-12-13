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
//! Not here yet: the HTTP proxy the Python runtime takes from the
//! environment off loopback.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

use super::pinned::PinnedTransport;
use super::transport::{
    Connection, HttpRequest, HttpResponse, MAX_BODY, MAX_WS_MESSAGE, Transport, TransportError,
};
/// How long a TCP connection may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

type Https = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// The network through the host's own sockets.
#[derive(Debug, Clone)]
pub struct NativeTransport {
    http: Https,
    /// The one TLS configuration, on the aws-lc-rs provider, for the WebSocket
    /// and HTTP alike: never the process's default provider, which another
    /// crate linking aws-lc would make ambiguous.
    tls: Arc<rustls::ClientConfig>,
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

impl NativeTransport {
    /// The TLS configuration every connection of this transport uses, so a
    /// test can handshake with exactly what ships.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn tls_config(&self) -> Arc<rustls::ClientConfig> {
        Arc::clone(&self.tls)
    }

    /// A transport with the OS's root certificates.
    ///
    /// # Errors
    ///
    /// [`TransportError::Connection`] if no root certificate can be loaded.
    pub fn new() -> Result<Self, TransportError> {
        use hyper_rustls::ConfigBuilderExt as _;

        let failed = |e: &(dyn std::error::Error + 'static)| TransportError::Connection(chain(e));
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| failed(&e))?
            .with_native_roots()
            .map_err(|e| failed(&e))?
            .with_no_client_auth(),
        );
        let mut tcp = HttpConnector::new();
        tcp.enforce_http(false);
        tcp.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config((*tls).clone())
            .https_or_http()
            .enable_http1()
            .wrap_connector(tcp);
        Ok(Self {
            http: Client::builder(TokioExecutor::new()).build(https),
            tls,
        })
    }
}

/// A WebSocket the native transport opened.
#[derive(Debug)]
pub struct NativeConnection {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl Connection for NativeConnection {
    async fn send(&mut self, frame: String) -> Result<(), TransportError> {
        self.ws
            .send(Message::text(frame))
            .await
            .map_err(|e| TransportError::Connection(chain(&e)))
    }

    /// Cancel-safe: `next` takes nothing from the stream until it yields.
    async fn recv(&mut self) -> Result<Option<String>, TransportError> {
        loop {
            match self.ws.next().await {
                None | Some(Ok(Message::Close(_))) => return Ok(None),
                Some(Ok(Message::Text(text))) => return Ok(Some(text.as_str().to_owned())),
                // Pings are answered by the library; the relay sends no
                // binary frames (SPEC §8.2).
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(TransportError::Connection(chain(&e))),
            }
        }
    }
}

impl Transport for NativeTransport {
    type Conn = NativeConnection;

    fn connect(
        &self,
        url: &str,
    ) -> impl Future<Output = Result<Self::Conn, TransportError>> + Send {
        let url = url.to_owned();
        let tls = Connector::Rustls(Arc::clone(&self.tls));
        async move {
            let config = WebSocketConfig::default()
                .max_message_size(Some(MAX_WS_MESSAGE))
                .max_frame_size(Some(MAX_WS_MESSAGE));
            let (ws, _) = tokio_tungstenite::connect_async_tls_with_config(
                url,
                Some(config),
                true,
                Some(tls),
            )
            .await
            .map_err(|e| TransportError::Connection(chain(&e)))?;
            Ok(NativeConnection { ws })
        }
    }

    fn request(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
        let http = self.http.clone();
        async move {
            let req = hyper_request(request)?;
            let response = http.request(req).await.map_err(|e| failed(&e))?;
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
        async move {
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
