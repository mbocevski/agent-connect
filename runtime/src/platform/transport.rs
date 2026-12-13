//! The network the runtime reaches: the relay's WebSocket and REST API and
//! the directory's HTTP API (SPEC §8, §13). The host provides it.

use std::future::Future;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;

/// The largest HTTP body a transport reads (4 MiB). Every host's transport
/// stops there.
pub const MAX_BODY: usize = 4 << 20;

/// The largest WebSocket message a transport reads, 8 MiB: four times the
/// relay's frame limit (SPEC §8.3, 2 MiB), a margin for a relay configured
/// above the spec. The relay link drops a frame over its own `MAX_FRAME`
/// and keeps the connection, so a relay that sends frames between the two
/// limits costs nothing but the dropped frames. A message over this one
/// closes the connection (the WebSocket layer can't skip a payload it
/// refused to read), and the relay then sends it again on the next
/// connection: only a relay set well past the spec, or a hostile one, sends
/// one, and either can already stop delivery by closing the connection.
///
/// What it allows: the native transport buffers one message of up to this
/// size at a time, per connection, on top of the link's queue to the engine
/// (`relay::FRAME_QUEUE_BYTES`). It does not bound memory in a browser: the
/// browser buffers the whole message before the transport can see its size
/// (at 4 MiB as at 8), so there the cap only decides which messages are
/// delivered, not what a hostile relay can make the page hold.
pub const MAX_WS_MESSAGE: usize = 8 << 20;

/// A transport failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// The connection couldn't be made, or broke.
    #[error("connection: {0}")]
    Connection(String),
    /// The request couldn't be sent or answered.
    #[error("request: {0}")]
    Request(String),
    /// The exchange took longer than it was allowed.
    #[error("timed out")]
    TimedOut,
}

/// One HTTP request.
///
/// `Debug` shows the method, the URL's origin, the header names and the
/// body's length, never a header value, the URL's path or query, or the
/// body: a request carries credentials and content, and a `{:?}` in a log or
/// a failed assertion must not print them.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// `GET`, `POST`, `DELETE`.
    pub method: String,
    /// The full URL.
    pub url: String,
    /// Header names and values.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

/// One HTTP response.
///
/// `Debug` shows the status, the header names and the body's length, never a
/// header value or the body.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// The status code.
    pub status: u16,
    /// Header names, in lowercase, and values, in the order they came.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

/// The scheme and host of a URL, without credentials, port, path or query.
fn origin(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "<not a URL>".into();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    format!("{scheme}://{host}")
}

fn names(headers: &[(String, String)]) -> Vec<&str> {
    headers.iter().map(|(name, _)| name.as_str()).collect()
}

impl std::fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("origin", &origin(&self.url))
            .field("header_names", &names(&self.headers))
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("header_names", &names(&self.headers))
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl HttpResponse {
    /// The value of the header `name` (lowercase): every field of that
    /// name, in order, joined by `", "`, as `httpx.Headers.get` gives it.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<String> {
        let mut values = self
            .headers
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_str());
        let first = values.next()?;
        Some(values.fold(first.to_owned(), |all, v| all + ", " + v))
    }
}

/// An open WebSocket: text frames each way.
pub trait Connection: Send {
    /// Send one text frame.
    ///
    /// # Errors
    ///
    /// [`TransportError::Connection`] once the connection is broken.
    fn send(&mut self, frame: String) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// The next text frame, or `None` once the other side closed.
    ///
    /// # Errors
    ///
    /// [`TransportError::Connection`] if the connection broke.
    fn recv(&mut self) -> impl Future<Output = Result<Option<String>, TransportError>> + Send;
}

/// The network, as the host provides it.
pub trait Transport: Send + Sync {
    /// The host's WebSocket connection type.
    type Conn: Connection;

    /// Open a WebSocket to `url`.
    ///
    /// # Errors
    ///
    /// [`TransportError::Connection`].
    fn connect(&self, url: &str)
    -> impl Future<Output = Result<Self::Conn, TransportError>> + Send;

    /// Send one HTTP request and read its response.
    ///
    /// # Errors
    ///
    /// [`TransportError::Request`].
    fn request(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send;
}

type Responder = dyn Fn(&HttpRequest) -> Result<HttpResponse, TransportError> + Send + Sync;

/// [`Transport`] in memory, for tests: each connection is a pair of
/// channels whose other end, a [`Peer`], the test drives, and requests are
/// answered by the test's responder.
pub struct MemoryTransport {
    accepted: mpsc::UnboundedSender<(String, Peer)>,
    responder: Arc<Responder>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl std::fmt::Debug for MemoryTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryTransport").finish_non_exhaustive()
    }
}

impl MemoryTransport {
    /// A transport whose requests `responder` answers. The receiver yields
    /// each connection the runtime opens: its URL and the test's end.
    pub fn new(
        responder: impl Fn(&HttpRequest) -> Result<HttpResponse, TransportError> + Send + Sync + 'static,
    ) -> (Self, mpsc::UnboundedReceiver<(String, Peer)>) {
        let (accepted, incoming) = mpsc::unbounded_channel();
        let transport = Self {
            accepted,
            responder: Arc::new(responder),
            requests: Mutex::new(Vec::new()),
        };
        (transport, incoming)
    }

    /// Every request sent so far, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<HttpRequest> {
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// The runtime's end of a [`MemoryTransport`] connection.
#[derive(Debug)]
pub struct MemoryConnection {
    to_peer: mpsc::UnboundedSender<String>,
    from_peer: mpsc::UnboundedReceiver<String>,
}

/// The test's end of a [`MemoryTransport`] connection: what the runtime
/// sent, and what to send it. Dropping it closes the connection.
#[derive(Debug)]
pub struct Peer {
    /// Frames to the runtime.
    pub to_runtime: mpsc::UnboundedSender<String>,
    /// Frames from the runtime.
    pub from_runtime: mpsc::UnboundedReceiver<String>,
}

impl Connection for MemoryConnection {
    fn send(&mut self, frame: String) -> impl Future<Output = Result<(), TransportError>> + Send {
        let sent = self
            .to_peer
            .send(frame)
            .map_err(|_| TransportError::Connection("closed".into()));
        async move { sent }
    }

    async fn recv(&mut self) -> Result<Option<String>, TransportError> {
        Ok(self.from_peer.recv().await)
    }
}

impl Transport for MemoryTransport {
    type Conn = MemoryConnection;

    fn connect(
        &self,
        url: &str,
    ) -> impl Future<Output = Result<Self::Conn, TransportError>> + Send {
        let (to_peer, from_runtime) = mpsc::unbounded_channel();
        let (to_runtime, from_peer) = mpsc::unbounded_channel();
        let peer = Peer {
            to_runtime,
            from_runtime,
        };
        let opened = self
            .accepted
            .send((url.to_owned(), peer))
            .map(|()| MemoryConnection { to_peer, from_peer })
            .map_err(|_| TransportError::Connection("nobody accepts".into()));
        async move { opened }
    }

    fn request(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
        let answer = (self.responder)(&request);
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(request);
        async move { answer }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> HttpRequest {
        HttpRequest {
            method: "POST".into(),
            url: "https://user:pw@directory.example.org:8443/v0/listings?token=s3cret-query#frag"
                .into(),
            headers: vec![
                ("authorization".into(), "Bearer s3cret-header".into()),
                ("content-type".into(), "application/json".into()),
            ],
            body: b"s3cret-body".to_vec(),
        }
    }

    #[test]
    fn a_requests_debug_names_its_headers_and_counts_its_body_and_nothing_else() {
        let shown = format!("{:?}", request());
        assert!(shown.contains("POST"), "{shown}");
        assert!(shown.contains("authorization"), "{shown}");
        assert!(shown.contains("content-type"), "{shown}");
        assert!(shown.contains("body_len: 11"), "{shown}");
        assert!(
            shown.contains("https://directory.example.org:8443"),
            "{shown}"
        );
        for secret in [
            "s3cret",
            "Bearer",
            "application/json",
            "user",
            "pw@",
            "/v0/listings",
            "frag",
        ] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
        assert!(!format!("{:#?}", request()).contains("s3cret"));
    }

    #[test]
    fn a_responses_debug_names_its_headers_and_counts_its_body_and_nothing_else() {
        let response = HttpResponse {
            status: 200,
            headers: vec![("set-cookie".into(), "session=s3cret-cookie".into())],
            body: b"s3cret-body".to_vec(),
        };
        let shown = format!("{response:?}");
        assert!(shown.contains("status: 200"), "{shown}");
        assert!(shown.contains("set-cookie"), "{shown}");
        assert!(shown.contains("body_len: 11"), "{shown}");
        assert!(!shown.contains("s3cret"), "{shown}");
        assert!(!format!("{response:#?}").contains("s3cret"));
    }

    #[test]
    fn a_url_that_is_not_one_shows_nothing_of_itself() {
        let mut r = request();
        r.url = "s3cret-not-a-url".into();
        let shown = format!("{r:?}");
        assert!(
            shown.contains("<not a URL>") && !shown.contains("s3cret"),
            "{shown}"
        );
    }

    #[tokio::test]
    async fn a_memory_connection_carries_frames_both_ways_and_closes() {
        let (t, mut incoming) = MemoryTransport::new(|_| Err(TransportError::Request("x".into())));
        let mut conn = t.connect("wss://relay.example.org/v0/ws").await.unwrap();
        let (url, mut peer) = incoming.recv().await.unwrap();
        assert_eq!(url, "wss://relay.example.org/v0/ws");
        conn.send("hello".into()).await.unwrap();
        assert_eq!(peer.from_runtime.recv().await.as_deref(), Some("hello"));
        peer.to_runtime.send("ready".into()).unwrap();
        assert_eq!(conn.recv().await.unwrap().as_deref(), Some("ready"));
        drop(peer);
        assert_eq!(conn.recv().await.unwrap(), None);
        assert!(conn.send("late".into()).await.is_err());
    }

    #[tokio::test]
    async fn requests_are_answered_by_the_responder_and_recorded() {
        let (t, incoming) = MemoryTransport::new(|r| {
            Ok(HttpResponse {
                status: if r.method == "GET" { 200 } else { 405 },
                headers: Vec::new(),
                body: r.url.clone().into_bytes(),
            })
        });
        let get = HttpRequest {
            method: "GET".into(),
            url: "https://directory.example.org/v0/search".into(),
            headers: vec![],
            body: vec![],
        };
        let answer = t.request(get.clone()).await.unwrap();
        assert_eq!(
            (answer.status, answer.body),
            (200, get.url.clone().into_bytes())
        );
        assert_eq!(t.requests(), vec![get]);
        drop(incoming);
        assert!(t.connect("wss://relay.example.org").await.is_err());
        assert!(format!("{t:?}").starts_with("MemoryTransport"));
    }
}
