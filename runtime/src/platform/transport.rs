//! The network the runtime reaches: the relay's WebSocket and REST API and
//! the directory's HTTP API (SPEC §8, §13). The host provides it.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{mpsc, watch};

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

/// Why a server's certificate was refused. Only words of the runtime's own:
/// nothing the certificate says is in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateRefusal {
    /// No trusted certificate issued it.
    UnknownIssuer,
    /// Its time is over.
    Expired,
    /// Its time hasn't come.
    NotValidYet,
    /// It names other hosts.
    WrongHost,
    /// It is a CA's certificate, shown as the server's own. `openssl req
    /// -x509` makes one like that unless told otherwise.
    CaAsServer,
    /// Anything else.
    Other,
}

impl CertificateRefusal {
    /// The reason, as it is logged.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::UnknownIssuer => "unknown_issuer",
            Self::Expired => "expired",
            Self::NotValidYet => "not_valid_yet",
            Self::WrongHost => "wrong_host",
            Self::CaAsServer => "ca_as_server",
            Self::Other => "other",
        }
    }

    /// The reason, as a person is told it of the relay's certificate.
    #[must_use]
    pub const fn told(self) -> &'static str {
        match self {
            Self::UnknownIssuer => "its issuer isn't trusted on this machine",
            Self::Expired => "it has expired",
            Self::NotValidYet => "it isn't valid yet (check this machine's clock)",
            Self::WrongHost => "it isn't for the relay's host name",
            Self::CaAsServer => "it is a CA's certificate, which can't be a server's own",
            Self::Other => "it failed the check",
        }
    }
}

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
    /// The system has no root certificates to check a server's against.
    #[error("no CA certificates found: install ca-certificates or set SSL_CERT_FILE")]
    NoRoots,
    /// The server's certificate was refused, and nothing was sent to it.
    #[error("the server's certificate was refused: {}", .0.told())]
    Certificate(CertificateRefusal),
}

/// One HTTP request.
///
/// `Debug` shows the method, the URL's origin (its scheme, host and port,
/// and only when the URL is well formed and carries no credentials; else a
/// placeholder), the header names and the body's length, never a header
/// value, the URL's path or query, or the body: a request carries credentials and content, and a `{:?}` in a log or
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

/// What a URL's `Debug` shows in place of itself when it can't be told from
/// text that holds a secret.
const NOT_A_URL: &str = "<not a URL>";
/// What it shows for a URL whose authority can't be read with certainty
/// (credentials, or an odd host).
const REDACTED: &str = "<redacted>";

/// A URL scheme: a letter, then letters, digits, `+`, `-` or `.`.
fn is_scheme(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// A host with an optional port: a name or an IPv4 address of letters,
/// digits, `.` and `-`, or an IPv6 literal in brackets, then `:` and 1 to 5
/// digits.
fn is_host_port(s: &str) -> bool {
    let (host, port) = if s.starts_with('[') {
        let Some(end) = s.find(']') else {
            return false;
        };
        (&s[..=end], &s[end + 1..])
    } else {
        s.find(':').map_or((s, ""), |i| (&s[..i], &s[i..]))
    };
    let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => {
            !v6.is_empty()
                && v6
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'))
        }
        None => {
            !host.is_empty()
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        }
    };
    let port_ok = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|p| (1..=5).contains(&p.len()) && p.chars().all(|c| c.is_ascii_digit()));
    host_ok && port_ok
}

/// The scheme and host (with its port) of a URL, only when the URL is well
/// formed and has no credentials; otherwise a placeholder. An `@` anywhere
/// after the scheme redacts it: a password may hold `/`, `?` or `#`, so the
/// authority's end can't be known, and a path or query may hold an `@` too.
/// The Python binding shows the URLs its config errors quote this way.
#[must_use]
pub fn origin(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return NOT_A_URL.into();
    };
    if !is_scheme(scheme) {
        return NOT_A_URL.into();
    }
    if rest.contains('@') {
        return REDACTED.into();
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if is_host_port(authority) {
        format!("{scheme}://{authority}")
    } else {
        REDACTED.into()
    }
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

/// How many bytes have moved on a connection, shared with whoever watches
/// it. A transport counts them as they pass its socket, not as whole frames:
/// a long message on a slow line shows here while it is still arriving. One
/// that can't says so ([`Traffic::of_whole_frames`]).
#[derive(Debug, Clone, Default)]
pub struct Traffic(Arc<Moved>);

#[derive(Debug, Default)]
struct Moved {
    received: AtomicU64,
    written: AtomicU64,
    pings: AtomicU64,
    answered: watch::Sender<u64>,
    whole_frames: bool,
}

impl Traffic {
    /// The count of a host that sees a frame only once all of it is there, as
    /// a page in a browser does. A long one on a slow line looks like silence
    /// while it arrives, so the relay link waits longer for an answer.
    #[must_use]
    pub fn of_whole_frames() -> Self {
        Self(Arc::new(Moved {
            whole_frames: true,
            ..Moved::default()
        }))
    }

    /// Whether this is [`Self::of_whole_frames`].
    #[must_use]
    pub fn whole_frames(&self) -> bool {
        self.0.whole_frames
    }

    /// Bytes received so far.
    #[must_use]
    pub fn received(&self) -> u64 {
        self.0.received.load(Ordering::Relaxed)
    }

    /// Bytes the network has taken so far.
    #[must_use]
    pub fn written(&self) -> u64 {
        self.0.written.load(Ordering::Relaxed)
    }

    /// `bytes` more were received.
    pub fn add_received(&self, bytes: usize) {
        self.0.received.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// The network took `bytes` more.
    pub fn add_written(&self, bytes: usize) {
        self.0.written.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Pings sent so far ([`Connection::ping`]).
    #[must_use]
    pub fn pings(&self) -> u64 {
        self.0.pings.load(Ordering::Relaxed)
    }

    /// One more ping is sent; its number is [`Self::pings`] from now on.
    pub fn add_ping(&self) {
        self.0.pings.fetch_add(1, Ordering::Relaxed);
    }

    /// The last ping known to be answered, 0 for none. A connection keeps the
    /// order, so whatever was sent before that ping has arrived.
    #[must_use]
    pub fn answered(&self) -> u64 {
        *self.0.answered.borrow()
    }

    /// Ping `number` was answered, and with it every earlier one. One that
    /// wasn't sent counts for nothing.
    pub fn answered_up_to(&self, number: u64) {
        if number <= self.pings() {
            self.0.answered.send_if_modified(|last| {
                let later = number > *last;
                *last = number.max(*last);
                later
            });
        }
    }

    /// Resolves once a ping later than `number` is answered.
    pub async fn answered_after(&self, number: u64) {
        let mut answered = self.0.answered.subscribe();
        // The sender is `self`'s, so it is there.
        let _ = answered.wait_for(|last| *last > number).await;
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

    /// The connection's traffic, if the host can both count it and send a
    /// [`Connection::ping`]: the relay link then drops a connection that has
    /// gone silent. `None` (the default) where the host can't: such a
    /// connection is noticed as gone only when the host says so.
    fn traffic(&self) -> Option<Traffic> {
        None
    }

    /// Ask the relay for a sign of life: a WebSocket ping, which the other
    /// side must answer (RFC 6455 §5.5.2), or where the host can't send one
    /// the frame `ping` (SPEC §8.2, [`crate::relay::PING_FRAME`]). The link
    /// reads the answer from [`Connection::traffic`] only, which counts the
    /// pings ([`Traffic::add_ping`]) and, where the host reads the answers,
    /// those too ([`Traffic::answered_up_to`]).
    ///
    /// # Errors
    ///
    /// [`TransportError::Connection`] once the connection is broken.
    fn ping(&mut self) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }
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
    pings: bool,
    whole_frames: bool,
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
            pings: false,
            whole_frames: false,
        };
        (transport, incoming)
    }

    /// The same transport, whose connections count their traffic and send
    /// pings to [`Peer::pings`], as the native one's do.
    #[must_use]
    pub fn with_pings(mut self) -> Self {
        self.pings = true;
        self
    }

    /// [`Self::with_pings`] on a host that sees whole frames only
    /// ([`Traffic::of_whole_frames`]), as a page in a browser does.
    #[must_use]
    pub fn with_pings_of_a_page(mut self) -> Self {
        self.whole_frames = true;
        self.with_pings()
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
    pings: mpsc::UnboundedSender<()>,
    traffic: Traffic,
    can_ping: bool,
}

/// The test's end of a [`MemoryTransport`] connection: what the runtime
/// sent, and what to send it. Dropping it closes the connection.
#[derive(Debug)]
pub struct Peer {
    /// Frames to the runtime.
    pub to_runtime: mpsc::UnboundedSender<String>,
    /// Frames from the runtime.
    pub from_runtime: mpsc::UnboundedReceiver<String>,
    /// The runtime's pings ([`MemoryTransport::with_pings`]). A test answers
    /// one by adding to [`Self::traffic`].
    pub pings: mpsc::UnboundedReceiver<()>,
    /// What the runtime's end counts.
    pub traffic: Traffic,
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
        let frame = self.from_peer.recv().await;
        self.traffic
            .add_received(frame.as_ref().map_or(0, String::len));
        Ok(frame)
    }

    fn traffic(&self) -> Option<Traffic> {
        self.can_ping.then(|| self.traffic.clone())
    }

    fn ping(&mut self) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.traffic.add_ping();
        let sent = self
            .pings
            .send(())
            .map_err(|_| TransportError::Connection("closed".into()));
        std::future::ready(sent)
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
        let (ping, pings) = mpsc::unbounded_channel();
        let traffic = if self.whole_frames {
            Traffic::of_whole_frames()
        } else {
            Traffic::default()
        };
        let peer = Peer {
            to_runtime,
            from_runtime,
            pings,
            traffic: traffic.clone(),
        };
        let can_ping = self.pings;
        let opened = self
            .accepted
            .send((url.to_owned(), peer))
            .map(|()| MemoryConnection {
                to_peer,
                from_peer,
                pings: ping,
                traffic,
                can_ping,
            })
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
        assert!(
            shown.contains("POST"),
            "the Debug output is not as expected"
        );
        assert!(
            shown.contains("authorization"),
            "the Debug output is not as expected"
        );
        assert!(
            shown.contains("content-type"),
            "the Debug output is not as expected"
        );
        assert!(
            shown.contains("body_len: 11"),
            "the Debug output is not as expected"
        );
        // The fixture's URL carries credentials, so no origin is shown for it.
        assert!(
            shown.contains("origin: \"<redacted>\""),
            "the Debug output is not as expected"
        );
        for forbidden in [
            "s3cret",
            "Bearer",
            "application/json",
            "user",
            "pw@",
            "/v0/listings",
            "frag",
        ] {
            assert!(
                !shown.contains(forbidden),
                "the Debug output holds text it must not"
            );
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
        assert!(
            shown.contains("status: 200"),
            "the Debug output is not as expected"
        );
        assert!(
            shown.contains("set-cookie"),
            "the Debug output is not as expected"
        );
        assert!(
            shown.contains("body_len: 11"),
            "the Debug output is not as expected"
        );
        assert!(
            !shown.contains("s3cret"),
            "the Debug output is not as expected"
        );
        assert!(!format!("{response:#?}").contains("s3cret"));
    }

    fn origin_shown(url: &str) -> String {
        let mut r = request();
        r.url = url.into();
        let shown = format!("{r:?}");
        assert!(!shown.contains("s3cret"), "{url}");
        shown
    }

    #[test]
    fn a_url_that_is_not_one_shows_nothing_of_itself() {
        for url in [
            "s3cret-not-a-url",
            // No scheme, with a later "://": what comes before it is no scheme.
            "s3cret/path?k=s3cret://host/",
            "s3cret.example.org/x://y",
            // A scheme that isn't one is not printed as it is.
            "s3cret!://host/",
            "1s3cret://host/",
            "://host/",
        ] {
            assert!(origin_shown(url).contains("<not a URL>"), "{url}");
        }
    }

    #[test]
    fn a_url_with_credentials_or_an_odd_authority_shows_no_part_of_it() {
        for url in [
            // A password that holds "/", "?" or "#" ends the authority early.
            "https://user:pa/s3cret@host.example.org/x",
            "https://user:pa?s3cret@host.example.org/x",
            "https://user:pa#s3cret@host.example.org/x",
            "https://user:12/s3cret@host.example.org/x",
            "https://s3cret@host.example.org/",
            // An "@" in the path or query is told from credentials by none of it.
            "https://host.example.org/x?mail=s3cret@example.org",
            // A host that is none: spaces, a port that is not digits, a stray bracket.
            "https://s3cret host/",
            "https://host:s3cret/",
            "https://host:123456/",
            "https://[s3cret]/",
            "https://[::1/",
            "https://:80/",
            "https:///s3cret",
        ] {
            assert!(origin_shown(url).contains("<redacted>"), "{url}");
        }
    }

    #[test]
    fn a_well_formed_url_shows_its_scheme_host_and_port_only() {
        for (url, shown) in [
            (
                "https://directory.example.org",
                "https://directory.example.org",
            ),
            (
                "wss://relay.example.org:8443/v0/ws?x=1",
                "wss://relay.example.org:8443",
            ),
            ("http://[::1]:80/a#b", "http://[::1]:80"),
            ("a+b-c.d://127.0.0.1", "a+b-c.d://127.0.0.1"),
        ] {
            let got = origin_shown(url);
            assert!(got.contains(&format!("origin: {shown:?}")), "{url}");
        }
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
