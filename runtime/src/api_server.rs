//! The local API's server (`ApiServer`, ADR-011 §3): its Unix socket, or
//! loopback TCP with a pinned certificate ([`tcp`], [`tls`]), one request
//! per connection, read and answered as the Python server reads and
//! answers it.
//!
//! A connection is counted as pending until its request line and headers
//! have arrived ([`pending`]): past a limit, one that hasn't finished gives
//! way and is answered 503 `busy`. The head must arrive within
//! [`HEADER_TIMEOUT_MS`] and the whole request within
//! [`READ_TIMEOUT_MS`], or it is answered 408. The head is read by
//! [`head`], which refuses anything ambiguous. What a request is routed to,
//! who may call it and what it answers are [`Routes`]'s; a route refused
//! before its body is read has that body read anyway, so the answer isn't
//! lost to a reset. Every answer is [`reply`]'s: JSON, then the connection
//! closes.
//!
//! A route that waits (a long poll, `DeliveryPoll`) is given a [`Watch`]: it
//! is told when its client leaves, and then answers nothing, and when the
//! server stops, and then answers at once. Its client is watched only once
//! it asks, so a route that doesn't ask never reads past its body.
//!
//! A route may instead hand its connection to a stream ([`Watch::stream`],
//! the event stream): the server writes the stream's head, then each of its
//! frames as it comes, until the stream ends, the client sends a byte or
//! leaves, a write fails, or the server stops. What the route kept with the
//! stream ([`Watch::keep`], its request's place among its token's) is
//! dropped with it, however it ends.
//!
//! Nothing of a request or an answer is logged: only that a connection was
//! evicted, or that a route failed by its kind.

pub mod gate;
mod handlers;
pub mod head;
pub mod params;
pub mod pending;
pub mod reply;
pub mod router;
pub mod routes;
#[cfg(feature = "native")]
mod server;
#[cfg(feature = "native")]
pub mod socket;
#[cfg(feature = "native")]
pub mod tcp;
#[cfg(feature = "native")]
pub mod tls;

use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::{oneshot, watch};

use self::head::Head;
#[cfg(feature = "native")]
pub use self::server::Server;
use crate::pyjson::Json;
use crate::send::BoxFuture;

/// How long the request line and headers may take, in ms
/// (`HEADER_TIMEOUT`).
pub const HEADER_TIMEOUT_MS: u64 = 2_000;

/// How long a whole request may take, in ms (`READ_TIMEOUT`).
pub const READ_TIMEOUT_MS: u64 = 10_000;

/// How long one write of a stream's head or frame may take, in ms: a
/// client that stops reading loses its stream then, and with it its place
/// among its token's streams. The Python waits on the write for as long as
/// the client lets it.
pub const STREAM_WRITE_DEADLINE_MS: u64 = 30_000;

/// How long a request being run may still take once the server stops, in
/// ms: then it is dropped, so a route that never returns can't hold the
/// node's stop.
pub const STOP_GRACE_MS: u64 = 5_000;

/// An answer: its status and its JSON. Its `Debug` shows the status and
/// an error's code only: a route's answer may carry a secret (an invite's
/// URL, an identity export).
#[derive(Clone, PartialEq)]
pub struct Answer {
    /// Its status.
    pub status: u16,
    /// Its body.
    pub payload: Json,
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let code = match self.payload.get("code") {
            Some(Json::String(code)) => Some(code.as_str()),
            _ => None,
        };
        f.debug_struct("Answer")
            .field("status", &self.status)
            .field("code", &code)
            .finish_non_exhaustive()
    }
}

impl Answer {
    /// An error answer, `{"code", "message"}`.
    #[must_use]
    pub fn error(status: u16, code: &str, message: &str) -> Self {
        Self {
            status,
            payload: reply::error(code, message),
        }
    }
}

/// What the server knows of a connection: the socket it came on and what
/// the gate let in ([`gate::Admitted`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Conn {
    /// It came on the restricted tier's socket.
    pub restricted: bool,
    /// Its peer's uid, with the separate-OS-user mode on.
    pub peer: Option<u32>,
    /// The human's token is taken from this peer.
    pub human_allowed: bool,
    /// The restricted tier's token is taken from this peer.
    pub restricted_allowed: bool,
}

/// What a request is routed to and what it answers: the route table, the
/// admission and the routes themselves.
pub trait Routes: Send + Sync + 'static {
    /// A request routed, ready to run with its body.
    type Route: Send;

    /// The route for `head` on `conn`, or the answer that refuses it
    /// before its body is read (`_route`).
    ///
    /// # Errors
    ///
    /// The refusal's answer.
    fn route(&self, head: &Head, conn: &Conn) -> Result<Self::Route, Answer>;

    /// Run `route` with its body (`_run`): its answer, or `None` for
    /// none, its client having left ([`Watch::departed`]).
    fn run(&self, route: Self::Route, body: Vec<u8>, watch: Watch)
    -> BoxFuture<'_, Option<Answer>>;
}

/// What a stream writes: each frame as it comes, `None` once it has ended
/// (its subscriber dropped for reading too slowly). Dropping it ends it.
pub trait Frames: Send {
    /// Its next frame, waiting for one.
    fn next(&mut self) -> BoxFuture<'_, Option<Vec<u8>>>;
}

/// What the server writes before a stream's frames (`SseStream.run`'s
/// head, and the comment that says it is connected).
pub const STREAM_HEAD: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
cache-control: no-cache\r\nconnection: close\r\n\r\n: connected\n\n";

/// A stream a route handed its connection to, and what lives as long as
/// it does.
pub struct Streamed {
    #[cfg_attr(
        not(feature = "native"),
        allow(dead_code, reason = "only the server writes a stream")
    )]
    frames: Box<dyn Frames>,
    kept: Vec<Box<dyn std::any::Any + Send>>,
}

impl std::fmt::Debug for Streamed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Streamed")
    }
}

/// What a running route may wait on besides its own work: its client
/// leaving, and the server stopping (`DeliveryPoll`'s `reader.read(1)` and
/// `stopping`); and where it may hand its connection to a stream.
pub struct Watch {
    /// Asks the server to watch the client, once.
    ask: Mutex<Option<oneshot::Sender<()>>>,
    gone: watch::Receiver<bool>,
    stop: watch::Receiver<bool>,
    /// The stream the route handed its connection to, if it did.
    streamed: Arc<Mutex<Option<Streamed>>>,
}

impl std::fmt::Debug for Watch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Watch")
    }
}

impl Watch {
    /// Resolves once the client has left: its connection reached its end,
    /// failed, or sent a byte past its request (as the Python's
    /// `reader.read(1)` takes any of them for the client going). A client
    /// still there keeps it pending. The client is watched from the first
    /// call on.
    pub async fn departed(&self) {
        if let Some(ask) = lock(&self.ask).take() {
            let _ = ask.send(());
        }
        let mut gone = self.gone.clone();
        if gone.wait_for(|g| *g).await.is_err() {
            // The server no longer watches: never resolves.
            std::future::pending::<()>().await;
        }
    }

    /// Resolves once the server is stopping: a waiting route answers then,
    /// rather than wait out the stop's grace.
    pub async fn stopping(&self) {
        let mut stop = self.stop.clone();
        if stop.wait_for(|s| *s).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Hand the connection to `frames` (`SseStream`): the route's answer
    /// is then not written, and the server writes the stream instead.
    pub fn stream(&self, frames: Box<dyn Frames>) {
        *lock(&self.streamed) = Some(Streamed {
            frames,
            kept: Vec::new(),
        });
    }

    /// Whether the route handed its connection to a stream.
    #[must_use]
    pub fn streaming(&self) -> bool {
        lock(&self.streamed).is_some()
    }

    /// Keep `what` for as long as the stream lives, if the route handed
    /// its connection to one; dropped now otherwise.
    pub fn keep(&self, what: Box<dyn std::any::Any + Send>) {
        if let Some(streamed) = lock(&self.streamed).as_mut() {
            streamed.kept.push(what);
        }
    }

    /// A watch a test drives: `true` on the first sender has the client
    /// leave, on the second stops the server.
    #[cfg(test)]
    pub(crate) fn driven() -> (Self, watch::Sender<bool>, watch::Sender<bool>) {
        let (left, gone) = watch::channel(false);
        let (stopping, stop) = watch::channel(false);
        let watch = Self {
            ask: Mutex::new(None),
            gone,
            stop,
            streamed: Arc::default(),
        };
        (watch, left, stopping)
    }

    /// A watch whose client never leaves and whose server never stops: for
    /// a route run without a connection.
    #[must_use]
    pub fn detached() -> Self {
        let (_, gone) = watch::channel(false);
        let (_, stop) = watch::channel(false);
        Self {
            ask: Mutex::new(None),
            gone,
            stop,
            streamed: Arc::default(),
        }
    }
}

fn lock<V>(m: &Mutex<V>) -> std::sync::MutexGuard<'_, V> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
