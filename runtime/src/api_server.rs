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
pub mod socket;
pub mod tcp;
pub mod tls;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{oneshot, watch};

use self::gate::{Gate, PeerCred};
use self::head::{Bad, Head, MAX_BODY, MAX_HEADER};
use self::pending::Entry;
use crate::platform::Timer;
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

    fn bad(bad: Bad) -> Self {
        let (status, code, message) = bad.answer();
        Self::error(status, code, message)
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

/// An unfinished connection: the policy's view, and how to make it give
/// way.
struct Slot {
    entry: Entry,
    evict: Option<oneshot::Sender<()>>,
}

/// What every connection's task shares.
struct Shared<R: Routes, M: Timer> {
    routes: R,
    gate: Arc<dyn Gate>,
    /// What it sleeps on, and the time every deadline is taken from.
    timer: Arc<M>,
    /// The socket a connection came on, touched as it is used.
    paths: [Option<PathBuf>; 2],
    /// The port, on loopback TCP: its requests' `Host` must name it, and
    /// none may carry an `Origin` ([`tcp::check_origin`]).
    port: Option<u16>,
    pending: Mutex<Vec<Slot>>,
    next: AtomicU64,
    stop: watch::Receiver<bool>,
    /// Connections being served, for [`Server::stop`] to wait for.
    active: watch::Sender<usize>,
}

fn lock<V>(m: &Mutex<V>) -> std::sync::MutexGuard<'_, V> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The server, listening.
pub struct Server {
    /// Its socket; empty on loopback TCP.
    path: PathBuf,
    /// `https://127.0.0.1:<port>` on loopback TCP.
    tcp: Option<String>,
    restricted: Option<PathBuf>,
    stop: watch::Sender<bool>,
    active: watch::Receiver<usize>,
    accepts: Vec<tokio::task::JoinHandle<()>>,
}

impl Server {
    /// Bind the socket configured at `configured`, and the restricted
    /// tier's if `gate` names one, open them as `gate` says, and serve
    /// them (`ApiServer.start`). Its deadlines are taken from `timer`'s
    /// own time, the time it sleeps against.
    ///
    /// # Errors
    ///
    /// The sockets' ([`socket::bind`]), or the gate's in opening them.
    pub fn start<R: Routes, M: Timer + 'static>(
        configured: &Path,
        routes: R,
        gate: Arc<dyn Gate>,
        timer: Arc<M>,
    ) -> std::io::Result<Self> {
        let (listener, path) = socket::bind(configured)?;
        gate.publish(&path)?;
        let restricted_tier = match gate.restricted_socket() {
            Some(at) => {
                let (listener, at) = socket::bind_exactly(&at)?;
                gate.publish_restricted(&at)?;
                Some((listener, at))
            }
            None => None,
        };
        let (stop, stopped) = watch::channel(false);
        let (active, idle) = watch::channel(0usize);
        let restricted = restricted_tier.as_ref().map(|(_, at)| at.clone());
        let shared = Arc::new(Shared {
            routes,
            gate,
            timer,
            paths: [Some(path.clone()), restricted.clone()],
            port: None,
            pending: Mutex::new(Vec::new()),
            next: AtomicU64::new(0),
            stop: stopped,
            active,
        });
        tracing::info!(transport = "unix", "api_listening");
        let mut accepts = vec![tokio::spawn(accept(listener, Arc::clone(&shared), false))];
        if let Some((listener, _)) = restricted_tier {
            accepts.push(tokio::spawn(accept(listener, shared, true)));
        }
        Ok(Self {
            path,
            tcp: None,
            restricted,
            stop,
            active: idle,
            accepts,
        })
    }

    /// Its socket: empty on loopback TCP ([`Server::address`]).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where it listens, as `ApiServer.address` says it: the socket's path,
    /// or `https://127.0.0.1:<port>`.
    #[must_use]
    pub fn address(&self) -> String {
        self.tcp
            .clone()
            .unwrap_or_else(|| self.path.display().to_string())
    }

    /// Stop accepting, close every connection, wait for their tasks, and
    /// remove the socket (`ApiServer.stop`).
    pub async fn stop(mut self) {
        let _ = self.stop.send(true);
        for accept in self.accepts.drain(..) {
            let _ = accept.await;
        }
        let _ = self.active.wait_for(|n| *n == 0).await;
        if self.tcp.is_none() {
            let _ = std::fs::remove_file(&self.path);
        }
        if let Some(tier) = &self.restricted {
            let _ = std::fs::remove_file(tier);
        }
    }
}

async fn accept<R: Routes, M: Timer + 'static>(
    listener: UnixListener,
    shared: Arc<Shared<R, M>>,
    restricted: bool,
) {
    let mut stop = shared.stop.clone();
    loop {
        tokio::select! {
            _ = stop.wait_for(|s| *s) => return,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                shared.active.send_modify(|n| *n += 1);
                let shared = Arc::clone(&shared);
                tokio::spawn(async move {
                    serve(&shared, stream, restricted).await;
                    shared.active.send_modify(|n| *n -= 1);
                });
            }
        }
    }
}

fn now_ms(timer: &impl Timer) -> u64 {
    timer
        .now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// What a request's route answered: an answer to write, or a stream to
/// write its frames, `past` when the client had sent bytes past its
/// request (it left, as the Python's buffered `reader.read(1)` sees it).
enum Reply {
    Answer(Answer),
    Stream(Streamed, bool),
}

/// How reading a request ended short of its answer.
enum Cut {
    /// Answer this.
    Answer(Answer),
    /// Gave way to a newer connection: answer 503 `busy`.
    Evicted,
    /// The server is stopping, or the peer is gone: answer nothing.
    Closed,
}

/// The peer a socket reports, for the gate. Credentials that can't be read are
/// no peer, never a stand-in for one: the separate-OS-user gate refuses them.
fn peer_of(read: std::io::Result<tokio::net::unix::UCred>) -> Option<PeerCred> {
    read.ok().map(|c| PeerCred {
        uid: c.uid(),
        gid: c.gid(),
        pid: c.pid(),
    })
}

/// One connection: its request read, routed and answered (`_serve_one`).
async fn serve<R: Routes, M: Timer>(
    shared: &Shared<R, M>,
    mut stream: UnixStream,
    restricted: bool,
) {
    if let Some(path) = &shared.paths[usize::from(restricted)] {
        socket::touch(path);
    }
    // The gate first, before a byte is read (`PeerGate.admit`).
    let peer = peer_of(stream.peer_cred());
    let Some(admitted) = shared.gate.admit(peer, restricted) else {
        let refused = Answer::error(403, "peer_refused", "user refused");
        let _ = stream
            .write_all(&reply::reply(refused.status, &refused.payload))
            .await;
        let _ = stream.shutdown().await;
        return;
    };
    let conn = Conn {
        restricted,
        peer: admitted.uid,
        human_allowed: admitted.human_allowed,
        restricted_allowed: admitted.restricted_allowed,
    };
    let id = shared.next.fetch_add(1, Ordering::Relaxed);
    let started = shared.timer.now();
    let evicted = admit(shared, id, conn.peer, started);
    answer_on(shared, stream, conn, id, started, evicted).await;
}

/// A counted connection's request read and answered, or closed with
/// nothing when the server stops (`_serve_one` past the gate). Both
/// transports end here: the socket, and loopback TCP once its handshake
/// is done.
async fn answer_on<R: Routes, M: Timer, S: AsyncRead + AsyncWrite + Unpin>(
    shared: &Shared<R, M>,
    mut stream: S,
    conn: Conn,
    id: u64,
    started: SystemTime,
    mut evicted: oneshot::Receiver<()>,
) {
    let served = request(shared, &mut stream, conn, id, started, &mut evicted);
    let finished = tokio::select! {
        finished = served => finished,
        () = stopped_past_grace(shared) => Err(Cut::Closed),
    };
    let answer = match finished {
        Ok(Reply::Stream(streamed, past)) => {
            unpend(shared, id);
            stream_out(shared, stream, streamed, past).await;
            return;
        }
        Ok(Reply::Answer(answer)) | Err(Cut::Answer(answer)) => Some(answer),
        Err(Cut::Evicted) => {
            tracing::info!("api_connection_evicted");
            Some(Answer::error(503, "busy", "too many unfinished requests"))
        }
        Err(Cut::Closed) => None,
    };
    unpend(shared, id);
    if let Some(answer) = answer {
        // Given up past the stop's grace: a client that isn't reading can't
        // hold the server's stop, its TLS close included, which can't flush
        // to it.
        let bytes = reply::reply(answer.status, &answer.payload);
        let written = async {
            let _ = stream.write_all(&bytes).await;
            let _ = stream.shutdown().await;
        };
        tokio::select! {
            () = written => {}
            () = stopped_past_grace(shared) => {}
        }
    }
}

/// Resolves once the server has stopped and `STOP_GRACE_MS` has passed
/// since: what a connection still does then is given up.
async fn stopped_past_grace<R: Routes, M: Timer>(shared: &Shared<R, M>) {
    let mut stop = shared.stop.clone();
    let _ = stop.wait_for(|s| *s).await;
    let grace = shared.timer.now() + Duration::from_millis(STOP_GRACE_MS);
    shared.timer.sleep_until(grace).await;
}

/// Write `streamed` on `stream` (`SseStream.run`): its head, then each
/// frame as it comes, until the stream ends, the client sends a byte or
/// leaves (at once when it had sent bytes past its request), a write fails
/// or takes past [`STREAM_WRITE_DEADLINE_MS`] (a client that stopped
/// reading), or the server stops, which also ends a write in progress.
/// The stream, and what was kept with it, is dropped however it ends.
async fn stream_out<R: Routes, M: Timer, S: AsyncRead + AsyncWrite + Unpin>(
    shared: &Shared<R, M>,
    stream: S,
    mut streamed: Streamed,
    past: bool,
) {
    let (mut read, mut write) = tokio::io::split(stream);
    let stopping = |shared: &Shared<R, M>| {
        let mut stop = shared.stop.clone();
        async move {
            if stop.wait_for(|s| *s).await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    };
    let deadline = Duration::from_millis(STREAM_WRITE_DEADLINE_MS);
    let opened = tokio::select! {
        written = write.write_all(STREAM_HEAD) => written.is_ok(),
        () = after(shared.timer.as_ref(), deadline) => false,
        () = stopping(shared) => false,
    };
    if opened && !past {
        let mut one = [0u8; 1];
        loop {
            tokio::select! {
                frame = streamed.frames.next() => {
                    let Some(frame) = frame else { break };
                    let written = tokio::select! {
                        written = write.write_all(&frame) => written.is_ok(),
                        () = after(shared.timer.as_ref(), deadline) => false,
                        () = stopping(shared) => false,
                    };
                    if !written {
                        break;
                    }
                }
                // A byte, its end or a failure: the client left.
                _ = read.read(&mut one) => break,
                () = stopping(shared) => break,
            }
        }
    }
    drop(streamed);
    // The close, a TLS close_notify on loopback TCP, can't flush to a client
    // that isn't reading: bounded as a write is, and by the stop.
    tokio::select! {
        _ = write.shutdown() => {}
        () = after(shared.timer.as_ref(), deadline) => {}
        () = stopping(shared) => {}
    }
}

/// Resolves `wait` from now on `timer`.
async fn after<M: Timer>(timer: &M, wait: Duration) {
    timer.sleep_until(timer.now() + wait).await;
}

/// Count a new connection as pending, making one give way if the limits
/// say so (`_admit`). The receiver it is told on if it gives way.
fn admit<R: Routes, M: Timer>(
    shared: &Shared<R, M>,
    id: u64,
    peer: Option<u32>,
    at: SystemTime,
) -> oneshot::Receiver<()> {
    let now = now_ms(shared.timer.as_ref());
    let mut pending = lock(&shared.pending);
    let entries: Vec<Entry> = pending.iter().map(|s| s.entry.clone()).collect();
    if let Some(victim) = pending::give_way(&entries, peer, now)
        && let Some(at) = pending.iter().position(|s| s.entry.id == victim)
        && let Some(evict) = pending.remove(at).evict
    {
        let _ = evict.send(());
    }
    let (tell, told) = oneshot::channel();
    pending.push(Slot {
        entry: Entry {
            id,
            peer,
            since_ms: now_ms_at(at),
            started: false,
        },
        evict: Some(tell),
    });
    told
}

fn now_ms_at(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn unpend<R: Routes, M: Timer>(shared: &Shared<R, M>, id: u64) -> Option<Slot> {
    let mut pending = lock(&shared.pending);
    let at = pending.iter().position(|s| s.entry.id == id)?;
    Some(pending.remove(at))
}

fn mark_started<R: Routes, M: Timer>(shared: &Shared<R, M>, id: u64) {
    if let Some(slot) = lock(&shared.pending).iter_mut().find(|s| s.entry.id == id) {
        slot.entry.started = true;
    }
}

/// Read up to `want` more bytes into `buf`, within `deadline`, unless told
/// to give way or to stop.
async fn read_more<R: Routes, M: Timer, S: AsyncRead + Unpin>(
    shared: &Shared<R, M>,
    stream: &mut S,
    buf: &mut Vec<u8>,
    want: usize,
    deadline: SystemTime,
    evicted: &mut oneshot::Receiver<()>,
) -> Result<(), Cut> {
    let mut chunk = vec![0u8; want.clamp(1, 64 << 10)];
    let mut stop = shared.stop.clone();
    tokio::select! {
        read = stream.read(&mut chunk) => match read {
            Ok(0) | Err(_) => Err(Cut::Answer(Answer::bad(Bad::Malformed))),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                Ok(())
            }
        },
        told = &mut *evicted => match told {
            Ok(()) => Err(Cut::Evicted),
            // Its slot is held while it reads, so this can't happen; were
            // it to, the connection closes rather than reading on unwatched.
            Err(_) => Err(Cut::Closed),
        },
        _ = stop.wait_for(|s| *s) => Err(Cut::Closed),
        () = shared.timer.sleep_until(deadline) => Err(Cut::Answer(Answer::bad(Bad::Timeout))),
    }
}

/// How much more may be read of a head that has `had` bytes and no blank
/// line yet: never past the reach the reader looks within.
fn head_room(had: usize) -> usize {
    (MAX_HEADER + 5).saturating_sub(had)
}

/// Read, route and run one request (`_request`).
async fn request<R: Routes, M: Timer, S: AsyncRead + Unpin>(
    shared: &Shared<R, M>,
    stream: &mut S,
    conn: Conn,
    id: u64,
    started: SystemTime,
    evicted: &mut oneshot::Receiver<()>,
) -> Result<Reply, Cut> {
    let head_by = started + Duration::from_millis(HEADER_TIMEOUT_MS);
    let all_by = started + Duration::from_millis(READ_TIMEOUT_MS);
    let mut buf = Vec::new();
    let end = loop {
        match head::end_of_head(&buf) {
            Ok(Some(end)) => break end,
            Ok(None) => {}
            Err(bad) => return Err(Cut::Answer(Answer::bad(bad))),
        }
        // Never more than the head's reach before the blank line is found.
        let want = head_room(buf.len());
        let had = buf.len();
        read_more(shared, stream, &mut buf, want, head_by.min(all_by), evicted).await?;
        if had == 0 {
            mark_started(shared, id);
        }
    };
    // Its head arrived: it never gives way now. Its slot is kept while its
    // body is read, so its eviction channel stays open.
    let mut slot = unpend(shared, id);
    let parsed = head::parse(&buf[..end]);
    let mut body = buf.split_off(end);
    // The head, a token among its headers, isn't kept past its parsing.
    zeroize::Zeroize::zeroize(&mut buf);
    let parsed = parsed.map_err(|bad| Cut::Answer(Answer::bad(bad)))?;
    let routed =
        tcp::check_origin(shared.port, &parsed).and_then(|()| shared.routes.route(&parsed, &conn));
    if routed.is_err() && parsed.length > 0 {
        // Refused before its body was read: read the body (so the answer
        // isn't lost to a reset) as an unfinished connection again.
        if let Some(slot) = slot.take() {
            lock(&shared.pending).push(slot);
        }
    }
    while body.len() < parsed.length {
        let want = parsed.length - body.len();
        read_more(shared, stream, &mut body, want, all_by, evicted).await?;
    }
    // Bytes past the request already read count, once its route asks, as
    // the client going, as the Python's buffered `reader.read(1)` sees them.
    let past = body.len() > parsed.length;
    body.truncate(parsed.length.min(MAX_BODY));
    drop(slot);
    let route = routed.map_err(Cut::Answer)?;
    let (ask, asked) = oneshot::channel();
    let (left, gone) = watch::channel(false);
    let streamed = Arc::default();
    let watch = Watch {
        ask: Mutex::new(Some(ask)),
        gone,
        stop: shared.stop.clone(),
        streamed: Arc::clone(&streamed),
    };
    let run = shared.routes.run(route, body, watch);
    // The client is read only once its route asks: a byte, its end or a
    // failure all mean it left. Never finishes of itself.
    let watching = async {
        if asked.await.is_ok() {
            if !past {
                let mut one = [0u8; 1];
                let _ = stream.read(&mut one).await;
            }
            let _ = left.send(true);
        }
        std::future::pending::<()>().await;
    };
    let answer = tokio::select! {
        answer = run => answer.ok_or(Cut::Closed)?,
        () = watching => return Err(Cut::Closed),
    };
    Ok(match lock(&streamed).take() {
        Some(stream) => Reply::Stream(stream, past),
        None => Reply::Answer(answer),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{FakeClock, ManualTimer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Echoes the method, target and body; refuses `/refused` before its
    /// body is read.
    struct Echo;

    impl Routes for Echo {
        type Route = (String, String);

        fn route(&self, head: &Head, _: &Conn) -> Result<Self::Route, Answer> {
            if head.target == "/refused" {
                return Err(Answer::error(401, "unauthorized", "no"));
            }
            Ok((head.method.clone(), head.target.clone()))
        }

        fn run(
            &self,
            (method, target): Self::Route,
            body: Vec<u8>,
            _: Watch,
        ) -> BoxFuture<'_, Option<Answer>> {
            Box::pin(async move {
                Some(Answer {
                    status: 200,
                    payload: Json::Array(vec![
                        Json::String(method),
                        Json::String(target),
                        Json::String(String::from_utf8_lossy(&body).into_owned()),
                    ]),
                })
            })
        }
    }

    struct Up {
        _dir: tempfile::TempDir,
        server: Server,
        timer: Arc<ManualTimer>,
    }

    fn up() -> Up {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FakeClock::new(Duration::from_hours(500_000)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let server = Server::start(
            &dir.path().join("agentconnectd.sock"),
            Echo,
            Arc::new(gate::OpenGate),
            Arc::clone(&timer),
        )
        .unwrap();
        Up {
            _dir: dir,
            server,
            timer,
        }
    }

    async fn exchange(up: &Up, request: &[u8]) -> String {
        let mut s = UnixStream::connect(up.server.path()).await.unwrap();
        s.write_all(request).await.unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).await.unwrap();
        answer
    }

    fn json_of(answer: &str) -> &str {
        answer.split("\r\n\r\n").nth(1).unwrap()
    }

    #[tokio::test]
    async fn a_request_is_routed_run_and_answered_once() {
        let up = up();
        let answer = exchange(
            &up,
            b"POST /v0/x HTTP/1.1\r\nContent-Length: 2\r\n\r\nhiEXTRA",
        )
        .await;
        assert_eq!(
            answer,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 23\r\n\
             connection: close\r\n\r\n[\"POST\", \"/v0/x\", \"hi\"]"
        );
        up.server.stop().await;
    }

    #[tokio::test]
    async fn what_isnt_a_request_is_refused_as_the_python_refuses_it() {
        let up = up();
        for (request, status, code) in [
            (&b"nonsense\r\n\r\n"[..], 400, "bad_request"),
            (
                b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
                400,
                "bad_request",
            ),
            (
                b"GET / HTTP/1.1\r\nContent-Length: 2000000\r\n\r\n",
                413,
                "too_large",
            ),
            (
                b"GET / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
                413,
                "too_large",
            ),
            // Cut short: the peer is gone before its body arrives.
            (
                b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab",
                400,
                "bad_request",
            ),
        ] {
            let mut s = UnixStream::connect(up.server.path()).await.unwrap();
            s.write_all(request).await.unwrap();
            s.shutdown().await.unwrap();
            let mut answer = String::new();
            s.read_to_string(&mut answer).await.unwrap();
            assert!(
                answer.starts_with(&format!("HTTP/1.1 {status} ")),
                "{answer}"
            );
            assert!(
                json_of(&answer).contains(&format!("\"code\": \"{code}\"")),
                "{answer}"
            );
        }
        // Headers past the reader's reach: exactly what it reads before it
        // gives up, so nothing is left unread to reset the answer.
        let mut long = b"GET / HTTP/1.1\r\nX: ".to_vec();
        long.resize(MAX_HEADER + 5, b'a');
        assert!(exchange(&up, &long).await.starts_with("HTTP/1.1 400 "));
        up.server.stop().await;
    }

    /// A route refused before its body is read has the body read anyway,
    /// then answers its refusal.
    #[tokio::test]
    async fn a_refused_route_reads_its_body_before_it_answers() {
        let up = up();
        let answer = exchange(
            &up,
            b"POST /refused HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc",
        )
        .await;
        assert!(
            answer.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
            "{answer}"
        );
        assert_eq!(
            json_of(&answer),
            r#"{"code": "unauthorized", "message": "no"}"#
        );
        up.server.stop().await;
    }

    async fn waiting(timer: &ManualTimer, n: usize) {
        while timer.waiting() < n {
            tokio::task::yield_now().await;
        }
    }

    /// A head not in within `HEADER_TIMEOUT_MS`, or a request not in within
    /// `READ_TIMEOUT_MS`, is answered 408.
    #[tokio::test]
    async fn a_request_too_slow_is_answered_408() {
        let up = up();
        let mut slow_head = UnixStream::connect(up.server.path()).await.unwrap();
        slow_head.write_all(b"GET / HT").await.unwrap();
        waiting(&up.timer, 1).await;
        up.timer.advance(Duration::from_millis(HEADER_TIMEOUT_MS));
        let mut answer = String::new();
        slow_head.read_to_string(&mut answer).await.unwrap();
        assert!(
            answer.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
            "{answer}"
        );
        assert!(json_of(&answer).contains("request not received in time"));

        let mut slow_body = UnixStream::connect(up.server.path()).await.unwrap();
        slow_body
            .write_all(b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nab")
            .await
            .unwrap();
        waiting(&up.timer, 1).await;
        up.timer.advance(Duration::from_millis(HEADER_TIMEOUT_MS));
        tokio::task::yield_now().await;
        up.timer
            .advance(Duration::from_millis(READ_TIMEOUT_MS - HEADER_TIMEOUT_MS));
        let mut answer = String::new();
        slow_body.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 408 "), "{answer}");
        up.server.stop().await;
    }

    /// A request's deadlines are on the time its timer sleeps against: a
    /// slow head is waited for until the timer reaches the head's
    /// deadline, not answered at once.
    #[tokio::test]
    async fn a_request_is_timed_on_its_timers_time() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FakeClock::new(Duration::from_hours(500_000)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let server = Server::start(
            &dir.path().join("agentconnectd.sock"),
            Echo,
            Arc::new(gate::OpenGate),
            Arc::clone(&timer),
        )
        .unwrap();
        let mut slow = UnixStream::connect(server.path()).await.unwrap();
        slow.write_all(b"GET / HT").await.unwrap();
        tokio::select! {
            () = waiting(&timer, 1) => {}
            _ = slow.readable() => panic!("answered before its head's deadline"),
        }
        timer.advance(Duration::from_millis(HEADER_TIMEOUT_MS));
        let mut answer = String::new();
        slow.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 408 "), "{answer}");
        server.stop().await;
    }

    /// Past `MAX_PENDING` unfinished connections, one that waited and sent
    /// nothing gives way, answered 503 busy.
    #[tokio::test]
    async fn an_unfinished_connection_gives_way_answered_busy() {
        let up = up();
        let mut held = Vec::new();
        for _ in 0..pending::MAX_PENDING {
            held.push(UnixStream::connect(up.server.path()).await.unwrap());
        }
        waiting(&up.timer, pending::MAX_PENDING).await;
        // They have waited long enough to give way (on the timer's time).
        up.timer
            .advance(Duration::from_millis(pending::EVICT_AFTER_MS));
        let _newer = UnixStream::connect(up.server.path()).await.unwrap();
        let mut answer = String::new();
        held[0].read_to_string(&mut answer).await.unwrap();
        assert_eq!(
            answer,
            "HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\n\
             content-length: 59\r\nconnection: close\r\n\r\n\
             {\"code\": \"busy\", \"message\": \"too many unfinished requests\"}"
        );
        drop(held);
        up.server.stop().await;
    }

    /// The separate-OS-user mode's gate as the server sees it: each
    /// connection is of the user set as it is admitted.
    struct Users(std::sync::atomic::AtomicU32);

    impl gate::Gate for Users {
        fn admit(&self, _: Option<PeerCred>, _: bool) -> Option<gate::Admitted> {
            Some(gate::Admitted {
                uid: Some(self.0.load(Ordering::SeqCst)),
                human_allowed: true,
                restricted_allowed: false,
            })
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

    /// Refuses every request on its head, and counts them.
    struct Refusing(Arc<AtomicU64>);

    impl Routes for Refusing {
        type Route = ();

        fn route(&self, _: &Head, _: &Conn) -> Result<(), Answer> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(Answer::error(401, "unauthorized", "no"))
        }

        fn run(&self, (): (), _: Vec<u8>, _: Watch) -> BoxFuture<'_, Option<Answer>> {
            unreachable!("every request is refused")
        }
    }

    /// A server whose connections are of the user in its gate; how many
    /// requests it refused.
    fn of_users() -> (Up, Arc<Users>, Arc<AtomicU64>) {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FakeClock::new(Duration::from_hours(500_000)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let users = Arc::new(Users(1.into()));
        let refused = Arc::new(AtomicU64::new(0));
        let server = Server::start(
            &dir.path().join("agentconnectd.sock"),
            Refusing(Arc::clone(&refused)),
            Arc::clone(&users) as Arc<dyn gate::Gate>,
            Arc::clone(&timer),
        )
        .unwrap();
        let up = Up {
            _dir: dir,
            server,
            timer,
        };
        (up, users, refused)
    }

    async fn connect(up: &Up, n: usize) -> Vec<UnixStream> {
        let mut held = Vec::new();
        for _ in 0..n {
            held.push(UnixStream::connect(up.server.path()).await.unwrap());
        }
        held
    }

    /// `gone` is answered 503 busy, and `kept` nothing meanwhile.
    async fn gives_way(gone: &mut UnixStream, kept: &UnixStream) {
        let mut answer = String::new();
        tokio::select! {
            read = gone.read_to_string(&mut answer) => { read.unwrap(); }
            _ = kept.readable() => panic!("the wrong connection gave way"),
        }
        assert!(answer.starts_with("HTTP/1.1 503 "), "{answer}");
    }

    /// An OS user with as many unfinished connections as it may have closes
    /// its own oldest with the next one, not an older one of another user,
    /// who has more: an agent's user can't crowd out the human's.
    #[tokio::test]
    async fn a_user_at_its_limit_closes_its_own_connection_not_another_users() {
        let (up, users, _) = of_users();
        let others = connect(&up, pending::MAX_PENDING - pending::MAX_PENDING_PER_PEER).await;
        // Admitted, so counted as the first user's, before the user changes.
        waiting(&up.timer, others.len()).await;
        users.0.store(2, Ordering::SeqCst);
        let mut own = connect(&up, pending::MAX_PENDING_PER_PEER).await;
        waiting(&up.timer, pending::MAX_PENDING).await;
        up.timer
            .advance(Duration::from_millis(pending::EVICT_AFTER_MS));
        let _newer = connect(&up, 1).await;
        gives_way(&mut own[0], &others[0]).await;
        up.server.stop().await;
    }

    /// At a user's hard limit the connection that began a request and
    /// stalled goes at once, before older ones that sent nothing (one may
    /// have sent a request not read yet); with none stalled, the oldest.
    #[tokio::test]
    async fn at_the_hard_limit_a_stalled_request_goes_before_an_older_quiet_one() {
        let (up, _users, refused) = of_users();
        let mut quiet = connect(&up, pending::MAX_PENDING_PER_PEER_HARD - 1).await;
        waiting(&up.timer, quiet.len()).await;
        // Refused on its head, it is unfinished until its body arrives: the
        // server has read from it once the refusal is counted.
        let mut stalled = connect(&up, 1).await.remove(0);
        stalled
            .write_all(b"POST /v0/x HTTP/1.1\r\nContent-Length: 2\r\n\r\n")
            .await
            .unwrap();
        while refused.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        let _newer = connect(&up, 1).await;
        gives_way(&mut stalled, &quiet[0]).await;
        let _newest = connect(&up, 1).await;
        let (oldest, rest) = quiet.split_first_mut().unwrap();
        gives_way(oldest, &rest[0]).await;
        up.server.stop().await;
    }

    #[tokio::test]
    async fn stopping_closes_the_connections_and_removes_the_socket() {
        let up = up();
        let path = up.server.path().to_owned();
        // Where it listens is its socket.
        assert_eq!(up.server.address(), path.display().to_string());
        let mut open = UnixStream::connect(&path).await.unwrap();
        open.write_all(b"GET").await.unwrap();
        waiting(&up.timer, 1).await;
        up.server.stop().await;
        let mut rest = Vec::new();
        open.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "nothing answered");
        assert!(!path.exists());
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(48))]
        /// Whatever arrives, once the peer has said all it will, the server
        /// answers with one well-formed reply and closes, without waiting
        /// for a timeout and without panicking.
        #[test]
        fn any_bytes_are_answered_once(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let answer = rt.block_on(async {
                let up = up();
                let mut s = UnixStream::connect(up.server.path()).await.unwrap();
                s.write_all(&bytes).await.unwrap();
                s.shutdown().await.unwrap();
                let mut answer = Vec::new();
                s.read_to_end(&mut answer).await.unwrap();
                up.server.stop().await;
                answer
            });
            let text = String::from_utf8(answer).unwrap();
            proptest::prop_assert!(text.starts_with("HTTP/1.1 "), "{text}");
            let (head, body) = text.split_once("\r\n\r\n").unwrap();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .unwrap()
                .parse()
                .unwrap();
            proptest::prop_assert_eq!(body.len(), length);
        }
    }

    /// A gate that lets in only `uid`, names a restricted socket in `dir`,
    /// and records what it was asked.
    struct Recording {
        uid: u32,
        tier: PathBuf,
        asked: Mutex<Vec<(Option<u32>, bool)>>,
        published: Mutex<Vec<PathBuf>>,
    }

    impl gate::Gate for Recording {
        fn admit(&self, peer: Option<PeerCred>, restricted: bool) -> Option<gate::Admitted> {
            lock(&self.asked).push((peer.map(|p| p.uid), restricted));
            (peer.map(|p| p.uid) == Some(self.uid)).then_some(gate::Admitted {
                uid: Some(self.uid),
                human_allowed: !restricted,
                restricted_allowed: restricted,
            })
        }

        fn restricted_socket(&self) -> Option<PathBuf> {
            Some(self.tier.clone())
        }

        fn publish(&self, socket: &Path) -> std::io::Result<()> {
            lock(&self.published).push(socket.to_owned());
            Ok(())
        }

        fn publish_restricted(&self, socket: &Path) -> std::io::Result<()> {
            lock(&self.published).push(socket.to_owned());
            Ok(())
        }
    }

    /// Answers with what the server knows of the connection.
    struct Who;

    impl Routes for Who {
        type Route = Conn;

        fn route(&self, _: &Head, conn: &Conn) -> Result<Conn, Answer> {
            Ok(*conn)
        }

        fn run(&self, conn: Conn, _: Vec<u8>, _: Watch) -> BoxFuture<'_, Option<Answer>> {
            Box::pin(async move {
                Some(Answer {
                    status: 200,
                    payload: Json::Array(vec![
                        Json::Bool(conn.restricted),
                        Json::Bool(conn.human_allowed),
                        Json::Bool(conn.restricted_allowed),
                    ]),
                })
            })
        }
    }

    /// The gate gets the user, group and process that the kernel reports, and
    /// nobody when it reports none.
    #[tokio::test]
    async fn a_peer_is_who_the_kernel_says_or_nobody() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let peer = peer_of(ours.peer_cred()).unwrap();
        assert_eq!(peer.uid, rustix::process::geteuid().as_raw());
        assert_eq!(peer.gid, rustix::process::getegid().as_raw());
        // Only the log names it, and not every platform reports it.
        #[cfg(target_os = "linux")]
        assert_eq!(peer.pid, i32::try_from(std::process::id()).ok());
        let unread = std::io::Error::from(std::io::ErrorKind::NotConnected);
        assert_eq!(peer_of(Err(unread)), None);
    }

    /// The gate is asked with the peer's credentials before anything is
    /// read: a refused peer is answered 403 at once; the restricted tier's
    /// socket is bound beside the main one, opened by the gate, and its
    /// connections are tagged as the tier's.
    #[tokio::test]
    async fn the_gate_is_asked_first_and_the_tier_has_its_own_socket() {
        let dir = tempfile::tempdir().unwrap();
        let me = rustix::process::geteuid().as_raw();
        let clock = Arc::new(FakeClock::new(Duration::from_hours(500_000)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let gate = Arc::new(Recording {
            uid: me,
            tier: dir.path().join("agentconnect.sock"),
            asked: Mutex::new(Vec::new()),
            published: Mutex::new(Vec::new()),
        });
        let main = dir.path().join("agentconnectd.sock");
        let server =
            Server::start(&main, Who, Arc::clone(&gate) as Arc<dyn gate::Gate>, timer).unwrap();
        assert_eq!(
            *lock(&gate.published),
            [main.clone(), dir.path().join("agentconnect.sock")]
        );
        let ask = |path: PathBuf| async move {
            let mut s = UnixStream::connect(path).await.unwrap();
            s.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            let mut answer = String::new();
            s.read_to_string(&mut answer).await.unwrap();
            answer
        };
        assert!(ask(main.clone()).await.ends_with("[false, true, false]"));
        assert!(
            ask(dir.path().join("agentconnect.sock"))
                .await
                .ends_with("[true, false, true]")
        );
        assert_eq!(*lock(&gate.asked), [(Some(me), false), (Some(me), true)]);
        server.stop().await;
        assert!(!dir.path().join("agentconnect.sock").exists());

        // A peer the gate refuses is answered before it sends a byte.
        let refusing = Arc::new(Recording {
            uid: me.wrapping_add(1),
            tier: dir.path().join("t2.sock"),
            asked: Mutex::new(Vec::new()),
            published: Mutex::new(Vec::new()),
        });
        let clock = Arc::new(FakeClock::new(Duration::from_hours(500_000)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let server = Server::start(&main, Who, refusing as Arc<dyn gate::Gate>, timer).unwrap();
        let mut s = UnixStream::connect(&main).await.unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).await.unwrap();
        assert_eq!(
            answer,
            "HTTP/1.1 403 Forbidden\r\ncontent-type: application/json\r\ncontent-length: 51\r\n\
             connection: close\r\n\r\n{\"code\": \"peer_refused\", \"message\": \"user refused\"}"
        );
        server.stop().await;
    }

    /// An answer's `Debug` never shows its payload: an invite's answer
    /// carries its URL, whose fragment is the invite's secret.
    #[test]
    fn an_answers_debug_shows_no_payload() {
        let secret = agentconnect_core::encoding::b64(
            &agentconnect_core::rng::Rng::for_test("api-server/answer-debug")
                .array::<16>()
                .unwrap(),
        );
        let url = format!("https://relay.example.org/i/abc#{secret}");
        let invite = Answer {
            status: 200,
            payload: Json::Object(vec![
                ("url".to_owned(), Json::String(url.clone())),
                ("invite_id".to_owned(), Json::String("inv".to_owned())),
            ]),
        };
        let shown = format!("{invite:?} {invite:#?}");
        assert!(!shown.contains(&secret), "{shown}");
        assert!(!shown.contains("relay.example.org"), "{shown}");
        assert!(shown.contains("200"), "{shown}");
        let refused = format!("{:?}", Answer::error(403, "peer_refused", "user refused"));
        assert!(refused.contains("peer_refused"), "{refused}");
        assert!(!refused.contains("user refused"), "{refused}");
    }

    /// Never answers: a route stuck for ever.
    struct Stuck;

    impl Routes for Stuck {
        type Route = ();

        fn route(&self, _: &Head, _: &Conn) -> Result<(), Answer> {
            Ok(())
        }

        fn run(&self, (): (), _: Vec<u8>, _: Watch) -> BoxFuture<'_, Option<Answer>> {
            Box::pin(std::future::pending())
        }
    }

    /// Waits as a long poll does: until its client leaves (no answer) or
    /// the server stops (answered at once), saying which it saw.
    struct Waits {
        saw: Arc<Mutex<Vec<&'static str>>>,
    }

    impl Routes for Waits {
        type Route = ();

        fn route(&self, _: &Head, _: &Conn) -> Result<(), Answer> {
            Ok(())
        }

        fn run(&self, (): (), _: Vec<u8>, watch: Watch) -> BoxFuture<'_, Option<Answer>> {
            Box::pin(async move {
                lock(&self.saw).push("waiting");
                tokio::select! {
                    () = watch.departed() => {
                        lock(&self.saw).push("departed");
                        None
                    }
                    () = watch.stopping() => {
                        lock(&self.saw).push("stopping");
                        Some(Answer::error(200, "stopped", "answered at once"))
                    }
                }
            })
        }
    }

    struct WaitsUp {
        _dir: tempfile::TempDir,
        server: Server,
        timer: Arc<ManualTimer>,
        saw: Arc<Mutex<Vec<&'static str>>>,
    }

    fn waits_up() -> WaitsUp {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FakeClock::new(Duration::from_hours(500_000)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let saw = Arc::new(Mutex::new(Vec::new()));
        let server = Server::start(
            &dir.path().join("s.sock"),
            Waits {
                saw: Arc::clone(&saw),
            },
            Arc::new(gate::OpenGate),
            Arc::clone(&timer),
        )
        .unwrap();
        WaitsUp {
            _dir: dir,
            server,
            timer,
            saw,
        }
    }

    /// Its route runs once it has said so: no sleep, the tasks run until it
    /// has.
    async fn until_waiting(saw: &Mutex<Vec<&'static str>>) {
        while !lock(saw).contains(&"waiting") {
            tokio::task::yield_now().await;
        }
    }

    /// A waiting route is told when its client leaves, at its connection's
    /// end or at a byte past its request, as the Python's `reader.read(1)`
    /// takes either; it answers nothing then.
    #[tokio::test]
    async fn a_waiting_route_is_told_its_client_left_and_answers_nothing() {
        for after in [None, Some(&b"x"[..])] {
            let w = waits_up();
            let mut s = UnixStream::connect(w.server.path()).await.unwrap();
            s.write_all(b"GET /v0/deliveries HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            until_waiting(&w.saw).await;
            match after {
                None => s.shutdown().await.unwrap(),
                Some(byte) => s.write_all(byte).await.unwrap(),
            }
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty(), "nothing is written to a client that left");
            assert_eq!(*lock(&w.saw), ["waiting", "departed"]);
            assert_eq!(w.timer.waiting(), 0, "no deadline was needed");
            w.server.stop().await;
        }
    }

    /// Bytes past the request that came with it count as the client going
    /// as soon as its route asks, its connection still open: the Python's
    /// buffered `reader.read(1)` returns them at once.
    #[tokio::test]
    async fn bytes_sent_past_the_request_count_as_the_client_going() {
        let w = waits_up();
        let mut s = UnixStream::connect(w.server.path()).await.unwrap();
        s.write_all(b"POST /v0/deliveries HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}x")
            .await
            .unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "nothing is written to a client that left");
        assert_eq!(*lock(&w.saw), ["waiting", "departed"]);
        w.server.stop().await;
    }

    /// A waiting route is told when the server stops and answers at once:
    /// the stop doesn't wait out its grace for it.
    #[tokio::test]
    async fn a_waiting_route_answers_at_once_when_the_server_stops() {
        let w = waits_up();
        let mut s = UnixStream::connect(w.server.path()).await.unwrap();
        s.write_all(b"GET /v0/deliveries HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        until_waiting(&w.saw).await;
        // The grace's sleeper is never advanced: the stop finishes anyway.
        w.server.stop().await;
        let mut answer = String::new();
        s.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        assert!(answer.contains("\"stopped\""), "{answer}");
        assert_eq!(*lock(&w.saw), ["waiting", "stopping"]);
    }

    /// A route that doesn't wait never reads past its body: a client that
    /// half-closes once it has sent its request is answered as before.
    #[tokio::test]
    async fn a_route_that_doesnt_wait_answers_a_client_that_half_closed() {
        let up = up();
        let mut s = UnixStream::connect(up.server.path()).await.unwrap();
        s.write_all(b"POST /v0/x HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi")
            .await
            .unwrap();
        s.shutdown().await.unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).await.unwrap();
        assert_eq!(json_of(&answer), "[\"POST\", \"/v0/x\", \"hi\"]");
        up.server.stop().await;
    }

    /// Hands its connection to frames the test sends, keeping a guard with
    /// them: `dropped` counts the frames and the guard as each is dropped.
    struct Streamer {
        frames: Arc<Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>>>,
        dropped: Arc<AtomicU64>,
    }

    struct Fed {
        rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        dropped: Arc<AtomicU64>,
    }

    impl Frames for Fed {
        fn next(&mut self) -> BoxFuture<'_, Option<Vec<u8>>> {
            Box::pin(async move { self.rx.recv().await })
        }
    }

    impl Drop for Fed {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct Guard(Arc<AtomicU64>);

    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Routes for Streamer {
        type Route = ();

        fn route(&self, _: &Head, _: &Conn) -> Result<(), Answer> {
            Ok(())
        }

        fn run(&self, (): (), _: Vec<u8>, watch: Watch) -> BoxFuture<'_, Option<Answer>> {
            Box::pin(async move {
                let rx = lock(&self.frames).take().expect("one stream");
                watch.stream(Box::new(Fed {
                    rx,
                    dropped: Arc::clone(&self.dropped),
                }));
                watch.keep(Box::new(Guard(Arc::clone(&self.dropped))));
                Some(Answer::error(
                    500,
                    "unwritten",
                    "a stream's answer isn't written",
                ))
            })
        }
    }

    struct StreamUp {
        _dir: tempfile::TempDir,
        server: Server,
        timer: Arc<ManualTimer>,
        tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        dropped: Arc<AtomicU64>,
    }

    fn stream_up() -> StreamUp {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FakeClock::new(Duration::from_hours(500_000)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let dropped = Arc::new(AtomicU64::new(0));
        let server = Server::start(
            &dir.path().join("s.sock"),
            Streamer {
                frames: Arc::new(Mutex::new(Some(rx))),
                dropped: Arc::clone(&dropped),
            },
            Arc::new(gate::OpenGate),
            Arc::clone(&timer),
        )
        .unwrap();
        StreamUp {
            _dir: dir,
            server,
            timer,
            tx,
            dropped,
        }
    }

    const STREAM_GET: &[u8] = b"GET /v0/events HTTP/1.1\r\nAccept: text/event-stream\r\n\r\n";

    /// The stream and what was kept with it are both dropped: no sleep,
    /// the tasks run until they have been.
    async fn until_dropped(dropped: &AtomicU64) {
        while dropped.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    }

    /// Read from `s` until it has `want` bytes.
    async fn read_exactly(s: &mut UnixStream, want: usize) -> Vec<u8> {
        let mut got = vec![0u8; want];
        s.read_exact(&mut got).await.unwrap();
        got
    }

    /// A stream is written as the Python's: its head, then each frame as it
    /// comes; it ends when its frames do, and the connection closes with
    /// the stream and what was kept with it dropped.
    #[tokio::test]
    async fn a_stream_writes_its_head_then_each_frame_until_it_ends() {
        let up = stream_up();
        let mut s = UnixStream::connect(up.server.path()).await.unwrap();
        s.write_all(STREAM_GET).await.unwrap();
        assert_eq!(read_exactly(&mut s, STREAM_HEAD.len()).await, STREAM_HEAD);
        up.tx.send(b"id: 1\n\n".to_vec()).unwrap();
        assert_eq!(read_exactly(&mut s, 7).await, b"id: 1\n\n");
        up.tx.send(b"id: 2\n\n".to_vec()).unwrap();
        drop(up.tx);
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"id: 2\n\n");
        until_dropped(&up.dropped).await;
        up.server.stop().await;
    }

    /// A byte from the client, or its leaving, ends its stream: nothing more
    /// is written, and the stream and what was kept with it are dropped.
    #[tokio::test]
    async fn a_clients_byte_or_leaving_ends_its_stream() {
        for leave in [false, true] {
            let up = stream_up();
            let mut s = UnixStream::connect(up.server.path()).await.unwrap();
            s.write_all(STREAM_GET).await.unwrap();
            read_exactly(&mut s, STREAM_HEAD.len()).await;
            if leave {
                drop(s);
            } else {
                s.write_all(b"x").await.unwrap();
                let mut rest = Vec::new();
                s.read_to_end(&mut rest).await.unwrap();
                assert!(rest.is_empty(), "nothing past the head");
            }
            until_dropped(&up.dropped).await;
            up.server.stop().await;
        }
    }

    /// A client gone while a frame is written to it: the write fails, and
    /// the stream ends with what was kept dropped.
    #[tokio::test]
    async fn a_client_gone_mid_frame_ends_its_stream() {
        let up = stream_up();
        let mut s = UnixStream::connect(up.server.path()).await.unwrap();
        s.write_all(STREAM_GET).await.unwrap();
        read_exactly(&mut s, STREAM_HEAD.len()).await;
        drop(s);
        // Larger than the socket's buffers: the write can't finish into a
        // closed peer.
        up.tx.send(vec![b'x'; 4 << 20]).unwrap();
        until_dropped(&up.dropped).await;
        up.server.stop().await;
    }

    /// The server's stop ends a stream, even one blocked writing a frame
    /// its client isn't reading: the stop completes, and what was kept is
    /// dropped.
    #[tokio::test]
    async fn the_servers_stop_ends_a_stream_even_one_its_client_isnt_reading() {
        let up = stream_up();
        let mut s = UnixStream::connect(up.server.path()).await.unwrap();
        s.write_all(STREAM_GET).await.unwrap();
        read_exactly(&mut s, STREAM_HEAD.len()).await;
        up.tx.send(vec![b'x'; 4 << 20]).unwrap();
        up.server.stop().await;
        until_dropped(&up.dropped).await;
        drop(s);
    }

    /// A client that stops reading loses its stream once a write has taken
    /// `STREAM_WRITE_DEADLINE_MS`: the stream and what was kept with it
    /// are dropped, the server still running.
    #[tokio::test]
    async fn a_client_that_stops_reading_loses_its_stream_at_the_write_deadline() {
        let up = stream_up();
        let mut s = UnixStream::connect(up.server.path()).await.unwrap();
        s.write_all(STREAM_GET).await.unwrap();
        read_exactly(&mut s, STREAM_HEAD.len()).await;
        // Larger than the socket's buffers, and never read: the write waits.
        up.tx.send(vec![b'x'; 4 << 20]).unwrap();
        while up.timer.waiting() == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            up.dropped.load(Ordering::SeqCst),
            0,
            "not before the deadline"
        );
        up.timer
            .advance(Duration::from_millis(STREAM_WRITE_DEADLINE_MS));
        until_dropped(&up.dropped).await;
        drop(s);
        up.server.stop().await;
    }

    /// Bytes past the request count as the client going: the stream ends
    /// right after its head, as the Python's buffered `reader.read(1)`
    /// sees them at once.
    #[tokio::test]
    async fn bytes_past_the_request_end_a_stream_after_its_head() {
        let up = stream_up();
        let mut s = UnixStream::connect(up.server.path()).await.unwrap();
        let mut request = STREAM_GET.to_vec();
        request.push(b'x');
        s.write_all(&request).await.unwrap();
        let mut all = Vec::new();
        s.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, STREAM_HEAD);
        until_dropped(&up.dropped).await;
        up.server.stop().await;
    }

    /// A watch without a connection never sees its client leave nor its
    /// server stop.
    #[tokio::test]
    async fn a_detached_watch_never_resolves() {
        let watch = Watch::detached();
        tokio::select! {
            biased;
            () = watch.departed() => panic!("departed"),
            () = watch.stopping() => panic!("stopping"),
            () = tokio::task::yield_now() => {}
        }
    }

    /// A route that never returns holds the server's stop no longer than
    /// `STOP_GRACE_MS`: then it is dropped and the stop completes.
    #[tokio::test]
    async fn a_stuck_route_holds_the_stop_no_longer_than_its_grace() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FakeClock::new(Duration::from_hours(500_000)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let server = Server::start(
            &dir.path().join("s.sock"),
            Stuck,
            Arc::new(gate::OpenGate),
            Arc::clone(&timer),
        )
        .unwrap();
        let mut s = UnixStream::connect(server.path()).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        // The route is running once only its sleepers are left: none here.
        tokio::task::yield_now().await;
        let stopping = tokio::spawn(server.stop());
        while timer.waiting() == 0 {
            tokio::task::yield_now().await;
        }
        assert!(!stopping.is_finished(), "waits for the route first");
        timer.advance(Duration::from_millis(STOP_GRACE_MS));
        stopping.await.unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "dropped, not answered");
    }

    /// A refused peer is answered before the server could start to read:
    /// no deadline is ever set for its request.
    #[tokio::test]
    async fn a_refused_peer_is_answered_before_any_read_starts() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FakeClock::new(Duration::from_hours(500_000)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let refusing = Arc::new(Recording {
            uid: rustix::process::geteuid().as_raw().wrapping_add(1),
            tier: dir.path().join("t.sock"),
            asked: Mutex::new(Vec::new()),
            published: Mutex::new(Vec::new()),
        });
        let server = Server::start(
            &dir.path().join("s.sock"),
            Echo,
            refusing as Arc<dyn gate::Gate>,
            Arc::clone(&timer),
        )
        .unwrap();
        let mut s = UnixStream::connect(server.path()).await.unwrap();
        let mut answer = Vec::new();
        let waiting = async {
            while timer.waiting() == 0 {
                tokio::task::yield_now().await;
            }
        };
        let answered_first = tokio::select! {
            biased;
            read = s.read_to_end(&mut answer) => read.is_ok(),
            () = waiting => false,
        };
        assert!(answered_first, "it began to read a refused peer's request");
        assert!(
            String::from_utf8(answer)
                .unwrap()
                .starts_with("HTTP/1.1 403 Forbidden\r\n")
        );
        server.stop().await;
    }

    /// The head is read no further than the reader looks: with no blank
    /// line, the server stops reading at `MAX_HEADER + 5` bytes, whatever
    /// more the peer sends.
    #[tokio::test]
    async fn a_head_with_no_end_is_read_no_further_than_its_reach() {
        let up = up();
        let mut s = UnixStream::connect(up.server.path()).await.unwrap();
        let (mut read_half, mut write_half) = s.split();
        let sent = std::sync::atomic::AtomicUsize::new(0);
        let writing = async {
            let chunk = vec![b'a'; 1024];
            // The server stops reading once past its reach; the rest it
            // never takes, so the writes past the socket's buffers block.
            let mut left = 64;
            while left > 0 && write_half.write_all(&chunk).await.is_ok() {
                sent.fetch_add(chunk.len(), std::sync::atomic::Ordering::SeqCst);
                left -= 1;
            }
        };
        let mut answer = Vec::new();
        let reading = read_half.read_to_end(&mut answer);
        tokio::select! {
            () = writing => {}
            _ = reading => {}
        }
        let mut more = Vec::new();
        let _ = read_half.read_to_end(&mut more).await;
        answer.extend(more);
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
        up.server.stop().await;
    }

    #[tokio::test]
    async fn binding_leaves_no_staging_directory() {
        let dir = tempfile::tempdir().unwrap();
        let (_listener, at) = socket::bind(&dir.path().join("s.sock")).unwrap();
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, [at.file_name().unwrap().to_owned()]);
    }

    /// A head's reads never take more than the reader's reach in all.
    #[test]
    fn a_head_is_never_read_past_its_reach() {
        assert_eq!(head_room(0), MAX_HEADER + 5);
        assert_eq!(head_room(MAX_HEADER), 5);
        assert_eq!(head_room(MAX_HEADER + 5), 0);
        assert_eq!(head_room(MAX_HEADER + 99), 0);
        for had in [0, 1, 100, MAX_HEADER, MAX_HEADER + 4] {
            assert_eq!(had + head_room(had), MAX_HEADER + 5);
        }
    }
}
