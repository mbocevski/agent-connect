//! The relay client (`agentconnect.relay`): the WebSocket session to the
//! relay (SPEC §8.2) and its signed REST calls (SPEC §8.1), over the
//! [`Transport`] seam.
//!
//! [`RelayLink`] keeps one authenticated WebSocket up until it is stopped,
//! reconnecting on the [`Backoff`] through the [`Timer`] seam. Frames it
//! receives go to the engine over a channel ([`frame_channel`]) bounded by
//! count ([`FRAME_QUEUE`] frames) and by bytes ([`FRAME_QUEUE_BYTES`] of frame
//! text), in order. While either bound is reached the link stops reading the
//! socket until the engine takes a frame, so a slow engine slows the relay's
//! delivery instead of growing memory (the relay keeps what it hasn't
//! delivered); answers to requests wait with it. A frame longer than
//! [`MAX_FRAME`] is dropped unread by the engine. Each frame carries
//! [`DRAIN_KEY`] (was it queued at the relay before this connection) and
//! [`CONNECTION_KEY`] (which connection it came on), and
//! the relay's `drained` becomes a [`CAUGHT_UP`] frame after the drain.
//! `accepted` and `error` answers go to the [`RelayLink::request`] waiting
//! for their `msg_id` instead. Where the host can ping
//! ([`Connection::traffic`]), a connection that carries nothing from the
//! relay for 20 s is pinged, and dropped when nothing came 20 s after that
//! (in a browser 40 s or more, [`GONE_AFTER_WHOLE_FRAMES`]):
//! a network that goes away often closes nothing. Nothing here crosses into Python or holds the
//! store (spike A's rules 1 and 2): the engine takes the frames.
//!
//! [`RelayRest`] signs each REST request with a fresh, strictly increasing
//! `ts`, and signs again once when a restarting relay says how long to wait.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agentconnect_core::Instance;
use agentconnect_core::clock::Clock;
use agentconnect_core::encoding::{b64, b64_decode};
use serde_json::{Map, Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};

use crate::backoff::Backoff;
use crate::limits::{MAX_PAYLOAD_DEPTH, loads};
use crate::platform::{
    CertificateRefusal, Connection, HttpRequest, Timer, Traffic, Transport, TransportError,
};

/// The longest JSON text a relay takes in one frame (SPEC §8.3, 2 MiB). It fits
/// the largest padded application message (the 1 MiB bucket, about 1.4 MiB once
/// base64url-encoded in an envelope) with room to spare.
pub const SPEC_FRAME_TEXT: usize = 2 << 20;
/// What the relay puts around an envelope it delivers: `{"t":"deliver","env":}`.
pub const DELIVER_WRAPPER: usize = r#"{"t":"deliver","env":}"#.len();
/// The longest frame the link hands to the engine: the longest envelope a relay
/// takes, in its `deliver` frame. A longer one can't come from a relay that
/// keeps SPEC §8.3, so it is dropped (and logged once per connection, by its
/// length), and the relay redelivers what it holds after a reconnect.
pub const MAX_FRAME: usize = SPEC_FRAME_TEXT + DELIVER_WRAPPER;
/// How long to wait for the relay to answer a request, or a step of the
/// handshake. A request that may still be on its way gets longer
/// ([`RelayLink::request`]).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a request may wait after its frame has arrived at the slowest: a
/// second less than usual, so that a small frame on an idle line, which takes
/// milliseconds, gets no longer than [`REQUEST_TIMEOUT`].
const ON_ITS_WAY: Duration = Duration::from_secs(REQUEST_TIMEOUT.as_secs() - 1);
/// How often a request that waits longer than usual looks whether it still
/// has a reason to, besides at the answer to its ping.
const LOOK_FOR_ARRIVAL: Duration = Duration::from_secs(1);
/// The slowest upload a relay accepts by default, in bytes a second. What was
/// handed to a connection has arrived in the time it takes at this rate, or
/// won't.
pub const SLOWEST_UPLOAD: u64 = 4 << 10;
/// How long a connection may take to open.
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the link looks whether its connection still carries anything.
/// It counts these looks, not the time between them: a machine that was
/// asleep, or a clock that was set, moves the time by hours, and a
/// connection must have had the chance to answer before it is dropped.
pub const LOOK_EVERY: Duration = Duration::from_secs(5);
/// Looks without a byte received after which the link pings the relay (20 s).
pub const PING_AFTER: u32 = 4;
/// The same where a ping is a [`PING_FRAME`] and the relay didn't name `ping`
/// at sign-in (5 minutes). An older relay refuses the frame, which is an
/// answer, but counts every refusal as an error.
pub const PING_AFTER_UNNAMED: u32 = 60;
/// Looks without a byte received after the ping, after which the connection
/// is dropped (20 s).
pub const GONE_AFTER: u32 = 4;
/// The same where the host sees whole frames only
/// ([`Traffic::of_whole_frames`]): 40 s, and each connection dropped for want
/// of an answer gives the next one twice as long, up to
/// [`GONE_AFTER_AT_MOST`]. What looked like silence may have been a long
/// message on a slow line, which the relay sends again from its start.
pub const GONE_AFTER_WHOLE_FRAMES: u32 = 8;
/// The longest that wait gets (about 11 minutes).
pub const GONE_AFTER_AT_MOST: u32 = 128;
/// The frame that asks the relay for a sign of life where the host can't send
/// a WebSocket ping (SPEC §8.2). Any frame answers it, the refusal of a relay
/// that doesn't know it included.
pub const PING_FRAME: &str = r#"{"t":"ping"}"#;
/// A good size for the channel of frames to the engine, in frames.
pub const FRAME_QUEUE: usize = 256;
/// The most frame text the channel to the engine holds at once, 16 MiB (eight
/// of the longest frames). The count bound alone would let a relay that sends
/// long frames make a slow engine's node hold [`FRAME_QUEUE`] of them.
pub const FRAME_QUEUE_BYTES: usize = 16 << 20;

/// What goes through the channel: the frame, and the permit for the bytes it
/// holds, which the receiver gives back when the engine takes the frame.
type Queued = (Value, OwnedSemaphorePermit);

/// The sending end of the channel of frames to the engine.
#[derive(Debug, Clone)]
pub struct FrameSender {
    frames: mpsc::Sender<Queued>,
    bytes: Arc<Semaphore>,
    queued: FramesIn,
}

/// The engine's end of the channel of frames.
#[derive(Debug)]
pub struct FrameReceiver {
    frames: mpsc::Receiver<Queued>,
    queued: FramesIn,
}

/// How many frames the link has queued on a channel since it was made
/// (`_frames_in`): an own commit's confirmation waits until the engine has
/// handled as many.
#[derive(Debug, Clone, Default)]
pub struct FramesIn(Arc<std::sync::atomic::AtomicU64>);

impl FramesIn {
    /// The count now.
    #[must_use]
    pub fn get(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn add(&self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl FrameReceiver {
    /// The count of frames queued on this channel, which goes on counting
    /// wherever the receiver is.
    #[must_use]
    pub fn frames_in(&self) -> FramesIn {
        self.queued.clone()
    }

    /// The next frame, or `None` once the link is gone and the channel empty.
    /// Taking it frees its bytes for the link to read more.
    pub async fn recv(&mut self) -> Option<Value> {
        self.frames.recv().await.map(|(frame, _bytes)| frame)
    }

    /// How many frames wait.
    #[must_use]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// Whether none wait.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }
}

/// A channel of frames from the link to the engine, holding at most `frames`
/// frames and `bytes` bytes of frame text (at least [`MAX_FRAME`], so one
/// frame always fits).
#[must_use]
pub fn frame_channel(frames: usize, bytes: usize) -> (FrameSender, FrameReceiver) {
    let (tx, rx) = mpsc::channel(frames);
    let queued = FramesIn::default();
    let sender = FrameSender {
        frames: tx,
        bytes: Arc::new(Semaphore::new(bytes.max(MAX_FRAME))),
        queued: queued.clone(),
    };
    (sender, FrameReceiver { frames: rx, queued })
}

impl FrameSender {
    /// Wait for room for one frame of any length up to [`MAX_FRAME`]: a place
    /// in the channel and the bytes of the longest frame.
    async fn reserve(&self) -> Option<Room<'_>> {
        let place = self.frames.reserve().await.ok()?;
        let bytes = Arc::clone(&self.bytes)
            .acquire_many_owned(u32::try_from(MAX_FRAME).expect("a frame length fits a u32"))
            .await
            .ok()?;
        Some(Room {
            place,
            bytes,
            queued: &self.queued,
        })
    }

    /// Queue `frame` as the link does.
    #[cfg(test)]
    pub(crate) async fn send_for_test(&self, frame: Value) {
        let len = frame.to_string().len();
        self.reserve().await.expect("open").send(frame, len);
    }
}

/// Room reserved in the channel for one frame.
struct Room<'a> {
    place: mpsc::Permit<'a, Queued>,
    bytes: OwnedSemaphorePermit,
    queued: &'a FramesIn,
}

impl Room<'_> {
    /// Queue `frame`, which is `len` bytes of text: the bytes reserved beyond
    /// that go back at once.
    fn send(mut self, frame: Value, len: usize) {
        drop(self.bytes.split(MAX_FRAME.saturating_sub(len)));
        // Counted before it can be taken: whoever reads the count sees
        // every frame already on the channel.
        self.queued.add();
        self.place.send((frame, self.bytes));
    }
}
/// The challenge nonce's length (SPEC §8.2).
pub use agentconnect_core::identity::RELAY_NONCE_LEN as NONCE_LEN;
/// How far ahead of the clock a REST `ts` may run before it is reset.
pub const REST_TS_LEAD_SECS: u64 = 60;
/// The longest wait a restarting relay may ask for before one signed retry.
pub const RESTART_RETRY_MAX_SECS: u64 = 310;
/// Set on every frame handed to the engine: was it queued before this
/// connection (the reconnect drain)?
pub const DRAIN_KEY: &str = "_drain";
/// Set on every frame handed to the engine: the connection it came on.
pub const CONNECTION_KEY: &str = "_connection";
/// Set on every answer handed to a request: how many frames the link had
/// queued for the engine when it came ([`FramesIn`]).
pub const FRAMES_KEY: &str = "_frames";
/// The frame that follows the drain, once the relay says `drained`; never
/// the relay's own.
pub const CAUGHT_UP: &str = "_caught_up";

/// What a relay call ends with, other than an answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    /// The link is down, or dropped before the answer came: send the same
    /// frame again once it is back.
    #[error("not connected: {0}")]
    NotConnected(String),
    /// A request with this `msg_id` is still waiting for its answer. It is
    /// refused, not attached to the first: the caller that holds the first
    /// one gets the answer, and a second wait on the same id would have to
    /// share a waiter that can finish only once. Wait for the first, then
    /// send again only if it ends in [`RelayError::NotConnected`].
    #[error("request pending: {0}")]
    Pending(String),
    /// A signed REST request that wasn't signed or sent: the `ts` it would
    /// use couldn't be stored first, so a restart could sign the same input
    /// again (the Python's store error, raised out of `_ts`). Not the
    /// relay's answer: nothing reached it.
    #[error("ts not kept: {0}")]
    TsNotKept(String),
    /// A signed REST request this runtime couldn't sign (the core refused
    /// the relay host): never sent, and not the relay's answer. Its code is
    /// `bad_request`, as the request would be; a caller that acts on the
    /// relay's answers (an invite's revocation) tells it apart, as the
    /// Python's signing raises a `CoreError` rather than a `RelayError`.
    #[error("not signed: {0}")]
    NotSigned(String),
    /// The relay's URL isn't one this runtime connects to: nothing was
    /// sent. The text names its scheme, host and port only.
    #[error("bad_relay_url: {0}")]
    BadUrl(String),
    /// The relay's `error` frame, or a REST error (SPEC §8.4). It holds no
    /// text of the relay's.
    #[error("{}", told(*.code, *.why))]
    Refused {
        /// The error code.
        code: RelayCode,
        /// What the relay's detail meant, where the runtime acts on it, or
        /// why the relay couldn't be asked.
        why: Option<Why>,
        /// The group's epoch now, on an epoch conflict.
        current_epoch: Option<u64>,
        /// Seconds until a retry, when the relay says (REST).
        retry_after: Option<u64>,
    },
}

/// SPEC 8.4's error codes: all that a relay's `code` can say.
pub const RELAY_CODES: [&str; 13] = [
    "auth_failed",
    "epoch_conflict",
    "not_member",
    "unknown_group",
    "invite_not_open",
    "door_not_open",
    "rate_limited",
    "too_large",
    "quota_exceeded",
    "storage_full",
    "over_budget",
    "bad_request",
    "internal",
];

/// The frame types a relay sends (SPEC §8.2).
const FRAME_TYPES: [&str; 8] = [
    "challenge",
    "ready",
    "accepted",
    "error",
    "deliver",
    "queue_overflow",
    "drained",
    "pong",
];

/// A frame's type as it may be logged: one the SPEC has, or `other`.
pub(crate) fn known_type(t: &str) -> &'static str {
    FRAME_TYPES
        .iter()
        .find(|known| **known == t)
        .copied()
        .unwrap_or("other")
}

/// The code of a relay's refusal: one the runtime knows, or `other`.
///
/// The relay is untrusted and words its refusals itself. Its text ends here:
/// this type holds only the runtime's own strings, so a code can go to the
/// log, an event, the agent or the human as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RelayCode(&'static str);

impl RelayCode {
    /// The relay couldn't be asked: the client's own code, never the relay's.
    pub const UNREACHABLE: Self = Self("relay_unreachable");
    /// The relay's answer was no answer: the client's own code.
    pub const BAD_RESPONSE: Self = Self("bad_response");
    /// The relay failed, or refused with no code.
    pub const INTERNAL: Self = Self("internal");
    /// Any code SPEC 8.4 doesn't list.
    pub const OTHER: Self = Self("other");

    /// The code a relay answered with. The client's own codes are not a
    /// relay's to use: they are `other` too.
    #[must_use]
    pub fn from_relay(code: &str) -> Self {
        RELAY_CODES
            .iter()
            .find(|known| **known == code)
            .map_or(Self::OTHER, |known| Self(known))
    }

    /// The code: always one of the runtime's own strings.
    #[must_use]
    pub const fn known(self) -> &'static str {
        self.0
    }

    /// What a person or an agent is told of the refusal.
    #[must_use]
    pub fn told(self) -> String {
        match self {
            Self::UNREACHABLE => "the relay can't be reached".into(),
            Self::BAD_RESPONSE => "the relay's answer can't be read".into(),
            Self(code) => format!("the relay refused the request ({code})"),
        }
    }
}

/// A code the runtime holds already: the client's own, or as
/// [`RelayCode::from_relay`].
impl From<&str> for RelayCode {
    fn from(code: &str) -> Self {
        [Self::UNREACHABLE, Self::BAD_RESPONSE]
            .into_iter()
            .find(|own| own.0 == code)
            .unwrap_or_else(|| Self::from_relay(code))
    }
}

impl std::ops::Deref for RelayCode {
    type Target = str;

    fn deref(&self) -> &str {
        self.0
    }
}

impl std::fmt::Display for RelayCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl PartialEq<&str> for RelayCode {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// What a relay's `detail` says beyond its code, where the runtime acts on
/// it. The detail itself is the relay's text and goes no further.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// `rate_limited` before the relay read the frame (SPEC 8.2): nothing
    /// was charged or delivered (`NOT_PROCESSED`).
    NotProcessed,
    /// `bad_request`: what was to be registered already is.
    AlreadyExists,
    /// `bad_request`: the expiry isn't one the relay takes.
    Expiry,
    /// `relay_unreachable`: the relay's certificate was refused. The code
    /// stays that of a relay that gave no answer: what is tried again after
    /// one is tried again after the other.
    Certificate(CertificateRefusal),
}

/// What a person or an agent is told of a refusal.
fn told(code: RelayCode, why: Option<Why>) -> String {
    match why {
        Some(Why::Certificate(refusal)) => {
            format!("the relay's certificate was refused: {}", refusal.told())
        }
        _ => code.told(),
    }
}

/// Logs why the relay's certificate was refused: once for each reason until
/// a connection gets past it, however often one is tried.
#[derive(Debug, Default)]
struct CertificateLog(Mutex<Option<CertificateRefusal>>);

impl CertificateLog {
    /// A try on `connection` ended in `failure`, or got through.
    fn tried(&self, connection: &'static str, failure: Option<&TransportError>) {
        let mut last = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match failure {
            None => *last = None,
            Some(TransportError::Certificate(refusal)) if *last != Some(*refusal) => {
                *last = Some(*refusal);
                let reason = refusal.reason();
                tracing::warn!(connection, reason, "relay_certificate_refused");
            }
            Some(_) => {}
        }
    }
}

impl Why {
    fn of(code: RelayCode, detail: &str) -> Option<Self> {
        match code.known() {
            "rate_limited" if matches!(detail, "frame rate exceeded" | "send rate exceeded") => {
                Some(Self::NotProcessed)
            }
            "bad_request" if detail.contains("already exists") => Some(Self::AlreadyExists),
            "bad_request" if detail.contains("expires_at") => Some(Self::Expiry),
            _ => None,
        }
    }
}

/// The host of a URL's `host:port`, an IPv6 address without its brackets.
fn host_of(host_port: &str) -> &str {
    match host_port.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => host_port.split(':').next().unwrap_or_default(),
    }
}

/// Whether `host` is this machine, as the Python runtime's config decides
/// it for a plain `ws://` relay.
fn loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

/// `url` is `secure://host…`, or `plain://host…` with a loopback host (as
/// `agentconnect.config` requires of a relay URL): never plain text to a
/// relay off this machine. A URL with a user name or password is refused, as
/// neither would be sent, and so is one with an `@` anywhere, or with a `%`
/// in its host.
///
/// # Errors
///
/// [`RelayError::BadUrl`].
pub fn check_relay_url(url: &str, secure: &str, plain: &str) -> Result<(), RelayError> {
    // The URL's userinfo, path and query never go into the error: only its
    // scheme, host and port.
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(RelayError::BadUrl("not a URL".into()));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    // An @ after the authority: a password with a / in it, cut in two. A %
    // may encode an @, and a wide one may stand for it.
    let shown =
        if rest[authority.len()..].contains('@') || rest.contains(['%', '\u{fe6b}', '\u{ff20}']) {
            "<redacted>"
        } else {
            host_port
        };
    let bad = |why: &str| Err(RelayError::BadUrl(format!("{why}: {scheme}://{shown}")));
    let host = host_of(host_port);
    if host.is_empty() {
        return bad("no host");
    }
    if scheme == secure || (scheme == plain && loopback(host)) {
        // Anywhere: a password with a `/` in it puts its @ after the host.
        if url.contains('@') {
            return bad("a user name or password, or an @, isn't supported");
        }
        // One encoded whole, or an IPv6 zone.
        if authority.contains('%') {
            return bad("a % in the host isn't supported");
        }
        Ok(())
    } else if scheme == plain {
        bad(&format!(
            "plain {plain}:// is only allowed for a loopback relay"
        ))
    } else {
        bad(&format!("must be {secure}:// (or {plain}:// on loopback)"))
    }
}

impl RelayError {
    /// The relay's own refusal, with the `code` and `detail` it gave.
    #[must_use]
    pub fn answered(code: &str, detail: &str) -> Self {
        let code = RelayCode::from_relay(code);
        Self::Refused {
            code,
            why: Why::of(code, detail),
            current_epoch: None,
            retry_after: None,
        }
    }

    /// The client's: no usable answer.
    pub(crate) fn unanswered(code: RelayCode) -> Self {
        Self::Refused {
            code,
            why: None,
            current_epoch: None,
            retry_after: None,
        }
    }

    /// `what` failed, and why: by the code, or by what was wrong with the
    /// relay's certificate.
    pub(crate) fn failing(&self, what: &str) -> String {
        match self {
            Self::Refused {
                why: Some(Why::Certificate(_)),
                ..
            } => format!("{what}: {self}"),
            _ => format!("{what} ({})", self.code()),
        }
    }

    /// The error code: the relay's, or `not_connected`.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadUrl(_) => "bad_relay_url",
            Self::NotConnected(_) => "not_connected",
            Self::Pending(_) => "request_pending",
            Self::TsNotKept(_) => "ts_not_kept",
            Self::NotSigned(_) => "bad_request",
            Self::Refused { code, .. } => code.known(),
        }
    }
}

fn unix_seconds(clock: &dyn Clock) -> u64 {
    clock
        .now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Resolves after `by` on `timer` (on the runtime's clock).
async fn after<M: Timer>(timer: &M, clock: &dyn Clock, by: Duration) {
    timer.sleep_until(clock.now() + by).await;
}

/// Resolves when a connection is due for a look. On the timer's own time,
/// and nothing waits on the timer until this is polled: a link that can't
/// ping never looks.
async fn next_look<M: Timer>(timer: &M) {
    timer.guard_until(timer.now() + LOOK_EVERY).await;
}

/// Resolves once a ping sent after the first `asked` ones is answered; never
/// where there is none to wait for.
async fn ping_answered(asked: Option<(u64, Traffic)>) {
    match asked {
        Some((pings, traffic)) => traffic.answered_after(pings).await,
        None => std::future::pending().await,
    }
}

/// Resolves once the link is stopped (the guard `wait_for` returns is
/// dropped here, so the future stays `Send`).
async fn until_stopped(stopped: &mut watch::Receiver<bool>) {
    let _ = stopped.wait_for(|s| *s).await;
}

/// A frame to write, and who to tell once it is written.
struct Outbound {
    /// The frame, or none for a ping.
    frame: Option<String>,
    /// Told how many pings had been sent before it: the answer to a later one
    /// shows that it has arrived.
    written: oneshot::Sender<Result<u64, RelayError>>,
    /// Its mark ([`Link::handed_over`]).
    mark: Duration,
}

/// A request waiting for its answer, and which call of `request` it is: the
/// call removes its own entry when it ends, never one that a later call put
/// under the same `msg_id` (the link went down and the frame was sent again).
struct Waiter {
    request: u64,
    /// Its frame's mark ([`Link::handed_over`]).
    mark: Duration,
    answer: oneshot::Sender<Result<Value, RelayError>>,
}

type Pending = HashMap<String, Waiter>;

/// A request's entry in `pending`, removed when the request ends however it
/// ends: answered, timed out, or its future dropped (an outer timeout, a
/// shutdown, an aborted task), so that a resend of the same `msg_id` isn't
/// refused as pending until the link drops. Only its own entry: after a
/// drop, the same frame may have been sent again, and that entry is not
/// this one's.
struct Registered<'a> {
    link: &'a Mutex<Link>,
    msg_id: &'a str,
    request: u64,
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        let mut link = self.link.lock().unwrap_or_else(PoisonError::into_inner);
        if link
            .pending
            .get(self.msg_id)
            .is_some_and(|w| w.request == self.request)
        {
            link.pending.remove(self.msg_id);
        }
    }
}

/// What a relay may take beyond the rest of SPEC §8.2, as its `ready` names
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feature {
    /// The `resync_request` envelope (SPEC §8.3).
    ResyncRequest,
    /// The [`PING_FRAME`].
    Ping,
}

impl Feature {
    const ALL: [Self; 2] = [Self::ResyncRequest, Self::Ping];

    /// Its name on the wire.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::ResyncRequest => "resync_request",
            Self::Ping => "ping",
        }
    }

    /// The known ones that `ready` names. The rest is left out here, so a
    /// name the relay makes up gets no further.
    fn named_in(ready: &Value) -> Vec<Self> {
        let named = ready.get("features").and_then(Value::as_array);
        let is_named = |f: &Self| named.is_some_and(|n| n.iter().any(|v| v == f.name()));
        Self::ALL.into_iter().filter(is_named).collect()
    }
}

#[derive(Default)]
struct Link {
    /// The current connection's writer, while it is up.
    outbound: Option<mpsc::UnboundedSender<Outbound>>,
    /// Requests waiting for their answer, by `msg_id`: at most one for each.
    pending: Pending,
    /// The number the next request gets (see [`Waiter`]).
    requests: u64,
    /// Connections made so far.
    connections: u64,
    /// Until the relay's `drained`: the reconnect drain.
    draining: bool,
    /// When the relay was last heard ([`RelayLink::heard`]).
    heard: Option<SystemTime>,
    /// Looks the next connection gives an answer, where that isn't
    /// [`GONE_AFTER`] ([`GONE_AFTER_WHOLE_FRAMES`]).
    patience: Option<u32>,
    /// What the relay takes on this connection ([`RelayLink::supports`]).
    features: Vec<Feature>,
    /// What moves on the current connection, where the host can ping.
    traffic: Option<Traffic>,
    /// The relay answers a ping, and knows it if it is a frame.
    answers_pings: bool,
    /// A ping waits behind the frames to be written.
    ping_queued: bool,
    /// When all that was handed to the connection has arrived, at the slowest
    /// ([`SLOWEST_UPLOAD`]), on [`Timer::running`]'s time, if nothing is known
    /// to have arrived sooner: each frame's mark is where this stood once it
    /// was handed over. Marks only grow, and none ever changes; what did
    /// arrive sooner is in `sooner`. Acks don't count: the relay decides how
    /// many there are.
    handed_over: Duration,
    /// The mark of the last frame written.
    written: Duration,
    /// How much sooner than their marks the frames arrive, as far as answers
    /// have shown.
    sooner: Duration,
    /// The pings that wait for their answer, by number, each with the mark of
    /// the last frame written before it.
    asked: VecDeque<(u64, Duration)>,
    /// Since when nothing is read, as the engine is full, on the same time.
    full_since: Option<Duration>,
}

impl Link {
    /// The frame with `mark` had arrived by `now`, and so had what was sent
    /// before it.
    fn arrived(&mut self, mark: Duration, now: Duration) {
        self.sooner = self.sooner.max(mark.saturating_sub(now));
    }

    /// The same for the pings answered since the last call.
    fn arrived_before_pings(&mut self, now: Duration) {
        let answered = self.traffic.as_ref().map_or(0, Traffic::answered);
        while let Some((_, mark)) = self.asked.pop_front_if(|(ping, _)| *ping <= answered) {
            self.arrived(mark, now);
        }
    }

    /// The relay answered the oldest [`PING_FRAME`] still waiting: whether
    /// there was one.
    fn ping_answered(&self) -> bool {
        let Some(traffic) = self.traffic.as_ref().filter(|t| t.whole_frames()) else {
            return false;
        };
        let waits = traffic.answered() < traffic.pings();
        if waits {
            traffic.answered_up_to(traffic.answered() + 1);
        }
        waits
    }
}

/// Where a frame from the relay goes.
enum Route {
    /// To the engine.
    Engine(Value),
    /// To the request waiting for this answer.
    Answer(oneshot::Sender<Result<Value, RelayError>>, Value),
    /// Nowhere: it isn't JSON.
    Unparsable,
    /// Nowhere.
    Dropped,
}

/// Why a handshake or a connection ended.
#[derive(Debug)]
enum Down {
    Stopped,
    Kicked,
    /// No connection was made.
    ConnectFailed,
    /// The relay's certificate was refused.
    CertificateRefused,
    ConnectTimeout,
    /// The relay didn't take the signed answer, or gave none (SPEC §8.2).
    HandshakeFailed,
    /// The relay closed the connection.
    Closed,
    /// The connection broke.
    Lost,
    /// Nothing came from the relay, not even the answer to a ping, or the
    /// network took nothing of a frame being written.
    Silent,
}

impl Down {
    /// Why, as it is logged: a word of ours, never the transport's error,
    /// whose text can hold a URL. A stop is no drop.
    fn reason(&self) -> Option<&'static str> {
        match self {
            Self::Stopped => None,
            Self::Kicked => Some("kicked"),
            Self::ConnectFailed => Some("connect_failed"),
            Self::CertificateRefused => Some("certificate_refused"),
            Self::ConnectTimeout => Some("connect_timeout"),
            Self::HandshakeFailed => Some("handshake_failed"),
            Self::Closed => Some("closed"),
            Self::Lost => Some("connection_lost"),
            Self::Silent => Some("no_answer"),
        }
    }
}

/// What a look at a connection says to do.
#[derive(Debug, PartialEq, Eq)]
enum Look {
    Wait,
    Ping,
    Gone,
}

/// Looks without anything received after which to ping: rarely if the ping
/// is a frame that the relay didn't name at sign-in.
fn ping_after(traffic: &Traffic, names_ping: bool) -> u32 {
    if traffic.whole_frames() && !names_ping {
        PING_AFTER_UNNAMED
    } else {
        PING_AFTER
    }
}

/// Whether a connection still carries anything from the relay. A network
/// that goes away without closing the connection (a cable, a sleeping
/// laptop, a NAT that forgot it) leaves a socket that reads nothing for good.
///
/// Every byte received is a sign of life, not only the answer to the ping:
/// that answer waits behind whatever the relay is sending, and a long message
/// on a slow line can take longer than the ping is given. Where only whole
/// frames show, that message shows too late, and the ping is given longer.
/// There the ping itself also waits behind what was sent before it, unseen, so
/// it is given at least the time in which that has arrived
/// ([`SLOWEST_UPLOAD`]).
struct Silence {
    traffic: Traffic,
    /// Looks without anything received after which to ping.
    after: u32,
    /// Looks the ping is given for its answer.
    given: u32,
    /// The bytes received at the last look.
    received: u64,
    /// When the last look was.
    looked: SystemTime,
    /// Looks in a row that found nothing new, since the ping if one waits
    /// for its answer.
    looks: u32,
    /// A ping waits for its answer.
    pinged: bool,
    /// When what was sent before that ping has arrived, at the slowest, on
    /// [`Timer::running`]'s time; zero where the host sees what leaves.
    arrived_by: Duration,
}

impl Silence {
    fn new(traffic: Traffic, after: u32, given: Option<u32>, now: SystemTime) -> Self {
        Self {
            received: traffic.received(),
            after,
            given: given.unwrap_or_else(|| Self::first(&traffic)),
            traffic,
            looked: now,
            looks: 0,
            pinged: false,
            arrived_by: Duration::ZERO,
        }
    }

    /// What a ping is given at first, and again once one was answered.
    fn first(traffic: &Traffic) -> u32 {
        if traffic.whole_frames() {
            GONE_AFTER_WHOLE_FRAMES
        } else {
            GONE_AFTER
        }
    }

    /// What the next connection gives a ping after this one had no answer.
    fn next(&self) -> u32 {
        if self.traffic.whole_frames() {
            (self.given * 2).min(GONE_AFTER_AT_MOST)
        } else {
            self.given
        }
    }

    /// Start again: the link didn't read for a while (the engine was busy),
    /// so nothing could show.
    fn restart(&mut self, now: SystemTime) {
        let answered = self.pinged && self.traffic.received() != self.received;
        let given = (!answered).then_some(self.given);
        *self = Self::new(self.traffic.clone(), self.after, given, now);
    }

    /// Look at the connection, [`LOOK_EVERY`] after the last time. `running`
    /// and `arrived_by`, when what was written has arrived at the slowest, are on
    /// [`Timer::running`]'s time.
    fn look(&mut self, now: SystemTime, running: Duration, arrived_by: Duration) -> Look {
        // The clock moved much further than the timer waited: the machine
        // slept, most likely. The connection may be long gone, so ask.
        let slept = now
            .duration_since(self.looked)
            .is_ok_and(|gone| gone >= LOOK_EVERY * self.after);
        self.looked = now;
        let received = self.traffic.received();
        if received == self.received {
            self.looks += 1;
        } else {
            if self.pinged {
                self.given = Self::first(&self.traffic);
            }
            self.received = received;
            self.looks = 0;
            self.pinged = false;
        }
        if self.pinged {
            if self.looks >= self.given && running >= self.arrived_by {
                return Look::Gone;
            }
        } else if slept || self.looks >= self.after {
            self.looks = 0;
            self.pinged = true;
            if self.traffic.whole_frames() {
                self.arrived_by = arrived_by;
            }
            return Look::Ping;
        }
        Look::Wait
    }
}

/// When the relay was last heard ([`RelayLink::heard`]), from the bytes
/// received at each look. Not part of [`Silence`], which every frame starts
/// again: after a sleep, that would count what had arrived before it as heard
/// at the wake-up, and on a busy connection it would find nothing new.
struct Hearing {
    traffic: Traffic,
    /// The bytes received at the last look, and when that was.
    received: u64,
    looked: SystemTime,
}

impl Hearing {
    fn new(traffic: Traffic, now: SystemTime) -> Self {
        Self {
            received: traffic.received(),
            traffic,
            looked: now,
        }
    }

    /// Whether something came since the last look, and when that was: it came
    /// after that, however long ago now. What has arrived is read before the
    /// look, so nothing from before a sleep is left for the next one.
    fn look(&mut self, now: SystemTime) -> Option<SystemTime> {
        let received = self.traffic.received();
        let heard = (received != self.received).then_some(self.looked);
        (self.received, self.looked) = (received, now);
        heard
    }
}

/// A delay in seconds, to the millisecond, as it is logged.
fn logged_secs(delay: Duration) -> f64 {
    (delay.as_secs_f64() * 1000.0).round() / 1000.0
}

/// One authenticated WebSocket to the relay, kept up until [`RelayLink::stop`].
pub struct RelayLink<T: Transport, M: Timer> {
    url: String,
    host: String,
    instance: Arc<Instance>,
    clock: Arc<dyn Clock>,
    timer: Arc<M>,
    transport: Arc<T>,
    frames: FrameSender,
    backoff: Mutex<Backoff>,
    link: Mutex<Link>,
    connected: watch::Sender<bool>,
    stop: watch::Sender<bool>,
    kick: watch::Sender<u64>,
    certificate: CertificateLog,
}

impl<T: Transport, M: Timer> std::fmt::Debug for RelayLink<T, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayLink")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl<T: Transport + 'static, M: Timer + 'static> RelayLink<T, M> {
    /// A link to the relay at `url` (`wss://host/v0/ws`) for `instance`,
    /// whose relay host (SPEC §8.1.1) is `host`. Frames go to `frames`, a
    /// bounded channel (see the module docs; [`frame_channel`] makes one).
    ///
    /// # Errors
    ///
    /// `bad_relay_url` unless `url` is `wss://`, or `ws://` on loopback.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        url: impl Into<String>,
        host: impl Into<String>,
        instance: Arc<Instance>,
        clock: Arc<dyn Clock>,
        timer: Arc<M>,
        transport: Arc<T>,
        backoff: Backoff,
        frames: FrameSender,
    ) -> Result<Self, RelayError> {
        let url = url.into();
        check_relay_url(&url, "wss", "ws")?;
        Ok(Self {
            url,
            host: host.into(),
            instance,
            clock,
            timer,
            transport,
            frames,
            backoff: Mutex::new(backoff),
            link: Mutex::new(Link::default()),
            connected: watch::Sender::new(false),
            stop: watch::Sender::new(false),
            kick: watch::Sender::new(0),
            certificate: CertificateLog::default(),
        })
    }

    fn link(&self) -> std::sync::MutexGuard<'_, Link> {
        self.link.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the link is up (authenticated).
    #[must_use]
    pub fn connected(&self) -> bool {
        *self.connected.borrow()
    }

    /// Whether the link is up, as it changes: a worker that waits for a
    /// reconnect (the group timer's revocations) wakes on it.
    #[must_use]
    pub fn connected_changes(&self) -> watch::Receiver<bool> {
        self.connected.subscribe()
    }

    /// Whether the relay takes `feature` on the connection that is up. No
    /// connection, no feature: the next relay may be an older one.
    #[must_use]
    pub fn supports(&self, feature: Feature) -> bool {
        self.link().features.contains(&feature)
    }

    /// How many connections the link has made.
    #[must_use]
    pub fn connections(&self) -> u64 {
        self.link().connections
    }

    /// A new connection without a transport: what the node acks on it since
    /// the last call.
    #[cfg(test)]
    pub(crate) fn connects_for_test(&self) -> impl FnMut() -> Vec<String> + 'static {
        let (tx, mut rx) = mpsc::unbounded_channel::<Outbound>();
        let mut link = self.link();
        link.outbound = Some(tx);
        link.draining = true;
        link.connections += 1;
        move || {
            let mut acked = Vec::new();
            while let Ok(sent) = rx.try_recv() {
                let frame = sent.frame.expect("no pings here");
                let frame: Value = serde_json::from_str(&frame).expect("a frame");
                let ack = frame["msg_id"].as_str().filter(|_| frame["t"] == "ack");
                acked.extend(ack.map(str::to_owned));
            }
            acked
        }
    }

    /// The link counts as up, without a transport.
    #[cfg(test)]
    pub(crate) fn up_for_test(&self) {
        self.link().connections += 1;
        self.connected.send_replace(true);
    }

    /// The frame `raw` from the relay, as the node gets it.
    #[cfg(test)]
    pub(crate) fn receives_for_test(&self, raw: &str) -> Option<Value> {
        match self.route(raw) {
            Route::Engine(frame) => Some(frame),
            _ => None,
        }
    }

    /// Whether the current connection is still in its reconnect drain.
    #[must_use]
    pub fn draining(&self) -> bool {
        self.link().draining
    }

    /// When the relay was last heard, at the latest: as the link connected,
    /// or the look before the one that found new bytes ([`LOOK_EVERY`]). An
    /// idle connection is pinged, so this stays within half a minute of now
    /// while the relay answers. A machine that slept wakes with its link
    /// still up and this as it was, where the clock says days later. `None`
    /// where the host can't ping, and before the first connect.
    #[must_use]
    pub fn heard(&self) -> Option<SystemTime> {
        self.link().heard
    }

    /// Resolves once the link is up.
    pub async fn wait_connected(&self) {
        let mut up = self.connected.subscribe();
        let _ = up.wait_for(|c| *c).await;
    }

    /// Connect, serve and reconnect until [`RelayLink::stop`].
    pub async fn run(&self) {
        let mut stopped = self.stop.subscribe();
        while !*stopped.borrow() {
            let ended = self.connect_and_serve().await;
            self.down();
            if let Some(reason) = ended.reason() {
                tracing::info!(reason, "relay_disconnected");
            }
            if *stopped.borrow() {
                break;
            }
            let delay = self
                .backoff
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .next_duration();
            let secs = logged_secs(delay);
            tracing::info!(delay = secs, "relay_reconnect_scheduled");
            tokio::select! {
                () = after(self.timer.as_ref(), self.clock.as_ref(), delay) => {}
                () = until_stopped(&mut stopped) => break,
            }
        }
        self.down();
    }

    async fn connect_and_serve(&self) -> Down {
        let mut stopped = self.stop.subscribe();
        let opened = tokio::select! {
            r = self.transport.connect(&self.url) => r,
            () = after(self.timer.as_ref(), self.clock.as_ref(), OPEN_TIMEOUT) => return Down::ConnectTimeout,
            () = until_stopped(&mut stopped) => return Down::Stopped,
        };
        self.certificate.tried("websocket", opened.as_ref().err());
        let mut conn = match opened {
            Ok(conn) => conn,
            Err(TransportError::Certificate(_)) => return Down::CertificateRefused,
            Err(_) => return Down::ConnectFailed,
        };
        let authed = tokio::select! {
            r = self.authenticate(&mut conn) => r,
            () = until_stopped(&mut stopped) => return Down::Stopped,
        };
        let Ok(features) = authed else {
            return Down::HandshakeFailed;
        };
        let names_ping = features.contains(&Feature::Ping);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut kicked = self.kick.subscribe();
        kicked.mark_unchanged();
        let connections = {
            let mut link = self.link();
            link.outbound = Some(tx);
            link.draining = true;
            link.traffic = conn.traffic();
            link.answers_pings = names_ping
                || link
                    .traffic
                    .as_ref()
                    .is_some_and(|traffic| !traffic.whole_frames());
            link.ping_queued = false;
            link.handed_over = Duration::ZERO;
            link.written = Duration::ZERO;
            link.sooner = Duration::ZERO;
            link.asked.clear();
            link.full_since = Some(self.timer.running());
            link.connections += 1;
            link.features = features;
            link.heard = conn.traffic().map(|_| self.timer.now());
            link.connections
        };
        self.backoff
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reset();
        tracing::info!(connections, "relay_connected");
        self.connected.send_replace(true);
        self.serve(&mut conn, names_ping, &mut rx, &mut kicked, &mut stopped)
            .await
    }

    /// Carry frames both ways until the connection ends, and say why it did.
    /// `names_ping`: the relay said that it knows [`PING_FRAME`].
    async fn serve(
        &self,
        conn: &mut T::Conn,
        names_ping: bool,
        rx: &mut mpsc::UnboundedReceiver<Outbound>,
        kicked: &mut watch::Receiver<u64>,
        stopped: &mut watch::Receiver<bool>,
    ) -> Down {
        // A slot in the engine's channel, reserved before the socket is read:
        // while the engine is full only the read waits, and writes go on.
        let mut slot: Option<Room<'_>> = None;
        // The engine dropped its end: its frames are dropped from then on.
        let mut engine_gone = false;
        // A frame longer than a relay sends was dropped on this connection.
        let mut too_long_logged = false;
        // So was one that isn't JSON.
        let mut unparsable_logged = false;
        // Only where the host can ping (see `Connection::traffic`).
        let traffic = conn.traffic();
        let mut silence = traffic.clone().map(|traffic| {
            let after = ping_after(&traffic, names_ping);
            Silence::new(traffic, after, self.link().patience, self.timer.now())
        });
        let mut hearing = traffic
            .clone()
            .map(|traffic| Hearing::new(traffic, self.timer.now()));
        let look = || next_look(self.timer.as_ref());
        let mut due = std::pin::pin!(look());
        loop {
            // A connection reads and writes with `&mut`: each turn waits for
            // either, and a read cut short by a write is read again next turn
            // (`Connection::recv` must be cancel-safe; so is `reserve`).
            let can_read = slot.is_some() || engine_gone;
            tokio::select! {
                biased;
                () = until_stopped(stopped) => return Down::Stopped,
                _ = kicked.changed() => return Down::Kicked,
                out = rx.recv() => {
                    let Some(out) = out else { return Down::Lost };
                    let put = self.put(conn, out, traffic.as_ref(), kicked, stopped);
                    if let Err(down) = put.await {
                        return down;
                    }
                }
                reserved = self.frames.reserve(), if !can_read => match reserved {
                    Some(room) => {
                        slot = Some(room);
                        self.link().full_since = None;
                        if let Some(silence) = &mut silence {
                            silence.restart(self.timer.now());
                        }
                    }
                    None => engine_gone = true,
                },
                got = conn.recv(), if can_read => match got {
                    Ok(Some(raw)) if raw.len() > MAX_FRAME => {
                        // Not what a relay that keeps SPEC §8.3 sends: dropped
                        // unread, and said once per connection (its length
                        // only, never what it holds).
                        if !too_long_logged {
                            too_long_logged = true;
                            tracing::warn!(length = raw.len(), max = MAX_FRAME, "relay_frame_too_long");
                        }
                    }
                    Ok(Some(raw)) => match self.route(&raw) {
                        Route::Engine(frame) => {
                            if let Some(room) = slot.take() {
                                room.send(frame, raw.len());
                                self.link().full_since = Some(self.timer.running());
                            }
                        }
                        Route::Answer(waiter, frame) => {
                            let _ = waiter.send(Ok(frame));
                        }
                        Route::Unparsable => {
                            // Once per connection: the relay chooses how
                            // many it sends.
                            if !unparsable_logged {
                                unparsable_logged = true;
                                tracing::warn!("relay_frame_unparsable");
                            }
                        }
                        Route::Dropped => {}
                    },
                    Ok(None) => return Down::Closed,
                    Err(_) => return Down::Lost,
                },
                // Last: what has arrived is read before the connection is
                // judged. Not while the engine is full, as nothing is read.
                () = &mut due, if can_read && silence.is_some() => {
                    due.set(look());
                    let now = self.timer.now();
                    if let Some(at) = hearing.as_mut().and_then(|h| h.look(now)) {
                        self.link().heard = Some(at);
                    }
                    let Some(silence) = silence.as_mut() else { continue };
                    let running = self.timer.running();
                    let arrived_by = {
                        let mut link = self.link();
                        link.arrived_before_pings(running);
                        link.written.saturating_sub(link.sooner)
                    };
                    let look = silence.look(now, running, arrived_by);
                    self.link().patience = Some(silence.given);
                    match look {
                        Look::Gone => {
                            self.link().patience = Some(silence.next());
                            return Down::Silent;
                        }
                        Look::Ping => {
                            if let Err(down) =
                                self.ping(conn, traffic.as_ref(), kicked, stopped).await
                            {
                                return down;
                            }
                        }
                        Look::Wait => {}
                    }
                }
            }
        }
    }

    /// Write what was queued, and tell who waits for it, or why the
    /// connection ends instead.
    async fn put(
        &self,
        conn: &mut T::Conn,
        out: Outbound,
        traffic: Option<&Traffic>,
        kicked: &mut watch::Receiver<u64>,
        stopped: &mut watch::Receiver<bool>,
    ) -> Result<(), Down> {
        let Some(frame) = out.frame else {
            self.link().ping_queued = false;
            return self.ping(conn, traffic, kicked, stopped).await;
        };
        let pings = traffic.map_or(0, Traffic::pings);
        // Cut off, the frame may be out in part: nothing more can be written
        // on this connection, so it ends.
        let sent = self
            .wrote(traffic, kicked, stopped, conn.send(frame))
            .await?;
        let failed = sent.is_err();
        self.link().written = out.mark;
        let sent = sent.map_err(|e| RelayError::NotConnected(e.to_string()));
        let _ = out.written.send(sent.map(|()| pings));
        if failed { Err(Down::Lost) } else { Ok(()) }
    }

    /// Ping the relay, or why the connection ends instead.
    async fn ping(
        &self,
        conn: &mut T::Conn,
        traffic: Option<&Traffic>,
        kicked: &mut watch::Receiver<u64>,
        stopped: &mut watch::Receiver<bool>,
    ) -> Result<(), Down> {
        self.wrote(traffic, kicked, stopped, conn.ping())
            .await?
            .map_err(|_| Down::Lost)?;
        if let Some(traffic) = traffic {
            let mut link = self.link();
            let written = link.written;
            link.asked.push_back((traffic.pings(), written));
        }
        Ok(())
    }

    /// `write` to its end, or why the connection ends instead: a stop, a
    /// kick, or a network that has taken nothing for as long as a silent
    /// connection is given (where the host counts, [`Connection::traffic`]).
    /// A long frame on a slow line goes on for as long as it moves. Nothing
    /// is read meanwhile: a connection reads and writes with `&mut`.
    async fn wrote<F: Future>(
        &self,
        traffic: Option<&Traffic>,
        kicked: &mut watch::Receiver<u64>,
        stopped: &mut watch::Receiver<bool>,
        write: F,
    ) -> Result<F::Output, Down> {
        let mut write = std::pin::pin!(write);
        let mut written = traffic.map(Traffic::written);
        let mut looks = 0;
        while looks < PING_AFTER + GONE_AFTER {
            tokio::select! {
                biased;
                done = &mut write => return Ok(done),
                () = until_stopped(stopped) => return Err(Down::Stopped),
                _ = kicked.changed() => return Err(Down::Kicked),
                () = next_look(self.timer.as_ref()), if traffic.is_some() => {
                    let now = traffic.map(Traffic::written);
                    looks = if now == written { looks + 1 } else { 0 };
                    written = now;
                }
            }
        }
        Err(Down::Silent)
    }

    /// SPEC §8.2: the challenge, the signed answer and `ready` for this
    /// mailbox. Anything else ends the connection (it reconnects). The
    /// features that the relay names.
    async fn authenticate(&self, conn: &mut T::Conn) -> Result<Vec<Feature>, RelayError> {
        let bad = |what: &str| RelayError::NotConnected(what.to_owned());
        let challenge = self.handshake_frame(conn).await?;
        if challenge.get("t").and_then(Value::as_str) != Some("challenge") {
            return Err(bad("expected a challenge"));
        }
        let nonce = challenge
            .get("nonce")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("challenge without a nonce"))?;
        let nonce =
            b64_decode(nonce, "nonce").map_err(|_| bad("challenge nonce is not base64url"))?;
        if nonce.len() != NONCE_LEN {
            return Err(bad("challenge nonce is not 32 bytes"));
        }
        let sig = self
            .instance
            .sign_relay_challenge(&nonce, &self.host)
            .map_err(|e| bad(&e.to_string()))?;
        let auth = json!({
            "t": "auth",
            "sig_key": b64(&self.instance.public_key()),
            "sig": b64(&sig),
        });
        conn.send(auth.to_string())
            .await
            .map_err(|e| RelayError::NotConnected(e.to_string()))?;
        let ready = self.handshake_frame(conn).await?;
        let mailbox = self.instance.mailbox_id();
        if ready.get("t").and_then(Value::as_str) != Some("ready")
            || ready.get("mailbox_id").and_then(Value::as_str) != Some(mailbox.as_str())
        {
            return Err(bad("relay authentication failed"));
        }
        Ok(Feature::named_in(&ready))
    }

    async fn handshake_frame(&self, conn: &mut T::Conn) -> Result<Value, RelayError> {
        let raw = tokio::select! {
            r = conn.recv() => r.map_err(|e| RelayError::NotConnected(e.to_string()))?,
            () = after(self.timer.as_ref(), self.clock.as_ref(), REQUEST_TIMEOUT) => {
                return Err(RelayError::NotConnected("no answer from the relay".into()));
            }
        };
        let raw = raw.ok_or_else(|| RelayError::NotConnected("closed".into()))?;
        let frame = loads(raw.as_bytes(), MAX_PAYLOAD_DEPTH)
            .map_err(|_| RelayError::NotConnected("unparsable frame".into()))?;
        if frame.is_object() {
            Ok(frame)
        } else {
            Err(RelayError::NotConnected("not a JSON object".into()))
        }
    }

    /// Where a frame goes: decided under the link's lock, which is released
    /// before anything waits.
    fn route(&self, raw: &str) -> Route {
        let mut frame = match loads(raw.as_bytes(), MAX_PAYLOAD_DEPTH) {
            Ok(Value::Object(frame)) => frame,
            Ok(_) => return Route::Dropped,     // not an object
            Err(_) => return Route::Unparsable, // not JSON, or nested too deep
        };
        let mut link = self.link();
        match frame.get("t").and_then(Value::as_str) {
            // In order after the drain's frames: once the engine has handled
            // it, it has seen all the relay held.
            Some("drained") => {
                link.draining = false;
                return Route::Engine(json!({"t": CAUGHT_UP, "connection": link.connections}));
            }
            // Never the relay's.
            Some(CAUGHT_UP | crate::inbound::REPLAY_GROUP | crate::inbound::REPLAY_REFUSED) => {
                return Route::Dropped;
            }
            // The answer to a ping: that it came is all it says.
            Some("pong") => {
                link.ping_answered();
                return Route::Dropped;
            }
            Some("accepted" | "error") => {
                // So is the refusal of a relay that doesn't know the frame,
                // which names no message.
                let refused = frame.get("code").and_then(Value::as_str) == Some("bad_request");
                if refused && !frame.contains_key("msg_id") && link.ping_answered() {
                    return Route::Dropped;
                }
                let msg_id = frame
                    .get("msg_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if let Some(waiter) = link.pending.remove(msg_id) {
                    link.arrived(waiter.mark, self.timer.running());
                    frame.insert(FRAMES_KEY.into(), Value::from(self.frames.queued.get()));
                    frame.insert(CONNECTION_KEY.into(), Value::from(link.connections));
                    return Route::Answer(waiter.answer, Value::Object(frame));
                }
            }
            _ => {}
        }
        frame.insert(DRAIN_KEY.into(), Value::Bool(link.draining));
        frame.insert(CONNECTION_KEY.into(), Value::from(link.connections));
        Route::Engine(Value::Object(frame))
    }

    /// The link went down: nothing more is written, and every request
    /// waiting for an answer fails (the caller sends it again).
    fn down(&self) {
        let pending = {
            let mut link = self.link();
            link.outbound = None;
            link.features.clear();
            std::mem::take(&mut link.pending)
        };
        self.connected.send_replace(false);
        for (_, waiter) in pending {
            let _ = waiter.answer.send(Err(RelayError::NotConnected(
                "relay connection lost".into(),
            )));
        }
    }

    /// Send `frame` without waiting for an answer (acks). Resolves once it
    /// is written, or after [`REQUEST_TIMEOUT`] (the frame may still be
    /// written later).
    ///
    /// # Errors
    ///
    /// [`RelayError::NotConnected`] if the link is down, the write fails or
    /// doesn't happen in time.
    pub async fn send(&self, frame: &Value) -> Result<(), RelayError> {
        tokio::select! {
            sent = self.write(frame) => sent,
            () = after(self.timer.as_ref(), self.clock.as_ref(), REQUEST_TIMEOUT) => {
                Err(RelayError::NotConnected("relay write timed out".into()))
            }
        }
    }

    /// Queue `frame` for the connection to write, and don't wait for it
    /// (acks): it returns at once, whatever the connection is doing, so a
    /// caller that drains the link's frames is never held up by it. Written
    /// in order with the other frames, unless the connection goes down
    /// first: then it is dropped, as a frame sent on a link that is down.
    ///
    /// # Errors
    ///
    /// [`RelayError::NotConnected`] if the link is down.
    pub fn post(&self, frame: &Value) -> Result<(), RelayError> {
        // Nobody waits to hear it was written.
        self.queue(Some(frame.to_string()), 0, oneshot::channel().0)
            .map(drop)
    }

    /// Queue a frame, of which `bytes` count as on their way
    /// ([`Link::handed_over`]), or a ping, for the connection to write: its
    /// mark, and when it has arrived, at the slowest.
    fn queue(
        &self,
        frame: Option<String>,
        bytes: usize,
        written: oneshot::Sender<Result<u64, RelayError>>,
    ) -> Result<(Duration, Duration), RelayError> {
        let down = || RelayError::NotConnected("relay link is down".into());
        let now = self.timer.running();
        let mut link = self.link();
        link.arrived_before_pings(now);
        let takes = Duration::from_millis(bytes as u64 * 1000 / SLOWEST_UPLOAD);
        let mark = link.handed_over.max(now + link.sooner) + takes;
        link.outbound
            .as_ref()
            .ok_or_else(down)?
            .send(Outbound {
                frame,
                written,
                mark,
            })
            .map_err(|_| down())?;
        link.handed_over = mark;
        Ok((mark, mark.saturating_sub(link.sooner)))
    }

    async fn write(&self, frame: &Value) -> Result<(), RelayError> {
        let (written, done) = oneshot::channel();
        let frame = frame.to_string();
        let bytes = frame.len();
        self.queue(Some(frame), bytes, written)?;
        // If the connection went down meanwhile, the frame (and `written`
        // with it) is dropped, and `done` says so.
        done.await
            .unwrap_or_else(|_| Err(RelayError::NotConnected("relay link is down".into())))
            .map(drop)
    }

    /// Whether a request without an answer in the usual time may still be on
    /// its way. It asks the relay with a ping, written after the request's
    /// frame: the relay takes what a connection sends in order, so the answer
    /// shows that it has the frame. `pings`: how many had been sent before
    /// the frame, once it is written; `until`: when to stop waiting in any
    /// case; `arrived`: that answer was there at the last look. A relay that
    /// doesn't name the frame `ping` isn't asked by a page, which then waits
    /// no longer than usual.
    fn on_its_way(&self, pings: Option<u64>, until: Duration, arrived: &mut bool) -> bool {
        let now = self.timer.running();
        let mut link = self.link();
        let Some(traffic) = link.traffic.as_ref().filter(|_| link.answers_pings) else {
            return false; // no way to ask
        };
        if now >= until {
            return false;
        }
        let Some(pings) = pings else {
            return true; // not written yet: the network is still taking it
        };
        // While the engine is full no answer is read, and the engine may be
        // waiting for this very request.
        let full = |since| now.saturating_sub(since) >= LOOK_EVERY;
        if link.full_since.is_some_and(full) {
            return false;
        }
        if traffic.answered() > pings {
            // The relay has the frame. Its own answer has come by now, and one
            // more turn takes it, unless the relay keeps it back (behind what
            // it is delivering, or for good): then it ends here, as it would
            // have without the question.
            return !std::mem::replace(arrived, true);
        }
        if !link.ping_queued && traffic.pings() == pings {
            link.ping_queued = true;
            drop(link);
            let _ = self.queue(None, 0, oneshot::channel().0);
        }
        true
    }

    /// Send `frame` and wait for the `accepted` or `error` with `msg_id`.
    /// `on_sent` runs once the frame is written: from then on the relay may
    /// have it, whatever happens to the answer.
    ///
    /// # Errors
    ///
    /// [`RelayError::NotConnected`] if the link is down, drops, or the frame
    /// isn't written and answered within [`REQUEST_TIMEOUT`] of the call, or
    /// longer while it may still be on its way (send the same frame again);
    /// [`RelayError::Pending`] if a request with this `msg_id` is already
    /// waiting (nothing is written; wait for that one);
    /// [`RelayError::Refused`] for an `error` answer.
    pub async fn request(
        &self,
        frame: &Value,
        msg_id: &str,
        on_sent: impl FnOnce(),
    ) -> Result<Value, RelayError> {
        let (tx, answer) = oneshot::channel();
        let request = {
            let mut link = self.link();
            if link.outbound.is_none() {
                return Err(RelayError::NotConnected("relay link is down".into()));
            }
            // One waiter for each id: a second request on it would replace the
            // first one's waiter, and whichever ended first would remove the
            // other's entry.
            if link.pending.contains_key(msg_id) {
                return Err(RelayError::Pending(msg_id.to_owned()));
            }
            link.requests += 1;
            let request = link.requests;
            link.pending.insert(
                msg_id.to_owned(),
                Waiter {
                    request,
                    mark: Duration::ZERO, // until it is queued
                    answer: tx,
                },
            );
            request
        };
        let registered = Registered {
            link: &self.link,
            msg_id,
            request,
        };
        let down = || RelayError::NotConnected("relay link is down".into());
        let (written, done) = oneshot::channel();
        let frame = frame.to_string();
        let bytes = frame.len();
        let (mark, arrived_by) = self.queue(Some(frame), bytes, written)?;
        if let Some(waiter) = self.link().pending.get_mut(msg_id) {
            waiter.mark = mark;
        }
        let until = arrived_by + ON_ITS_WAY;
        let pings = OnceLock::new();
        let mut exchange = std::pin::pin!(async {
            let _ = pings.set(done.await.unwrap_or_else(|_| Err(down()))?);
            on_sent();
            answer.await.unwrap_or_else(|_| Err(down()))
        });
        // One deadline for the write and the answer together. After it, the
        // answer to the ping or a look now and then decides how long the frame
        // may still be on its way.
        let mut wait = REQUEST_TIMEOUT;
        let mut asked = None;
        let mut arrived = false;
        let result = loop {
            tokio::select! {
                biased; // an answer that is there counts
                got = &mut exchange => break got,
                () = ping_answered(asked.take()) => {}
                () = after(self.timer.as_ref(), self.clock.as_ref(), wait) => {}
            }
            let pings = pings.get().copied();
            if !self.on_its_way(pings, until, &mut arrived) {
                break Err(RelayError::NotConnected("no reply from relay".into()));
            }
            wait = if arrived {
                Duration::ZERO
            } else {
                LOOK_FOR_ARRIVAL
            };
            asked = pings.filter(|_| !arrived).zip(self.link().traffic.clone());
        };
        drop(registered);
        let reply = result?;
        if reply.get("t").and_then(Value::as_str) == Some("error") {
            let text = |k: &str| match reply.get(k) {
                Some(Value::String(s)) => s.clone(),
                Some(other) if !other.is_null() => other.to_string(),
                _ => String::new(),
            };
            let code = RelayCode::from_relay(&text("code"));
            return Err(RelayError::Refused {
                code,
                why: Why::of(code, &text("detail")),
                current_epoch: reply.get("current_epoch").and_then(Value::as_u64),
                retry_after: None,
            });
        }
        Ok(reply)
    }

    /// Drop the current connection; the link reconnects.
    pub fn kick(&self) {
        self.kick.send_modify(|n| *n += 1);
    }

    /// Go down for good: nothing new is sent, and waiting requests fail.
    pub fn stop(&self) {
        self.stop.send_replace(true);
        self.down();
    }
}

/// The unix seconds of an HTTP date in the one form that is sent today (RFC 9110
/// §5.6.7): `Sun, 06 Nov 1994 08:49:37 GMT`.
fn http_date(date: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (_, date) = date.split_once(", ")?;
    let [day, month, year, time, "GMT"] = date.split(' ').collect::<Vec<_>>()[..] else {
        return None;
    };
    let number = |s: &str, digits: usize, most: i64| {
        let plain = s.len() == digits && s.bytes().all(|b| b.is_ascii_digit());
        let n = plain.then(|| s.parse::<i64>().ok()).flatten()?;
        (n <= most).then_some(n)
    };
    let [h, m, s] = time.split(':').collect::<Vec<_>>()[..] else {
        return None;
    };
    let secs = number(h, 2, 23)? * 3600 + number(m, 2, 59)? * 60 + number(s, 2, 60)?;
    let month = i64::try_from(MONTHS.iter().position(|m| *m == month)?).ok()?;
    let (day, year) = (number(day, 2, 31)?, number(year, 4, 9999)?);
    // The year begins in March, so that a leap day is its last.
    let (year, month) = if month < 2 {
        (year - 1, month + 10)
    } else {
        (year, month - 2)
    };
    let leaps = year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400);
    let days = year * 365 + leaps + (month * 153 + 2) / 5 + day - 1 - 719_468;
    Some(days * 86_400 + secs)
}

/// Stores each REST `ts` before its request goes out.
type OnTs = dyn Fn(u64) -> Result<(), String> + Send + Sync;

/// Signed REST calls to the relay (SPEC §8.1.1): a fresh `ts` for every one.
pub struct RelayRest<T: Transport, M: Timer> {
    base: String,
    host: String,
    instance: Arc<Instance>,
    clock: Arc<dyn Clock>,
    timer: Arc<M>,
    transport: Arc<T>,
    last_ts: Mutex<u64>,
    on_ts: Option<Box<OnTs>>,
    certificate: CertificateLog,
}

impl<T: Transport, M: Timer> std::fmt::Debug for RelayRest<T, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayRest")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl<T: Transport, M: Timer> RelayRest<T, M> {
    /// REST calls to the relay at `base` (`https://host`) for `instance`.
    /// `last_ts` is the last `ts` a request used (stored by `on_ts`), so a
    /// restart in the same second doesn't sign the same input again.
    ///
    /// # Errors
    ///
    /// `bad_relay_url` unless `base` is `https://`, or `http://` on
    /// loopback.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        base: &str,
        host: impl Into<String>,
        instance: Arc<Instance>,
        clock: Arc<dyn Clock>,
        timer: Arc<M>,
        transport: Arc<T>,
        last_ts: u64,
        on_ts: Option<Box<OnTs>>,
    ) -> Result<Self, RelayError> {
        check_relay_url(base, "https", "http")?;
        Ok(Self {
            base: base.trim_end_matches('/').to_owned(),
            host: host.into(),
            instance,
            clock,
            timer,
            transport,
            last_ts: Mutex::new(last_ts),
            on_ts,
            certificate: CertificateLog::default(),
        })
    }

    /// The next `ts`: strictly increasing, so two requests never share a
    /// signature, and stored (`on_ts`) before the request goes out, under
    /// the lock that hands it out: two requests at once store theirs in the
    /// order they took them, so a lower one never overwrites a higher one. One far
    /// ahead of the clock (it was wrong once, then put right) is dropped:
    /// the relay refuses a `ts` more than 300 s off.
    ///
    /// # Lock order
    ///
    /// `last`, then the store (`on_ts`'s transaction), never the reverse.
    /// A thread already in a store transaction holds the store's lock, so it
    /// is refused before it would wait for `last`: waiting there, it could
    /// hang against another thread that holds `last` and waits for the
    /// store.
    ///
    /// # Errors
    ///
    /// [`RelayError::TsNotKept`] when `on_ts` couldn't store it (it is
    /// never used, and the next one is later still), or when this thread is
    /// inside a store transaction.
    pub fn next_ts(&self) -> Result<u64, RelayError> {
        if crate::platform::in_transaction() {
            return Err(RelayError::TsNotKept("inside a store transaction".into()));
        }
        let now = unix_seconds(self.clock.as_ref());
        let mut last = self.last_ts.lock().unwrap_or_else(PoisonError::into_inner);
        let mut following = *last + 1;
        if following > now + REST_TS_LEAD_SECS {
            tracing::warn!(reason = "clock_behind_last_request", "relay_rest_ts_reset");
            following = now;
        }
        let ts = now.max(following);
        *last = ts;
        if let Some(on_ts) = &self.on_ts {
            on_ts(ts).map_err(RelayError::TsNotKept)?;
        }
        drop(last);
        Ok(ts)
    }

    /// The `authorization` header for a request (SPEC §8.1.1).
    ///
    /// # Errors
    ///
    /// The core refuses the relay host, or [`RelayError::TsNotKept`].
    pub fn authorization(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<String, RelayError> {
        let ts = self.next_ts()?;
        let sig = self
            .instance
            .sign_relay_request(method, path, ts, body, &self.host)
            .map_err(|e| RelayError::NotSigned(e.to_string()))?;
        Ok(format!(
            "AgentConnect-Ed25519 {}.{ts}.{}",
            b64(&self.instance.public_key()),
            b64(&sig)
        ))
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        signed: bool,
    ) -> Result<Value, RelayError> {
        match self.call_once(method, path, body, signed).await {
            // A relay that just restarted refuses signed requests for a
            // moment and says for how long (SPEC §8.1.1): sign again, once,
            // when it ends.
            Err(RelayError::Refused {
                ref code,
                retry_after: Some(wait),
                ..
            }) if signed && *code == "rate_limited" && wait <= RESTART_RETRY_MAX_SECS => {
                tracing::info!(wait, "relay_restarting_retry");
                after(
                    self.timer.as_ref(),
                    self.clock.as_ref(),
                    Duration::from_secs(wait),
                )
                .await;
                self.call_once(method, path, body, signed).await
            }
            other => other,
        }
    }

    async fn call_once(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        signed: bool,
    ) -> Result<Value, RelayError> {
        let mut headers = vec![("content-type".to_owned(), "application/json".to_owned())];
        if signed {
            headers.push((
                "authorization".into(),
                self.authorization(method, path, body)?,
            ));
        }
        let request = HttpRequest {
            method: method.to_owned(),
            url: format!("{}{path}", self.base),
            headers,
            body: body.to_vec(),
        };
        let started = self.clock.unix_millis();
        let answer = tokio::select! {
            r = self.transport.request(request) => r,
            () = after(self.timer.as_ref(), self.clock.as_ref(), REQUEST_TIMEOUT) => {
                return Err(RelayError::unanswered(RelayCode::UNREACHABLE));
            }
        };
        self.certificate.tried("rest", answer.as_ref().err());
        // Connection refused, DNS, timeouts, a refused certificate: all
        // "relay unreachable", the last with its reason.
        let response = answer.map_err(|e| RelayError::Refused {
            code: RelayCode::UNREACHABLE,
            why: match e {
                TransportError::Certificate(refusal) => Some(Why::Certificate(refusal)),
                _ => None,
            },
            current_epoch: None,
            retry_after: None,
        })?;
        // Never the path: an invite's or a door's id is in it.
        let (status, ms) = (
            response.status,
            self.clock.unix_millis().saturating_sub(started),
        );
        tracing::info!(method, status, ms, "relay_rest");
        let data = if response.body.is_empty() {
            Some(Value::Object(Map::new()))
        } else {
            loads(&response.body, MAX_PAYLOAD_DEPTH).ok()
        };
        let Some(Value::Object(data)) = data else {
            // A proxy's HTML error page, or a body that isn't an object.
            return Err(RelayError::unanswered(if response.status >= 400 {
                RelayCode::INTERNAL
            } else {
                RelayCode::BAD_RESPONSE
            }));
        };
        if response.status >= 400 {
            let text = |k: &str| data.get(k).and_then(Value::as_str);
            let code = text("code").map_or(RelayCode::INTERNAL, RelayCode::from_relay);
            return Err(RelayError::Refused {
                code,
                why: Why::of(code, text("detail").unwrap_or_default()),
                current_epoch: None,
                retry_after: data
                    .get("retry_after")
                    .and_then(Value::as_u64)
                    .map(|s| s.max(1)),
            });
        }
        Ok(Value::Object(data))
    }

    /// Whether the relay's address says that it runs on this computer. A proxy
    /// or a public name can hide it.
    pub fn is_local(&self) -> bool {
        let authority = self.base.split_once("://").map_or("", |(_, rest)| rest);
        loopback(host_of(authority.split('/').next().unwrap_or_default()))
    }

    /// The relay's clock, in unix seconds: the `Date` of its answer to a request
    /// that asks for nothing, whatever its status. `None` if there is no answer,
    /// or none with a time, as in a browser, which doesn't show the header, or if
    /// it comes from a cache (`Age`), whose time is an old one.
    pub async fn time(&self) -> Option<i64> {
        let request = HttpRequest {
            method: "GET".into(),
            url: format!("{}/v0/ws", self.base),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let answer = tokio::select! {
            r = self.transport.request(request) => r,
            () = after(self.timer.as_ref(), self.clock.as_ref(), REQUEST_TIMEOUT) => return None,
        };
        let headers = answer.ok()?.headers;
        if headers.iter().any(|(name, _)| name == "age") {
            return None;
        }
        let mut dates = headers.iter().filter(|(name, _)| name == "date");
        match (dates.next(), dates.next()) {
            (Some((_, date)), None) => http_date(date),
            _ => None,
        }
    }

    /// Register an invite (`POST /v0/invites`) with this instance's mailbox
    /// as the inviter's.
    ///
    /// # Errors
    ///
    /// [`RelayError::Refused`].
    pub async fn create_invite(&self, meta: Map<String, Value>) -> Result<Value, RelayError> {
        let mut body = meta;
        body.insert(
            "inviter_mailbox".into(),
            Value::String(self.instance.mailbox_id()),
        );
        self.call(
            "POST",
            "/v0/invites",
            Value::Object(body).to_string().as_bytes(),
            true,
        )
        .await
    }

    /// Revoke an invite (`DELETE /v0/invites/{id}`).
    ///
    /// # Errors
    ///
    /// [`RelayError::Refused`].
    pub async fn revoke_invite(&self, invite_id: &str) -> Result<(), RelayError> {
        self.call("DELETE", &format!("/v0/invites/{invite_id}"), b"", true)
            .await
            .map(drop)
    }

    /// An invite's public metadata (`GET /v0/invites/{id}`, unsigned).
    ///
    /// # Errors
    ///
    /// [`RelayError::Refused`].
    pub async fn invite_meta(&self, invite_id: &str) -> Result<Value, RelayError> {
        self.call("GET", &format!("/v0/invites/{invite_id}"), b"", false)
            .await
    }

    /// Register a door for this instance's mailbox (SPEC §6.6.1, §8.1).
    ///
    /// # Errors
    ///
    /// [`RelayError::Refused`].
    pub async fn create_door(&self, door_id: &str, expires_at: u64) -> Result<Value, RelayError> {
        let body = json!({
            "door_id": door_id,
            "expires_at": expires_at,
            "owner_mailbox": self.instance.mailbox_id(),
        });
        self.call("POST", "/v0/doors", body.to_string().as_bytes(), true)
            .await
    }

    /// Close a door at once: from then on a knock gets `door_not_open`.
    ///
    /// # Errors
    ///
    /// [`RelayError::Refused`].
    pub async fn close_door(&self, door_id: &str) -> Result<(), RelayError> {
        self.call("DELETE", &format!("/v0/doors/{door_id}"), b"", true)
            .await
            .map(drop)
    }
}

#[cfg(test)]
mod tests;
