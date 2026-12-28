//! The local API's router: a request's route found in the table
//! ([`routes`]), its token admitted by the node ([`Node::admit`]), its
//! scope's cap taken, its body read as JSON, and its handler run
//! (`ApiServer._route`, `_authorize`, `_run`).
//!
//! A route's handler is named in the table; [`bound`] gives the names
//! served on the node, each by its route group's handler there
//! (`handlers`), and [`not_ported`] the rest, whose routes answer 501
//! `not_ported`. Every bound name is the table's and one group's only,
//! checked at start in a debug build and by tests.
//!
//! A bound route is run with the caller admitted again from the token kept
//! with the request: the human's proof borrows the token, so it ends with
//! the request.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::handlers::{self, Request};
use super::head::Head;
use super::params::Params;
use super::routes::{self, Entry, Found};
use super::{Answer, Conn, Routes, Watch};
use crate::errors::ApiError;
use crate::node::Node;
use crate::node::api::{Access, Caller, Peer};
use crate::platform::{Timer, Transport};
use crate::pyjson::{self, Json};
use crate::send::BoxFuture;
use crate::tokens::Presented;

/// The agent's requests in flight at once (`MAX_AGENT_REQUESTS`).
pub const MAX_AGENT_REQUESTS: usize = 48;
/// The human's requests in flight at once (`MAX_HUMAN_REQUESTS`).
pub const MAX_HUMAN_REQUESTS: usize = 16;
/// The restricted tier's requests in flight at once
/// (`MAX_RESTRICTED_REQUESTS`).
pub const MAX_RESTRICTED_REQUESTS: usize = 16;

/// `Node::admit`'s refusal of the human token from a user the gate
/// doesn't let use it (`PeerGate.human_allowed`).
const HUMAN_REFUSED: &str = "the human token is not accepted from this user";

/// How deep a request's body may nest.
const BODY_DEPTH: usize = 64;

/// The handlers the node serves, by the table's name, sorted: each route
/// group's names (`handlers`), as the group lands.
#[must_use]
pub fn bound() -> Vec<&'static str> {
    handlers::served()
}

/// The table's handler names not served on the node yet, sorted: their
/// routes answer 501 `not_ported`.
#[must_use]
pub fn not_ported() -> Vec<&'static str> {
    let bound = bound();
    let mut names: Vec<&'static str> = routes::table()
        .iter()
        .map(|e| e.handler.as_str())
        .filter(|h| !bound.contains(h))
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// Whether every name a route group binds is one of the table's, and no
/// two groups bind one name.
#[must_use]
pub fn bindings_complete() -> bool {
    let table: std::collections::BTreeSet<&str> =
        routes::table().iter().map(|e| e.handler.as_str()).collect();
    let bound = bound();
    let distinct: std::collections::BTreeSet<&str> = bound.iter().copied().collect();
    distinct.len() == bound.len() && distinct.is_subset(&table)
}

/// A scope's requests in flight, counted against its cap.
#[derive(Debug, Default)]
struct Caps {
    agent: AtomicUsize,
    human: AtomicUsize,
    restricted: AtomicUsize,
}

/// One request counted against its scope's cap, until it is dropped.
pub struct Held {
    count: Arc<Caps>,
    scope: Scope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    Agent,
    Human,
    Restricted,
}

impl Scope {
    fn of(caller: &Caller<'_>) -> Self {
        match caller {
            Caller::Human(_) => Self::Human,
            Caller::Agent => Self::Agent,
            Caller::Restricted => Self::Restricted,
        }
    }
}

impl Caps {
    fn of(&self, scope: Scope) -> &AtomicUsize {
        match scope {
            Scope::Agent => &self.agent,
            Scope::Human => &self.human,
            Scope::Restricted => &self.restricted,
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.count.of(self.scope).fetch_sub(1, Ordering::SeqCst);
    }
}

fn take(caps: &Arc<Caps>, scope: Scope) -> Result<Held, Answer> {
    let (cap, message) = match scope {
        Scope::Agent => (MAX_AGENT_REQUESTS, "too many agent requests"),
        Scope::Human => (MAX_HUMAN_REQUESTS, "too many human requests"),
        Scope::Restricted => (MAX_RESTRICTED_REQUESTS, "too many restricted requests"),
    };
    let count = caps.of(scope);
    if count
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            (n < cap).then_some(n + 1)
        })
        .is_err()
    {
        return Err(Answer::error(503, "busy", message));
    }
    Ok(Held {
        count: Arc::clone(caps),
        scope,
    })
}

/// The long polls of one token that may wait at once (`MAX_POLLS`).
pub const MAX_POLLS: usize = 4;

/// The long polls waiting, per token scope (`ApiServer._polls`): a route
/// that waits takes a [`WaitSlot`] before it waits, so one token can't hold
/// every request it may have in flight waiting.
#[derive(Debug, Default)]
pub struct Polls(Caps);

/// One long poll counted against its token's [`MAX_POLLS`], until it is
/// dropped, however its route ends.
#[derive(Debug)]
pub struct WaitSlot {
    polls: Arc<Polls>,
    scope: Scope,
}

impl Polls {
    /// A place for one more long poll of `caller`'s token, or 429 `busy`
    /// if [`MAX_POLLS`] of them wait already.
    ///
    /// # Errors
    ///
    /// 429 `busy`, as the Python answers it.
    pub fn wait(self: &Arc<Self>, caller: &Caller<'_>) -> Result<WaitSlot, ApiError> {
        let scope = Scope::of(caller);
        if self
            .0
            .of(scope)
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < MAX_POLLS).then_some(n + 1)
            })
            .is_err()
        {
            return Err(ApiError::new(
                429,
                "busy",
                format!("{MAX_POLLS} polls of this token wait already"),
            ));
        }
        Ok(WaitSlot {
            polls: Arc::clone(self),
            scope,
        })
    }
}

impl Drop for WaitSlot {
    fn drop(&mut self) {
        self.polls.0.of(self.scope).fetch_sub(1, Ordering::SeqCst);
    }
}

/// The event streams one token may hold open at once, its own scope's
/// (agent, human, restricted tier). The Python lets a token hold as many as
/// its requests in flight; the node keeps a stream's subscriber, up to
/// about 11 000 items each, so it caps them per scope as it caps the long
/// polls.
pub const MAX_STREAMS: usize = 4;

/// The event streams one OS user may hold open at once, in the
/// separate-OS-user mode (the Python's `MAX_STREAMS_PER_PEER` is 16). Fewer
/// than a scope's [`MAX_STREAMS`], so the restricted tier's users, who share
/// its token, can't lock one another out.
pub const MAX_STREAMS_PER_PEER: usize = 2;

/// The event streams open, per token scope and per OS user (`ApiServer`'s
/// `_streams`): a stream takes a [`StreamSlot`] before it subscribes.
#[derive(Debug, Default)]
pub struct Streams {
    scopes: Caps,
    peers: std::sync::Mutex<std::collections::HashMap<u32, usize>>,
}

/// One event stream counted against its token's [`MAX_STREAMS`] and its OS
/// user's [`MAX_STREAMS_PER_PEER`], until it is dropped, however it ends.
#[derive(Debug)]
pub struct StreamSlot {
    streams: Arc<Streams>,
    scope: Scope,
    peer: Option<u32>,
}

impl Streams {
    fn peers(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<u32, usize>> {
        self.peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A place for one more stream of `caller`'s token, from the OS user
    /// `peer` (in the separate-OS-user mode), or 503 `busy`: past
    /// [`MAX_STREAMS_PER_PEER`] of the user's, as the Python answers it, or
    /// past [`MAX_STREAMS`] of the token's.
    ///
    /// # Errors
    ///
    /// 503 `busy`.
    pub fn open(
        self: &Arc<Self>,
        caller: &Caller<'_>,
        peer: Option<u32>,
    ) -> Result<StreamSlot, ApiError> {
        if let Some(uid) = peer {
            let mut peers = self.peers();
            let n = peers.entry(uid).or_default();
            if *n >= MAX_STREAMS_PER_PEER {
                return Err(ApiError::new(
                    503,
                    "busy",
                    "too many event streams from this user",
                ));
            }
            *n += 1;
        }
        let scope = Scope::of(caller);
        if self
            .scopes
            .of(scope)
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < MAX_STREAMS).then_some(n + 1)
            })
            .is_err()
        {
            // The OS user's count goes back: the scope's was never taken.
            self.release_peer(peer);
            return Err(ApiError::new(
                503,
                "busy",
                format!("{MAX_STREAMS} event streams of this token are open already"),
            ));
        }
        Ok(StreamSlot {
            streams: Arc::clone(self),
            scope,
            peer,
        })
    }

    fn release_peer(&self, peer: Option<u32>) {
        if let Some(uid) = peer {
            let mut peers = self.peers();
            if let Some(n) = peers.get_mut(&uid) {
                *n -= 1;
                if *n == 0 {
                    peers.remove(&uid);
                }
            }
        }
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        self.streams
            .scopes
            .of(self.scope)
            .fetch_sub(1, Ordering::SeqCst);
        self.streams.release_peer(self.peer);
    }
}

/// A request's bearer token as the Python reads it: `Bearer` in any case,
/// then everything after the first space; `None` if that isn't there.
#[must_use]
pub fn bearer(head: &Head) -> Option<Presented> {
    let (scheme, token) = head.header("authorization")?.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty())
        .then(|| Presented::new(token.to_owned()))
}

impl From<ApiError> for Answer {
    fn from(e: ApiError) -> Self {
        Self::error(e.status, &e.code, &e.message)
    }
}

/// A request routed and admitted, ready to run with its body.
pub struct Routed {
    /// Its route.
    pub entry: &'static Entry,
    /// Its path's and its query's parameters.
    pub params: Vec<(String, String)>,
    /// The query's.
    pub query: Vec<(String, String)>,
    /// The token it presented, for its handler's own admission.
    pub token: Presented,
    /// Who its route lets in.
    pub access: Access,
    /// What the gate let in.
    pub peer: Peer,
    /// Its `Accept` header.
    pub accept: String,
    /// Its `Last-Event-ID` header.
    pub last_event_id: Option<String>,
    /// Its peer's OS user, in the separate-OS-user mode.
    pub peer_uid: Option<u32>,
    /// Its place among its token's requests in flight, given back when it
    /// is dropped: with its answer, or with the stream it opened.
    held: Held,
}

/// The router, over a node. Every handle on it (a clone) is the same
/// router: all it keeps is in `Shared`, behind one `Arc`.
pub struct Router<T: Transport + 'static, M: Timer + 'static> {
    shared: Arc<Shared<T, M>>,
}

/// What every handle on a router shares: the node, and every count a
/// request is held to. A new count goes here, so no clone can start one of
/// its own.
struct Shared<T: Transport + 'static, M: Timer + 'static> {
    node: Arc<Node<T, M>>,
    caps: Arc<Caps>,
    /// The long polls waiting, per token.
    polls: Arc<Polls>,
    /// The event streams open, per token and per OS user.
    streams: Arc<Streams>,
}

impl<T: Transport + 'static, M: Timer + 'static> Router<T, M> {
    /// The router over `node`.
    #[must_use]
    pub fn new(node: Arc<Node<T, M>>) -> Self {
        debug_assert!(
            bindings_complete(),
            "a bound name is outside the table or bound twice"
        );
        Self {
            shared: Arc::new(Shared {
                node,
                caps: Arc::new(Caps::default()),
                polls: Arc::new(Polls::default()),
                streams: Arc::new(Streams::default()),
            }),
        }
    }
}

/// Another handle on the same router (`Shared`), so a request through
/// either counts against the one limit.
impl<T: Transport + 'static, M: Timer + 'static> Clone for Router<T, M> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Routes for Router<T, M> {
    type Route = Routed;

    fn route(&self, head: &Head, conn: &Conn) -> Result<Routed, Answer> {
        let (entry, params, query) = match routes::find(&head.method, &head.target) {
            Found::Route(entry, params, query) => (entry, params, query),
            Found::WrongMethod => {
                return Err(Answer::error(
                    405,
                    "method_not_allowed",
                    "method not allowed",
                ));
            }
            Found::Nowhere => return Err(Answer::error(404, "not_found", "no such endpoint")),
        };
        let access = Access {
            human: entry.human,
            restricted: entry.restricted,
        };
        let peer = Peer {
            restricted_socket: conn.restricted,
            human_allowed: conn.human_allowed,
            restricted_allowed: conn.restricted_allowed,
        };
        let token = bearer(head);
        let admitted = self.shared.node.admit(token.as_ref(), access, peer);
        if let Err(e) = &admitted
            && e.message == HUMAN_REFUSED
        {
            // As the Python's gate logs it: the user the human token was
            // refused from, never the token.
            if let Some(uid) = conn.peer {
                tracing::warn!(uid, "api_human_refused");
            } else {
                tracing::warn!("api_human_refused");
            }
        }
        let scope = match admitted? {
            Caller::Human(_) => Scope::Human,
            Caller::Agent => Scope::Agent,
            Caller::Restricted => Scope::Restricted,
        };
        let counted = take(&self.shared.caps, scope)?;
        Ok(Routed {
            entry,
            params,
            query,
            // Admitted, so present: `admit` refuses a missing token.
            token: token.unwrap_or_else(|| Presented::new(String::new())),
            access,
            peer,
            accept: head.header("accept").unwrap_or_default().to_owned(),
            last_event_id: head.header("last-event-id").map(str::to_owned),
            peer_uid: conn.peer,
            held: counted,
        })
    }

    fn run(&self, routed: Routed, body: Vec<u8>, watch: Watch) -> BoxFuture<'_, Option<Answer>> {
        Box::pin(async move { self.answer(routed, body, &watch).await })
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Router<T, M> {
    /// The answer to `routed`, its body read; none for a route whose
    /// client left while it waited.
    async fn answer(&self, routed: Routed, body: Vec<u8>, watch: &Watch) -> Option<Answer> {
        let body = match read_body(&body) {
            Ok(body) => body,
            Err(answer) => return Some(answer),
        };
        // Admitted again from the token kept with the request: the
        // proof borrows it, so it lives no longer than this request.
        let caller = match self
            .shared
            .node
            .admit(Some(&routed.token), routed.access, routed.peer)
        {
            Ok(caller) => caller,
            Err(e) => return Some(e.into()),
        };
        // Before the handler, so a refused request has done nothing.
        if let Err(e) = routed.entry.check_fields(&body) {
            return Some(e.into());
        }
        let request = Request {
            caller,
            params: Params::new(&routed.params, &routed.query),
            body,
            accept: &routed.accept,
            watch,
            polls: &self.shared.polls,
            streams: &self.shared.streams,
            last_event_id: routed.last_event_id.as_deref(),
            peer_uid: routed.peer_uid,
            departed: AtomicBool::new(false),
        };
        let outcome = self.shared.node.outcome();
        let answer = match handlers::serve(&*self.shared.node, &routed.entry.handler, &request) {
            Some(served) => match served.await {
                Ok(payload) => Answer {
                    status: 200,
                    payload,
                },
                Err(e) => {
                    let e = outcome.of(e, !matches!(request.caller, Caller::Restricted));
                    if e.code == "database_unusable" {
                        self.shared.node.tell_unusable();
                    }
                    e.into()
                }
            },
            // Not on the node yet: each route's group binds its names.
            None => Answer::error(
                501,
                "not_ported",
                &format!("{} isn't served by the node yet", routed.entry.handler),
            ),
        };
        let departed = request.departed.load(Ordering::SeqCst);
        drop(request);
        // A stream keeps its request counted against its token's requests
        // for as long as it is open, as the Python's does.
        if watch.streaming() {
            watch.keep(Box::new(routed.held));
        }
        (!departed).then_some(answer)
    }
}

/// A request's body as the Python's `_run` reads it: nothing is `{}`;
/// otherwise a JSON object, a repeated key keeping its first place and its
/// last value, as a Python dict does.
///
/// # Errors
///
/// 400 for a body that isn't JSON, or isn't an object.
pub fn read_body(body: &[u8]) -> Result<Json, Answer> {
    if body.is_empty() {
        return Ok(Json::Object(Vec::new()));
    }
    match pyjson::loads(body, BODY_DEPTH) {
        Ok(object @ Json::Object(_)) => Ok(object),
        Ok(_) => Err(Answer::error(
            400,
            "bad_request",
            "body must be a JSON object",
        )),
        Err(_) => Err(Answer::error(400, "bad_request", "body is not JSON")),
    }
}
