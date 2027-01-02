//! The reads: `GET /v0/status`, `/v0/groups`, `/v0/audit`,
//! `/v0/groups/{gid}/transcript` and `/v0/events` as JSON (`ApiServer._status`,
//! `_list_groups`, `_audit`, `_transcript`, `_events`).
//!
//! `/v0/events` with `Accept: text/event-stream` is the event stream, from
//! the node's SSE hub ([`crate::sse`]).

use std::sync::Arc;

use super::{Request, Served, human_only, ready, refuse};
use crate::api_server::Frames;
use crate::api_server::router::StreamSlot;
use crate::errors::ApiError;
use crate::pyjson::Json;
use crate::send::BoxFuture;
use crate::sse::{SseHub, Subscription};
use crate::api_server::params::query_int;
use crate::node::Node;
use crate::node::api::Caller;
use crate::platform::{Timer, Transport};

fn bad(message: &str) -> ApiError {
    refuse(400, "bad_request", message)
}

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &[
    "_status",
    "_list_groups",
    "_audit",
    "_transcript",
    "_events",
];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &[
    "runtime-api-routes-reads.json",
];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static, const ALL: bool>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_status" => status(node, req),
        "_list_groups" => list_groups(node, req),
        "_audit" if ALL => audit(node, req),
        "_transcript" if ALL => transcript(node, req),
        "_events" => events(node, req),
        _ => return None,
    })
}

/// `GET /v0/status`: while an adapter's own Agent Card isn't loaded, asking has
/// it tried. Only `wait=1` from a person waits for that: a host that asks from
/// the loop its adapter runs on would keep the try from running.
pub(super) fn status<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(async move {
        let person = matches!(req.caller, Caller::Human(_));
        let wait = match req.params.non_empty("wait").unwrap_or("0") {
            "0" => false,
            "1" => person,
            _ => return Err(bad("wait must be 0 or 1")),
        };
        if !matches!(req.caller, Caller::Restricted) {
            node.try_cards(person, wait).await;
        }
        node.status(&req.caller)
    })
}

/// `GET /v0/groups`.
pub(super) fn list_groups<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready(node.list_groups(&req.caller))
}

/// `GET /v0/audit`: `after` read first, as the Python's handler reads it.
pub(super) fn audit<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready((|| {
        let after = query_int(&req.params, "after")?;
        let Caller::Human(human) = &req.caller else {
            return Err(human_only());
        };
        node.audit(human, req.params.non_empty("group"), after)
    })())
}

/// `GET /v0/groups/{gid}/transcript`.
pub(super) fn transcript<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    ready((|| {
        let after = query_int(&req.params, "after")?;
        let Caller::Human(human) = &req.caller else {
            return Err(human_only());
        };
        node.transcript(human, req.params.path("gid"), after)
    })())
}

/// `GET /v0/events`: as JSON, or as an event stream when its `Accept`
/// asks for one (`ApiServer._events`).
pub(super) fn events<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    if req.accept.contains("text/event-stream") {
        return ready(stream(node, req));
    }
    ready(node.events(
        &req.caller,
        req.params.get("after"),
        req.params.non_empty("group"),
    ))
}

/// The event stream (`ApiServer._events`'s `SseStream`): the hub of the
/// token's audience (the restricted tier's token its own, never the main
/// agent's), every group's items or one group's, resumed after its
/// `Last-Event-ID`. The connection is handed to it; the route's answer is
/// never written.
fn stream<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    req: &Request<'_>,
) -> Result<Json, ApiError> {
    let restricted = matches!(req.caller, Caller::Restricted);
    let hub = node
        .served_sse(restricted)
        .ok_or_else(|| refuse(409, "no_sse_adapter", "add \"sse\" to daemon.adapters"))?;
    let group = req.params.non_empty("group");
    if let Some(group) = group {
        node.stream_group(&req.caller, group)?;
    }
    let slot = req.streams.open(&req.caller, req.peer_uid)?;
    let sub = hub
        .subscribe(group, req.last_event_id)
        .map_err(|_| refuse(500, "internal", "internal error"))?;
    req.watch.stream(Box::new(Stream {
        hub,
        sub,
        _slot: slot,
    }));
    Ok(Json::Null)
}

/// One subscriber's frames, as the server writes them: counted among its
/// token's streams while it lives, and unsubscribed when it is dropped,
/// however the stream ended.
struct Stream {
    hub: Arc<SseHub>,
    sub: Arc<Subscription>,
    _slot: StreamSlot,
}

impl Frames for Stream {
    fn next(&mut self) -> BoxFuture<'_, Option<Vec<u8>>> {
        Box::pin(async move { self.sub.next().await.map(|item| item.frame()) })
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.hub.unsubscribe(&self.sub);
    }
}

#[cfg(test)]
mod stream_tests {
    //! The event stream through the router: the hub of the token's
    //! audience, its refusals, the cap on a token's streams, and the request
    //! kept counted while its stream is open.

    use std::sync::Arc;

    use agentconnect_core::clock::FakeClock;

    use crate::api_server::head::{end_of_head, parse};
    use crate::api_server::router::{MAX_STREAMS, Router};
    use crate::api_server::{Answer, Conn, Routes, Streamed, Watch};
    use crate::delivery::{Adapter, Settings};
    use crate::node::test_support::node_on;
    use crate::platform::{ManualTimer, NativeTransport, Spawn, TokioSpawn};
    use crate::tokens::{API_TOKEN_FILE, HUMAN_TOKEN_FILE};

    type Native = crate::node::Node<NativeTransport, ManualTimer>;

    const MAIN: Conn = Conn {
        restricted: false,
        peer: None,
        human_allowed: true,
        restricted_allowed: false,
    };

    /// A node over the fixture, its main hub registered unless `bare`; its
    /// router, and its agent's and human's tokens.
    fn served(bare: bool) -> (tempfile::TempDir, Router<NativeTransport, ManualTimer>, String, String, String) {
        let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (dir, node, group) = node_on(clock, timer);
        let node: Arc<Native> = Arc::new(node);
        if !bare {
            let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
            let hub = node.sse_hub(false) as Arc<dyn Adapter>;
            node.start_adapters(vec![hub], Settings::default(), vec!["sse".into()], &spawn)
                .unwrap();
        }
        let token = |file: &str| {
            std::fs::read_to_string(dir.path().join(file))
                .unwrap()
                .trim()
                .to_owned()
        };
        let (agent, human) = (token(API_TOKEN_FILE), token(HUMAN_TOKEN_FILE));
        (dir, Router::new(node), group, agent, human)
    }

    /// `GET target` as an event stream with `token`: the answer, and the
    /// stream the route handed the connection to, if it did.
    async fn open(
        router: &Router<NativeTransport, ManualTimer>,
        target: &str,
        token: &str,
    ) -> (Answer, Option<Streamed>) {
        open_from(router, target, token, &MAIN).await
    }

    /// [`open`], the connection from `conn` (its peer's OS user, in the
    /// separate-OS-user mode).
    async fn open_from(
        router: &Router<NativeTransport, ManualTimer>,
        target: &str,
        token: &str,
        conn: &Conn,
    ) -> (Answer, Option<Streamed>) {
        let text = format!(
            "GET {target} HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\
             Accept: text/event-stream\r\n\r\n"
        );
        let n = end_of_head(text.as_bytes()).unwrap().unwrap();
        let head = parse(&text.as_bytes()[..n]).unwrap();
        let found = router.route(&head, conn).unwrap_or_else(|a| panic!("refused {}", a.status));
        let watch = Watch::detached();
        let slot = Arc::clone(&watch.streamed);
        let answer = router.run(found, Vec::new(), watch).await.expect("answered");
        let streamed = slot.lock().unwrap().take();
        (answer, streamed)
    }

    fn code(answer: &Answer) -> (u16, String) {
        let code = match answer.payload.get("code") {
            Some(crate::pyjson::Json::String(c)) => c.clone(),
            _ => String::new(),
        };
        (answer.status, code)
    }

    /// A token holds up to `MAX_STREAMS` open: the next is refused, while
    /// another scope's token still opens one, and one closed makes room.
    /// Each stream keeps its request counted with it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_token_holds_up_to_its_cap_of_streams_and_another_scope_still_opens() {
        let (_dir, router, _group, agent, human) = served(false);
        let mut open_streams = Vec::new();
        for _ in 0..MAX_STREAMS {
            let (_, streamed) = open(&router, "/v0/events", &agent).await;
            let streamed = streamed.expect("a stream");
            assert_eq!(streamed.kept.len(), 1, "its request is kept counted with it");
            open_streams.push(streamed);
        }
        let (refused, none) = open(&router, "/v0/events", &agent).await;
        assert_eq!(code(&refused), (503, "busy".into()));
        assert!(none.is_none());
        let (_, other) = open(&router, "/v0/events", &human).await;
        assert!(other.is_some(), "another scope's token opens one");
        drop(open_streams.pop());
        let (_, again) = open(&router, "/v0/events", &agent).await;
        assert!(again.is_some(), "one closed makes room");
    }

    /// In the separate-OS-user mode one OS user holds up to
    /// `MAX_STREAMS_PER_PEER` of a token's streams: its next is refused,
    /// and another user of the same token still opens one.
    #[tokio::test(flavor = "current_thread")]
    async fn one_os_user_holds_up_to_its_cap_and_leaves_room_for_another() {
        use crate::api_server::router::MAX_STREAMS_PER_PEER;
        let (_dir, router, _group, agent, _) = served(false);
        let from = |uid| Conn {
            peer: Some(uid),
            ..MAIN
        };
        let mut held = Vec::new();
        for _ in 0..MAX_STREAMS_PER_PEER {
            let (_, streamed) = open_from(&router, "/v0/events", &agent, &from(1000)).await;
            held.push(streamed.expect("a stream"));
        }
        let (refused, none) = open_from(&router, "/v0/events", &agent, &from(1000)).await;
        assert_eq!(code(&refused), (503, "busy".into()));
        assert!(none.is_none());
        let (_, other) = open_from(&router, "/v0/events", &agent, &from(1001)).await;
        assert!(other.is_some(), "another user of the token opens one");
    }

    /// A clone of a router is the same router: a stream opened through either
    /// counts against both caps, the token's and the OS user's, and one
    /// closed makes room through either.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stream_through_a_routers_clone_counts_against_the_same_caps() {
        use crate::api_server::router::MAX_STREAMS_PER_PEER;
        let (_dir, router, _group, agent, human) = served(false);
        let handles = [router.clone(), router];
        let user = Conn {
            peer: Some(1000),
            ..MAIN
        };
        for (cap, conn, token) in [
            (MAX_STREAMS, &MAIN, &agent),
            (MAX_STREAMS_PER_PEER, &user, &human),
        ] {
            let mut held = Vec::new();
            for i in 0..cap {
                let (_, streamed) = open_from(&handles[i % 2], "/v0/events", token, conn).await;
                held.push(streamed.expect("a stream"));
            }
            for handle in &handles {
                let (refused, none) = open_from(handle, "/v0/events", token, conn).await;
                assert_eq!(code(&refused), (503, "busy".into()));
                assert!(none.is_none());
            }
            // Opened through the first handle, its place taken through the other.
            drop(held.remove(0));
            let (_, again) = open_from(&handles[1], "/v0/events", token, conn).await;
            assert!(again.is_some(), "one closed makes room");
        }
    }

    /// Without the hub among the node's adapters the stream answers 409
    /// `no_sse_adapter`; a group the node doesn't have is 404, and neither
    /// opens a stream.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stream_without_its_hub_or_of_an_unknown_group_is_refused() {
        let (_dir, bare, _, agent, _) = served(true);
        let (refused, none) = open(&bare, "/v0/events", &agent).await;
        assert_eq!(code(&refused), (409, "no_sse_adapter".into()));
        assert!(none.is_none());
        let (_dir, router, group, agent, _) = served(false);
        let unknown = "/v0/events?group=AAAAAAAAAAAAAAAAAAAAAA";
        let (refused, none) = open(&router, unknown, &agent).await;
        assert_eq!(code(&refused), (404, "not_found".into()));
        assert!(none.is_none());
        let (_, mine) = open(&router, &format!("/v0/events?group={group}"), &agent).await;
        assert!(mine.is_some(), "its own group streams");
    }

    /// The restricted tier's token streams only the tier's groups, and the
    /// agent's only those not hidden from it: the fixture's group is
    /// neither a tier group nor hidden, so the tier's token gets 404 for
    /// it, as for an unknown one, and the agent's is let through.
    #[tokio::test(flavor = "current_thread")]
    async fn each_tokens_audience_streams_only_the_groups_it_sees() {
        use crate::node::api::Caller;
        let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
        let (_dir, node, group) = node_on(Arc::clone(&clock), Arc::new(ManualTimer::new(clock)));
        let refused = node.stream_group(&Caller::Restricted, &group).unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (404, "not_found"));
        node.stream_group(&Caller::Agent, &group).unwrap();
    }

    /// Once the stream the route handed the connection to is gone, however
    /// it ended, the hub no longer counts its subscriber as listening.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stream_that_ended_leaves_no_subscriber_in_the_hub() {
        let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (dir, node, group) = node_on(clock, timer);
        let node: Arc<Native> = Arc::new(node);
        let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
        let hub = node.sse_hub(false);
        node.start_adapters(
            vec![Arc::clone(&hub) as Arc<dyn Adapter>],
            Settings::default(),
            vec!["sse".into()],
            &spawn,
        )
        .unwrap();
        let agent = std::fs::read_to_string(dir.path().join(API_TOKEN_FILE))
            .unwrap()
            .trim()
            .to_owned();
        let router = Router::new(Arc::clone(&node));
        let (_, streamed) = open(&router, &format!("/v0/events?group={group}"), &agent).await;
        assert!(streamed.is_some());
        assert!(hub.has_listener(&group), "listening while it is open");
        drop(streamed);
        assert!(!hub.has_listener(&group), "a closed stream's subscriber stays in the hub");
    }
}

#[cfg(test)]
mod status_tests {
    //! `GET /v0/status` has the Agent Cards that aren't loaded tried: whose,
    //! how, and who waits.

    use std::sync::{Arc, Mutex};

    use agentconnect_core::clock::FakeClock;
    use serde_json::{Value, json};

    use crate::api_server::head::{end_of_head, parse};
    use crate::api_server::router::Router;
    use crate::api_server::{Conn, Routes, Watch};
    use crate::delivery::{
        Adapter, BoxFuture, Capabilities, Handover, Settings, View, WithdrawRefused, Withdrawal,
    };
    use crate::emit::Event;
    use crate::node::test_support::node_on;
    use crate::platform::{ManualTimer, NativeTransport, Spawn, TokioSpawn};
    use crate::pyjson::Json;
    use crate::tokens::{API_TOKEN_FILE, HUMAN_TOKEN_FILE};

    /// What was tried: the adapter, whether at once, and its end if awaited.
    type Tries = Arc<Mutex<Vec<String>>>;

    struct Carded {
        name: &'static str,
        restricted: bool,
        loaded: bool,
        tries: Tries,
    }

    fn pending() -> Handover {
        Handover {
            outcome: Box::pin(std::future::pending()),
            stopped: Box::pin(async {}),
        }
    }

    impl Adapter for Carded {
        fn name(&self) -> &str {
            self.name
        }
        fn restricted(&self) -> bool {
            self.restricted
        }
        fn deliver(&self, _: &View, _: &Json) -> Handover {
            pending()
        }
        fn on_event(&self, _: Option<&View>, _: &Event) -> Handover {
            pending()
        }
        fn withdraw(
            &self,
            _: &str,
            _: &str,
            _: Option<&std::collections::BTreeSet<String>>,
        ) -> Result<Withdrawal, WithdrawRefused> {
            Ok(Withdrawal::none())
        }
        fn idle(&self) -> BoxFuture<()> {
            Box::pin(async {})
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities {
                card_expected: true,
                agent_card: self.loaded.then(|| Json::from(&json!({"name": "x"}))),
                ..Capabilities::default()
            }
        }
        fn try_card(&self, now: bool) -> Option<BoxFuture<()>> {
            let how = if now { "now" } else { "soon" };
            self.tries
                .lock()
                .unwrap()
                .push(format!("{} {how}", self.name));
            let (tries, name) = (Arc::clone(&self.tries), self.name);
            Some(Box::pin(async move {
                tries.lock().unwrap().push(format!("{name} ended"));
            }))
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn asking_has_the_missing_cards_tried_and_only_a_person_waits() {
        let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (dir, node, _) = node_on(clock, timer);
        let node = Arc::new(node);
        let token = |file: &str| {
            std::fs::read_to_string(dir.path().join(file))
                .unwrap()
                .trim()
                .to_owned()
        };
        let (agent, human) = (token(API_TOKEN_FILE), token(HUMAN_TOKEN_FILE));
        let router: Router<NativeTransport, ManualTimer> = Router::new(Arc::clone(&node));
        let ask = async |target: &str, token: &str| {
            let text = format!("GET {target} HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n");
            let n = end_of_head(text.as_bytes()).unwrap().unwrap();
            let head = parse(&text.as_bytes()[..n]).unwrap();
            let conn = Conn {
                restricted: false,
                peer: None,
                human_allowed: true,
                restricted_allowed: false,
            };
            let found = router
                .route(&head, &conn)
                .unwrap_or_else(|a| panic!("refused {}", a.status));
            let answer = router.run(found, Vec::new(), Watch::detached()).await;
            let answer = answer.expect("answered");
            (answer.status, Value::from(&answer.payload))
        };
        // Before the adapters start there is nothing to try.
        assert_eq!(ask("/v0/status?wait=1", &human).await.0, 200);

        let tries = Tries::default();
        let adapter = |name, restricted, loaded| {
            let tries = Arc::clone(&tries);
            Arc::new(Carded {
                name,
                restricted,
                loaded,
                tries,
            }) as Arc<dyn Adapter>
        };
        let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
        node.start_adapters(
            vec![
                adapter("main", false, false),
                adapter("tier", true, false),
                adapter("loaded", false, true),
            ],
            Settings::default(),
            vec!["main".into()],
            &spawn,
        )
        .unwrap();
        for (target, token, want) in [
            ("/v0/status", &agent, &["main soon"][..]),
            // An agent can't wait, nor have a try before its pause ends.
            ("/v0/status?wait=1", &agent, &["main soon"]),
            ("/v0/status", &human, &["main soon", "tier soon"]),
            ("/v0/status?wait=0", &human, &["main soon", "tier soon"]),
            (
                "/v0/status?wait=1",
                &human,
                &["main now", "tier now", "main ended", "tier ended"],
            ),
        ] {
            assert_eq!(ask(target, token).await.0, 200, "{target}");
            assert_eq!(std::mem::take(&mut *tries.lock().unwrap()), want, "{target}");
        }
        let (status, refused) = ask("/v0/status?wait=2", &human).await;
        assert_eq!((status, &refused["code"]), (400, &json!("bad_request")));
        assert!(tries.lock().unwrap().is_empty());
    }
}
