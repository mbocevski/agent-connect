//! The local API's router over a node: a request's route found in the
//! table, its token admitted by the node, its scope's cap taken, its body
//! read, and its handler bound or named as not on the node yet
//! (`ApiServer._route`, `_authorize`, `_run`).
#![cfg(feature = "native")]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::api_server::head::{Head, end_of_head, parse};
use agentconnect_runtime::api_server::router::{
    MAX_AGENT_REQUESTS, MAX_POLLS, MAX_RESTRICTED_REQUESTS, Polls, Router, bindings_complete,
    bound, not_ported,
};
use agentconnect_runtime::api_server::routes;
use agentconnect_runtime::api_server::{Answer, Conn, Routes, Watch};
use agentconnect_runtime::config::Config;
use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
use agentconnect_runtime::delivery::{Adapter, Settings};
use agentconnect_runtime::identity::Seeded;
use agentconnect_runtime::node::api::Caller;
use agentconnect_runtime::node::{Node, Options};
use agentconnect_runtime::platform::{
    Clock, FakeClock, KeyStore, MemoryKeyStore, NativeTransport, Spawn, TokioSpawn, TokioTimer,
};
use agentconnect_runtime::tokens::{
    API_TOKEN_FILE, HUMAN_TOKEN_FILE, Presented, RESTRICTED_TOKEN_FILE,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

type Native = Node<NativeTransport, TokioTimer>;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

/// Tokens drawn from the test's own source, by kind.
struct Tokens {
    human: String,
    agent: String,
    restricted: String,
}

fn write_private(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A node over a copy of the data-directory fixture, its token files
/// holding tokens drawn here.
fn node() -> (tempfile::TempDir, Arc<Native>, Tokens) {
    let make = |kind: &str| {
        b64(&Rng::for_test(&format!("api-router/{kind}"))
            .array::<32>()
            .unwrap())
    };
    let tokens = Tokens {
        human: make("human"),
        agent: make("agent"),
        restricted: make("restricted"),
    };
    let dir = tempfile::tempdir().unwrap();
    for name in [MLS_DB, DAEMON_DB] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    write_private(
        &dir.path().join(HUMAN_TOKEN_FILE),
        &format!("{}\n", tokens.human),
    );
    write_private(&dir.path().join(API_TOKEN_FILE), &tokens.agent);
    write_private(&dir.path().join(RESTRICTED_TOKEN_FILE), &tokens.restricted);
    let keys = Arc::new(MemoryKeyStore::new());
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let expected: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("data-dir.json")).unwrap()).unwrap();
    let mut cfg = Config::from_tables(
        &serde_json::Map::new(),
        false,
        Path::new("/c/config.toml"),
        &BTreeMap::new(),
    )
    .unwrap();
    cfg.data_dir = dir.path().to_owned();
    cfg.relay_url = "ws://127.0.0.1:9".to_owned();
    cfg.relay_host = "relay.test".to_owned();
    let node = Node::open(
        &cfg,
        keys as Arc<dyn KeyStore>,
        Arc::new(FakeClock::new(Duration::from_secs(1_735_689_600))) as Arc<dyn Clock>,
        Arc::new(TokioTimer),
        Arc::new(NativeTransport::new().unwrap()),
        Options {
            testing: Some(Seeded::new(expected["seed"].as_u64().unwrap())),
            ..Options::default()
        },
    )
    .unwrap();
    (dir, Arc::new(node), tokens)
}

/// A head as the server reads it.
fn head(text: &str) -> Head {
    let n = end_of_head(text.as_bytes()).unwrap().unwrap();
    parse(&text.as_bytes()[..n]).unwrap()
}

/// The main socket, the mode off: what `OpenGate` lets in.
const MAIN: Conn = Conn {
    restricted: false,
    peer: None,
    human_allowed: true,
    restricted_allowed: false,
};

fn refused(r: Result<impl Sized, Answer>) -> (u16, String) {
    let Err(answer) = r else { panic!("routed") };
    let message = match answer.payload.get("message") {
        Some(agentconnect_runtime::pyjson::Json::String(m)) => m.clone(),
        _ => String::new(),
    };
    (answer.status, message)
}

/// Every handler the table names is bound or not ported, never both, and
/// every bound name is the table's.
#[test]
fn every_handler_in_the_table_is_bound_or_not_ported() {
    assert!(bindings_complete());
    let names: std::collections::BTreeSet<&str> =
        routes::table().iter().map(|e| e.handler.as_str()).collect();
    let (bound, not_ported) = (bound(), not_ported());
    for name in &bound {
        assert!(names.contains(name), "{name} isn't in the table");
        assert!(!not_ported.contains(name), "{name} is both");
    }
    for name in &names {
        assert!(
            bound.contains(name) || not_ported.contains(name),
            "{name} is neither"
        );
    }
}

/// A route's path with each parameter given a value.
fn target_of(path: &str) -> String {
    path.split('/')
        .map(|part| if part.starts_with('{') { "x" } else { part })
        .collect::<Vec<_>>()
        .join("/")
}

#[tokio::test]
async fn a_request_is_routed_and_admitted_as_the_python_routes_it() {
    let (_dir, node, tokens) = node();
    let router = Router::new(Arc::clone(&node));
    // Matched before any token is read.
    assert_eq!(
        refused(router.route(&head("GET /v0/nowhere HTTP/1.1\r\n\r\n"), &MAIN)),
        (404, "no such endpoint".into())
    );
    assert_eq!(
        refused(router.route(&head("DELETE /v0/status HTTP/1.1\r\n\r\n"), &MAIN)),
        (405, "method not allowed".into())
    );
    assert_eq!(
        refused(router.route(&head("GET http://evil/v0/status HTTP/1.1\r\n\r\n"), &MAIN)),
        (404, "no such endpoint".into())
    );
    // The token as the Python reads it.
    for auth in [
        "",
        "Authorization: Basic x\r\n",
        "Authorization: Bearer\r\n",
        "Authorization: Bearer \r\n",
    ] {
        assert_eq!(
            refused(router.route(
                &head(&format!("GET /v0/status HTTP/1.1\r\n{auth}\r\n")),
                &MAIN
            )),
            (401, "missing bearer token".into()),
            "{auth:?}"
        );
    }
    assert_eq!(
        refused(router.route(
            &head("GET /v0/status HTTP/1.1\r\nAuthorization: Bearer nope\r\n\r\n"),
            &MAIN
        )),
        (401, "invalid token".into())
    );
    // A route only the human may call: the agent's token is refused there.
    let human_only = routes::table().iter().find(|e| e.human).unwrap();
    let agent = format!("Authorization: bEaReR {}\r\n", tokens.agent);
    assert_eq!(
        refused(router.route(
            &head(&format!(
                "{} {} HTTP/1.1\r\n{agent}\r\n",
                human_only.method,
                target_of(&human_only.path)
            )),
            &MAIN
        )),
        (403, "this operation needs the human token".into())
    );
    // A handler no route group serves answers 501, after its body is read,
    // whichever routes the node serves: here a route whose handler is renamed.
    let human = format!("Authorization: Bearer {}\r\n", tokens.human);
    let mut routed = router
        .route(
            &head(&format!("GET /v0/status HTTP/1.1\r\n{human}\r\n")),
            &MAIN,
        )
        .map_err(|a| a.status)
        .unwrap_or_else(|status| panic!("refused: {status}"));
    let mut nobodys = routed.entry.clone();
    nobodys.handler = "_nobodys".into();
    routed.entry = Box::leak(Box::new(nobodys));
    let answer = router
        .run(routed, b"{}".to_vec(), Watch::detached())
        .await
        .expect("answered");
    assert_eq!(
        (answer.status, answer.payload.get("code").cloned()),
        (501, Some("not_ported".into()))
    );
    // The routes the node doesn't serve yet, each answering so through the
    // router. A port takes its name off this list; once none is left the
    // list is empty, and that pins every route as served.
    assert_eq!(not_ported(), Vec::<&str>::new());
    for entry in routes::table()
        .iter()
        .filter(|e| not_ported().contains(&e.handler.as_str()))
    {
        let routed = router
            .route(
                &head(&format!(
                    "{} {} HTTP/1.1\r\n{human}\r\n",
                    entry.method,
                    target_of(&entry.path)
                )),
                &MAIN,
            )
            .map_err(|a| a.status)
            .unwrap_or_else(|status| panic!("{}: refused {status}", entry.handler));
        let answer = router
            .run(routed, b"{}".to_vec(), Watch::detached())
            .await
            .expect("answered");
        assert_eq!(answer.status, 501, "{}", entry.handler);
    }
    let routed = router
        .route(
            &head(&format!("GET /v0/status?x=1 HTTP/1.1\r\n{agent}\r\n")),
            &MAIN,
        )
        .map_err(|a| a.status)
        .unwrap_or_else(|status| panic!("refused: {status}"));
    assert_eq!(routed.query, [("x".to_owned(), "1".to_owned())]);
    let answer = router
        .run(routed, b"[]".to_vec(), Watch::detached())
        .await
        .expect("answered");
    assert_eq!(
        (answer.status, answer.payload.get("message").cloned()),
        (400, Some("body must be a JSON object".into()))
    ); // Admitted again when it runs, from the token kept with it: a token
    // that no longer admits is refused then, its handler never reached.
    let mut routed = router
        .route(
            &head(&format!("GET /v0/status HTTP/1.1\r\n{agent}\r\n")),
            &MAIN,
        )
        .map_err(|a| a.status)
        .unwrap_or_else(|status| panic!("refused: {status}"));
    routed.token = Presented::new("no longer a token".to_owned());
    let answer = router
        .run(routed, Vec::new(), Watch::detached())
        .await
        .expect("answered");
    assert_eq!(
        (answer.status, answer.payload.get("code").cloned()),
        (401, Some("auth_failed".into()))
    );
}

/// Each scope has its cap of requests in flight: past it, 503 busy; one
/// done frees its place.
#[tokio::test]
async fn a_scope_past_its_cap_is_answered_busy() {
    let (_dir, node, tokens) = node();
    let router = Router::new(node);
    let request = head(&format!(
        "GET /v0/status HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
        tokens.agent
    ));
    let mut held = Vec::new();
    for _ in 0..MAX_AGENT_REQUESTS {
        held.push(
            router
                .route(&request, &MAIN)
                .map_err(|a| a.status)
                .unwrap_or_else(|s| panic!("refused: {s}")),
        );
    }
    assert_eq!(
        refused(router.route(&request, &MAIN)),
        (503, "too many agent requests".into())
    );
    drop(held.pop());
    assert!(router.route(&request, &MAIN).is_ok());
}

/// A clone of a router is the same router: a request through either counts
/// against the one cap, whichever handle it came through.
#[tokio::test]
async fn a_routers_clone_shares_its_caps() {
    let (_dir, node, tokens) = node();
    let router = Router::new(node);
    let clone = router.clone();
    let request = head(&format!(
        "GET /v0/status HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
        tokens.agent
    ));
    let mut held = Vec::new();
    for _ in 0..MAX_AGENT_REQUESTS {
        held.push(
            router
                .route(&request, &MAIN)
                .map_err(|a| a.status)
                .unwrap_or_else(|s| panic!("refused: {s}")),
        );
    }
    assert_eq!(
        refused(clone.route(&request, &MAIN)),
        (503, "too many agent requests".into())
    );
    drop(held.pop());
    held.push(clone.route(&request, &MAIN).map_err(|a| a.status).unwrap());
    assert_eq!(
        refused(router.route(&request, &MAIN)),
        (503, "too many agent requests".into())
    );
}

/// A clone of a router is the same router for long polls too: the polls
/// waiting through either count against the token's one limit, and one that
/// ends frees its place for both.
#[tokio::test]
async fn a_routers_clone_shares_its_long_polls() {
    let (_dir, node, tokens) = node();
    let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
    let queue: Vec<Arc<dyn Adapter>> = vec![node.delivery_queue()];
    node.start_adapters(queue, Settings::default(), Vec::new(), &spawn)
        .unwrap();
    let router = Router::new(node);
    let clone = router.clone();
    let request = head(&format!(
        "GET /v0/deliveries?timeout=30 HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
        tokens.agent
    ));
    let poll = |on: &'static str| {
        let handle = if on == "router" { &router } else { &clone };
        let routed = handle.route(&request, &MAIN).map_err(|a| a.status).unwrap();
        handle.run(routed, Vec::new(), Watch::detached())
    };
    let mut waiting = Vec::new();
    for i in 0..MAX_POLLS {
        let mut polling = poll(if i % 2 == 0 { "router" } else { "clone" });
        assert!(at_once(&mut polling).await.is_none(), "poll {i} waits");
        waiting.push(polling);
    }
    for on in ["router", "clone"] {
        let answer = at_once(&mut poll(on)).await;
        let status = answer.map(|a| a.expect("its client is there").status);
        assert_eq!(status, Some(429), "one more on the {on}");
    }
    // The last one waits on the clone: its place goes to the router.
    drop(waiting.pop());
    let mut again = poll("router");
    assert!(at_once(&mut again).await.is_none(), "the freed place");
    let answer = at_once(&mut poll("clone")).await;
    let status = answer.map(|a| a.expect("its client is there").status);
    assert_eq!(status, Some(429), "taken for both");
}

/// What `running` answers without waiting, or none if it waits.
async fn at_once<F: Future + Unpin>(running: &mut F) -> Option<F::Output> {
    tokio::select! {
        biased;
        answer = running => Some(answer),
        () = std::future::ready(()) => None,
    }
}

/// A human token refused for its user is logged as the Python's gate logs
/// it, `api_human_refused` with the uid, and nothing else is: not the
/// token, and not an agent's connection from that user.
#[tokio::test]
async fn a_refused_human_token_is_logged_with_its_user_only() {
    use std::sync::Mutex;

    use agentconnect_runtime::log::Collector;
    use tracing::Level;

    let (_dir, node, tokens) = node();
    let router = Router::new(node);
    let not_human = Conn {
        restricted: false,
        peer: Some(4242),
        human_allowed: false,
        restricted_allowed: false,
    };
    let records = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&records);
    let collector = Collector::new(Level::INFO, move |r| sink.lock().unwrap().push(r));
    let (human, agent) = tracing::subscriber::with_default(collector, || {
        let human = router.route(
            &head(&format!(
                "GET /v0/status HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
                tokens.human
            )),
            &not_human,
        );
        let agent = router.route(
            &head(&format!(
                "GET /v0/status HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
                tokens.agent
            )),
            &not_human,
        );
        (refused(human), agent.is_ok())
    });
    assert_eq!(
        human,
        (403, "the human token is not accepted from this user".into())
    );
    assert!(agent);
    let records = std::mem::take(&mut *records.lock().unwrap());
    let ours: Vec<_> = records
        .iter()
        .filter(|r| r.event == "api_human_refused")
        .collect();
    assert_eq!(ours.len(), 1);
    assert_eq!(ours[0].level, Level::WARN);
    assert_eq!(
        ours[0].fields,
        vec![("uid".to_owned(), serde_json::Value::from(4242))]
    );
    assert!(!ours[0].line("t").contains(&tokens.human));
}

/// The restricted tier's token, on its own socket, reaches the routes its
/// tier may call, under its own cap: past it, 503 busy, whatever the
/// agent's scope holds.
#[tokio::test]
async fn the_restricted_tier_has_its_own_cap() {
    let (_dir, node, tokens) = node();
    let router = Router::new(node);
    let tier = Conn {
        restricted: true,
        peer: Some(4243),
        human_allowed: false,
        restricted_allowed: true,
    };
    let route = routes::table()
        .iter()
        .find(|e| e.restricted && !e.human && !e.path.contains('{'))
        .expect("a route the tier may call");
    let request = head(&format!(
        "{} {} HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
        route.method, route.path, tokens.restricted
    ));
    let mut held = Vec::new();
    for _ in 0..MAX_RESTRICTED_REQUESTS {
        held.push(
            router
                .route(&request, &tier)
                .map_err(|a| a.status)
                .unwrap_or_else(|s| panic!("refused: {s}")),
        );
    }
    assert_eq!(
        refused(router.route(&request, &tier)),
        (503, "too many restricted requests".into())
    );
    // The agent's scope is untouched by the tier's full one, and its full
    // one leaves the tier's alone.
    let agents = head(&format!(
        "GET /v0/groups HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
        tokens.agent
    ));
    let mut agent_held = Vec::new();
    for _ in 0..MAX_AGENT_REQUESTS {
        agent_held.push(
            router
                .route(&agents, &MAIN)
                .map_err(|a| a.status)
                .unwrap_or_else(|s| panic!("refused: {s}")),
        );
    }
    held.pop();
    assert!(router.route(&request, &tier).is_ok());
}

/// A human token refused where the socket can't say who the peer is: the
/// refusal is logged all the same, without a uid.
#[tokio::test]
async fn a_refused_human_token_from_an_unknown_peer_is_logged_without_a_uid() {
    use std::sync::Mutex;

    use agentconnect_runtime::log::Collector;
    use tracing::Level;

    let (_dir, node, tokens) = node();
    let router = Router::new(node);
    let unknown = Conn {
        restricted: false,
        peer: None,
        human_allowed: false,
        restricted_allowed: false,
    };
    let records = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&records);
    let collector = Collector::new(Level::INFO, move |r| sink.lock().unwrap().push(r));
    let answer = tracing::subscriber::with_default(collector, || {
        refused(router.route(
            &head(&format!(
                "GET /v0/status HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
                tokens.human
            )),
            &unknown,
        ))
    });
    assert_eq!(answer.0, 403);
    let records = std::mem::take(&mut *records.lock().unwrap());
    let ours: Vec<_> = records
        .iter()
        .filter(|r| r.event == "api_human_refused")
        .collect();
    assert_eq!(ours.len(), 1);
    assert!(ours[0].fields.is_empty(), "{:?}", ours[0].fields);
}

/// A token's long polls wait at most `MAX_POLLS` at once: the next is
/// answered 429 `busy` as the Python answers it, another token's scope is
/// counted apart, and a poll that ends, however it ends, frees its place.
#[test]
fn a_tokens_long_polls_wait_at_most_max_polls_at_once() {
    let polls = Arc::new(Polls::default());
    let mut held: Vec<_> = (0..MAX_POLLS)
        .map(|_| polls.wait(&Caller::Agent).unwrap())
        .collect();
    let busy = polls.wait(&Caller::Agent).unwrap_err();
    assert_eq!(
        (busy.status, busy.code.as_str(), busy.message.as_str()),
        (429, "busy", "4 polls of this token wait already")
    );
    let other = polls.wait(&Caller::Restricted).unwrap();
    held.pop();
    let again = polls.wait(&Caller::Agent).unwrap();
    assert!(polls.wait(&Caller::Agent).is_err());
    drop((held, again, other));
    let refilled: Vec<_> = (0..MAX_POLLS)
        .map(|_| {
            polls
                .wait(&Caller::Agent)
                .expect("every agent place was freed")
        })
        .collect();
    assert!(polls.wait(&Caller::Agent).is_err());
    drop(refilled);
}

/// A long poll's place is held in its route's future: a poll cancelled
/// while it waits (its client gone, the server's stop grace over) frees it.
#[tokio::test]
async fn a_cancelled_long_poll_frees_its_place() {
    let polls = Arc::new(Polls::default());
    let mut waiting = Vec::new();
    for _ in 0..MAX_POLLS {
        let slot = polls.wait(&Caller::Agent).unwrap();
        waiting.push(tokio::spawn(async move {
            let _slot = slot;
            std::future::pending::<()>().await;
        }));
    }
    assert!(polls.wait(&Caller::Agent).is_err());
    let cancelled = waiting.pop().unwrap();
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());
    let again = polls
        .wait(&Caller::Agent)
        .expect("the cancelled poll's place");
    assert!(polls.wait(&Caller::Agent).is_err());
    drop(again);
    for poll in waiting {
        poll.abort();
    }
}

/// The introduction routes' bodies are read strictly: a missing key or a
/// value of another type is `400 bad_request`, and the node does nothing.
#[tokio::test]
async fn the_introduction_routes_check_their_bodies() {
    let (_dir, node, tokens) = node();
    let me = node.me();
    let router = Router::new(node);
    let post = async |path: &str, body: &str| {
        let request = head(&format!(
            "POST {path} HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
            tokens.human
        ));
        let routed = router
            .route(&request, &MAIN)
            .map_err(|a| a.status)
            .unwrap_or_else(|s| panic!("refused: {s}"));
        let answer = router
            .run(routed, body.as_bytes().to_vec(), Watch::detached())
            .await
            .expect("answered");
        let code = answer.payload.get("code").map(Value::from);
        (answer.status, code, Value::from(&answer.payload))
    };
    let allow = "/v0/trust/agent-introductions";
    let revoke = "/v0/trust/connections/revoke-introduced";
    for (path, body) in [
        (allow, r#"{"group_id": 1, "allow": true}"#),
        (allow, r#"{"group_id": "g", "allow": "yes"}"#),
        (revoke, r#"{"introducer": "x"}"#),
        (revoke, r#"{"introducer": "x", "expect": [1]}"#),
        (revoke, r#"{"introducer": 1, "expect": []}"#),
    ] {
        let (status, code, _) = post(path, body).await;
        assert_eq!((status, code), (400, Some("bad_request".into())), "{body}");
    }
    let nobodys = r#"{"introducer": "x", "expect": []}"#;
    assert_eq!(post(revoke, nobodys).await.0, 400, "no identity");
    let body = serde_json::json!({"introducer": me, "expect": []}).to_string();
    let (status, _, out) = post(revoke, &body).await;
    assert_eq!(
        (status, out),
        (200, serde_json::json!({"introducer": me, "ending": []}))
    );
}

/// The connection and rule routes' bodies are read strictly: a value of
/// another type, or a key the route doesn't know, is `400 bad_request`, and
/// a well-formed one reaches the node, which answers for itself.
#[tokio::test]
async fn the_connection_routes_check_their_bodies() {
    let (_dir, node, tokens) = node();
    let router = Router::new(node);
    let post = async |path: &str, body: &str| {
        let request = head(&format!(
            "POST {path} HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
            tokens.human
        ));
        let Ok(routed) = router.route(&request, &MAIN) else {
            panic!("refused: {path}");
        };
        let answer = router
            .run(routed, body.as_bytes().to_vec(), Watch::detached())
            .await
            .expect("answered");
        let code = answer.payload.get("code").map(Value::from);
        (answer.status, code)
    };
    let bad = (400, Some(Value::from("bad_request")));
    let revoke = "/v0/trust/connections/revoke";
    let introduce = "/v0/groups/no-such-group/introductions";
    let disable = "/v0/trust/rules/no-such-rule/disable";
    for (path, body) in [
        (revoke, r"{}"),
        (revoke, r#"{"group_id": 1}"#),
        (revoke, r#"{"group_id": "g", "identity": 1}"#),
        (revoke, r#"{"group_id": "g", "all_instances": "yes"}"#),
        (revoke, r#"{"group_id": "g", "abandon": 1}"#),
        (introduce, r"{}"),
        (introduce, r"[]"),
        (introduce, r#"{"identity": "x", "confirm_stale": 1}"#),
        (introduce, r#"{"identity": "x", "confirm": true}"#),
        (disable, r#"{"end_connections": "yes"}"#),
        (disable, r#"{"withdraw_listing": 1}"#),
        (disable, r#"{"withdraw": null}"#),
        (disable, r#"{"everything": true}"#),
    ] {
        assert_eq!(post(path, body).await, bad, "{path} {body}");
    }
    let missing = (404, Some(Value::from("not_found")));
    for (path, body) in [
        (
            revoke,
            r#"{"group_id": "g", "identity": null, "all_instances": true, "abandon": false}"#,
        ),
        (introduce, r#"{"identity": "x", "confirm_stale": true}"#),
        (disable, r#"{"end_connections": true}"#),
    ] {
        assert_eq!(post(path, body).await, missing, "{path} {body}");
    }
}

/// A request during which a commit's outcome became unknown, whichever
/// database it was, answers `interrupted`; a later one, which does nothing,
/// `busy`.
#[tokio::test]
async fn a_request_of_unknown_outcome_answers_interrupted() {
    use agentconnect_core::commit_check::COMMIT_UNREADABLE;

    let expected: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("data-dir.json")).unwrap()).unwrap();
    let group = expected["group_id"].as_str().unwrap();
    for (core, path, body) in [
        (
            false,
            format!("groups/{group}/messages"),
            r#"{"text": "hi"}"#,
        ),
        (true, "groups".into(), r#"{"name": "g", "purpose": "p"}"#),
    ] {
        let (_dir, node, tokens) = node();
        let router = Router::new(Arc::clone(&node));
        let faults = {
            let databases = node.databases().unwrap();
            if core {
                let client = databases.client().lock().unwrap();
                // The seeded source gives the fixture's own group id first.
                client.create_group("g", "p").unwrap_err();
                client.store_faults()
            } else {
                databases.store().faults().clone()
            }
        };
        faults.set_lone();
        faults.fail(COMMIT_UNREADABLE, 10);
        for code in ["interrupted", "busy"] {
            let request = format!(
                "POST /v0/{path} HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
                tokens.human
            );
            let routed = router
                .route(&head(&request), &MAIN)
                .map_err(|a| a.status)
                .unwrap_or_else(|status| panic!("refused: {status}"));
            let answer = router
                .run(routed, body.into(), Watch::detached())
                .await
                .expect("answered");
            assert_eq!(
                (answer.status, answer.payload.get("code").cloned()),
                (503, Some(code.into())),
                "{path}: {:?}",
                answer.payload
            );
        }
    }
}

/// A database that can't work: the call says which file it is and what helps,
/// in one line and with no path. The restricted token hears only that it
/// isn't possible now. Once the file works again, so does the call.
#[tokio::test]
async fn a_request_that_a_database_fails_says_which_and_what_helps() {
    let (dir, node, tokens) = node();
    let router = Router::new(Arc::clone(&node));
    let faults = node.databases().unwrap().store().faults().clone();
    let get = async |token: &str, path: &str| {
        let request = format!("GET /v0/{path} HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n");
        let conn = Conn {
            restricted: token == tokens.restricted,
            restricted_allowed: true,
            ..MAIN
        };
        let routed = router
            .route(&head(&request), &conn)
            .map_err(|a| a.status)
            .unwrap_or_else(|status| panic!("refused: {status}"));
        let answer = router
            .run(routed, Vec::new(), Watch::detached())
            .await
            .expect("answered");
        (answer.status, Value::from(&answer.payload))
    };
    faults.fail("", 10);
    for token in [&tokens.human, &tokens.agent] {
        let (status, answer) = get(token, "status").await;
        assert_eq!(
            (status, &answer["code"]),
            (503, &"database_unusable".into())
        );
        let message = answer["message"].as_str().unwrap();
        assert!(
            message.starts_with("daemon.sqlite3 can't be used: disk I/O error. Check"),
            "{message}"
        );
        assert!(!message.contains(&*dir.path().to_string_lossy()));
    }
    let (status, answer) = get(&tokens.restricted, "groups").await;
    assert_eq!(
        (status, &answer["code"], &answer["message"]),
        (503, &"database_unusable".into(), &"not now".into())
    );
    faults.heal();
    assert_eq!(get(&tokens.agent, "status").await.0, 200);
}
