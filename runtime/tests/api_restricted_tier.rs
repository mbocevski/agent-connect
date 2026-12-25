//! The restricted tier's socket, served for real: the node's router behind
//! the server, its peer checks by the separate-OS-user gate, over Unix
//! sockets. This process's user is admitted on both sockets, so which socket
//! and which token a request came with is what decides.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::api_server::head::{Head, end_of_head, parse};
use agentconnect_runtime::api_server::router::Router;
use agentconnect_runtime::api_server::routes;
use agentconnect_runtime::api_server::{Answer, Conn, Routes as _, Server};
use agentconnect_runtime::config::Config;
use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
use agentconnect_runtime::delivery::{Adapter, Settings};
use agentconnect_runtime::identity::Seeded;
use agentconnect_runtime::isolation::{Dirs, PeerGate, RESTRICTED_SOCKET, Users, euid};
use agentconnect_runtime::node::{Node, Options};
use agentconnect_runtime::platform::{
    Clock, FakeClock, KeyStore, ManualTimer, MemoryKeyStore, NativeTransport, Spawn, SqlValue,
    Storage as _, TokioSpawn, TokioTimer,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::tokens::{API_TOKEN_FILE, HUMAN_TOKEN_FILE, RESTRICTED_TOKEN_FILE};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

type Native = Node<NativeTransport, TokioTimer>;

const MAIN_SOCKET: &str = "agentconnectd.sock";
const RESTRICTED_SECRET: &str = "restricted-webhook-secret";

/// The routes the restricted tier's token may call.
const ALLOWED: [&str; 5] = [
    "GET /v0/events",
    "GET /v0/groups",
    "GET /v0/groups/{gid}",
    "POST /v0/groups/{gid}/leave",
    "POST /v0/groups/{gid}/messages",
];

struct Tier {
    root: tempfile::TempDir,
    node: Arc<Native>,
    human: String,
    agent: String,
    restricted: String,
}

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn write_private(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn drawn(kind: &str) -> String {
    b64(&Rng::for_test(&format!("api-restricted-tier/{kind}"))
        .array::<32>()
        .unwrap())
}

impl Tier {
    /// A node over a copy of the data-directory fixture, with its token
    /// files, and the directories the gate publishes to.
    fn new() -> Self {
        Self::with(&[], |node| vec![node.delivery_queue()])
    }

    /// The same with each audience's event stream served.
    fn streaming() -> Self {
        Self::with(&["sse"], |node| {
            vec![node.sse_hub(false), node.sse_hub(true)]
        })
    }

    fn with(listed: &[&str], adapters: fn(&Arc<Native>) -> Vec<Arc<dyn Adapter>>) -> Self {
        let root = tempfile::tempdir().unwrap();
        for name in ["data", "agent", "tier", "run"] {
            std::fs::create_dir(root.path().join(name)).unwrap();
        }
        let data = root.path().join("data");
        for name in [MLS_DB, DAEMON_DB] {
            std::fs::copy(testdata("data-dir").join(name), data.join(name)).unwrap();
        }
        let (human, agent, restricted) = (drawn("human"), drawn("agent"), drawn("restricted"));
        write_private(&data.join(HUMAN_TOKEN_FILE), &human);
        write_private(&data.join(API_TOKEN_FILE), &agent);
        write_private(&data.join(RESTRICTED_TOKEN_FILE), &restricted);
        let keys = Arc::new(MemoryKeyStore::new());
        keys.put(
            DB_KEY,
            &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
        )
        .unwrap();
        let expected: Value =
            serde_json::from_str(&std::fs::read_to_string(testdata("data-dir.json")).unwrap())
                .unwrap();
        let mut cfg = Config::from_tables(
            &serde_json::Map::new(),
            false,
            Path::new("/c/config.toml"),
            &BTreeMap::new(),
        )
        .unwrap();
        cfg.data_dir = data;
        cfg.relay_url = "ws://127.0.0.1:9".to_owned();
        cfg.relay_host = "relay.test".to_owned();
        let node = Node::open(
            &cfg,
            keys as Arc<dyn KeyStore>,
            Arc::new(FakeClock::new(Duration::from_secs(1_735_689_600))) as Arc<dyn Clock>,
            Arc::new(TokioTimer),
            Arc::new(NativeTransport::new().unwrap()),
            Options {
                // Not the fixture's seed: it would draw a group id it holds.
                testing: Some(Seeded::new(expected["seed"].as_u64().unwrap() + 1)),
                ..Options::default()
            },
        )
        .unwrap();
        let node = Arc::new(node);
        // A group's view is served once the adapters run.
        let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
        let listed = listed.iter().map(|name| (*name).to_owned()).collect();
        node.start_adapters(adapters(&node), Settings::default(), listed, &spawn)
            .unwrap();
        Self {
            root,
            node,
            human,
            agent,
            restricted,
        }
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn main_socket(&self) -> PathBuf {
        self.dir("run").join(MAIN_SOCKET)
    }

    fn tier_socket(&self) -> PathBuf {
        self.dir("tier").join(RESTRICTED_SOCKET)
    }

    /// The gate with this process's user in every role, publishing to
    /// directories of this user's own group.
    fn gate(&self) -> PeerGate {
        let me = euid();
        let gid = std::fs::metadata(self.root.path()).unwrap().gid();
        PeerGate::new(
            Users {
                runtime: me,
                agents: BTreeSet::new(),
                humans: BTreeSet::new(),
                restricted: BTreeSet::from([me]),
            },
            Dirs {
                gid,
                data_dir: self.dir("data"),
                agent_dir: self.dir("agent"),
                restricted: Some((self.dir("tier"), gid)),
            },
        )
    }

    fn start(&self, timer: Arc<ManualTimer>) -> std::io::Result<Server> {
        Server::start(
            &self.main_socket(),
            Router::new(Arc::clone(&self.node)),
            Arc::new(self.gate()),
            timer,
        )
    }

    fn serve(&self) -> Server {
        self.start(timer()).unwrap()
    }

    /// A group of the restricted tier's: made as the agent makes one, then
    /// marked as the tier's.
    async fn tier_group(&self) -> String {
        let gid = self.group().await;
        self.set_tier(&gid, true);
        gid
    }

    /// A group of the main agent's.
    async fn group(&self) -> String {
        let (status, made) = request(
            &self.main_socket(),
            &self.agent,
            "POST",
            "/v0/groups",
            r#"{"name":"tier"}"#,
        )
        .await;
        assert_eq!(status, 200, "{made}");
        made["group_id"].as_str().unwrap().to_owned()
    }

    /// Move the group into the restricted tier, or out of it.
    fn set_tier(&self, gid: &str, tier: bool) {
        self.node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE groups SET tier = ? WHERE group_id = ?",
                    &[
                        SqlValue::Integer(i64::from(tier)),
                        SqlValue::Text(gid.to_owned()),
                    ],
                )
            })
            .unwrap();
    }

    /// Raise an event of the group that both audiences may see.
    fn raise(&self, gid: &str, identity: &str) {
        let data = Json::Object(vec![(
            "identity".to_owned(),
            Json::String(identity.to_owned()),
        )]);
        self.node
            .emit_event(Some(gid), "member_joined", Some(identity), &data)
            .unwrap();
    }
}

fn timer() -> Arc<ManualTimer> {
    Arc::new(ManualTimer::new(Arc::new(FakeClock::new(
        Duration::from_hours(500_000),
    ))))
}

/// One request over a Unix socket: its status and JSON.
async fn request(
    socket: &Path,
    token: &str,
    method: &str,
    target: &str,
    body: &str,
) -> (u16, Value) {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    let request = format!(
        "{method} {target} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let status = raw.split(' ').nth(1).unwrap().parse().unwrap();
    let (_, answer) = raw.split_once("\r\n\r\n").unwrap();
    (status, serde_json::from_str(answer).unwrap())
}

async fn get(socket: &Path, token: &str, target: &str) -> (u16, Value) {
    request(socket, token, "GET", target, "").await
}

/// An event stream open on a socket.
struct Events {
    stream: UnixStream,
    read: String,
}

impl Events {
    /// Ask for one, `after` what was seen before: opened, or the refusal's
    /// status and code.
    async fn open(
        socket: &Path,
        token: &str,
        target: &str,
        after: Option<u64>,
    ) -> Result<Self, (u16, String)> {
        let mut stream = UnixStream::connect(socket).await.unwrap();
        let resume = after.map_or_else(String::new, |id| format!("Last-Event-ID: {id}\r\n"));
        let request = format!(
            "GET {target} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\
             Accept: text/event-stream\r\n{resume}\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut events = Self {
            stream,
            read: String::new(),
        };
        let head = events.until("\r\n\r\n").await;
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        if status == 200 {
            return Ok(events);
        }
        let mut body = std::mem::take(&mut events.read);
        events.stream.read_to_string(&mut body).await.unwrap();
        let answer: Value = serde_json::from_str(&body).unwrap();
        Err((status, answer["code"].as_str().unwrap().to_owned()))
    }

    /// What comes up to and with `end`.
    async fn until(&mut self, end: &str) -> String {
        loop {
            if let Some(at) = self.read.find(end) {
                let rest = self.read.split_off(at + end.len());
                return std::mem::replace(&mut self.read, rest);
            }
            let mut buf = [0; 4096];
            let n = tokio::time::timeout(Duration::from_secs(10), self.stream.read(&mut buf))
                .await
                .expect("something comes")
                .unwrap();
            assert_ne!(n, 0, "the stream ended");
            self.read.push_str(std::str::from_utf8(&buf[..n]).unwrap());
        }
    }

    /// The events up to the `member_joined` of `last`: each one's group and
    /// the identity it names, and the last one's id.
    async fn seen(&mut self, last: &str) -> (Vec<(String, String)>, u64) {
        let mut seen = Vec::new();
        loop {
            let frame = self.until("\n\n").await;
            let field = |name: &str| frame.lines().find_map(|l| l.strip_prefix(name));
            let Some(data) = field("data: ") else {
                continue; // a comment that keeps the stream open
            };
            let data: Value = serde_json::from_str(data).unwrap();
            let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
            let named = text(&data["data"]["identity"]);
            seen.push((text(&data["group"]["id"]), named.clone()));
            if named == last {
                return (seen, field("id: ").unwrap().parse().unwrap());
            }
        }
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn head(text: &str) -> Head {
    let n = end_of_head(text.as_bytes()).unwrap().unwrap();
    parse(&text.as_bytes()[..n]).unwrap()
}

#[tokio::test]
async fn each_token_answers_only_on_its_own_socket() {
    let tier = Tier::new();
    let server = tier.serve();
    let gid = tier.tier_group().await;
    let path = format!("/v0/groups/{gid}");
    let (main, own) = (tier.main_socket(), tier.tier_socket());
    let refused = |(status, answer): (u16, Value)| (status, answer["code"].clone());
    let peer_refused = (403, Value::from("peer_refused"));

    assert_eq!(
        refused(get(&main, &tier.restricted, &path).await),
        peer_refused
    );
    for token in [&tier.agent, &tier.human] {
        assert_eq!(refused(get(&own, token, &path).await), peer_refused);
    }
    let (status, group) = get(&own, &tier.restricted, &path).await;
    assert_eq!(
        (status, &group["group_id"]),
        (200, &Value::from(gid)),
        "{group}"
    );
    server.stop().await;
}

/// Every route the tier may not call is refused before its handler runs, so
/// a new route fails here until it is classified.
#[tokio::test]
async fn the_restricted_token_reaches_only_its_allowlist() {
    let tier = Tier::new();
    let router = Router::new(Arc::clone(&tier.node));
    let conn = Conn {
        restricted: true,
        peer: Some(euid()),
        human_allowed: false,
        restricted_allowed: true,
    };
    let mut reached = BTreeSet::new();
    for entry in routes::table() {
        let target: Vec<&str> = entry
            .path
            .split('/')
            .map(|part| if part.starts_with('{') { "x" } else { part })
            .collect();
        let request = head(&format!(
            "{} {} HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
            entry.method,
            target.join("/"),
            tier.restricted
        ));
        match router.route(&request, &conn) {
            Ok(_) => {
                reached.insert(format!("{} {}", entry.method, entry.path));
            }
            Err(Answer {
                status, payload, ..
            }) => {
                let code = payload.get("code").map(Value::from);
                let code = code.as_ref().and_then(Value::as_str);
                assert!(
                    matches!(
                        (status, code),
                        (403, Some("human_only")) | (404, Some("not_found"))
                    ),
                    "{} {}: {status} {code:?}",
                    entry.method,
                    entry.path
                );
            }
        }
    }
    let allowed: BTreeSet<String> = ALLOWED.iter().map(|r| (*r).to_owned()).collect();
    assert_eq!(reached, allowed);
}

/// Over the tier's own socket, on every route: a group of the main agent's
/// answers exactly as one that doesn't exist, and nothing of it is shown.
#[tokio::test]
async fn the_tier_cant_tell_another_agents_group_from_an_unknown_one() {
    let tier = Tier::new();
    let server = tier.serve();
    let (mine, main) = (tier.tier_group().await, tier.group().await);
    tier.raise(&mine, "ours");
    tier.raise(&main, "theirs");
    let (own, token) = (tier.tier_socket(), &tier.restricted);
    let unknown = "x".repeat(main.len());
    let group_query = |gid: &str| format!("/v0/events?group={gid}");
    let mut asked: Vec<(String, [String; 2])> = routes::table()
        .iter()
        .map(|entry| {
            let of = |gid: &str| {
                let path = entry.path.replace("{gid}", gid);
                path.replace(['{', '}'], "")
            };
            (entry.method.clone(), [of(&main), of(&unknown)])
        })
        .collect();
    asked.push((
        "GET".to_owned(),
        [group_query(&main), group_query(&unknown)],
    ));
    for (method, [theirs, nobodys]) in asked {
        let bodies: &[&str] = match method.as_str() {
            "GET" => &[""],
            _ => &["{}", r#"{"body":{"parts":[{"text":"hi"}]}}"#],
        };
        for body in bodies {
            let (status, answer) = request(&own, token, &method, &theirs, body).await;
            let text = answer.to_string();
            assert!(
                !text.contains(&main) && !text.contains("theirs"),
                "{method} {theirs}: {text}"
            );
            if theirs != nobodys {
                let other = request(&own, token, &method, &nobodys, body).await;
                assert_eq!((status, answer), other, "{method} {theirs}");
            }
        }
    }
    let (status, events) = get(&own, token, "/v0/events").await;
    assert_eq!(status, 200, "{events}");
    assert!(events.to_string().contains("ours"), "{events}");
    server.stop().await;
}

/// The tier's agent may send in its own group, but no control message: those
/// are the human's, or the daemon's own.
#[tokio::test]
async fn the_tiers_agent_sends_no_control_message() {
    let tier = Tier::new();
    let server = tier.serve();
    let gid = tier.tier_group().await;
    let target = format!("/v0/groups/{gid}/messages");
    for (kind, body, refusal) in [
        ("control.resume", "{}", (403, "human_only")),
        ("control.pause", r#"{"reason":"x"}"#, (403, "forbidden")),
        ("control.close", r#"{"reason":"x"}"#, (403, "forbidden")),
        ("control.leave", "{}", (403, "forbidden")),
        ("control.beacon", "{}", (403, "forbidden")),
        (
            "control.capabilities",
            r#"{"adapters":[],"accepts":[]}"#,
            (403, "forbidden"),
        ),
        // Granted on a route of its own, which isn't the tier's.
        (
            "control.floor",
            r#"{"holder":null,"counter":1}"#,
            (400, "bad_request"),
        ),
        ("control.introduction", "{}", (400, "bad_request")),
    ] {
        let message = format!(r#"{{"kind":"{kind}","body":{body}}}"#);
        let (status, answer) = request(
            &tier.tier_socket(),
            &tier.restricted,
            "POST",
            &target,
            &message,
        )
        .await;
        let expected = (refusal.0, &Value::from(refusal.1));
        assert_eq!((status, &answer["code"]), expected, "{kind}: {answer}");
    }
    server.stop().await;
}

#[tokio::test]
async fn outside_the_mode_the_restricted_token_is_refused() {
    let tier = Tier::new();
    let server = Server::start(
        &tier.main_socket(),
        Router::new(Arc::clone(&tier.node)),
        Arc::new(agentconnect_runtime::api_server::gate::OpenGate),
        timer(),
    )
    .unwrap();
    let (status, answer) = get(&tier.main_socket(), &tier.restricted, "/v0/groups").await;
    assert_eq!(
        (status, &answer["code"]),
        (403, &Value::from("peer_refused"))
    );
    server.stop().await;
}

/// The tier's socket is bound in its own directory, open to its group,
/// beside copies of its token and webhook secret and nothing of the main
/// agent's.
#[tokio::test]
async fn the_restricted_socket_is_served_and_published() {
    let tier = Tier::new();
    let secret = drawn("tier-webhook");
    write_private(&tier.dir("data").join(RESTRICTED_SECRET), &secret);
    write_private(
        &tier.dir("data").join("webhook-secret"),
        &drawn("main-webhook"),
    );
    // A socket left by an earlier run is replaced.
    drop(std::os::unix::net::UnixListener::bind(tier.tier_socket()).unwrap());

    let server = tier.serve();

    assert_eq!(mode(&tier.tier_socket()), 0o660);
    let token = tier.dir("tier").join(RESTRICTED_TOKEN_FILE);
    assert_eq!(std::fs::read_to_string(&token).unwrap(), tier.restricted);
    assert_eq!(mode(&token), 0o640);
    assert_eq!(
        std::fs::read_to_string(tier.dir("tier").join(RESTRICTED_SECRET)).unwrap(),
        secret
    );
    for main_agents in [API_TOKEN_FILE, "webhook-secret"] {
        assert!(
            !tier.dir("tier").join(main_agents).exists(),
            "{main_agents}"
        );
    }
    let (status, answer) = get(&tier.tier_socket(), &tier.restricted, "/v0/groups").await;
    assert_eq!(
        (status, &answer["groups"]),
        (200, &Value::Array(Vec::new()))
    );
    let (status, _) = get(&tier.tier_socket(), &tier.agent, "/v0/groups").await;
    assert_eq!(status, 403);
    server.stop().await;
}

/// A restricted client that connected and sent nothing doesn't hold the
/// stop for its header timeout: the timer never moves here, so a stop that
/// waited it out would not return.
#[tokio::test]
async fn stopping_doesnt_wait_out_an_idle_restricted_connection() {
    let tier = Tier::new();
    let timer = timer();
    let server = tier.start(Arc::clone(&timer)).unwrap();
    let mut idle = UnixStream::connect(tier.tier_socket()).await.unwrap();
    // Accepted, and waiting on its header deadline.
    while timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    tokio::time::timeout(Duration::from_secs(5), server.stop())
        .await
        .expect("the stop returns");
    let mut answer = Vec::new();
    idle.read_to_end(&mut answer).await.unwrap();
    assert_eq!(answer, b"", "closed, not answered");
    assert!(!tier.tier_socket().exists());
}

#[tokio::test]
async fn a_file_in_the_restricted_sockets_place_is_not_replaced() {
    let tier = Tier::new();
    std::fs::write(tier.tier_socket(), "not a socket").unwrap();
    let Err(error) = tier.start(timer()) else {
        panic!("started over a file");
    };
    assert!(error.to_string().contains("not a socket"), "{error}");
    assert_eq!(
        std::fs::read_to_string(tier.tier_socket()).unwrap(),
        "not a socket"
    );
}

/// Each audience's stream carries its own groups' events and nothing of the
/// other's, and a group moved out of the tier goes on in the main agent's
/// stream alone, for a client that listens already and one that resumes.
#[tokio::test]
async fn each_audiences_stream_carries_only_its_own_groups() {
    let tier = Tier::streaming();
    let server = tier.serve();
    let (ours, theirs) = (tier.group().await, tier.tier_group().await);
    let (main, own) = (tier.main_socket(), tier.tier_socket());
    let open = |socket, token, after| Events::open(socket, token, "/v0/events", after);
    let mut agent = open(&main, &tier.agent, None).await.unwrap();
    let mut restricted = open(&own, &tier.restricted, None).await.unwrap();
    let pair = |gid: &str, who: &str| (gid.to_owned(), who.to_owned());

    for (gid, who) in [
        (&ours, "m1"),
        (&theirs, "t1"),
        (&ours, "m2"),
        (&theirs, "t2"),
    ] {
        tier.raise(gid, who);
    }
    let (seen, _) = agent.seen("m2").await;
    assert_eq!(seen, [pair(&ours, "m1"), pair(&ours, "m2")]);
    let (seen, last) = restricted.seen("t2").await;
    assert_eq!(seen, [pair(&theirs, "t1"), pair(&theirs, "t2")]);

    tier.set_tier(&theirs, false);
    tier.raise(&theirs, "moved");
    let (seen, _) = agent.seen("moved").await;
    assert_eq!(seen, [pair(&theirs, "moved")]);
    // A group still in the tier marks the end of what its stream was given.
    let still = tier.tier_group().await;
    tier.raise(&still, "t3");
    let (seen, _) = restricted.seen("t3").await;
    assert_eq!(seen, [pair(&still, "t3")]);
    // One OS user holds two streams at most: the agent's makes room as soon
    // as the server has seen it close.
    drop(agent);
    let resumed = async {
        loop {
            match open(&own, &tier.restricted, Some(last)).await {
                Err((503, _)) => tokio::task::yield_now().await,
                opened => return opened.unwrap(),
            }
        }
    };
    let mut resumed = tokio::time::timeout(Duration::from_secs(10), resumed)
        .await
        .expect("a place is free");
    let (seen, _) = resumed.seen("t3").await;
    assert_eq!(seen, [pair(&still, "t3")]);
    drop((restricted, resumed));
    server.stop().await;
}

/// A stream is refused as any request is: by the socket for the other
/// side's token, and as unknown for a group the tier doesn't have.
#[tokio::test]
async fn a_stream_opens_only_for_its_own_token_and_groups() {
    let tier = Tier::streaming();
    let server = tier.serve();
    let (ours, theirs) = (tier.group().await, tier.tier_group().await);
    let (main, own) = (tier.main_socket(), tier.tier_socket());
    let of = |gid: &str| format!("/v0/events?group={gid}");
    let all = "/v0/events".to_owned();
    for (socket, token, target, refusal) in [
        (&main, &tier.restricted, &all, (403, "peer_refused")),
        (&own, &tier.agent, &all, (403, "peer_refused")),
        (&own, &tier.human, &all, (403, "peer_refused")),
        (&own, &tier.restricted, &of(&ours), (404, "not_found")),
        (&main, &tier.agent, &of(&theirs), (404, "not_found")),
    ] {
        let refused = Events::open(socket, token, target, None).await.err();
        let expected = (refusal.0, refusal.1.to_owned());
        assert_eq!(refused, Some(expected), "{target}");
    }
    let mut one = Events::open(&own, &tier.restricted, &of(&theirs), None)
        .await
        .unwrap();
    tier.raise(&tier.tier_group().await, "another");
    tier.raise(&theirs, "t1");
    let (seen, _) = one.seen("t1").await;
    assert_eq!(seen, [(theirs, "t1".to_owned())]);
    drop(one);
    server.stop().await;
}

/// Who holds a role, and whom a failed removal was for, are the human's to
/// hear: neither agent gets those events, for a group of its own too, in its
/// stream or its log.
#[tokio::test]
async fn no_agent_hears_who_holds_a_role_or_whom_a_removal_was_for() {
    const HUMANS: [&str; 3] = ["group_rejoined", "removal_failed", "roles_held"];
    let tier = Tier::streaming();
    let server = tier.serve();
    let (ours, mains) = (tier.tier_group().await, tier.group().await);
    let (main, own) = (tier.main_socket(), tier.tier_socket());
    for (socket, token, gid) in [
        (&own, &tier.restricted, &ours),
        (&main, &tier.agent, &mains),
    ] {
        let mut stream = Events::open(socket, token, "/v0/events", None)
            .await
            .unwrap();
        for kind in HUMANS {
            let named = Json::Object(vec![("identity".into(), Json::from("held"))]);
            let data = Json::Object(vec![
                ("identity".into(), Json::from("held")),
                ("roles".into(), Json::Array(vec![named])),
            ]);
            tier.node
                .emit_event(Some(gid), kind, Some(kind), &data)
                .unwrap();
        }
        tier.raise(gid, "after");
        let (seen, _) = stream.seen("after").await;
        assert!(seen.iter().all(|(_, named)| named != "held"), "{seen:?}");

        let log = format!("/v0/events?group={gid}");
        let (status, page) = get(socket, token, &log).await;
        assert_eq!(status, 200);
        let page = page.to_string();
        assert!(page.contains("after"), "{page}");
        assert!(!page.contains("held"), "{page}");
        let (_, page) = get(&main, &tier.human, &log).await;
        let told = page["events"].as_array().unwrap();
        for kind in HUMANS {
            assert!(told.iter().any(|e| e["type"] == kind), "{kind}: {told:?}");
        }
    }
    server.stop().await;
}
