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
        let queue: Vec<Arc<dyn Adapter>> = vec![node.delivery_queue()];
        node.start_adapters(queue, Settings::default(), Vec::new(), &spawn)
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
        let (status, made) = request(
            &self.main_socket(),
            &self.agent,
            "POST",
            "/v0/groups",
            r#"{"name":"tier"}"#,
        )
        .await;
        assert_eq!(status, 200, "{made}");
        let gid = made["group_id"].as_str().unwrap().to_owned();
        self.node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE groups SET tier = 1 WHERE group_id = ?",
                    &[SqlValue::Text(gid.clone())],
                )
            })
            .unwrap();
        gid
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
