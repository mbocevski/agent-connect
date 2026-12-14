//! Who reaches the node's knock routes, as the Python server lets them: the
//! claim routes are the human's alone, so the agent's token is refused
//! before them; the knock route takes either token, but refuses the agent
//! `403 human_only` where `knock.agent_may_knock` is off or where it names
//! an owner domain; the human reaches the knocker either way.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::config::Config;
use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::identity::Seeded;
use agentconnect_runtime::node::api::{Access, Caller, Peer};
use agentconnect_runtime::node::{Node, Options};
use agentconnect_runtime::platform::{
    Clock, FakeClock, KeyStore, MemoryKeyStore, NativeTransport, TokioTimer,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::tokens::{
    API_TOKEN_FILE, HUMAN_TOKEN_FILE, Presented, RESTRICTED_TOKEN_FILE,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type Native = Node<NativeTransport, TokioTimer>;

/// The local API's peer, the human's token accepted from it.
const PEER: Peer = Peer {
    restricted_socket: false,
    human_allowed: true,
    restricted_allowed: false,
};

/// `ROUTE_SPECS`' flags: the claim routes are `human=True`, the knock
/// routes not.
const HUMAN_ONLY: Access = Access {
    human: true,
    restricted: false,
};
const EITHER: Access = Access {
    human: false,
    restricted: false,
};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn token(kind: &str) -> String {
    b64(&Rng::for_test(&format!("node-api-knocks/{kind}"))
        .array::<32>()
        .unwrap())
}

/// A copy of the fixture, with its tokens made from the run's seed, its
/// knocker started; `agent_may_knock` as given.
fn open(agent_may_knock: bool) -> (tempfile::TempDir, Arc<Native>) {
    let dir = tempfile::tempdir().unwrap();
    for name in [MLS_DB, DAEMON_DB] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    for (file, kind) in [
        (HUMAN_TOKEN_FILE, "human"),
        (API_TOKEN_FILE, "agent"),
        (RESTRICTED_TOKEN_FILE, "restricted"),
    ] {
        let path = dir.path().join(file);
        std::fs::write(&path, token(kind)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let keys = Arc::new(MemoryKeyStore::new());
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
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
    cfg.knock_agent_may_knock = agent_may_knock;
    let seed: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("data-dir.json")).unwrap()).unwrap();
    let node = Arc::new(
        Node::open(
            &cfg,
            keys as Arc<dyn KeyStore>,
            Arc::new(FakeClock::new(Duration::from_secs(1_735_689_600))) as Arc<dyn Clock>,
            Arc::new(TokioTimer),
            Arc::new(NativeTransport::new().unwrap()),
            Options {
                testing: Some(Seeded::new(seed["seed"].as_u64().unwrap())),
                ..Options::default()
            },
        )
        .unwrap(),
    );
    node.start_knocker(&cfg);
    (dir, node)
}

fn body(v: Value) -> Json {
    Json::from(&v)
}

fn refusal(e: &ApiError) -> (u16, String) {
    (e.status, e.code.clone())
}

/// The claim routes: the agent's token never reaches them; the human's
/// sets and reads the claim.
#[tokio::test]
async fn only_the_human_reaches_the_claim_routes() {
    let (_dir, node) = open(true);
    let agent = Presented::new(token("agent"));
    let refused = node.admit(Some(&agent), HUMAN_ONLY, PEER).unwrap_err();
    assert_eq!(refusal(&refused), (403, "human_only".into()));
    let human = Presented::new(token("human"));
    let Caller::Human(proof) = node.admit(Some(&human), HUMAN_ONLY, PEER).unwrap() else {
        panic!("the human's token is the human's");
    };
    let claimed = node
        .claim_domain(&proof, &body(json!({"domain": "example.com"})))
        .unwrap();
    assert_eq!(
        Value::from(&claimed),
        json!({"owner_domain": "example.com"})
    );
    let read = node.claimed_domain(&proof).unwrap();
    assert_eq!(Value::from(&read), json!({"owner_domain": "example.com"}));
    let stopped = node
        .claim_domain(&proof, &body(json!({"domain": null})))
        .unwrap();
    assert_eq!(Value::from(&stopped), json!({"owner_domain": null}));
}

/// The knock route: either token is admitted. The agent is refused where
/// the config keeps it from knocking, and for an owner domain it names;
/// otherwise it reaches the knocker as the human does (here both are
/// refused the same reference, past the token checks).
#[tokio::test]
async fn the_agent_knocks_only_where_python_lets_it() {
    let bad_ref = || body(json!({"listing": "not a reference"}));
    let human = Presented::new(token("human"));
    let agent = Presented::new(token("agent"));

    let (_dir, kept) = open(false);
    let as_agent = kept.admit(Some(&agent), EITHER, PEER).unwrap();
    assert!(matches!(as_agent, Caller::Agent));
    let refused = kept.knock(&as_agent, &bad_ref()).await.unwrap_err();
    assert_eq!(refusal(&refused), (403, "human_only".into()));
    let as_human = kept.admit(Some(&human), EITHER, PEER).unwrap();
    let past = kept.knock(&as_human, &bad_ref()).await.unwrap_err();
    assert_eq!(refusal(&past), (400, "bad_listing_ref".into()));

    let (_dir, open_node) = open(true);
    let as_agent = open_node.admit(Some(&agent), EITHER, PEER).unwrap();
    let reached = open_node.knock(&as_agent, &bad_ref()).await.unwrap_err();
    assert_eq!(refusal(&reached), (400, "bad_listing_ref".into()));
    let named = open_node
        .knock(
            &as_agent,
            &body(json!({"listing": "directory.example.org/a/planner", "owner_domain": "example.com"})),
        )
        .await
        .unwrap_err();
    assert_eq!(refusal(&named), (403, "human_only".into()));
    let listed = open_node.knocks(&as_agent).unwrap();
    assert_eq!(
        Value::from(&listed),
        json!({"knocks": [], "untrusted": true})
    );
}
