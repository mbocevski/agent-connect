//! Contract vector `testdata/runtime-api.json`: the node's face to the local
//! API (`agentconnect_runtime::node::api`, ADR-011 §3) admits callers as the
//! Python `ApiServer._route` does, for every kind of token, route and
//! connection, and answers the trust rules' read routes as `RuleService`
//! does, on a node open on a copy of the data-directory fixture. The Python
//! side is `daemon/tests/test_api_vectors.py`.
//!
//! And the tokens' handling: made 0600 when missing, refused when another
//! can read them, never shown in `Debug` or in a refusal.

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::config::Config;
use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, DataDirLock, MLS_DB};
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::identity::Seeded;
use agentconnect_runtime::node::api::{Access, Caller, Peer};
use agentconnect_runtime::node::{Node, NodeError, Options};
use agentconnect_runtime::platform::{
    Clock, FakeClock, KeyStore, MemoryKeyStore, NativeTransport, SqlValue, Storage as _, TokioTimer,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::tokens::{
    API_TOKEN_FILE, HUMAN_TOKEN_FILE, Presented, RESTRICTED_TOKEN_FILE, TokenError,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type Native = Node<NativeTransport, TokioTimer>;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn expected() -> Value {
    serde_json::from_str(&std::fs::read_to_string(testdata("data-dir.json")).unwrap()).unwrap()
}

fn vectors() -> Value {
    serde_json::from_str(&std::fs::read_to_string(testdata("runtime-api.json")).unwrap()).unwrap()
}

/// The three tokens of a test, made from the run's seed.
struct Tokens {
    human: String,
    agent: String,
    restricted: String,
    other: String,
}

fn tokens(label: &str) -> Tokens {
    let make = |kind: &str| {
        b64(&Rng::for_test(&format!("{label}/{kind}"))
            .array::<32>()
            .unwrap())
    };
    Tokens {
        human: make("human"),
        agent: make("agent"),
        restricted: make("restricted"),
        other: make("other"),
    }
}

fn write_private(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A copy of the fixture with `tokens` in its token files (none written
/// when `None`), its keystore holding the database key.
fn fixture(tokens: Option<&Tokens>) -> (tempfile::TempDir, Arc<MemoryKeyStore>) {
    let dir = tempfile::tempdir().unwrap();
    for name in [MLS_DB, DAEMON_DB] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    if let Some(t) = tokens {
        write_private(
            &dir.path().join(HUMAN_TOKEN_FILE),
            &format!("{}\n", t.human),
        );
        write_private(&dir.path().join(API_TOKEN_FILE), &t.agent);
        write_private(&dir.path().join(RESTRICTED_TOKEN_FILE), &t.restricted);
    }
    let keys = Arc::new(MemoryKeyStore::new());
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    (dir, keys)
}

fn open(dir: &Path, keys: &Arc<MemoryKeyStore>) -> Result<Native, NodeError> {
    let mut cfg = Config::from_tables(
        &serde_json::Map::new(),
        false,
        Path::new("/c/config.toml"),
        &BTreeMap::new(),
    )
    .unwrap();
    cfg.data_dir = dir.to_owned();
    cfg.relay_url = "ws://127.0.0.1:9".to_owned();
    cfg.relay_host = "relay.test".to_owned();
    Node::open(
        &cfg,
        Arc::clone(keys) as Arc<dyn KeyStore>,
        Arc::new(FakeClock::new(Duration::from_secs(1_735_689_600))) as Arc<dyn Clock>,
        Arc::new(TokioTimer),
        Arc::new(NativeTransport::new().unwrap()),
        Options {
            testing: Some(Seeded::new(expected()["seed"].as_u64().unwrap())),
            ..Options::default()
        },
    )
}

fn presented(t: &Tokens, kind: &str) -> Option<Presented> {
    match kind {
        "none" => None,
        "empty" => Some(Presented::new(String::new())),
        "human" => Some(Presented::new(t.human.clone())),
        "agent" => Some(Presented::new(t.agent.clone())),
        "restricted" => Some(Presented::new(t.restricted.clone())),
        "other" => Some(Presented::new(t.other.clone())),
        other => panic!("a token kind: {other}"),
    }
}

fn refusal(e: &ApiError) -> Value {
    json!({"status": e.status, "code": e.code, "message": e.message})
}

#[tokio::test]
async fn the_node_admits_callers_as_the_python_server_does() {
    let t = tokens("node-api/admission");
    let (dir, keys) = fixture(Some(&t));
    let node = open(dir.path(), &keys).unwrap();
    let cases = vectors()["admission"].as_array().unwrap().clone();
    assert!(cases.len() >= 192);
    for case in &cases {
        let token = presented(&t, case["token"].as_str().unwrap());
        let access = Access {
            human: case["access"]["human"].as_bool().unwrap(),
            restricted: case["access"]["restricted"].as_bool().unwrap(),
        };
        let p = &case["peer"];
        let peer = Peer {
            restricted_socket: p["restricted_socket"].as_bool().unwrap(),
            human_allowed: p["human_allowed"].as_bool().unwrap(),
            restricted_allowed: p["restricted_allowed"].as_bool().unwrap(),
        };
        let got = match node.admit(token.as_ref(), access, peer) {
            Ok(Caller::Human(_)) => json!({"scope": "human"}),
            Ok(Caller::Agent) => json!({"scope": "agent"}),
            Ok(Caller::Restricted) => json!({"scope": "restricted"}),
            Err(e) => {
                // No refusal shows the token it was given.
                for secret in [&t.human, &t.agent, &t.restricted, &t.other] {
                    assert!(!e.message.contains(secret.as_str()), "{case}");
                    assert!(!format!("{e:?}").contains(secret.as_str()), "{case}");
                }
                json!({"error": refusal(&e)})
            }
        };
        let want = case
            .get("scope")
            .map_or_else(|| json!({"error": case["error"]}), |s| json!({"scope": s}));
        assert_eq!(got, want, "{case}");
    }
    node.stop().await;
}

#[tokio::test]
async fn the_trust_rules_routes_answer_as_the_python_does() {
    let t = tokens("node-api/rules");
    let (dir, keys) = fixture(Some(&t));
    let node = open(dir.path(), &keys).unwrap();
    let human_token = Presented::new(t.human.clone());
    let all = Access {
        human: true,
        restricted: false,
    };
    let peer = Peer {
        restricted_socket: false,
        human_allowed: true,
        restricted_allowed: true,
    };
    let Ok(Caller::Human(human)) = node.admit(Some(&human_token), all, peer) else {
        panic!("the human token admits the human");
    };
    let v = vectors()["rules"].clone();
    assert_eq!(Value::from(&node.trust_rules(&human).unwrap()), v["empty"]);
    let databases = node.databases().unwrap();
    databases
        .store()
        .transaction(|tx| {
            for row in v["setup"].as_array().unwrap() {
                let params: Vec<SqlValue> = row[1]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| match c {
                        Value::Null => SqlValue::Null,
                        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
                        Value::String(s) => SqlValue::Text(s.clone()),
                        other => panic!("a setup value: {other}"),
                    })
                    .collect();
                tx.execute(row[0].as_str().unwrap(), &params)?;
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(Value::from(&node.trust_rules(&human).unwrap()), v["list"]);
    for get in v["get"].as_array().unwrap() {
        let name = get["name"].as_str().unwrap();
        match (node.trust_rule(&human, name), get.get("result")) {
            (Ok(rule), Some(want)) => assert_eq!(&Value::from(&rule), want, "{get}"),
            (Err(e), None) => assert_eq!(refusal(&e), get["error"], "{get}"),
            (got, _) => panic!("{name}: {got:?}"),
        }
    }
    // The answer keeps the Python's order of a rule's fields.
    let Json::Object(list) = node.trust_rules(&human).unwrap() else {
        panic!("an object");
    };
    let Json::Array(rules) = &list[0].1 else {
        panic!("a list");
    };
    let Json::Object(first) = &rules[0] else {
        panic!("a rule");
    };
    let keys: Vec<&str> = first.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "name",
            "kind",
            "enabled",
            "created_at",
            "changed_at",
            "caps",
            "profile",
            "purpose",
            "fields"
        ]
    );
    drop(databases);
    node.stop().await;
    // A route the store can't serve: 500, with nothing of the reason.
    let stopped = node.trust_rules(&human).unwrap_err();
    assert_eq!(
        refusal(&stopped),
        json!({"status": 500, "code": "internal", "message": "internal error"})
    );
}

#[tokio::test]
async fn missing_token_files_are_made_private_and_a_readable_one_is_refused() {
    let (dir, keys) = fixture(None);
    let node = open(dir.path(), &keys).unwrap();
    for name in [HUMAN_TOKEN_FILE, API_TOKEN_FILE, RESTRICTED_TOKEN_FILE] {
        let path = dir.path().join(name);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{name}");
        // 256 bits, base64url: what token_urlsafe(32) makes.
        assert_eq!(std::fs::read_to_string(&path).unwrap().len(), 43, "{name}");
    }
    // The token made is the one the node admits.
    let human = Presented::new(
        std::fs::read_to_string(dir.path().join(HUMAN_TOKEN_FILE))
            .unwrap()
            .trim()
            .to_owned(),
    );
    let access = Access {
        human: true,
        restricted: false,
    };
    let peer = Peer {
        restricted_socket: false,
        human_allowed: true,
        restricted_allowed: false,
    };
    assert!(matches!(
        node.admit(Some(&human), access, peer),
        Ok(Caller::Human(_))
    ));
    node.stop().await;
    drop(node);
    // A token file its group can read: the node won't open.
    let path = dir.path().join(API_TOKEN_FILE);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    match open(dir.path(), &keys) {
        Err(NodeError::Tokens(e)) => assert!(e.to_string().contains(API_TOKEN_FILE), "{e}"),
        other => panic!("{other:?}"),
    }
    // Refused, and the data directory released, as a failed database is.
    assert!(!DataDirLock::probe(dir.path()).unwrap().0);
    // And refused before the databases opened: with a wrong database key,
    // the token file is what is refused.
    let wrong = Arc::new(MemoryKeyStore::new());
    wrong.put(DB_KEY, &Sha256::digest(b"another key")).unwrap();
    assert!(matches!(
        open(dir.path(), &wrong),
        Err(NodeError::Tokens(_))
    ));
    assert!(!DataDirLock::probe(dir.path()).unwrap().0);
}

/// A token file another user owns, even private to it, is refused before it
/// is read: a link to a file of root's with no group or other bits.
#[tokio::test]
async fn a_token_file_another_user_owns_is_refused() {
    let (dir, keys) = fixture(None);
    let me = std::fs::metadata(dir.path()).unwrap().uid();
    let Some(foreign) = [
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/ssh/ssh_host_ed25519_key",
        "/etc/ssh/ssh_host_ecdsa_key",
        "/etc/ssh/ssh_host_rsa_key",
    ]
    .into_iter()
    .find(|p| std::fs::metadata(p).is_ok_and(|m| m.uid() != me && m.mode() & 0o077 == 0)) else {
        eprintln!("skipped: no file of another user's, private to it, on this host");
        return;
    };
    std::os::unix::fs::symlink(foreign, dir.path().join(API_TOKEN_FILE)).unwrap();
    match open(dir.path(), &keys) {
        Err(NodeError::Tokens(TokenError::NotPrivate(name))) => assert_eq!(name, API_TOKEN_FILE),
        other => panic!("{other:?}"),
    }
    assert!(!DataDirLock::probe(dir.path()).unwrap().0);
}

#[test]
fn a_presented_token_is_never_shown_and_is_wiped_when_dropped() {
    fn zeroized_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    zeroized_on_drop::<Presented>();
    let t = tokens("node-api/debug");
    let token = Presented::new(t.human.clone());
    assert_eq!(format!("{token:?}"), "Presented(<redacted>)");
    assert!(!format!("{token:?}").contains(&t.human));
}
