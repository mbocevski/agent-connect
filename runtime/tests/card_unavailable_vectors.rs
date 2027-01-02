//! Contract vector `testdata/runtime-card-unavailable.json` and `Node::status`
//! reporting of `own_card_unavailable` (human token) and `own_card_unloaded`
//! (agent token, non-restricted adapters only), both cleared once loaded.
#![cfg(feature = "native")]

#[path = "common/replay.rs"]
mod replay;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::capabilities::{
    CARD_AWAITED_WARNING, CardSetting, CardUnavailable, CardUnavailableReason, shown_endpoint,
};
use agentconnect_runtime::config::Config;
use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
use agentconnect_runtime::delivery::{
    Adapter, BoxFuture, Capabilities, Handover, Outcome, Settings, View, WithdrawRefused,
    Withdrawal,
};
use agentconnect_runtime::emit::Event;
use agentconnect_runtime::identity::Seeded;
use agentconnect_runtime::node::api::{Access, Caller, Peer};
use agentconnect_runtime::node::{Node, Options};
use agentconnect_runtime::platform::{
    Clock, FakeClock, KeyStore, MemoryKeyStore, NativeTransport, Spawn, TokioSpawn, TokioTimer,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::tokens::{API_TOKEN_FILE, HUMAN_TOKEN_FILE, Presented};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const FILE: &str = "runtime-card-unavailable.json";

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn write_private(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

struct StubAdapter {
    restricted: bool,
    caps: Capabilities,
}

impl Adapter for StubAdapter {
    fn name(&self) -> &str {
        if self.restricted {
            "restricted-a2a"
        } else {
            "a2a"
        }
    }
    fn restricted(&self) -> bool {
        self.restricted
    }
    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }
    fn deliver(&self, _: &View, _: &Json) -> Handover {
        Handover {
            outcome: Box::pin(async { Outcome::Ack }),
            stopped: Box::pin(async {}),
        }
    }
    fn on_event(&self, _: Option<&View>, _: &Event) -> Handover {
        Handover {
            outcome: Box::pin(async { Outcome::Ack }),
            stopped: Box::pin(async {}),
        }
    }
    fn idle(&self) -> BoxFuture<()> {
        Box::pin(async {})
    }
    fn withdraw(
        &self,
        _: &str,
        _: &str,
        _: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<Withdrawal, WithdrawRefused> {
        Ok(Withdrawal::none())
    }
}

#[test]
fn endpoints_and_warnings_match_shared_vectors() {
    assert_eq!(CardUnavailableReason::from_code("unknown"), None);
    assert_eq!(CardSetting::from_name("a2a.facade_socket"), None);
    replay::check(FILE, &["endpoint", "warning"], |case| {
        let address = case["address"].as_str().unwrap();
        let setting = CardSetting::from_name(case["setting"].as_str().unwrap()).unwrap();
        let code = case["reason"].as_str().unwrap();
        let reason = CardUnavailableReason::from_code(code).unwrap();
        assert_eq!(reason.code(), code);
        let u = CardUnavailable::new(address, setting, reason);
        if setting == CardSetting::Url {
            assert_eq!(u.endpoint(), shown_endpoint(address));
        }
        json!({
            "endpoint": u.endpoint(),
            "warning": u.warning(),
        })
    });
}

#[tokio::test]
async fn node_status_warns_human_and_agent_strips_credentials_and_clears_when_loaded() {
    let dir = tempfile::tempdir().unwrap();
    for name in [MLS_DB, DAEMON_DB] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let human_tok = b64(&Rng::for_test("unavail/human").array::<32>().unwrap());
    let agent_tok = b64(&Rng::for_test("unavail/agent").array::<32>().unwrap());
    let pw = b64(&Rng::for_test("unavail/pw").array::<12>().unwrap());
    write_private(
        &dir.path().join(HUMAN_TOKEN_FILE),
        &format!("{human_tok}\n"),
    );
    write_private(&dir.path().join(API_TOKEN_FILE), &agent_tok);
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
    let clock = Arc::new(FakeClock::new(Duration::from_secs(1_740_000_000)));
    let node = Arc::new(
        Node::open(
            &cfg,
            Arc::clone(&keys) as Arc<dyn KeyStore>,
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::new(TokioTimer),
            Arc::new(NativeTransport::new().unwrap()),
            Options {
                testing: Some(Seeded::new(expected["seed"].as_u64().unwrap())),
                ..Options::default()
            },
        )
        .unwrap(),
    );
    let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
    let settings = Settings::default();
    let url = format!("http://alice:{pw}@127.0.0.1:9999/secret?k={pw}#frag");
    let loaded_card = Json::from(&json!({
        "name": "Loaded",
        "description": "Ready.",
        "version": "1.0.0",
        "supportedInterfaces": [{"url": "http://localhost/", "protocolBinding": "JSONRPC"}],
        "capabilities": {},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [],
    }));
    node.start_adapters(
        vec![
            Arc::new(StubAdapter {
                restricted: false,
                caps: Capabilities {
                    card_expected: true,
                    card_unavailable: Some(CardUnavailable::new(
                        &url,
                        CardSetting::Url,
                        CardUnavailableReason::Refused,
                    )),
                    ..Capabilities::default()
                },
            }),
            Arc::new(StubAdapter {
                restricted: true,
                caps: Capabilities {
                    card_expected: true,
                    card_unavailable: Some(CardUnavailable::new(
                        &url,
                        CardSetting::Url,
                        CardUnavailableReason::TimedOut,
                    )),
                    ..Capabilities::default()
                },
            }),
        ],
        settings,
        vec!["a2a".into(), "restricted-a2a".into()],
        &spawn,
    )
    .unwrap();

    let presented = Presented::new(human_tok);
    let access = Access {
        human: false,
        restricted: false,
    };
    let peer = Peer {
        restricted_socket: false,
        human_allowed: true,
        restricted_allowed: true,
    };
    let caller_human = node.admit(Some(&presented), access, peer).unwrap();
    assert!(matches!(caller_human, Caller::Human(_)));
    let human_status = Value::from(&node.status(&caller_human).unwrap());
    assert!(!human_status.to_string().contains(&pw));
    assert!(!human_status.to_string().contains("alice"));
    assert_eq!(human_status["own_card_unloaded"], Value::Null);
    assert_eq!(
        human_status["own_card_unavailable"],
        json!({
            "endpoint": "http://127.0.0.1:9999",
            "reason": "refused",
            "warning": "your agent's card at http://127.0.0.1:9999 hasn't loaded (nothing usable \
                        answers); start the agent or check a2a.local_agent_url",
        })
    );

    // Agent caller receives `own_card_unloaded: true` only — no address, no reason.
    let agent_status = Value::from(&node.status(&Caller::Agent).unwrap());
    assert_eq!(agent_status["own_card_unloaded"], json!(true));
    assert_eq!(agent_status["own_card_unavailable"], Value::Null);
    for leaked in [&pw, "alice", "127.0.0.1:9999", "9999", "refused"] {
        assert!(!agent_status.to_string().contains(leaked), "{leaked}");
    }

    // Awaited without details warns the human and still marks `own_card_unloaded` for the agent.
    node.set_capabilities(
        "a2a",
        Capabilities {
            card_expected: true,
            card_unavailable: None,
            ..Capabilities::default()
        },
    )
    .unwrap();
    let awaited = Value::from(&node.status(&caller_human).unwrap());
    assert_eq!(
        awaited["own_card_unavailable"],
        json!({"warning": CARD_AWAITED_WARNING})
    );
    assert_eq!(awaited["own_card_unloaded"], Value::Null);
    assert_eq!(
        Value::from(&node.status(&Caller::Agent).unwrap())["own_card_unloaded"],
        json!(true)
    );

    // Once the main agent's card loads, `Caller::Agent` sees neither field, while
    // `Caller::Human` still sees the restricted tier's unloaded card until it loads too.
    node.set_capabilities(
        "a2a",
        Capabilities {
            card_expected: true,
            agent_card: Some(loaded_card.clone()),
            card_unavailable: None,
            ..Capabilities::default()
        },
    )
    .unwrap();
    let agent_after_main = Value::from(&node.status(&Caller::Agent).unwrap());
    assert_eq!(agent_after_main["own_card_unloaded"], Value::Null);
    assert_eq!(agent_after_main["own_card_unavailable"], Value::Null);
    let human_with_restricted = Value::from(&node.status(&caller_human).unwrap());
    assert_eq!(
        human_with_restricted["own_card_unavailable"]["reason"],
        json!("timed_out")
    );

    node.set_capabilities(
        "restricted-a2a",
        Capabilities {
            card_expected: true,
            agent_card: Some(loaded_card),
            card_unavailable: None,
            ..Capabilities::default()
        },
    )
    .unwrap();
    let loaded = Value::from(&node.status(&caller_human).unwrap());
    assert_eq!(loaded["own_card_unavailable"], Value::Null);
    assert_eq!(loaded["own_card_unloaded"], Value::Null);
}
