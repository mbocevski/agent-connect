//! Paused groups: `group_info` (`by`, `reason`, `since`), precedence of own
//! state over peer claims, no peer text, general `send_message` staying open,
//! and `a2a_facade_pause` answering from `loop_paused` and `reply_hop`.
#![cfg(feature = "native")]

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::config::Config;
use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
use agentconnect_runtime::delivery::{
    Adapter, BoxFuture, Handover, Outcome, Settings, View, WithdrawRefused, Withdrawal,
};
use agentconnect_runtime::emit::Event;
use agentconnect_runtime::groups;
use agentconnect_runtime::identity::Seeded;
use agentconnect_runtime::node::api::{Access, Caller, Peer};
use agentconnect_runtime::node::{Node, Options};
use agentconnect_runtime::platform::{
    Clock, FakeClock, KeyStore, MemoryKeyStore, NativeTransport, Spawn, SqlValue, Storage as _,
    TokioSpawn, TokioTimer,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::tokens::{API_TOKEN_FILE, HUMAN_TOKEN_FILE, Presented};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

struct Quiet;

impl Adapter for Quiet {
    fn name(&self) -> &str {
        "quiet"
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
        _: Option<&BTreeSet<String>>,
    ) -> Result<Withdrawal, WithdrawRefused> {
        Ok(Withdrawal::none())
    }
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

fn setup() -> (
    tempfile::TempDir,
    Arc<FakeClock>,
    Arc<Node<NativeTransport, TokioTimer>>,
    String,
    String,
) {
    let dir = tempfile::tempdir().unwrap();
    for name in [MLS_DB, DAEMON_DB] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let human_tok = b64(&Rng::for_test("paused-group/human").array::<32>().unwrap());
    let agent_tok = b64(&Rng::for_test("paused-group/agent").array::<32>().unwrap());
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
    let gid = expected["group_id"].as_str().unwrap().to_owned();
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
    let settings = Settings {
        timeout: Duration::from_secs(10),
        retry_base: Duration::from_secs(1),
        retry_cap: Duration::from_secs(4),
        cancel_grace: Duration::from_secs(5),
    };
    node.start_adapters(
        vec![Arc::new(Quiet)],
        settings,
        vec!["quiet".into()],
        &spawn,
    )
    .unwrap();
    (dir, clock, node, gid, human_tok)
}

fn as_json(v: &Value) -> Json {
    pyjson::loads(v.to_string().as_bytes(), 32).unwrap()
}

#[tokio::test]
async fn pause_precedence_general_send_facade_check_and_resume() {
    let (_dir, clock, node, gid, human_tok) = setup();
    let presented = Some(Presented::new(human_tok));
    let human = node
        .admit(
            presented.as_ref(),
            Access {
                human: true,
                restricted: false,
            },
            Peer {
                restricted_socket: false,
                human_allowed: true,
                restricted_allowed: false,
            },
        )
        .unwrap();

    let initial = Value::from(&node.group_info(&Caller::Agent, &gid).await.unwrap());
    assert_eq!(initial["paused"], Value::Null);
    assert_eq!(node.a2a_facade_pause(&gid).unwrap(), None);

    // 1. Peer claims: first peer kept, custom control word becomes "other" (no peer text),
    // second peer ignored, and facade_pause stays None because our own guard has not tripped.
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            groups::pause_group(
                tx,
                &gid,
                "ac:v0:peer1",
                "peer-custom-word",
                1_740_000_050,
                &[],
            )?;
            groups::pause_group(tx, &gid, "ac:v0:peer2", "human", 1_740_000_060, &[])
        })
        .unwrap();
    let peer_shown = Value::from(&node.group_info(&Caller::Agent, &gid).await.unwrap());
    assert_eq!(
        peer_shown["paused"],
        json!({"by": "ac:v0:peer1", "reason": "other", "since": 1_740_000_050})
    );
    assert!(!peer_shown.to_string().contains("peer-custom-word"));
    assert_eq!(node.a2a_facade_pause(&gid).unwrap(), None);

    // 2. Own pause replaces a peer's claim, and later peer claims never overwrite "self".
    clock.advance(Duration::from_secs(120));
    node.send_message(
        &human,
        &gid,
        &as_json(&json!({"kind": "control.pause", "body": {"reason": "human"}})),
    )
    .unwrap();
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            groups::pause_group(tx, &gid, "ac:v0:peer3", "loop_guard", 1_740_000_200, &[])
        })
        .unwrap();
    let own_shown = Value::from(&node.group_info(&Caller::Agent, &gid).await.unwrap());
    assert_eq!(
        own_shown["paused"],
        json!({"by": "self", "reason": "human", "since": 1_740_000_120})
    );

    // 3. General send_message is NOT refused for agents while paused; control.resume still is.
    node.send_message(
        &Caller::Agent,
        &gid,
        &as_json(&json!({"text": "still queues"})),
    )
    .unwrap();
    let agent_resume = node
        .send_message(
            &Caller::Agent,
            &gid,
            &as_json(&json!({"kind": "control.resume", "body": {}})),
        )
        .unwrap_err();
    assert_eq!(
        (agent_resume.status, agent_resume.code.as_str()),
        (403, "human_only")
    );

    // 4. Hop exceeding max_agent_turns (20) triggers a2a_facade_pause before sending.
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO kv (key, value) VALUES (?, '20')",
                &[SqlValue::Text(format!("trigger_hop/{gid}"))],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        node.a2a_facade_pause(&gid).unwrap(),
        Some(format!(
            "the group is paused after 20 agent turns; a person lifts it with \
             `agentconnect group resume {gid}`"
        ))
    );

    // 5. Human control.resume clears paused and trigger_hop.
    node.send_message(
        &human,
        &gid,
        &as_json(&json!({"kind": "control.resume", "body": {}})),
    )
    .unwrap();
    let resumed = Value::from(&node.group_info(&Caller::Agent, &gid).await.unwrap());
    assert_eq!(resumed["paused"], Value::Null);
    assert_eq!(node.a2a_facade_pause(&gid).unwrap(), None);

    // 6. Legacy loop_paused without group_paused reports by="self" and trips a2a_facade_pause.
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO kv (key, value) VALUES (?, '1')",
                &[SqlValue::Text(format!("loop_paused/{gid}"))],
            )?;
            Ok(())
        })
        .unwrap();
    let legacy = Value::from(&node.group_info(&human, &gid).await.unwrap());
    assert_eq!(
        legacy["paused"],
        json!({"by": "self", "reason": "loop_guard", "since": null})
    );
    assert!(node.a2a_facade_pause(&gid).unwrap().is_some());
}
