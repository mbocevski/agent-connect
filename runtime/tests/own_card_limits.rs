//! Own Agent Card limit reporting: `schemas::card_limit`, `own_card_refused`
//! structured log fields (no card text), and `Node::status`.
#![cfg(feature = "native")]

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::capabilities::{self, CardHost};
use agentconnect_runtime::config::Config;
use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
use agentconnect_runtime::delivery::{
    Adapter, BoxFuture, Capabilities, Handover, Outcome, Settings, View, WithdrawRefused,
    Withdrawal,
};
use agentconnect_runtime::emit::Event;
use agentconnect_runtime::identity::Seeded;
use agentconnect_runtime::inbound::Failure;
use agentconnect_runtime::log::{Collector, Record};
use agentconnect_runtime::node::api::Caller;
use agentconnect_runtime::node::{Node, Options};
use agentconnect_runtime::platform::{
    Clock, FakeClock, KeyStore, MemoryKeyStore, NativeTransport, Spawn, TokioSpawn, TokioTimer,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::schemas::{CardLimit, card_limit};
use agentconnect_runtime::tokens::{API_TOKEN_FILE, HUMAN_TOKEN_FILE};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

struct CardAdapter {
    card: Json,
}

impl Adapter for CardAdapter {
    fn name(&self) -> &str {
        "a2a"
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            accepts: vec!["text".into(), "data".into()],
            agent_card: Some(self.card.clone()),
            card_expected: false,
            card_unavailable: None,
            answers: true,
        }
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

fn as_json(v: &Value) -> Json {
    pyjson::loads(v.to_string().as_bytes(), 64).unwrap()
}

fn thirty_skill_card() -> Json {
    let skills: Vec<Value> = (0..30)
        .map(
            |i| json!({"id": format!("s-{i}"), "name": format!("s3cr3t-skill-{i}"), "tags": ["t"]}),
        )
        .collect();
    as_json(&json!({
        "name": "s3cr3t-agent-name",
        "description": "Plans",
        "version": "1.0.0",
        "supportedInterfaces": [{"url": "http://127.0.0.1:9999/", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "capabilities": {},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": skills,
    }))
}

#[test]
fn every_card_cap_names_its_limit_value_max_and_unit() {
    let base = json!({
        "name": "Agent",
        "description": "Plans",
        "version": "1.0",
        "documentationUrl": "https://example.org/docs",
        "iconUrl": "https://example.org/icon.png",
        "provider": {"organization": "Org", "url": "https://example.org"},
        "supportedInterfaces": [{"url": "http://127.0.0.1:9/", "protocolBinding": "JSONRPC", "protocolVersion": "1.0", "tenant": "t"}],
        "capabilities": {"extensions": [{"uri": "https://example.org/ext", "description": "d", "required": false, "params": {"k": "v"}}]},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "s", "name": "S", "description": "d", "tags": ["t"], "examples": ["e"], "inputModes": ["text/plain"], "outputModes": ["text/plain"], "securityRequirements": []}],
        "signatures": [{"protected": "cA", "signature": "cw"}],
        "securitySchemes": {},
        "securityRequirements": [],
    });
    assert_eq!(card_limit(&as_json(&base)), None);

    type CapCase = (&'static str, usize, usize, fn(&mut Value));
    let cases: &[CapCase] = &[
        ("name", 81, 80, |c| c["name"] = json!("x".repeat(81))),
        ("description", 501, 500, |c| {
            c["description"] = json!("x".repeat(501))
        }),
        ("version", 33, 32, |c| c["version"] = json!("x".repeat(33))),
        ("documentationUrl", 513, 512, |c| {
            c["documentationUrl"] = json!("x".repeat(513))
        }),
        ("iconUrl", 513, 512, |c| {
            c["iconUrl"] = json!("x".repeat(513))
        }),
        ("skills", 17, 16, |c| {
            c["skills"] = json!(vec![json!({"id": "s"}); 17])
        }),
        ("skill.id", 81, 80, |c| {
            c["skills"][0]["id"] = json!("x".repeat(81))
        }),
        ("skill.name", 81, 80, |c| {
            c["skills"][0]["name"] = json!("x".repeat(81))
        }),
        ("skill.description", 501, 500, |c| {
            c["skills"][0]["description"] = json!("x".repeat(501))
        }),
        ("skill.tags", 9, 8, |c| {
            c["skills"][0]["tags"] = json!(vec!["t"; 9])
        }),
        ("skill.tag", 33, 32, |c| {
            c["skills"][0]["tags"] = json!(["x".repeat(33)])
        }),
        ("skill.examples", 5, 4, |c| {
            c["skills"][0]["examples"] = json!(vec!["e"; 5])
        }),
        ("skill.example", 201, 200, |c| {
            c["skills"][0]["examples"] = json!(["x".repeat(201)])
        }),
        ("skill.inputModes", 9, 8, |c| {
            c["skills"][0]["inputModes"] = json!(vec!["m"; 9])
        }),
        ("skill.inputMode", 129, 128, |c| {
            c["skills"][0]["inputModes"] = json!(["x".repeat(129)])
        }),
        ("skill.outputModes", 9, 8, |c| {
            c["skills"][0]["outputModes"] = json!(vec!["m"; 9])
        }),
        ("skill.outputMode", 129, 128, |c| {
            c["skills"][0]["outputModes"] = json!(["x".repeat(129)])
        }),
        ("defaultInputModes", 9, 8, |c| {
            c["defaultInputModes"] = json!(vec!["m"; 9])
        }),
        ("defaultOutputModes", 9, 8, |c| {
            c["defaultOutputModes"] = json!(vec!["m"; 9])
        }),
        ("extensions", 9, 8, |c| {
            c["capabilities"]["extensions"] = json!(vec![json!({"uri": "u"}); 9])
        }),
        ("extension.uri", 513, 512, |c| {
            c["capabilities"]["extensions"][0]["uri"] = json!("x".repeat(513))
        }),
        ("provider.organization", 513, 512, |c| {
            c["provider"]["organization"] = json!("x".repeat(513))
        }),
        ("supportedInterfaces", 9, 8, |c| {
            c["supportedInterfaces"] = json!(vec![json!({"url": "u"}); 9])
        }),
        ("interface.url", 513, 512, |c| {
            c["supportedInterfaces"][0]["url"] = json!("x".repeat(513))
        }),
        ("signatures", 5, 4, |c| {
            c["signatures"] = json!(vec![json!({"protected": "p", "signature": "s"}); 5])
        }),
    ];
    for (limit, value, max, mutate) in cases {
        let mut copy = base.clone();
        mutate(&mut copy);
        // The lists are at most 16 long, and every text may be longer.
        let unit = if *max <= 16 { "" } else { "characters" };
        assert_eq!(
            card_limit(&as_json(&copy)),
            Some(CardLimit {
                limit,
                value: *value,
                max: *max,
                unit,
            }),
            "{limit}"
        );
    }

    type SizeCase = (&'static str, usize, fn(&mut Value, Value));
    let sizes: &[SizeCase] = &[
        ("extension.params", 4096, |c, big| {
            c["capabilities"]["extensions"][0]["params"] = big;
        }),
        ("signature", 4096, |c, big| {
            c["signatures"][0]["header"] = big;
        }),
        ("securitySchemes", 4096, |c, big| c["securitySchemes"] = big),
        ("securityRequirements", 4096, |c, big| {
            c["securityRequirements"] = json!([big]);
        }),
        ("skill.securityRequirements", 4096, |c, big| {
            c["skills"][0]["securityRequirements"] = json!([big]);
        }),
    ];
    for (limit, max, mutate) in sizes {
        let mut copy = base.clone();
        mutate(&mut copy, json!({"k": "x".repeat(5000)}));
        let over = card_limit(&as_json(&copy)).unwrap();
        assert_eq!((over.limit, over.max, over.unit), (*limit, *max, "bytes"));
        assert!((5000..5100).contains(&over.value), "{over:?}");
    }
    let mut copy = base.clone();
    copy["skills"] = json!(vec![
        json!({"id": "s", "description": "é".repeat(500), "examples": vec!["é".repeat(200); 4]});
        16
    ]);
    let over = card_limit(&as_json(&copy)).unwrap();
    assert_eq!(
        (over.limit, over.max, over.unit),
        ("card", 32 * 1024, "bytes")
    );
    assert_eq!(
        over.summary(),
        format!("card: {} bytes, at most 32768", over.value)
    );
}

#[test]
fn card_limit_reports_limit_value_and_max_and_own_card_refused_logs_no_card_text() {
    let card = thirty_skill_card();
    assert_eq!(
        card_limit(&card),
        Some(CardLimit {
            limit: "skills",
            value: 30,
            max: 16,
            unit: "",
        })
    );

    struct Host {
        card: Json,
        records: Arc<Mutex<Vec<Record>>>,
    }
    impl CardHost for Host {
        fn group_capabilities(&self, _: &str) -> Result<Vec<(String, Capabilities)>, Failure> {
            Ok(vec![(
                "a2a".into(),
                Capabilities {
                    accepts: vec!["text".into()],
                    agent_card: Some(self.card.clone()),
                    card_expected: false,
                    card_unavailable: None,
                    answers: true,
                },
            )])
        }
        fn queue(
            &self,
            _: &str,
            _: &str,
            _: &Json,
            _: Option<&[String]>,
        ) -> Result<Result<(), String>, Failure> {
            panic!("over-limit card must not be queued");
        }
        fn kv_get(&self, _: &str) -> Result<Option<String>, Failure> {
            Ok(None)
        }
        fn kv_set(&self, _: &str, _: &str) -> Result<(), Failure> {
            Ok(())
        }
        fn kv_delete(&self, _: &str) -> Result<(), Failure> {
            Ok(())
        }
        fn ending(&self, _: &str) -> Result<bool, Failure> {
            Ok(false)
        }
        fn warn(&self, event: &'static str, (k, v): (&'static str, &str)) {
            tracing::warn!(field = %format!("{k}={v}"), "{event}");
        }
        fn warn_card_limit(&self, over: CardLimit) {
            tracing::warn!(
                code = "bad_request",
                limit = over.limit,
                value = over.value,
                max = over.max,
                "own_card_refused"
            );
        }
    }

    let records = Arc::new(Mutex::new(Vec::<Record>::new()));
    let kept = Arc::clone(&records);
    let collector = Collector::new(tracing::Level::TRACE, move |r| {
        kept.lock().unwrap().push(r);
    });
    let host = Host {
        card,
        records: Arc::clone(&records),
    };
    tracing::subscriber::with_default(collector, || {
        capabilities::queue_card(&host, "g-1", &["*".to_owned()]).unwrap();
    });
    let logged = host.records.lock().unwrap();
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0].event, "own_card_refused");
    let dumped = format!("{:?}", logged[0]);
    assert!(
        dumped.contains("skills") && dumped.contains("30") && dumped.contains("16"),
        "{dumped}"
    );
    assert!(!dumped.contains("s3cr3t"), "{dumped}");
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

/// `own_card_refused` of the status of a node whose adapter has `card`.
async fn refused_in_status(card: Json) -> Value {
    let dir = tempfile::tempdir().unwrap();
    for name in [MLS_DB, DAEMON_DB] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let human_tok = b64(&Rng::for_test("card-limits/human").array::<32>().unwrap());
    let agent_tok = b64(&Rng::for_test("card-limits/agent").array::<32>().unwrap());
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
    let settings = Settings {
        timeout: Duration::from_secs(10),
        retry_base: Duration::from_secs(1),
        retry_cap: Duration::from_secs(4),
        cancel_grace: Duration::from_secs(5),
    };
    node.start_adapters(
        vec![Arc::new(CardAdapter { card })],
        settings,
        vec!["a2a".into()],
        &spawn,
    )
    .unwrap();

    let status = Value::from(&node.status(&Caller::Agent).unwrap());
    assert!(!status.to_string().contains("s3cr3t"));
    status["own_card_refused"].clone()
}

#[tokio::test]
async fn node_status_reports_own_card_refused_limit() {
    assert_eq!(
        refused_in_status(thirty_skill_card()).await,
        json!({
            "limit": "skills",
            "value": 30,
            "max": 16,
            "warning": "own Agent Card won't be sent (skills: 30, at most 16); \
                        shorten it in your agent, then restart AgentConnect",
        })
    );

    let mut long = Value::from(&thirty_skill_card());
    long["skills"] = json!([]);
    long["capabilities"] = json!({"extensions": [
        {"uri": "https://example.org/ext", "params": {"s3cr3t": "x".repeat(5000)}}
    ]});
    let refused = refused_in_status(as_json(&long)).await;
    let size = refused["value"].as_u64().unwrap();
    assert!(size > 5000, "{refused}");
    assert_eq!(
        refused["warning"],
        format!(
            "own Agent Card won't be sent (extension.params: {size} bytes, at most 4096); \
             shorten it in your agent, then restart AgentConnect"
        )
    );
}

#[tokio::test]
async fn node_status_reports_an_own_card_refused_for_another_reason() {
    let mut card = Value::from(&thirty_skill_card());
    card["skills"] = json!([]);
    assert_eq!(refused_in_status(as_json(&card)).await, Value::Null);

    let malformed = json!({
        "warning": "own Agent Card won't be sent: it is malformed (for example a blank name, \
                    or a field named `parts`); correct it in your agent, then restart AgentConnect",
    });
    let broken: [fn(&mut Value); 3] = [
        |c| c["name"] = json!("  "),
        |c| {
            c["capabilities"] = json!({"extensions": [
                {"uri": "https://example.org/ext", "params": {"parts": ["s3cr3t"]}}
            ]});
        },
        |c| c["skills"] = json!("s3cr3t"),
    ];
    for mutate in broken {
        let mut copy = card.clone();
        mutate(&mut copy);
        assert_eq!(refused_in_status(as_json(&copy)).await, malformed);
    }
}
