//! Contract vector `testdata/runtime-api.json`, its `trust` section: the
//! node's trust routes (`agentconnect_runtime::node::api`, ADR-011 §3) answer
//! as a Python runtime opened on the same data-directory fixture does, one
//! call after another, and leave the tables they write as the Python's after
//! every call.
//!
//! A human's introduction in an active group waits for the group's
//! freshness on the node: it answers `501 not_ported` here where the
//! Python answered, and leaves every table as it was.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::config::Config;
use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
use agentconnect_runtime::delivery::conformance::{Takeable, check_withdraw};
use agentconnect_runtime::delivery::{
    Adapter, BoxFuture, Handover, Outcome, Settings, View, WithdrawRefused, Withdrawal, Withdrawn,
};
use agentconnect_runtime::emit::Event;
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::identity::Seeded;
use agentconnect_runtime::introductions::{self, Asker};
use agentconnect_runtime::node::api::{Access, Caller, Isolation, IsolationSet, Peer};
use agentconnect_runtime::node::{Node, Options};
use agentconnect_runtime::platform::{
    Clock, FakeClock, KeyStore, MemoryKeyStore, NativeTransport, Spawn, SqlValue, Storage as _,
    TokioSpawn, TokioTimer, Tx,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::rules::{DisableOptions, connections};
use agentconnect_runtime::sse::{SseHub, Subscription};
use agentconnect_runtime::store::policy::AuditKeep;
use agentconnect_runtime::store::{running, trust};
use agentconnect_runtime::tokens::{
    API_TOKEN_FILE, HUMAN_TOKEN_FILE, Presented, RESTRICTED_TOKEN_FILE,
};
use agentconnect_runtime::trust::OPEN_DOOR_SENTENCE;
use agentconnect_runtime::violations::MAX_AUDIT_ROWS;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type Native = Node<NativeTransport, TokioTimer>;

/// The tables the trust routes write, as the generator reads them.
const TABLES: [(&str, &str); 9] = [
    ("trust_rules", "SELECT * FROM trust_rules ORDER BY name"),
    (
        "auto_connections",
        "SELECT * FROM auto_connections ORDER BY group_id, identity",
    ),
    ("rule_uses", "SELECT * FROM rule_uses ORDER BY rowid"),
    (
        "introductions",
        "SELECT * FROM introductions ORDER BY intro_id",
    ),
    ("outbox", "SELECT * FROM outbox ORDER BY seq"),
    (
        "events",
        "SELECT seq, group_id, type, data, at, \
         CASE WHEN type = 'rule_changed' THEN NULL ELSE event_id END, notified \
         FROM events ORDER BY seq",
    ),
    (
        "audit",
        "SELECT seq, group_id, at, direction, sender, msg_id, kind, size, decision, \
         reason, class FROM audit ORDER BY rowid",
    ),
    (
        "kv",
        "SELECT * FROM kv WHERE key LIKE 'rules/%' OR key LIKE 'introductions/%' ORDER BY key",
    ),
    (
        "members",
        "SELECT * FROM members ORDER BY group_id, identity",
    ),
];

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn json_file(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(testdata(name)).unwrap()).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        SqlValue::Blob(b) => json!({"hex": hex(b)}),
        other => panic!("a column these tables don't hold: {other:?}"),
    }
}

fn tables(tx: &dyn Tx) -> Value {
    let mut out = serde_json::Map::new();
    for (table, query) in TABLES {
        let rows = tx.query(query, &[]).unwrap();
        out.insert(
            table.into(),
            Value::Array(
                rows.iter()
                    .map(|r| Value::Array(r.iter().map(cell).collect()))
                    .collect(),
            ),
        );
    }
    Value::Object(out)
}

/// The tables' SHA-256 as the Python takes it: over their compact JSON,
/// keys sorted (the rows are arrays, so only the table names are keys).
fn digest(tables: &Value) -> String {
    let mut names: Vec<&String> = tables.as_object().unwrap().keys().collect();
    names.sort();
    let body: Vec<String> = names
        .iter()
        .map(|n| format!("{}:{}", json!(n), tables[n.as_str()]))
        .collect();
    hex(&Sha256::digest(
        format!("{{{}}}", body.join(",")).as_bytes(),
    ))
}

fn token(kind: &str) -> String {
    b64(&Rng::for_test(&format!("node-api-trust/{kind}"))
        .array::<32>()
        .unwrap())
}

/// A copy of the fixture, its tokens made from the run's seed.
fn open() -> (tempfile::TempDir, Native, String) {
    let dir = tempfile::tempdir().unwrap();
    for name in [MLS_DB, DAEMON_DB] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let human = token("human");
    for (file, text) in [
        (HUMAN_TOKEN_FILE, human.clone()),
        (API_TOKEN_FILE, token("agent")),
        (RESTRICTED_TOKEN_FILE, token("restricted")),
    ] {
        let path = dir.path().join(file);
        std::fs::write(&path, text).unwrap();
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
    let node = Node::open(
        &cfg,
        Arc::clone(&keys) as Arc<dyn KeyStore>,
        Arc::new(FakeClock::new(Duration::from_secs(1_735_689_600))) as Arc<dyn Clock>,
        Arc::new(TokioTimer),
        Arc::new(NativeTransport::new().unwrap()),
        Options {
            testing: Some(Seeded::new(
                json_file("data-dir.json")["seed"].as_u64().unwrap(),
            )),
            ..Options::default()
        },
    )
    .unwrap();
    (dir, node, human)
}

fn refusal(e: &ApiError) -> Value {
    json!({"status": e.status, "code": e.code, "message": e.message})
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Object(o) if o.contains_key("hex") => {
            SqlValue::Blob(unhex(o["hex"].as_str().unwrap()))
        }
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a setup value: {other}"),
    }
}

fn store_tables(node: &Native) -> Value {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| Ok(tables(&*tx)))
        .unwrap()
}

#[tokio::test]
async fn the_trust_routes_answer_and_write_as_the_python_does() {
    let v = json_file("runtime-api.json")["trust"].clone();
    let (_dir, node, human_token) = open();
    let presented = Presented::new(human_token);
    let access = Access {
        human: true,
        restricted: false,
    };
    let peer = Peer {
        restricted_socket: false,
        human_allowed: true,
        restricted_allowed: false,
    };
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human token admits the human");
    };
    let mut seen_event_ids = std::collections::BTreeSet::new();
    let mut checked_tables = false;
    // The run the node started: the vectors write `<run>` for its id, a
    // random draw in either runtime.
    let mut run_id: Option<String> = None;
    let mut unknown = 0;
    for (i, step) in v["steps"].as_array().unwrap().iter().enumerate() {
        // The SAS steps carry answers alone: the tables are the Python's
        // just before them.
        if step.get("tables").is_some_and(Value::is_null) && !checked_tables {
            assert_eq!(
                store_tables(&node),
                v["tables"],
                "the tables before the SAS steps"
            );
            checked_tables = true;
        }
        let args = match &run_id {
            Some(id) => {
                serde_json::from_str(&step["args"].to_string().replace("<run>", id)).unwrap()
            }
            None => step["args"].clone(),
        };
        let a = &args;
        let s = |k: &str| a[k].as_str().unwrap();
        let flag = |k: &str| a[k].as_bool().unwrap();
        let before = store_tables(&node);
        let wakes = node.outbox_wakes();
        let got = match step["op"].as_str().unwrap() {
            "isolation" => {
                // Off is where the node starts; on, once, as the start-up
                // check sets it.
                if flag("rules_active") {
                    node.set_isolation(Isolation {
                        rules_active: true,
                        serves_restricted: flag("serves_restricted"),
                    })
                    .unwrap();
                }
                continue;
            }
            "sql" => {
                node.databases()
                    .unwrap()
                    .store()
                    .transaction(|tx| {
                        for row in a.as_array().unwrap() {
                            let params: Vec<SqlValue> =
                                row[1].as_array().unwrap().iter().map(sql_value).collect();
                            tx.execute(row[0].as_str().unwrap(), &params)?;
                        }
                        Ok(())
                    })
                    .unwrap();
                continue;
            }
            "connections" => node.trust_connections(&human),
            "preview" => node.trust_rule_preview(&human, &Json::from(&a["body"])),
            "commit" => node.trust_rule_commit(&human, &Json::from(&a["body"])),
            "disable" => {
                node.trust_rule_disable(
                    &human,
                    s("name"),
                    DisableOptions {
                        end_connections: flag("end_connections"),
                        withdraw_listing: flag("withdraw_listing"),
                        withdraw: flag("withdraw"),
                    },
                )
                .await
            }
            "remove" => node.trust_rule_remove(&human, s("name")),
            "agent_introductions" => node.agent_introductions(&human, s("group_id"), flag("allow")),
            "revoke" => node.trust_revoke(
                &human,
                s("group_id"),
                a["identity"].as_str(),
                flag("all_instances"),
                flag("abandon"),
            ),
            "revoke_introduced" => {
                let expect: Vec<String> = a["expect"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|g| g.as_str().unwrap().to_owned())
                    .collect();
                node.trust_revoke_introduced(&human, s("introducer"), &expect)
            }
            "floor" => {
                let human_token = matches!(s("origin"), "human");
                let presented = Presented::new(token(if human_token { "human" } else { "agent" }));
                let access = Access {
                    human: false,
                    restricted: false,
                };
                let caller = node.admit(Some(&presented), access, peer).unwrap();
                node.grant_floor(&caller, s("group_id"), a["holder"].as_str())
            }
            "sas_start" => node.sas_start(
                &human,
                s("group_id"),
                s("identity"),
                a["instance"].as_str(),
                flag("acknowledge"),
            ),
            "sas_run" => node.sas_run(&human, s("group_id"), s("run")),
            "sas_peer_started" => node.sas_peer_started(&human, s("group_id"), s("run")),
            "sas_labels" => {
                node.sas_labels(&human, s("group_id"), s("run"), (s("self"), s("peer")))
                    .await
            }
            "sas_cancel" => node.sas_cancel(&human, s("group_id"), s("run")),
            "verify" => node.verify_member(
                &human,
                s("group_id"),
                s("identity"),
                flag("verified"),
                (a["run"].as_str(), None),
            ),
            "sas_mismatch" => {
                node.sas_mismatch(&human, s("group_id"), a["run"].as_str())
                    .await
            }
            "succession" => node.succession_status(&human, s("group_id")),
            "succession_vote" => node.succession_vote(
                &human,
                s("group_id"),
                s("new_owner"),
                a["old_owner"].as_str(),
            ),
            "succession_withdraw" => node.succession_withdraw(&human, s("group_id")),
            "succession_present" => node.succession_present(&human, s("group_id")),
            "introduce" => {
                let asker = if s("origin") == "human" {
                    Asker::Human(&human)
                } else {
                    Asker::Agent
                };
                node.introduce(asker, s("group_id"), s("identity"), flag("confirm_stale"))
            }
            other => panic!("an operation: {other}"),
        };
        let got = match got {
            Ok(answer) => {
                let mut answer = Value::from(&answer);
                // Newer than the recording.
                if let Some(answer) = answer.as_object_mut() {
                    unknown += usize::from(answer.remove("unknown_here").is_some());
                    answer.remove("short_id");
                    if let Some(conns) = answer.get_mut("connections").and_then(Value::as_array_mut)
                    {
                        for item in conns {
                            if let Some(obj) = item.as_object_mut() {
                                obj.remove("short_id");
                            }
                        }
                    }
                }
                json!({"result": answer})
            }
            Err(e) => json!({"error": refusal(&e)}),
        };
        if step["op"] == "sas_start"
            && let Some(id) = got["result"]["run"].as_str()
        {
            run_id = Some(id.to_owned());
        }
        let got: Value = match &run_id {
            Some(id) => {
                serde_json::from_str(&got.to_string().replace(id.as_str(), "<run>")).unwrap()
            }
            None => got,
        };
        let want = step
            .get("result")
            .map_or_else(|| json!({"error": step["error"]}), |r| json!({"result": r}));
        assert_eq!(got, want, "step {i}: {}", step["op"]);
        let now = store_tables(&node);
        if let Some(tables) = step["tables"].as_str() {
            assert_eq!(digest(&now), tables, "step {i}: {}", step["op"]);
        }
        // A trust route that queued something for the relay wakes the
        // outbox once it commits (`Engine._enqueue`). A SAS step queues its
        // ceremony message for the outbox worker, which the node's SAS host
        // doesn't wake: its wake lands with the outbox worker.
        let rows = |t: &Value| t["outbox"].as_array().unwrap().len();
        let queued = rows(&now) > rows(&before);
        if !checked_tables {
            assert_eq!(
                node.outbox_wakes() > wakes,
                queued,
                "step {i}: {}",
                step["op"]
            );
        }
        // A refusal keeps nothing.
        if step.get("error").is_some() {
            assert_eq!(now, before, "step {i}: a refusal keeps nothing");
        }
        let ids = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query("SELECT event_id FROM events", &[]))
            .unwrap();
        for row in ids {
            if let SqlValue::Text(id) = &row[0] {
                seen_event_ids.insert(id.clone());
            }
        }
    }
    assert!(checked_tables, "the SAS steps come last");
    assert!(unknown > 0, "an answer names who nobody here has");
    let end = store_tables(&node);
    assert_eq!(
        seen_event_ids.len(),
        end["events"].as_array().unwrap().len(),
        "every event has an id of its own"
    );
    assert_eq!(
        node.set_isolation(Isolation::default()),
        Err(IsolationSet),
        "the isolation is set once"
    );
    // The audit rows are written with the limits Safety.audit passes.
    let limits = Config::from_tables(
        &serde_json::Map::new(),
        false,
        Path::new("/c/config.toml"),
        &BTreeMap::new(),
    )
    .unwrap()
    .policy_limits;
    let limit = |name: &str| limits.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
    assert_eq!(
        node.audit_keep(),
        AuditKeep {
            total: Some(MAX_AUDIT_ROWS),
            group: limit("audit_max_rows_per_group"),
            sender: limit("audit_max_rows_per_sender"),
        }
    );
    node.stop().await;
}

fn run_sql(node: &Native, statements: &[(&str, Vec<SqlValue>)]) {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            for (sql, params) in statements {
                tx.execute(sql, params)?;
            }
            Ok(())
        })
        .unwrap();
}

fn txt(s: &str) -> SqlValue {
    SqlValue::Text(s.to_owned())
}

const START: i64 = 1_735_689_600;
const PEER: &str = "ac:v0:apybwpSls8gO1BsjpcNkCLoX5Nx98dh75roPuPef7Rg";
const RULE_CAPS: &str =
    r#"{"lifetime_secs": null, "new_per_day": 20, "new_per_hour": 10, "open_at_once": 50}"#;

/// The `pinned` rule's fields: the peer, pinned (fields of its kind's
/// shape, which the rules that still match read).
fn pins() -> String {
    format!(r#"{{"entries": [{{"identity": "{PEER}", "label": null}}]}}"#)
}

/// A rule as the store keeps it.
fn rule_row(name: &str, kind: &str, fields: &str) -> (&'static str, Vec<SqlValue>) {
    (
        "INSERT INTO trust_rules VALUES (?, ?, 1, ?, ?, ?, 'standard', NULL, ?)",
        vec![
            txt(name),
            txt(kind),
            SqlValue::Integer(START),
            SqlValue::Integer(START),
            txt(RULE_CAPS),
            txt(fields),
        ],
    )
}

/// A connection the pinned rule made by a knock, into the fixture's group.
fn connection(group: &str, ending: Option<&str>) -> Vec<(&'static str, Vec<SqlValue>)> {
    vec![
        (
            "INSERT INTO members (group_id, identity, role, instances) VALUES (?, ?, 'member', ?)",
            vec![
                txt(group),
                txt(PEER),
                txt(r#"[{"instance_id": "5e1f0c2a9d3b7e64", "mailbox_id": "mb-peer"}]"#),
            ],
        ),
        (
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at, mailbox_id, ending, instances) \
             VALUES (?, ?, 'pinned', 'pin', 'knock', 'req-peer', 'h1', ?, 'mb-peer', ?, ?)",
            vec![
                txt(group),
                txt(PEER),
                SqlValue::Integer(START),
                ending.map_or(SqlValue::Null, txt),
                ending.map_or(SqlValue::Null, |_| txt(r#"["5e1f0c2a9d3b7e64"]"#)),
            ],
        ),
    ]
}

fn opened_with_rules() -> (tempfile::TempDir, Native, String, String) {
    let (dir, node, human) = open();
    node.set_isolation(Isolation {
        rules_active: true,
        serves_restricted: false,
    })
    .unwrap();
    let group = json_file("data-dir.json")["group_id"]
        .as_str()
        .unwrap()
        .to_owned();
    (dir, node, human, group)
}

macro_rules! human {
    ($node:expr, $token:expr) => {{
        let presented = Presented::new($token.to_string());
        let access = Access {
            human: true,
            restricted: false,
        };
        let peer = Peer {
            restricted_socket: false,
            human_allowed: true,
            restricted_allowed: false,
        };
        (presented, access, peer)
    }};
}

/// Removing a rule fails a knock it decided whose Add isn't built yet, in
/// the route's transaction: the knock service fails the approval and
/// audits it, and the route answers.
#[tokio::test]
async fn removing_a_rule_fails_its_knock_not_yet_added() {
    for status in ["auto", "approving"] {
        a_knock_to_fail(status).await;
    }
}

async fn a_knock_to_fail(status: &str) {
    let (_dir, node, token, _group) = opened_with_rules();
    let node = Arc::new(node);
    node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
    run_sql(
        &node,
        &[
            rule_row("pinned", "pinned", &pins()),
            (
                "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, \
                 identity, mailbox_id, kp_ref, ts, lapses_at, received_at, status, rule) \
                 VALUES ('req-k', 'knock-k', 'door', 'directory.example.org', 'n', ?, 'mb-k', \
                 'kp', ?, ?, ?, ?, 'pinned')",
                vec![
                    txt(PEER),
                    SqlValue::Integer(START),
                    SqlValue::Integer(START + 600),
                    SqlValue::Integer(START),
                    txt(status),
                ],
            ),
        ],
    );
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    node.trust_rule_remove(&human, "pinned").expect("removed");
    let rows = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.query(
                "SELECT (SELECT status FROM knock_requests WHERE request_id = 'req-k'), \
                 (SELECT COUNT(*) FROM audit WHERE reason LIKE 'knock_approval_failed:%')",
                &[],
            )
        })
        .unwrap();
    assert_eq!(
        rows,
        [[txt("failed"), SqlValue::Integer(1)]],
        "{status}: failed and audited"
    );
    node.stop().await;
}

/// The instance the test connection brought into the group.
const BROUGHT: &str = "5e1f0c2a9d3b7e64";
const OTHER: &str = "ac:v0:another-sender";

/// A pending delivery from `sender`'s `instance`, as the receive path
/// records it (`Delivery.to_json`).
fn pending(
    group: &str,
    msg_id: &str,
    sender: &str,
    instance: &str,
) -> (&'static str, Vec<SqlValue>) {
    let delivery = format!(
        r#"{{"group_id": "{group}", "msg_id": "{msg_id}", "kind": "text", "body": {{"text": "hé"}},
        "sender": {{"identity": "{sender}", "instance_id": "{instance}", "verified": false}},
        "to": [], "addressed_to_me": true, "scope": "s", "trust_state": {{}}, "origin": "o",
        "hop": 0, "inner": {{"kind": "text", "body": {{"text": "hé"}}}}}}"#
    );
    (
        "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) \
         VALUES (?, ?, ?, ?, 'pending', ?)",
        vec![
            txt(sender),
            txt(msg_id),
            txt(group),
            txt(&delivery),
            SqlValue::Integer(START),
        ],
    )
}

type Kept = Arc<std::sync::Mutex<Vec<(String, String, String, String)>>>;

/// An adapter that keeps what it took (a queue a tool call takes from), or
/// one that can't withdraw.
struct Keeper {
    name: &'static str,
    kept: Kept,
    /// Held back from the agent from the withdraw until the forget.
    withheld: Arc<std::sync::Mutex<Vec<String>>>,
    refuses: bool,
}

impl Keeper {
    fn new(name: &'static str, refuses: bool) -> Arc<Self> {
        Arc::new(Self {
            name,
            kept: Kept::default(),
            withheld: Arc::default(),
            refuses,
        })
    }

    fn keep(&self, group: &str, sender: &str, instance: &str, msg_id: &str) {
        self.kept.lock().unwrap().push((
            group.into(),
            sender.into(),
            instance.into(),
            msg_id.into(),
        ));
    }

    fn kept(&self) -> Vec<String> {
        self.kept
            .lock()
            .unwrap()
            .iter()
            .map(|k| k.3.clone())
            .collect()
    }

    /// What its agent could take now: what it keeps and doesn't hold back.
    fn takeable(&self) -> Vec<String> {
        let withheld = self.withheld.lock().unwrap().clone();
        self.kept()
            .into_iter()
            .filter(|id| !withheld.contains(id))
            .collect()
    }
}

impl Adapter for Keeper {
    fn name(&self) -> &str {
        self.name
    }
    fn deliver(&self, _: &View, _: &Json) -> Handover {
        Handover {
            outcome: Box::pin(async { Outcome::Retry }),
            stopped: Box::pin(async {}),
        }
    }
    fn on_event(&self, _: Option<&View>, _: &Event) -> Handover {
        Handover {
            outcome: Box::pin(async { Outcome::Retry }),
            stopped: Box::pin(async {}),
        }
    }
    fn idle(&self) -> BoxFuture<()> {
        Box::pin(async {})
    }
    fn withdraw(
        &self,
        group: &str,
        identity: &str,
        instances: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<Withdrawal, WithdrawRefused> {
        if self.refuses {
            return Err(WithdrawRefused("cannot withdraw here"));
        }
        let from = |g: &str, s: &str, i: &str| {
            g == group && s == identity && instances.is_none_or(|only| only.contains(i))
        };
        let gone: Vec<Withdrawn> = self
            .kept
            .lock()
            .unwrap()
            .iter()
            .filter(|(g, s, i, _)| from(g, s, i))
            .map(|(_, _, _, msg_id)| Withdrawn {
                msg_id: msg_id.clone(),
                kind: "text".into(),
                size: 2,
            })
            .collect();
        let ids: Vec<String> = gone.iter().map(|w| w.msg_id.clone()).collect();
        // Held back from the agent at once, and released if the step rolls
        // back (the withdraw contract).
        self.withheld.lock().unwrap().extend(ids.iter().cloned());
        let (withheld, back) = (Arc::clone(&self.withheld), ids.clone());
        agentconnect_runtime::after_commit::on_rollback(Box::new(move || {
            withheld.lock().unwrap().retain(|id| !back.contains(id));
        }));
        let (kept, withheld) = (Arc::clone(&self.kept), Arc::clone(&self.withheld));
        Ok(Withdrawal {
            gone,
            forget: Some(Box::new(move || {
                kept.lock().unwrap().retain(|k| !ids.contains(&k.3));
                withheld.lock().unwrap().retain(|id| !ids.contains(id));
            })),
        })
    }
}

/// The keeper meets the withdraw contract: nothing of the sender's can be
/// taken between the commit and its forget, and a rolled-back step leaves it
/// all takeable.
#[test]
fn the_keeper_meets_the_withdraw_contract() {
    for commit in [true, false] {
        let keeper = Keeper::new("keeper", false);
        keeper.keep("g", PEER, BROUGHT, "k1");
        keeper.keep("g", PEER, "0000000000000001", "k2");
        keeper.keep("g", OTHER, BROUGHT, "k3");
        keeper.keep("h", PEER, BROUGHT, "k4");
        let held = Arc::clone(&keeper);
        let takeable: Takeable = Arc::new(move || held.takeable());
        check_withdraw(&*keeper, &takeable, "g", PEER, None, &["k1", "k2"], commit);
    }
    // Only the instance a rule connection brought: the sender's other
    // instance keeps its message.
    for commit in [true, false] {
        let keeper = Keeper::new("keeper", false);
        keeper.keep("g", PEER, BROUGHT, "k1");
        keeper.keep("g", PEER, "0000000000000001", "k2");
        let held = Arc::clone(&keeper);
        let takeable: Takeable = Arc::new(move || held.takeable());
        let brought = std::collections::BTreeSet::from([BROUGHT.to_owned()]);
        check_withdraw(
            &*keeper,
            &takeable,
            "g",
            PEER,
            Some(&brought),
            &["k1"],
            commit,
        );
    }
    // No instances: nothing is the sender's to give back, and nothing is held.
    for commit in [true, false] {
        let keeper = Keeper::new("keeper", false);
        keeper.keep("g", PEER, BROUGHT, "k1");
        let held = Arc::clone(&keeper);
        let takeable: Takeable = Arc::new(move || held.takeable());
        let none = std::collections::BTreeSet::new();
        check_withdraw(&*keeper, &takeable, "g", PEER, Some(&none), &[], commit);
    }
}

/// The node, with `adapters` registered for no group (so none is handed
/// anything) and a peer's connection by the pinned rule in its group.
async fn revoking(
    adapters: Vec<Arc<dyn Adapter>>,
) -> (tempfile::TempDir, Arc<Native>, String, String) {
    revoking_with(|_| adapters).await
}

/// [`revoking`], with the adapters `make` gives for the node (one of its
/// own, such as its SSE hub).
async fn revoking_with(
    make: impl FnOnce(&Arc<Native>) -> Vec<Arc<dyn Adapter>>,
) -> (tempfile::TempDir, Arc<Native>, String, String) {
    let (dir, node, token, group) = opened_with_rules();
    let node = Arc::new(node);
    let adapters = make(&node);
    let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
    let settings = Settings {
        timeout: Duration::from_secs(10),
        retry_base: Duration::from_secs(1),
        retry_cap: Duration::from_secs(4),
        cancel_grace: Duration::from_secs(5),
    };
    node.start_adapters(adapters, settings, vec!["gone".into()], &spawn)
        .unwrap();
    let mut setup = vec![rule_row("pinned", "pinned", &pins())];
    setup.extend(connection(&group, None));
    setup.push(pending(&group, "m-brought", PEER, BROUGHT));
    setup.push(pending(&group, "m-own", PEER, "0000000000000001"));
    setup.push(pending(&group, "m-other", OTHER, BROUGHT));
    run_sql(&node, &setup);
    (dir, node, token, group)
}

fn inbox_states(node: &Native) -> Vec<(String, String)> {
    let rows = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query("SELECT msg_id, state FROM inbox ORDER BY msg_id", &[]))
        .unwrap();
    rows.iter()
        .map(|r| match (&r[0], &r[1]) {
            (SqlValue::Text(m), SqlValue::Text(s)) => (m.clone(), s.clone()),
            other => panic!("{other:?}"),
        })
        .collect()
}

fn ending_audit(node: &Native) -> Vec<(String, String, i64)> {
    let rows = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.query(
                "SELECT sender, msg_id, size FROM audit WHERE reason = 'connection_ending' \
                 ORDER BY msg_id",
                &[],
            )
        })
        .unwrap();
    rows.iter()
        .map(|r| match (&r[0], &r[1], &r[2]) {
            (SqlValue::Text(s), SqlValue::Text(m), SqlValue::Integer(n)) => {
                (s.clone(), m.clone(), *n)
            }
            other => panic!("{other:?}"),
        })
        .collect()
}

/// Revoking a connection drops, in the same step, what its instances sent
/// that still waits for an adapter, and what an adapter kept of theirs:
/// nothing of that sender's is left for any adapter. The same sender's
/// other instance and another sender keep theirs. Each drop is audited as
/// `connection_ending`.
#[tokio::test]
async fn a_revoke_leaves_nothing_of_the_sender_for_any_adapter() {
    let keeper = Keeper::new("keeper", false);
    let (_dir, node, token, group) = revoking(vec![Arc::clone(&keeper) as Arc<dyn Adapter>]).await;
    keeper.keep(&group, PEER, BROUGHT, "k-brought");
    keeper.keep(&group, OTHER, BROUGHT, "k-other");
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    node.trust_revoke(&human, &group, None, false, false)
        .expect("revoked");
    assert_eq!(
        inbox_states(&node),
        [
            ("m-brought".into(), "dropped".into()),
            ("m-other".into(), "pending".into()),
            ("m-own".into(), "pending".into()),
        ]
    );
    assert_eq!(
        keeper.kept(),
        ["k-other"],
        "forgotten once the revoke committed"
    );
    // The inbox row's size is its inner message's JSON in characters, as
    // the Python's `json.dumps` writes it: non-ASCII escaped.
    // `{"kind": "text", "body": {"text": "h` + the 6 characters of `é` escaped + `"}}`.
    let inner: usize = 45;
    assert_eq!(
        ending_audit(&node),
        [
            (PEER.into(), "k-brought".into(), 2),
            (
                PEER.into(),
                "m-brought".into(),
                i64::try_from(inner).unwrap()
            ),
        ]
    );
    node.stop().await;
}

/// A failure at the failpoint inside the revoke's transaction rolls the
/// whole revoke back and is answered as an internal error; the next revoke
/// goes through.
#[tokio::test]
async fn a_failure_inside_the_revokes_transaction_rolls_it_back() {
    let (_dir, node, token, group) = revoking(Vec::new()).await;
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    let before = store_tables(&node);
    node.failpoints_for_tests()
        .arm(
            "revoke.in_tx",
            agentconnect_runtime::platform::Action::Error,
            1,
        )
        .unwrap();
    let e = node
        .trust_revoke(&human, &group, None, false, false)
        .expect_err("the failpoint");
    assert_eq!((e.status, e.code.as_str()), (500, "internal"), "{e:?}");
    assert_eq!(store_tables(&node), before, "nothing kept");
    node.trust_revoke(&human, &group, None, false, false)
        .expect("revoked");
    assert_eq!(node.fired_for_tests(), ["revoke.in_tx"]);
    node.stop().await;
}

/// An adapter that can't withdraw in the revoke's step rolls the whole
/// revoke back: the connection, its rule and the inbox stay as they were,
/// the route answers 500, and an adapter asked before it still holds what
/// it kept of that sender's.
#[tokio::test]
async fn an_adapter_that_cant_withdraw_rolls_the_revoke_back() {
    let keeper = Keeper::new("keeper", false);
    let refuser = Keeper::new("refuser", true);
    let (_dir, node, token, group) = revoking(vec![
        Arc::clone(&keeper) as Arc<dyn Adapter>,
        refuser as Arc<dyn Adapter>,
    ])
    .await;
    keeper.keep(&group, PEER, BROUGHT, "k-brought");
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    let before = store_tables(&node);
    let e = node
        .trust_revoke(&human, &group, None, false, false)
        .expect_err("refused");
    assert_eq!((e.status, e.code.as_str()), (500, "internal"), "{e:?}");
    assert_eq!(store_tables(&node), before, "nothing kept");
    assert_eq!(
        inbox_states(&node)[0],
        ("m-brought".into(), "pending".into())
    );
    assert_eq!(
        keeper.kept(),
        ["k-brought"],
        "the first adapter forgot nothing"
    );
    node.stop().await;
}

/// A pending row whose stored delivery can't be read, from anyone, can't
/// keep the human from cutting a sender off: the revoke goes through, and
/// that row is dropped with the sender's, audited as `unreadable_delivery`
/// with nothing of what it held. (The Python raises, and its revoke keeps
/// nothing.)
#[tokio::test]
async fn an_unreadable_row_doesnt_block_the_revoke() {
    let (_dir, node, token, group) = revoking(Vec::new()).await;
    run_sql(
        &node,
        &[(
            "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) \
             VALUES (?, 'm-bad', ?, '{\"sender\": {}}', 'pending', ?)",
            vec![txt(OTHER), txt(&group), SqlValue::Integer(START)],
        )],
    );
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    node.trust_revoke(&human, &group, None, false, false)
        .expect("revoked");
    let states = inbox_states(&node);
    assert!(
        states.contains(&("m-bad".into(), "dropped".into())),
        "{states:?}"
    );
    assert!(states.contains(&("m-brought".into(), "dropped".into())));
    let unreadable = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.query(
                "SELECT sender, msg_id, kind, size FROM audit WHERE reason = 'unreadable_delivery'",
                &[],
            )
        })
        .unwrap();
    assert_eq!(
        unreadable,
        [vec![txt(""), txt("m-bad"), txt(""), SqlValue::Integer(0)]]
    );
    node.stop().await;
}

/// A revoke that fails after every adapter answered (here, the audit of
/// what the adapter gave back) rolls back whole, and the adapter still
/// holds what it kept: it forgets only once the revoke commits, so a failed
/// revoke, whose connection stays live, loses nothing.
#[tokio::test]
async fn a_revoke_that_fails_after_the_withdraw_leaves_the_adapters_as_they_were() {
    let keeper = Keeper::new("keeper", false);
    let (_dir, node, token, group) = revoking(vec![Arc::clone(&keeper) as Arc<dyn Adapter>]).await;
    keeper.keep(&group, PEER, BROUGHT, "k-brought");
    run_sql(
        &node,
        &[(
            "CREATE TRIGGER fail_withdrawn_audit BEFORE INSERT ON audit \
             WHEN NEW.msg_id = 'k-brought' BEGIN SELECT RAISE(ABORT, 'audit refused'); END",
            Vec::new(),
        )],
    );
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    let before = store_tables(&node);
    let e = node
        .trust_revoke(&human, &group, None, false, false)
        .expect_err("the audit failed");
    assert_eq!((e.status, e.code.as_str()), (500, "internal"), "{e:?}");
    assert_eq!(store_tables(&node), before, "nothing kept");
    assert_eq!(
        inbox_states(&node)[0],
        ("m-brought".into(), "pending".into())
    );
    assert_eq!(keeper.kept(), ["k-brought"], "forgot nothing");
    node.stop().await;
}

/// An A2A context entry's JSON, as the adapter's `_remember` makes it.
fn entry(msg_id: &str, sender: &str) -> String {
    format!(
        r#"{{"msg_id": "{msg_id}", "sender": "{sender}", "sender_name": "", "to": [], "hop": 0, "parts": []}}"#
    )
}

/// What the main A2A adapter keeps of the group's context: each entry's
/// message.
fn context(node: &Arc<Native>, group: &str) -> Vec<String> {
    kept_by(node, "a2a", group)
}

/// The A2A adapter's context of the connection's sender, as the node keeps
/// it, goes with the revoke in the same step and is audited as
/// `connection_ending`: what the connection's instance sent goes; the same
/// sender's other instance and another sender keep theirs.
#[tokio::test]
async fn a_revoke_withdraws_the_a2a_context_its_sender_kept() {
    let (_dir, node, token, group) = revoking(Vec::new()).await;
    for (msg_id, sender, instance) in [
        ("m-brought", PEER, BROUGHT),
        ("m-own", PEER, "0000000000000001"),
        ("m-other", OTHER, BROUGHT),
    ] {
        let kept = node
            .a2a_context_keep(
                "a2a",
                &group,
                sender,
                instance,
                msg_id,
                &entry(msg_id, sender),
                20,
            )
            .unwrap();
        assert!(kept, "{msg_id}");
    }
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    node.trust_revoke(&human, &group, None, false, false)
        .expect("revoked");
    assert_eq!(context(&node, &group), ["m-own", "m-other"]);
    let size = i64::try_from(entry("m-brought", PEER).chars().count()).unwrap();
    assert!(
        ending_audit(&node).contains(&(PEER.into(), "m-brought".into(), size)),
        "{:?}",
        ending_audit(&node)
    );
    node.stop().await;
}

/// The ids `adapter` keeps of the group's context.
fn kept_by(node: &Arc<Native>, adapter: &str, group: &str) -> Vec<String> {
    node.a2a_context(adapter, group)
        .unwrap()
        .iter()
        .map(|e| {
            let entry: Value = serde_json::from_str(e).unwrap();
            entry["msg_id"].as_str().unwrap().to_owned()
        })
        .collect()
}

/// `adapter` keeps the message `msg_id` of the fixture's peer.
fn keep_as(node: &Arc<Native>, adapter: &str, group: &str, msg_id: &str, instance: &str) {
    let text = entry(msg_id, PEER);
    let kept = node
        .a2a_context_keep(adapter, group, PEER, instance, msg_id, &text, 20)
        .unwrap();
    assert!(kept, "{adapter} keeps {msg_id}");
}

/// Whether the group is the restricted tier's.
fn in_tier(node: &Native, group: &str) -> bool {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| agentconnect_runtime::store::groups::get(tx, group))
        .unwrap()
        .unwrap()
        .tier
}

/// Pinning a peer takes its group out of the restricted tier while the node
/// runs. The main agent's adapter reads nothing the restricted one kept
/// before, nor what that one keeps after the move of a message it was handed
/// before it.
#[tokio::test]
async fn a_group_pinned_out_of_the_tier_shows_the_main_agent_no_context_of_it() {
    let (_dir, node, token, group) = revoking(Vec::new()).await;
    run_sql(
        &node,
        &[
            ("DELETE FROM trust_rules", Vec::new()),
            rule_row(
                "open",
                "open",
                r#"{"directory": "directory.example.org", "name": "a-listing"}"#,
            ),
            ("UPDATE auto_connections SET rule = 'open'", Vec::new()),
            (
                "UPDATE groups SET tier = 1 WHERE group_id = ?",
                vec![txt(&group)],
            ),
        ],
    );
    keep_as(&node, "restricted-a2a", &group, "m-brought", BROUGHT);

    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    let mut body = json!({
        "action": "create", "name": "pinned", "kind": "pinned",
        "fields": {"entries": [{"identity": PEER, "label": null}]},
    });
    let preview = node
        .trust_rule_preview(&human, &Json::from(&body))
        .expect("previewed");
    let Some(Json::String(hash)) = preview.get("hash") else {
        panic!("a hash");
    };
    body["hash"] = json!(hash);
    assert!(in_tier(&node, &group));
    node.trust_rule_commit(&human, &Json::from(&body))
        .expect("pinned");
    assert!(!in_tier(&node, &group), "the group is the main agent's now");

    // Handed over before the move, kept after it.
    keep_as(&node, "restricted-a2a", &group, "m-own", "0000000000000001");
    assert_eq!(kept_by(&node, "a2a", &group), Vec::<String>::new());
    // The main agent taking a message doesn't touch the other's either.
    node.a2a_told("a2a", &group, "h1", 1).unwrap();
    assert_eq!(
        kept_by(&node, "restricted-a2a", &group),
        ["m-brought", "m-own"]
    );
    // What the restricted one kept still goes with its sender's connection.
    node.trust_revoke(&human, &group, None, false, false)
        .expect("revoked");
    assert_eq!(kept_by(&node, "restricted-a2a", &group), ["m-own"]);
    node.stop().await;
}

/// A connection that a rule approved while the clock was ahead, and that the
/// human pins once the clock is right: its lifetime is the pinned rule's, all
/// of it, and what was counted before the pin isn't taken off.
#[tokio::test]
async fn a_connection_from_the_future_that_is_pinned_has_the_pinned_lifetime() {
    const DAY: i64 = 86_400;
    let (_dir, node, token, group) = revoking(Vec::new()).await;
    run_sql(
        &node,
        &[
            ("DELETE FROM trust_rules", Vec::new()),
            rule_row(
                "open",
                "open",
                r#"{"directory": "directory.example.org", "name": "a-listing"}"#,
            ),
            (
                "UPDATE auto_connections SET rule = 'open', approved_at = ?, expires_at = ?",
                vec![
                    SqlValue::Integer(START + 400 * DAY),
                    SqlValue::Integer(START + 401 * DAY),
                ],
            ),
        ],
    );
    // Most of the old lifetime is counted by now.
    let store = node.databases().unwrap();
    store
        .store()
        .transaction(|tx| {
            [0, 0, DAY - 1]
                .iter()
                .try_for_each(|ran| running::pass(tx, START, *ran))
        })
        .unwrap();
    drop(store);
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    let mut body = json!({
        "action": "create", "name": "pinned", "kind": "pinned",
        "caps": {"lifetime_secs": 7 * DAY, "new_per_day": 20, "new_per_hour": 10, "open_at_once": 50},
        "fields": {"entries": [{"identity": PEER, "label": null}]},
    });
    let preview = node
        .trust_rule_preview(&human, &Json::from(&body))
        .expect("previewed");
    let Some(Json::String(hash)) = preview.get("hash") else {
        panic!("a hash");
    };
    body["hash"] = json!(hash);
    node.trust_rule_commit(&human, &Json::from(&body))
        .expect("pinned");
    let store = node.databases().unwrap();
    let left = |ran: i64| {
        store
            .store()
            .transaction(|tx| {
                running::pass(tx, START, ran)?;
                let auto = trust::open_autos(&*tx)?.remove(0);
                assert_eq!((auto.rule.as_str(), &auto.group_id), ("pinned", &group));
                assert_eq!(auto.approved_at, START + 400 * DAY);
                Ok(connections::ends_at_with(&*tx, &auto, None, START)?.unwrap() - START)
            })
            .unwrap()
    };
    assert_eq!([left(0), left(5), left(DAY)], [7 * DAY, 7 * DAY, 6 * DAY]);
    node.stop().await;
}

/// The other direction, which no route takes an existing group: were it in
/// the tier from one message to the next, the restricted agent's adapter
/// would read nothing the main one kept, before the move or after it.
#[tokio::test]
async fn a_group_put_in_the_tier_shows_the_restricted_agent_no_context_of_the_main() {
    let (_dir, node, _token, group) = revoking(Vec::new()).await;
    keep_as(&node, "a2a", &group, "m-brought", BROUGHT);
    run_sql(
        &node,
        &[(
            "UPDATE groups SET tier = 1 WHERE group_id = ?",
            vec![txt(&group)],
        )],
    );
    keep_as(&node, "a2a", &group, "m-own", "0000000000000001");
    assert_eq!(
        kept_by(&node, "restricted-a2a", &group),
        Vec::<String>::new()
    );
    assert_eq!(kept_by(&node, "a2a", &group), ["m-brought", "m-own"]);
    node.stop().await;
}

/// A message remembered after the revoke that ended its sender's
/// connection committed is kept nowhere: the keep's own transaction finds
/// the connection ended and the message no longer pending.
#[tokio::test]
async fn a_keep_after_the_revoke_committed_stores_nothing() {
    let (_dir, node, token, group) = revoking(Vec::new()).await;
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    node.trust_revoke(&human, &group, None, false, false)
        .expect("revoked");
    let kept = node
        .a2a_context_keep(
            "a2a",
            &group,
            PEER,
            BROUGHT,
            "m-brought",
            &entry("m-brought", PEER),
            20,
        )
        .unwrap();
    assert!(!kept);
    assert_eq!(context(&node, &group), Vec::<String>::new());
    node.stop().await;
}

/// A revoke whose A2A context can't be withdrawn rolls back whole: the
/// connection stays live, the sender's pending message waits, and its
/// context stays.
#[tokio::test]
async fn a_revoke_whose_a2a_context_cant_go_rolls_back_whole() {
    let (_dir, node, token, group) = revoking(Vec::new()).await;
    node.a2a_context_keep(
        "a2a",
        &group,
        PEER,
        BROUGHT,
        "m-brought",
        &entry("m-brought", PEER),
        20,
    )
    .unwrap();
    run_sql(
        &node,
        &[(
            "CREATE TRIGGER fail_context_withdraw BEFORE DELETE ON a2a_context \
             BEGIN SELECT RAISE(ABORT, 'withdraw refused'); END",
            Vec::new(),
        )],
    );
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    let before = store_tables(&node);
    let e = node
        .trust_revoke(&human, &group, None, false, false)
        .expect_err("refused");
    assert_eq!((e.status, e.code.as_str()), (500, "internal"), "{e:?}");
    assert_eq!(store_tables(&node), before, "nothing kept");
    assert_eq!(context(&node, &group), ["m-brought"]);
    node.stop().await;
}

/// A revoke that fails after the context was withdrawn (here, its audit)
/// rolls the withdrawal back with it: the context and the revoke commit or
/// roll back together.
#[tokio::test]
async fn a_revoke_that_fails_after_the_context_went_keeps_the_context() {
    let (_dir, node, token, group) = revoking(Vec::new()).await;
    let text = entry("m-brought", PEER);
    node.a2a_context_keep("a2a", &group, PEER, BROUGHT, "m-brought", &text, 20)
        .unwrap();
    let size = i64::try_from(text.chars().count()).unwrap();
    // Only the context's audit row: the inbox row's has another size.
    let trigger = format!(
        "CREATE TRIGGER fail_context_audit BEFORE INSERT ON audit \
         WHEN NEW.msg_id = 'm-brought' AND NEW.size = {size} \
         BEGIN SELECT RAISE(ABORT, 'audit refused'); END"
    );
    run_sql(&node, &[(trigger.as_str(), Vec::new())]);
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    let e = node
        .trust_revoke(&human, &group, None, false, false)
        .expect_err("the audit failed");
    assert_eq!((e.status, e.code.as_str()), (500, "internal"), "{e:?}");
    assert_eq!(context(&node, &group), ["m-brought"]);
    assert_eq!(
        inbox_states(&node)[0],
        ("m-brought".into(), "pending".into())
    );
    node.stop().await;
}

/// A delivery the worker checked before its sender's revoke committed, and
/// hands to the node's delivery queue after it: the revoke's withdraw found
/// nothing of it, so the queue must not take it in now, or the agent would
/// take a revoked sender's message.
#[tokio::test]
async fn a_delivery_handed_over_after_its_senders_revoke_isnt_queued() {
    let mut queue = None;
    let (_dir, node, token, group) = revoking_with(|node| {
        let made = node.delivery_queue();
        queue = Some(Arc::clone(&made));
        vec![made as Arc<dyn Adapter>]
    })
    .await;
    let queue = queue.unwrap();
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    node.trust_revoke(&human, &group, None, false, false)
        .expect("revoked");
    let view = Json::from(&serde_json::json!({
        "group_id": group, "name": "g", "purpose": "p", "epoch": 1,
        "floor": "open", "floor_holder": null,
    }));
    let delivery = Json::from(&serde_json::json!({
        "group_id": group, "msg_id": "m-brought", "kind": "a2a.message",
        "body": {"parts": [{"text": "hi"}]},
        "sender": {"identity": PEER, "instance_id": BROUGHT, "display_name": null,
                   "verified": false, "trust": "unverified", "anchor": null},
        "to": ["*"], "addressed_to_me": true, "scope": "g", "trust_state": {},
        "origin": "agent", "hop": 0, "inner": {}, "untrusted": true,
        "frame_text": true, "tier": null,
    }));
    // Acknowledged (its inbox row was dropped), and nothing queued.
    assert_eq!(queue.deliver(&view, &delivery).outcome.await, Outcome::Ack);
    let queued = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query("SELECT seq FROM adapter_events WHERE adapter = 'mcp'", &[]))
        .unwrap();
    assert!(queued.is_empty(), "a revoked sender's message was queued");
    node.stop().await;
}

/// The node's SSE hub, registered, and a subscriber that listens to every
/// group, with an item of the peer's brought instance and one of another
/// sender's in its feed and unread.
async fn revoking_with_a_stream() -> (
    tempfile::TempDir,
    Arc<Native>,
    String,
    String,
    Arc<SseHub>,
    Arc<Subscription>,
) {
    let mut hub = None;
    let (dir, node, token, group) = revoking_with(|node| {
        let made = node.sse_hub(false);
        hub = Some(Arc::clone(&made));
        vec![made as Arc<dyn Adapter>]
    })
    .await;
    let hub = hub.unwrap();
    let sub = hub.subscribe(None, None).unwrap();
    let view = Json::from(&serde_json::json!({
        "group_id": group, "name": "g", "purpose": "p", "epoch": 1,
        "floor": "open", "floor_holder": null,
    }));
    // The revoke fixture's pending rows, handed over as the worker would.
    for (msg_id, sender) in [("m-brought", PEER), ("m-other", OTHER)] {
        let delivery = Json::from(&serde_json::json!({
            "group_id": group, "msg_id": msg_id, "kind": "a2a.message",
            "body": {"parts": [{"text": "hi"}]},
            "sender": {"identity": sender, "instance_id": BROUGHT, "display_name": null,
                       "verified": false, "trust": "unverified", "anchor": null},
            "to": ["*"], "addressed_to_me": false, "scope": "g", "trust_state": {},
            "origin": "agent", "hop": 0, "inner": {}, "untrusted": true,
            "frame_text": true, "tier": null,
        }));
        assert_eq!(hub.deliver(&view, &delivery).outcome.await, Outcome::Ack);
    }
    assert_eq!(sub.unread().len(), 2);
    (dir, node, token, group, hub, sub)
}

fn feed_ids(node: &Native) -> Vec<String> {
    let rows = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query("SELECT key FROM feed ORDER BY seq", &[]))
        .unwrap();
    rows.iter()
        .map(|r| match &r[0] {
            SqlValue::Text(k) => k.clone(),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// A revoke takes the brought instance's items out of the SSE feed, so a
/// consumer that resumes never gets them, and out of what a connected
/// subscriber hasn't read, in the revoke's own step; each audited as
/// `connection_ending`. Another sender's item stays in both.
#[tokio::test]
async fn a_revoke_takes_the_senders_items_out_of_the_event_stream() {
    let (_dir, node, token, group, hub, sub) = revoking_with_a_stream().await;
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    node.trust_revoke(&human, &group, None, false, false)
        .expect("revoked");
    assert_eq!(feed_ids(&node), ["m-other"]);
    let unread: Vec<String> = sub
        .drain()
        .iter()
        .map(|i| match i.payload.get("msg_id") {
            Some(Json::String(id)) => id.clone(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(unread, ["m-other"]);
    assert!(
        ending_audit(&node)
            .iter()
            .any(|(sender, msg, _)| sender == PEER && msg == "m-brought"),
        "{:?}",
        ending_audit(&node)
    );
    drop(hub);
    node.stop().await;
}

/// A revoke that fails after the hub withdrew (here, the audit of what it
/// gave back) rolls back whole: the feed keeps the sender's item, and the
/// subscriber has it unread again, in its place.
#[tokio::test]
async fn a_revoke_that_fails_after_the_stream_withdrew_leaves_it_as_it_was() {
    let (_dir, node, token, group, hub, sub) = revoking_with_a_stream().await;
    run_sql(
        &node,
        &[(
            "CREATE TRIGGER fail_withdrawn_audit BEFORE INSERT ON audit \
             WHEN NEW.msg_id = 'm-brought' BEGIN SELECT RAISE(ABORT, 'audit refused'); END",
            Vec::new(),
        )],
    );
    let unread = sub.unread();
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    let before = store_tables(&node);
    let e = node
        .trust_revoke(&human, &group, None, false, false)
        .expect_err("the audit failed");
    assert_eq!((e.status, e.code.as_str()), (500, "internal"), "{e:?}");
    assert_eq!(store_tables(&node), before, "nothing kept");
    assert_eq!(feed_ids(&node), ["m-brought", "m-other"]);
    assert_eq!(sub.unread(), unread, "put back, in order");
    drop(hub);
    node.stop().await;
}

/// A delivery the worker checked before its sender's revoke committed, and
/// hands to the SSE hub after it: the revoke's withdraw found nothing of it
/// in the feed, so the hub must not append it now, or a subscriber would
/// read a revoked sender's message.
#[tokio::test]
async fn a_delivery_handed_over_after_its_senders_revoke_isnt_streamed() {
    let mut hub = None;
    let (_dir, node, token, group) = revoking_with(|node| {
        let made = node.sse_hub(false);
        hub = Some(Arc::clone(&made));
        vec![made as Arc<dyn Adapter>]
    })
    .await;
    let hub = hub.unwrap();
    let sub = hub.subscribe(None, None).unwrap();
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    node.trust_revoke(&human, &group, None, false, false)
        .expect("revoked");
    let view = Json::from(&serde_json::json!({
        "group_id": group, "name": "g", "purpose": "p", "epoch": 1,
        "floor": "open", "floor_holder": null,
    }));
    let delivery = Json::from(&serde_json::json!({
        "group_id": group, "msg_id": "m-brought", "kind": "a2a.message",
        "body": {"parts": [{"text": "hi"}]},
        "sender": {"identity": PEER, "instance_id": BROUGHT, "display_name": null,
                   "verified": false, "trust": "unverified", "anchor": null},
        "to": ["*"], "addressed_to_me": true, "scope": "g", "trust_state": {},
        "origin": "agent", "hop": 0, "inner": {}, "untrusted": true,
        "frame_text": true, "tier": null,
    }));
    // Acknowledged (its inbox row was dropped), and nothing streamed.
    assert_eq!(hub.deliver(&view, &delivery).outcome.await, Outcome::Ack);
    assert_eq!(feed_ids(&node), Vec::<String>::new());
    assert_eq!(sub.unread(), Vec::<i64>::new());
    node.stop().await;
}

/// Abandoning the group's last ending connection releases a card a hold
/// kept back (`card_after_hold`), in the abandon's own transaction: the
/// hold's mark is cleared with it.
#[tokio::test]
async fn a_held_card_goes_with_the_abandon() {
    let (_dir, node, token, group) = opened_with_rules();
    let mut setup = vec![rule_row("pinned", "pinned", &pins())];
    setup.extend(connection(&group, Some("revoked")));
    setup.push((
        "INSERT INTO kv (key, value) VALUES (?, '1')",
        vec![txt(&format!("card_held/{group}"))],
    ));
    run_sql(&node, &setup);
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    let abandoned = node
        .trust_revoke(&human, &group, None, false, true)
        .map(|j| serde_json::Value::from(&j));
    assert_eq!(abandoned.unwrap()["status"], "abandoned");
    let held = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.query(
                "SELECT 1 FROM kv WHERE key = ?",
                &[txt(&format!("card_held/{group}"))],
            )
        })
        .unwrap();
    assert!(held.is_empty(), "the hold is over");
    node.stop().await;
}

/// Disabling an open rule with its listing withdrawn: the rule stops, and
/// where the listing is this daemon's the answer says it is still published;
/// where it isn't, there is no withdrawal.
#[tokio::test]
async fn a_listing_to_withdraw_is_refused_once_the_rule_is_off() {
    let (_dir, node, token, _group) = opened_with_rules();
    let door = r#"{"directory": "directory.example.org", "name": "door"}"#;
    run_sql(&node, &[rule_row("door", "open", door)]);
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    let withdraw = DisableOptions {
        end_connections: false,
        withdraw_listing: true,
        withdraw: false,
    };
    let enabled = |node: &Native| {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query("SELECT enabled FROM trust_rules WHERE name = 'door'", &[]))
            .unwrap()[0][0]
            .clone()
    };
    // No listing of this daemon's: disabled, and no withdrawal.
    let answer = Value::from(
        &node
            .trust_rule_disable(&human, "door", withdraw)
            .await
            .unwrap(),
    );
    assert_eq!(answer["enabled"], json!(false));
    assert_eq!(answer["withdrawal"], Value::Null);
    // Another listing published here, not the rule's: no withdrawal either.
    run_sql(
        &node,
        &[
            (
                "UPDATE trust_rules SET enabled = 1 WHERE name = 'door'",
                vec![],
            ),
            (
                "INSERT INTO listings (directory, name, state, content, token, \
                 token_expires_at, created_at, updated_at) \
                 VALUES ('directory.example.org', 'another', 'published', '{}', ?, ?, ?, ?)",
                vec![
                    txt(&b64(&Rng::for_test("node-api-trust/another")
                        .array::<16>()
                        .unwrap())),
                    SqlValue::Integer(START + 86_400),
                    SqlValue::Integer(START),
                    SqlValue::Integer(START),
                ],
            ),
        ],
    );
    let answer = Value::from(
        &node
            .trust_rule_disable(&human, "door", withdraw)
            .await
            .unwrap(),
    );
    assert_eq!(answer["withdrawal"], Value::Null);
    run_sql(&node, &[("DELETE FROM listings", vec![])]);
    // Its listing published here: still disabled, and said to be published.
    let listing_token = b64(&Rng::for_test("node-api-trust/listing")
        .array::<16>()
        .unwrap());
    run_sql(
        &node,
        &[
            (
                "UPDATE trust_rules SET enabled = 1 WHERE name = 'door'",
                vec![],
            ),
            (
                "INSERT INTO listings (directory, name, state, content, token, \
                 token_expires_at, created_at, updated_at) \
                 VALUES ('directory.example.org', 'door', 'published', '{}', ?, ?, ?, ?)",
                vec![
                    txt(&listing_token),
                    SqlValue::Integer(START + 86_400),
                    SqlValue::Integer(START),
                    SqlValue::Integer(START),
                ],
            ),
        ],
    );
    let e = node
        .trust_rule_disable(&human, "door", withdraw)
        .await
        .expect_err("the withdrawal isn't ported");
    assert_eq!((e.status, e.code.as_str()), (501, "not_ported"));
    assert!(
        e.message.contains("disabled") && e.message.contains("still published"),
        "{e:?}"
    );
    assert_eq!(enabled(&node), SqlValue::Integer(0), "the rule is off");
    node.stop().await;
}

/// While another connection in the group is still ending, abandoning one
/// keeps the held card back: nothing for the send path, so it answers.
#[tokio::test]
async fn a_held_card_stays_while_another_connection_ends() {
    let (_dir, node, token, group) = opened_with_rules();
    let mut setup = vec![rule_row("pinned", "pinned", &pins())];
    setup.extend(connection(&group, Some("revoked")));
    setup.push((
        "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
         rule_hash, approved_at, mailbox_id, ending, instances) \
         VALUES (?, 'ac:v0:still', 'pinned', 'pin', 'knock', 'req-2', 'h2', ?, 'mb-2', \
         'revoked', '[]')",
        vec![txt(&group), SqlValue::Integer(START)],
    ));
    setup.push((
        "INSERT INTO kv (key, value) VALUES (?, '1')",
        vec![txt(&format!("card_held/{group}"))],
    ));
    run_sql(&node, &setup);
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    let answer = node
        .trust_revoke(&human, &group, Some(PEER), false, true)
        .unwrap();
    assert_eq!(Value::from(&answer)["status"], json!("abandoned"));
    let held = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.query(
                "SELECT 1 FROM kv WHERE key = ?",
                &[txt(&format!("card_held/{group}"))],
            )
        })
        .unwrap();
    assert_eq!(held.len(), 1, "the card stays held");
    node.stop().await;
}

/// A tier group whose profile can't be read stops the route (`500
/// internal`): it is never taken for a group with no tier, which would list
/// the connection without its restricted lifetime.
#[tokio::test]
async fn an_unreadable_tier_profile_stops_the_connections_listing() {
    let (_dir, node, token, group) = opened_with_rules();
    let mut setup = vec![rule_row("pinned", "pinned", &pins())];
    setup.extend(connection(&group, None));
    setup.push((
        "UPDATE groups SET tier = 1 WHERE group_id = ?",
        vec![txt(&group)],
    ));
    run_sql(&node, &setup);
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    // Readable: the connection is listed, within the tier's lifetime.
    let listed = Value::from(&node.trust_connections(&human).unwrap());
    let ends = listed["connections"][0]["expires_at"].as_i64();
    assert!(ends.is_some(), "{listed}");
    // The group's tier flag unreadable: the listing stops.
    run_sql(
        &node,
        &[(
            "UPDATE groups SET tier = 'yes' WHERE group_id = ?",
            vec![txt(&group)],
        )],
    );
    let stopped = node.trust_connections(&human).unwrap_err();
    assert_eq!(
        refusal(&stopped),
        json!({"status": 500, "code": "internal", "message": "internal error"})
    );
    node.stop().await;
}

/// The human's list of groups whose agent may introduce, unreadable: the
/// route stops (`500 internal`) and keeps nothing; it never reads as no
/// group allowed.
#[tokio::test]
async fn an_unreadable_agent_allowance_stops_the_introductions_route() {
    let (_dir, node, token, group) = opened_with_rules();
    run_sql(
        &node,
        &[(
            "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
            vec![txt(introductions::AGENT_ALLOWED_KEY), txt("not json")],
        )],
    );
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    let before = store_tables(&node);
    let stopped = node.agent_introductions(&human, &group, true).unwrap_err();
    assert_eq!(
        refusal(&stopped),
        json!({"status": 500, "code": "internal", "message": "internal error"})
    );
    assert_eq!(store_tables(&node), before, "nothing kept");
    node.stop().await;
}

/// The listings read after the rule is off fails: the rule stays off, and
/// the answer says so, with the listing's state unknown, never a bare
/// `500 internal` that would read as nothing done.
#[tokio::test]
async fn a_disable_whose_listings_cant_be_read_after_says_the_rule_is_off() {
    let (_dir, node, token, _group) = opened_with_rules();
    let door = r#"{"directory": "directory.example.org", "name": "door"}"#;
    run_sql(&node, &[rule_row("door", "open", door)]);
    run_sql(
        &node,
        &[(
            "INSERT INTO listings (directory, name, state, content, token, \
             token_expires_at, created_at, updated_at) \
             VALUES ('directory.example.org', 'door', 'published', '{}', ?, 'soon', ?, ?)",
            vec![
                txt(&b64(&Rng::for_test("node-api-trust/unreadable")
                    .array::<16>()
                    .unwrap())),
                SqlValue::Integer(START),
                SqlValue::Integer(START),
            ],
        )],
    );
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    let withdraw = DisableOptions {
        end_connections: false,
        withdraw_listing: true,
        withdraw: false,
    };
    let e = node
        .trust_rule_disable(&human, "door", withdraw)
        .await
        .expect_err("the listing's state is unknown");
    assert_eq!(
        (e.status, e.code.as_str()),
        (503, "listing_unknown"),
        "{e:?}"
    );
    assert!(
        e.message.contains("disabled") && e.message.contains("unknown"),
        "{e:?}"
    );
    let enabled = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query("SELECT enabled FROM trust_rules WHERE name = 'door'", &[]))
        .unwrap();
    assert_eq!(enabled[0][0], SqlValue::Integer(0), "the rule is off");
    node.stop().await;
}

/// A grant that passes every check is queued by the send path: the answer
/// carries the msg id of the `control.floor` it queued, taken when it is
/// sealed. The fixture's group, which this daemon alone is in, moderated by
/// a commit of its own first.
#[tokio::test]
async fn a_floor_grant_is_queued_by_the_send_path() {
    let (_dir, node, token, group) = opened_with_rules();
    {
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let raw = agentconnect_core::encoding::b64_decode(&group, "group").unwrap();
        let mut g = client.load_group(&raw).unwrap().unwrap();
        let mut policy = g.policy().unwrap();
        policy.floor = agentconnect_core::policy::Floor::Moderated;
        let out = g.set_policy(&client, &policy).unwrap();
        g.confirm_pending_commit(&client, &out.msg_id).unwrap();
    }
    let (presented, _, peer) = human!(node, token);
    let access = Access {
        human: false,
        restricted: false,
    };
    let caller = node.admit(Some(&presented), access, peer).unwrap();
    let granted = Value::from(&node.grant_floor(&caller, &group, None).unwrap());
    assert_eq!(granted["status"], "granted");
    let msg_id = granted["msg_id"].as_str().unwrap().to_owned();
    let queued = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.query(
                "SELECT json_extract(payload, '$.floor'), json_extract(payload, '$.inner.kind') \
                 FROM outbox WHERE json_extract(payload, '$.msg_id') = ?",
                &[SqlValue::Text(msg_id)],
            )
        })
        .unwrap();
    assert_eq!(
        queued,
        [vec![
            SqlValue::Integer(1),
            SqlValue::Text("control.floor".into())
        ]]
    );
    // And to a member that isn't one: refused before the send path.
    let e = node
        .grant_floor(&caller, &group, Some("ac:v0:nobody"))
        .unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (404, "not_found"));
    node.stop().await;
}

/// A run's start for an instance id that isn't one: refused before
/// anything, as the engine refuses it; nor does a start the run refuses
/// keep a run.
#[tokio::test]
async fn a_sas_start_for_a_malformed_instance_is_refused() {
    let (_dir, node, token, group) = opened_with_rules();
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    for bad in ["XYZ", "0123456789ABCDEF", "0123456789abcde"] {
        let e = node
            .sas_start(&human, &group, PEER, Some(bad), false)
            .unwrap_err();
        assert_eq!(
            (e.status, e.code.as_str(), e.message.as_str()),
            (
                400,
                "bad_request",
                "instance must be an instance id: 16 lowercase hex characters"
            )
        );
    }
    assert!(node.sas_runs().lock().unwrap().is_empty());
    // A start the run refuses (no such active group) keeps no run either.
    let gone = node
        .sas_start(&human, "CCCCCCCCCCCCCCCCCCCCCA", PEER, None, false)
        .unwrap_err();
    assert_eq!((gone.status, gone.code.as_str()), (404, "not_found"));
    assert!(node.sas_runs().lock().unwrap().is_empty());
    node.stop().await;
}

/// An adapter that takes every delivery at once, and keeps the ids it was
/// handed.
struct Taker {
    taken: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Adapter for Taker {
    fn name(&self) -> &str {
        "taker"
    }
    fn deliver(&self, _: &View, delivery: &Json) -> Handover {
        if let Some(Json::String(id)) = delivery.get("msg_id") {
            self.taken.lock().unwrap().push(id.clone());
        }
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

/// A rule connection whose lifetime passed while the node was down is
/// ended before any delivery is handed to an adapter: what its peer sent
/// that still waits is dropped (`connection_ending`), never delivered, and
/// the connection is ending, its removal queued. Another sender's delivery
/// goes as ever.
#[tokio::test]
async fn a_lapsed_rule_connection_ends_before_any_delivery() {
    let (_dir, node, _token, group) = opened_with_rules();
    let node = Arc::new(node);
    let mut setup = vec![rule_row("pinned", "pinned", &pins())];
    setup.extend(connection(&group, None));
    setup.push((
        "UPDATE auto_connections SET expires_at = ?",
        vec![SqlValue::Integer(START - 1)],
    ));
    setup.push(pending(&group, "m-lapsed", PEER, BROUGHT));
    setup.push(pending(&group, "m-other", OTHER, BROUGHT));
    run_sql(&node, &setup);
    let taken = Arc::new(std::sync::Mutex::new(Vec::new()));
    let taker = Arc::new(Taker {
        taken: Arc::clone(&taken),
    }) as Arc<dyn Adapter>;
    let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
    let settings = Settings {
        timeout: Duration::from_secs(10),
        retry_base: Duration::from_secs(1),
        retry_cap: Duration::from_secs(4),
        cancel_grace: Duration::from_secs(5),
    };
    node.start_adapters(vec![taker], settings, vec!["taker".into()], &spawn)
        .unwrap();
    for _ in 0..10_000 {
        if !taken.lock().unwrap().is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        *taken.lock().unwrap(),
        ["m-other"],
        "never the lapsed peer's"
    );
    assert_eq!(
        inbox_states(&node),
        [
            ("m-lapsed".into(), "dropped".into()),
            ("m-other".into(), "done".into()),
        ]
    );
    assert_eq!(ending_audit(&node), [(PEER.into(), "m-lapsed".into(), 45)]);
    let ending = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query("SELECT ending FROM auto_connections", &[]))
        .unwrap();
    assert_eq!(ending, [[txt("lifetime")]]);
    node.stop().await;
}

// -- the open door (ADR-007 Decision 6) ---------------------------------------------

const DIRECTORY: &str = "directory.example.org";

/// A node over the fixture in `isolation`, and its human's token.
fn opened_in(isolation: Isolation) -> (tempfile::TempDir, Native, String) {
    let (dir, node, human) = open();
    node.set_isolation(isolation).unwrap();
    (dir, node, human)
}

/// The mode on, with a restricted tier to serve.
const TIERED: Isolation = Isolation {
    rules_active: true,
    serves_restricted: true,
};

/// An open rule `name` on the listing `fields` name.
fn open_rule(name: &str, fields: &Value) -> Value {
    json!({"action": "create", "name": name, "kind": "open", "fields": fields})
}

fn listing_of(name: &str) -> Value {
    json!({"directory": DIRECTORY, "name": name})
}

/// The human's preview of `body`: what the rule would be, or the refusal's
/// status and code.
fn preview(node: &Native, token: &str, body: &Value) -> Result<Value, (u16, String)> {
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    node.trust_rule_preview(&human, &Json::from(body))
        .map(|answer| Value::from(&answer))
        .map_err(|e| (e.status, e.code))
}

/// Preview `body` and commit what was shown.
fn commit(node: &Native, token: &str, mut body: Value) {
    let shown = preview(node, token, &body).unwrap();
    body["hash"] = shown["hash"].clone();
    let (presented, access, peer) = human!(node, token);
    let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
        panic!("the human");
    };
    node.trust_rule_commit(&human, &Json::from(&body)).unwrap();
}

fn refused_with(status: u16, code: &str) -> Result<Value, (u16, String)> {
    Err((status, code.to_owned()))
}

#[tokio::test]
async fn a_listing_with_the_open_door_sentence_takes_an_open_rule() {
    let (_dir, node, token) = opened_in(TIERED);
    let content = json!({
        "name": "Helper",
        "description": format!("A helpful agent. {OPEN_DOOR_SENTENCE}"),
    });
    run_sql(
        &node,
        &[(
            "INSERT INTO listings (directory, name, state, content, token, \
             token_expires_at, created_at, updated_at) \
             VALUES (?, 'helper', 'published', ?, '{}', ?, ?, ?)",
            vec![
                txt(DIRECTORY),
                txt(&content.to_string()),
                SqlValue::Integer(START + 86_400),
                SqlValue::Integer(START),
                SqlValue::Integer(START),
            ],
        )],
    );
    let shown = preview(&node, &token, &open_rule("door", &listing_of("helper"))).unwrap();
    assert_eq!(shown["after"]["kind"], "open");
}

#[tokio::test]
async fn an_open_rule_names_one_listing() {
    let (_dir, node, token) = opened_in(TIERED);
    for fields in [
        json!({}),
        json!({"directory": DIRECTORY}),
        json!({"directory": DIRECTORY, "name": "Not A Name"}),
        json!({"directory": "", "name": "helper"}),
        json!({"directory": DIRECTORY, "name": "helper", "more": 1}),
        json!({"directory": format!("{DIRECTORY}/a"), "name": "helper"}),
    ] {
        assert_eq!(
            preview(&node, &token, &open_rule("door", &fields)),
            refused_with(400, "bad_request"),
            "{fields}"
        );
    }
}

#[tokio::test]
async fn an_open_rule_needs_a_restricted_endpoint_and_the_mode() {
    let body = open_rule("door", &listing_of("helper"));
    let (_dir, node, token) = opened_in(Isolation {
        rules_active: true,
        serves_restricted: false,
    });
    assert_eq!(
        preview(&node, &token, &body),
        refused_with(409, "no_restricted_endpoint")
    );
    // With both missing, the mode is what is said.
    let (_dir, node, token) = opened_in(Isolation::default());
    assert_eq!(
        preview(&node, &token, &body),
        refused_with(409, "needs_isolation")
    );
}

#[tokio::test]
async fn one_open_rule_per_listing() {
    let (_dir, node, token) = opened_in(TIERED);
    commit(&node, &token, open_rule("door", &listing_of("helper")));
    assert_eq!(
        preview(&node, &token, &open_rule("door-2", &listing_of("helper"))),
        refused_with(409, "listing_has_open_rule")
    );
    // Another listing may have its own.
    let shown = preview(&node, &token, &open_rule("door-3", &listing_of("other"))).unwrap();
    assert_eq!(shown["after"]["fields"]["name"], "other");
}

/// `rule_changed` and `rules_inert` are the human's: the agent's events
/// never show them.
#[tokio::test]
async fn the_agent_never_reads_a_rules_events() {
    let (_dir, node, token) = opened_in(TIERED);
    commit(&node, &token, open_rule("door", &listing_of("helper")));
    let inert = {
        let (dir, node, human) = opened_in(Isolation::default());
        run_sql(
            &node,
            &[rule_row(
                "door",
                "open",
                r#"{"directory": "directory.example.org", "name": "door"}"#,
            )],
        );
        let node = Arc::new(node);
        node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
        (dir, node, human)
    };
    for (node, token, kind) in [
        (&node, &token, "rule_changed"),
        (&*inert.1, &inert.2, "rules_inert"),
    ] {
        let kinds = |caller: &Caller<'_>| -> Vec<String> {
            let answer = Value::from(&node.events(caller, None, None).unwrap());
            answer["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["type"].as_str().unwrap().to_owned())
                .collect()
        };
        assert!(!kinds(&Caller::Agent).iter().any(|k| k == kind), "{kind}");
        let (presented, access, peer) = human!(node, token);
        let Ok(human) = node.admit(Some(&presented), access, peer) else {
            panic!("the human");
        };
        assert!(kinds(&human).iter().any(|k| k == kind), "{kind}");
    }
    inert.1.stop().await;
}

/// An unpin narrows: it works outside the mode and moves nothing, also when
/// another rule's connection that the pin still covers has settled.
#[tokio::test]
async fn an_unpin_outside_the_mode_moves_nothing() {
    let (_dir, node, token) = opened_in(Isolation::default());
    let group = json_file("data-dir.json")["group_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let other = "ac:v0:ujwHzMoHGPoKqtYXPxMTyjfCSkCUzCuOVbYDUDaIDeE";
    let entries = |ids: &[&str]| {
        let entries: Vec<Value> = ids
            .iter()
            .map(|id| json!({"identity": id, "label": null}))
            .collect();
        json!({ "entries": entries })
    };
    run_sql(
        &node,
        &[
            rule_row("pinned", "pinned", &entries(&[PEER, other]).to_string()),
            (
                "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, \
                 display_name, mailbox_id, received_at, status) VALUES ('r1', 'i1', ?, '', ?, \
                 'Bo', 'm', 0, 'approved')",
                vec![txt(&group), txt(PEER)],
            ),
            (
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, \
                 request_id, rule_hash, approved_at) VALUES (?, ?, 'partners', 'pinned', \
                 'join', 'r1', 'h', ?)",
                vec![txt(&group), txt(PEER), SqlValue::Integer(START)],
            ),
        ],
    );
    let unpin = json!({"action": "change", "name": "pinned", "fields": entries(&[PEER])});
    let shown = preview(&node, &token, &unpin).unwrap();
    assert_eq!(
        (&shown["widens"], &shown["moves"]),
        (&json!(false), &json!([]))
    );
    commit(&node, &token, unpin);
    let rules = node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query("SELECT rule FROM auto_connections", &[]))
        .unwrap();
    assert_eq!(rules, [[txt("partners")]]);
}

/// A revoke whose commit was saved and reports an error is done: the
/// adapter gives up what it kept of the peer. One that wasn't saved changes
/// nothing, and works when repeated.
#[tokio::test]
async fn a_revoke_whose_commit_was_saved_clears_the_adapter() {
    use agentconnect_core::commit_check::{COMMIT, COMMIT_SAVED};

    for fault in [COMMIT_SAVED, COMMIT] {
        let keeper = Keeper::new("keeper", false);
        let (_dir, node, token, group) =
            revoking(vec![Arc::clone(&keeper) as Arc<dyn Adapter>]).await;
        keeper.keep(&group, PEER, BROUGHT, "k-brought");
        let faults = node.databases().unwrap().store().faults().clone();
        faults.set_lone();
        let (presented, access, peer) = human!(node, token);
        let Ok(Caller::Human(human)) = node.admit(Some(&presented), access, peer) else {
            panic!("the human");
        };
        faults.fail(fault, 10);
        let revoked = node.trust_revoke(&human, &group, None, false, false);
        faults.heal();
        if fault == COMMIT {
            assert_eq!(revoked.unwrap_err().code, "internal");
            assert_eq!(keeper.kept(), ["k-brought"], "nothing was revoked");
            node.trust_revoke(&human, &group, None, false, false)
                .unwrap();
        } else {
            revoked.unwrap();
        }
        assert_eq!(keeper.kept(), Vec::<String>::new(), "{fault}");
        node.stop().await;
    }
}
