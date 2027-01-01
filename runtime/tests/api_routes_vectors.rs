//! The routes bound on the node, against what the Python's local API
//! answers them (`testdata/runtime-api-routes-*.json`, written by
//! `scripts/runtime_vector_sections/api_routes_*.py`): each case's request
//! routed, admitted and run by the [`Router`] over a node on a copy of the
//! data-directory fixture, after the file's setup rows, in the file's order.
//!
//! A `same` case answers the Python's status and the same bytes of JSON; a
//! `rust_differs` case the deliberate difference it records; a `not_ported`
//! case `501 not_ported`. Every bound route has its admission cases in some
//! file: each kind of token, on each socket, with the gate's verdicts.
#![cfg(feature = "native")]

#[path = "common/replay.rs"]
mod replay;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::api_server::head::{end_of_head, parse};
use agentconnect_runtime::api_server::params::{
    self, Params, int_field, opt_bool, opt_str, str_field,
};
use agentconnect_runtime::api_server::router::{self, Router};
use agentconnect_runtime::api_server::routes::{self, Found};
use agentconnect_runtime::api_server::{Answer, Conn, Routes, Watch};
use agentconnect_runtime::config::Config;
use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
use agentconnect_runtime::delivery::{
    Adapter, BoxFuture, Handover, Outcome, Settings, View, WithdrawRefused, Withdrawal,
};
use agentconnect_runtime::emit::Event;
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::identity::Seeded;
use agentconnect_runtime::node::api::Isolation;
use agentconnect_runtime::node::{Node, Options};
use agentconnect_runtime::platform::{
    Clock, FakeClock, KeyStore, MemoryKeyStore, NativeTransport, Spawn, SqlValue, Storage,
    TokioSpawn, TokioTimer,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::store::trusted;
use agentconnect_runtime::tokens::{API_TOKEN_FILE, HUMAN_TOKEN_FILE, RESTRICTED_TOKEN_FILE};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type Native = Node<NativeTransport, TokioTimer>;

/// The route groups' files: every `runtime-api-routes-*.json` in
/// testdata, sorted, so a group's file is replayed as it lands.
fn files() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(testdata(""))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("runtime-api-routes-") && n.ends_with(".json"))
        .collect();
    names.sort();
    assert!(!names.is_empty(), "no route group's file");
    names
}

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn load(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(testdata(name)).unwrap()).unwrap()
}

fn write_private(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Bool(b) => SqlValue::Integer(i64::from(*b)),
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a setup value: {other}"),
    }
}

/// An adapter of the node's, by its name only: it takes what it is handed
/// and keeps nothing.
struct Named {
    name: String,
    restricted: bool,
}

impl Adapter for Named {
    fn name(&self) -> &str {
        &self.name
    }
    fn restricted(&self) -> bool {
        self.restricted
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

/// A node over a copy of the data-directory fixture, as the file's
/// Python runtime was opened, with its adapters, its setup rows written;
/// and its tokens by kind, drawn here.
fn node(
    file: &Value,
) -> (
    tempfile::TempDir,
    Arc<Native>,
    BTreeMap<&'static str, String>,
) {
    let make = |kind: &str| {
        b64(&Rng::for_test(&format!("api-routes/{kind}"))
            .array::<32>()
            .unwrap())
    };
    let tokens: BTreeMap<&'static str, String> = ["human", "agent", "restricted", "other"]
        .into_iter()
        .map(|k| (k, make(k)))
        .collect();
    let dir = tempfile::tempdir().unwrap();
    for name in [MLS_DB, DAEMON_DB] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    write_private(
        &dir.path().join(HUMAN_TOKEN_FILE),
        &format!("{}\n", tokens["human"]),
    );
    write_private(&dir.path().join(API_TOKEN_FILE), &tokens["agent"]);
    write_private(
        &dir.path().join(RESTRICTED_TOKEN_FILE),
        &tokens["restricted"],
    );
    let keys = Arc::new(MemoryKeyStore::new());
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let fixture = load("data-dir.json");
    let mut cfg = Config::from_tables(
        &serde_json::Map::new(),
        false,
        Path::new("/c/config.toml"),
        &BTreeMap::new(),
    )
    .unwrap();
    cfg.data_dir = dir.path().to_owned();
    file["relay_url"]
        .as_str()
        .unwrap()
        .clone_into(&mut cfg.relay_url);
    file["relay_host"]
        .as_str()
        .unwrap()
        .clone_into(&mut cfg.relay_host);
    let start = file["start"].as_u64().unwrap();
    let node = Node::open(
        &cfg,
        keys as Arc<dyn KeyStore>,
        Arc::new(FakeClock::new(Duration::from_secs(start))) as Arc<dyn Clock>,
        Arc::new(TokioTimer),
        Arc::new(NativeTransport::new().unwrap()),
        Options {
            testing: Some(Seeded::new(fixture["seed"].as_u64().unwrap())),
            ..Options::default()
        },
    )
    .unwrap();
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            for row in file["setup"].as_array().unwrap() {
                let params: Vec<SqlValue> =
                    row[1].as_array().unwrap().iter().map(sql_value).collect();
                tx.execute(row[0].as_str().unwrap(), &params)?;
            }
            // The Python believes its clock.
            trusted::save(tx, trusted::Trusted::clock(i64::try_from(start).unwrap()))
        })
        .unwrap();
    let node = Arc::new(node);
    let mut adapters: Vec<Arc<dyn Adapter>> = file["adapters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            Arc::new(Named {
                name: a["name"].as_str().unwrap().to_owned(),
                restricted: a["restricted"].as_bool().unwrap(),
            }) as Arc<dyn Adapter>
        })
        .collect();
    // The deliveries routes' queue, the `mcp` adapter, as the Python's was.
    if file["delivery_queue"].as_bool().unwrap_or(false) {
        adapters.push(node.delivery_queue());
    }
    if file["rules_active"].as_bool().unwrap() {
        // As the separate-OS-user mode's start-up check sets it.
        node.set_isolation(Isolation {
            rules_active: true,
            serves_restricted: false,
        })
        .unwrap();
    }
    let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
    // The listing manager, the knocker's side and the door owner's knock
    // service, as the Python runtime always has them.
    node.start_knocker(&cfg);
    node.start_knocks();
    node.start_listings(&cfg, &*spawn).unwrap();
    if !adapters.is_empty() {
        let settings = Settings {
            timeout: Duration::from_secs(10),
            retry_base: Duration::from_secs(1),
            retry_cap: Duration::from_secs(4),
            cancel_grace: Duration::from_secs(5),
        };
        let config: Vec<String> = file["config_adapters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_str().unwrap().to_owned())
            .collect();
        node.start_adapters(adapters, settings, config, &spawn)
            .unwrap();
    }
    (dir, node, tokens)
}

/// The request's head, as a client sends it.
fn head_text(case: &Value, tokens: &BTreeMap<&'static str, String>) -> String {
    let mut text = format!(
        "{} {} HTTP/1.1\r\n",
        case["method"].as_str().unwrap(),
        case["target"].as_str().unwrap()
    );
    let token = case["who"].as_str().unwrap();
    if token != "none" {
        text.push_str(&format!("Authorization: Bearer {}\r\n", tokens[token]));
    }
    let accept = case["accept"].as_str().unwrap();
    if !accept.is_empty() {
        text.push_str(&format!("Accept: {accept}\r\n"));
    }
    let body = case["body"].as_str().unwrap();
    if !body.is_empty() {
        text.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    text.push_str("\r\n");
    text
}

fn conn(case: &Value) -> Conn {
    Conn {
        restricted: case["socket"] == "restricted",
        peer: None,
        human_allowed: case["human_allowed"].as_bool().unwrap(),
        restricted_allowed: case["restricted_allowed"].as_bool().unwrap(),
    }
}

async fn answer(router: &Router<NativeTransport, TokioTimer>, case: &Value, text: &str) -> Answer {
    let n = end_of_head(text.as_bytes()).unwrap().unwrap();
    let head = parse(&text.as_bytes()[..n]).unwrap();
    match router.route(&head, &conn(case)) {
        Ok(routed) => {
            let body = case["body"].as_str().unwrap().as_bytes().to_vec();
            router
                .run(routed, body, Watch::detached())
                .await
                .expect("answered")
        }
        Err(answer) => answer,
    }
}

/// The answer's values at the case's `drawn` keys, fresh random draws
/// that no two runs share, as the recording holds them: each checked first
/// to be a 16-byte id in base64url, as a message's `msg_id` is. An answer
/// without them (a refusal) is left whole, as the recording keeps it.
fn undraw(payload: &mut Json, case: &Value, label: &str) {
    let Some(keys) = case["drawn"].as_array() else {
        return;
    };
    // A refusal has none: it is compared whole.
    let Json::Object(fields) = payload else {
        return;
    };
    for key in keys {
        let key = key.as_str().unwrap();
        let Some((_, value)) = fields.iter_mut().find(|(k, _)| k == key) else {
            continue;
        };
        let Json::String(drawn) = value else {
            continue;
        };
        let bytes = agentconnect_core::encoding::b64_decode(drawn, "msg_id")
            .unwrap_or_else(|e| panic!("{label}: {key}: {e}"));
        assert_eq!(bytes.len(), 16, "{label}: {key}");
        *value = Json::String("<drawn>".into());
    }
}

/// The status without its device key, which the Python's had not.
fn unkey(payload: &mut Json) {
    if let Json::Object(fields) = payload
        && fields.iter().any(|(k, _)| k == "keystore")
    {
        let all = fields.len();
        fields.retain(|(k, _)| k != "device_key");
        assert_eq!(all - fields.len(), 1);
    }
}

/// The status without what the relay lacks, if the recording is older than that
/// key: none of these has a connection, so nothing is known to be missing.
fn unmissed(payload: &mut Json, want: &str) {
    let Json::Object(fields) = payload else {
        return;
    };
    let relay = fields.iter_mut().find(|(k, _)| k == "relay");
    if let Some((_, Json::Object(relay))) = relay
        && !want.contains("\"missing_features\"")
    {
        let lacks = relay.iter().position(|(k, _)| k == "missing_features");
        if let Some(lacks) = lacks {
            assert_eq!(relay.remove(lacks).1, Json::Array(vec![]));
        }
    }
}

/// The answer without the names that nobody here has, if the recording is older
/// than that key.
fn unmark(payload: &mut Json, want: &str) {
    if let Json::Object(fields) = payload
        && !want.contains("\"unknown_here\"")
    {
        fields.retain(|(k, _)| k != "unknown_here");
    }
}

/// Makes members of whom the Python's recording sets limits for: no identity
/// could be called this, so the node takes such a name for a member's only
/// (`runtime-api-routes-named.json` has what it refuses).
fn seat_the_recorded_senders(node: &Native) {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO members (group_id, identity) \
                 VALUES ('fIdXQ_h9VnIUKzSKeIp6xw', 'ac:v0:peer'), \
                 ('fIdXQ_h9VnIUKzSKeIp6xw', '')",
                &[],
            )
        })
        .unwrap();
}

/// The recorded cases (file, case) that the node answers otherwise since the
/// recording was frozen, and the `400 bad_request` it answers. An extra field
/// was ignored there; it is refused now, since a misspelt `sender` would
/// change the limits of the whole group.
const CHANGED_SINCE: [(&str, &str, &str); 1] = [(
    "runtime-api-routes-safety.json",
    "set_safety/unknown_key",
    "unknown field; this route takes: set, sender",
)];

/// Every case of every file, against the node.
#[tokio::test]
async fn the_node_answers_each_bound_route_as_the_python_does() {
    for name in files() {
        let name = name.as_str();
        let file = load(name);
        let (_dir, node, tokens) = node(&file);
        if name == "runtime-api-routes-safety.json" {
            seat_the_recorded_senders(&node);
        }
        let router = Router::new(node);
        for case in file["cases"].as_array().unwrap() {
            let label = format!("{name}: {}", case["name"].as_str().unwrap());
            let mut got = answer(&router, case, &head_text(case, &tokens)).await;
            undraw(&mut got.payload, case, &label);
            unkey(&mut got.payload);
            let body = pyjson::dumps(&got.payload);
            let changed = CHANGED_SINCE
                .iter()
                .find(|(file, c, _)| *file == name && case["name"] == *c);
            if let Some((_, _, message)) = changed {
                let said: Value = serde_json::from_str(&body).unwrap();
                let want = json!({"code": "bad_request", "message": message});
                assert_eq!((got.status, said), (400, want), "{label}");
                continue;
            }
            match case["kind"].as_str().unwrap() {
                "same" => {
                    let want = &case["answer"];
                    unmark(&mut got.payload, want["body"].as_str().unwrap());
                    unmissed(&mut got.payload, want["body"].as_str().unwrap());
                    let body = pyjson::dumps(&got.payload);
                    assert_eq!(
                        (u64::from(got.status), body.as_str()),
                        (
                            want["status"].as_u64().unwrap(),
                            want["body"].as_str().unwrap()
                        ),
                        "{label}"
                    );
                }
                "rust_differs" => {
                    let want = &case["rust"];
                    let got_json: Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(
                        (
                            u64::from(got.status),
                            &got_json["code"],
                            &got_json["message"]
                        ),
                        (
                            want["status"].as_u64().unwrap(),
                            &want["code"],
                            &want["message"]
                        ),
                        "{label}"
                    );
                }
                "not_ported" => {
                    assert_eq!(
                        (got.status, got.payload.get("code")),
                        (501, Some(&Json::String("not_ported".into()))),
                        "{label}"
                    );
                }
                other => panic!("{label}: kind {other}"),
            }
        }
    }
}

/// Replays a file whose answers this suite writes itself (`TESTING.md`), its
/// cases in the file's order on one node.
fn check_written(name: &str) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let file = load(name);
    let (_dir, node, tokens) = runtime.block_on(async { node(&file) });
    let router = Router::new(node);
    replay::check(name, &["answer"], |case| {
        let mut got = runtime.block_on(answer(&router, case, &head_text(case, &tokens)));
        undraw(&mut got.payload, case, name);
        serde_json::json!({
            "answer": {"status": got.status, "body": pyjson::dumps(&got.payload)}
        })
    });
}

#[test]
fn the_waiting_route_answers_as_written() {
    check_written("runtime-api-routes-deliveries-waiting.json");
}

#[test]
fn a_groups_messages_are_answered_as_written() {
    check_written("runtime-api-routes-messages.json");
}

#[test]
fn a_groups_view_is_as_written() {
    check_written("runtime-api-routes-group-info.json");
}

#[test]
fn a_tiers_groups_view_is_as_written() {
    check_written("runtime-api-routes-group-info-tier.json");
}

#[test]
fn the_approvals_and_held_routes_answer_as_written() {
    check_written("runtime-api-routes-held.json");
}

#[test]
fn the_trust_connections_routes_answer_as_written() {
    check_written("runtime-api-routes-connections.json");
}

#[test]
fn the_devices_routes_answer_as_written() {
    check_written("runtime-api-routes-sas-devices.json");
}

#[test]
fn whom_the_human_names_is_checked_as_written() {
    check_written("runtime-api-routes-named.json");
}

#[test]
fn a_field_the_route_doesnt_know_is_refused_as_written() {
    check_written("runtime-api-routes-fields.json");
}

/// Nothing is queued or stored for a request that is refused so. The same
/// requests with the fields spelled right do queue or store something.
#[tokio::test]
async fn a_request_with_an_unknown_field_leaves_no_trace() {
    let file = load("runtime-api-routes-fields.json");
    let (_dir, node, tokens) = node(&file);
    let traces = |node: &Native| {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                let sql = "SELECT 1 FROM outbox UNION ALL SELECT 1 FROM group_safety \
                           UNION ALL SELECT 1 FROM events";
                tx.query(sql, &[]).map(|rows| rows.len())
            })
            .unwrap()
    };
    let router = Router::new(Arc::clone(&node));
    let before = traces(&node);
    let mut refused = 0;
    for case in file["cases"].as_array().unwrap() {
        let got = answer(&router, case, &head_text(case, &tokens)).await;
        refused += u32::from(got.status == 400);
        assert_eq!(traces(&node), before, "{}", case["name"]);
    }
    assert_eq!(refused, 18);
    for (name, wrong, right) in [
        ("set_safety/sendr", "sendr", "sender"),
        ("send/too_agent", "too", "to"),
    ] {
        let cases = file["cases"].as_array().unwrap();
        let mut case = cases.iter().find(|c| c["name"] == name).unwrap().clone();
        let body = case["body"].as_str().unwrap().replace(wrong, right);
        case["body"] = body.into();
        let had = traces(&node);
        let got = answer(&router, &case, &head_text(&case, &tokens)).await;
        assert_eq!(got.status, 200, "{name}");
        assert!(traces(&node) > had, "{name}");
    }
}

/// A refusal says nothing of what was sent, whatever stands where a field's
/// name belongs, also beside a misspelled one.
#[tokio::test]
async fn a_refused_field_isnt_repeated() {
    let file = load("runtime-api-routes-fields.json");
    let (_dir, node, tokens) = node(&file);
    let router = Router::new(node);
    let cases = file["cases"].as_array().unwrap();
    let case = |name: &str| cases.iter().find(|c| c["name"] == name).unwrap().clone();
    let mut said = Vec::new();
    for name in ["remove/instance", "set_safety/sendr", "send/addresee_agent"] {
        let mut case = case(name);
        for key in [
            "correcthorsebattery",
            "hunter2hunter2",
            &"x".repeat(200_000),
        ] {
            let mut body: Value = serde_json::from_str(case["body"].as_str().unwrap()).unwrap();
            body[key] = json!(key);
            case["body"] = body.to_string().into();
            let got = answer(&router, &case, &head_text(&case, &tokens)).await;
            assert_eq!(got.status, 400, "{name}");
            let text = Value::from(&got.payload).to_string();
            assert!(!text.contains(key), "{name}: {text}");
            assert!(text.len() < 300, "{name}: {}", text.len());
            said.push(text.contains("did you mean"));
        }
    }
    assert_eq!(said, [true; 9]);
}

/// Each field that `routes.json` lists for a route that refuses the others
/// passes the check and is read: a value of another type is refused for what
/// it is, where the request without it isn't.
#[tokio::test]
async fn a_route_that_refuses_other_fields_reads_each_of_its_own() {
    let file = load("runtime-api-routes-fields.json");
    let (_dir, node, tokens) = node(&file);
    let router = Router::new(node);
    let group = "fIdXQ_h9VnIUKzSKeIp6xw";
    let mut seen = Vec::new();
    for entry in routes::table() {
        // What the request needs besides the field.
        let good = match entry.handler.as_str() {
            "_create_invite" | "_remove" => json!({}),
            "_send" => json!({"text": "hello"}),
            "_set_safety" => json!({"set": {}}),
            "_trust_revoke" => json!({"group_id": group}),
            _ => continue,
        };
        seen.push(entry.handler.as_str());
        assert!(routes::EXACT.contains(&entry.handler.as_str()));
        assert!(
            entry
                .summary
                .contains("A field that isn't listed here is refused")
        );
        let target = entry
            .path
            .replace("{gid}", group)
            .replace("{identity}", "ac:v0:peer");
        let mut case = json!({"method": "POST", "target": target, "who": "human",
            "socket": "main", "human_allowed": true, "restricted_allowed": true, "accept": ""});
        if entry.handler != "_create_invite" {
            // That one goes on to the relay, which isn't there.
            case["body"] = good.to_string().into();
            let got = answer(&router, &case, &head_text(&case, &tokens)).await;
            assert_ne!(got.status, 400, "{}", entry.handler);
        }
        let Json::Object(shape) = &entry.request else {
            panic!("{} takes no body", entry.handler);
        };
        for (field, kind) in shape {
            let field = field.trim_end_matches('?');
            let mut body = good.clone();
            body[field] = match kind {
                Json::String(s) if s == "str" => json!(7),
                _ => json!("another type"),
            };
            case["body"] = body.to_string().into();
            let got = answer(&router, &case, &head_text(&case, &tokens)).await;
            let said = pyjson::dumps(&got.payload);
            assert_eq!(got.status, 400, "{} {field}: {said}", entry.handler);
            assert!(!said.contains("unknown field"), "{field}: {said}");
        }
    }
    seen.sort_unstable();
    assert_eq!(seen, routes::EXACT);
}

#[test]
fn the_blocks_routes_answer_as_written() {
    check_written("runtime-api-routes-blocks.json");
}

/// The admission cases each bound route must have: a token kind, the socket
/// it comes on, and the gate's verdicts on the human and restricted tokens.
type Tuple = (&'static str, &'static str, bool, bool);

/// The cases a caller is let in by, for a route that lets it in.
const ADMITTED: [Tuple; 3] = [
    ("agent", "main", true, true),
    ("human", "main", true, true),
    ("restricted", "restricted", true, true),
];

/// The cases every route refuses.
const REFUSED: [Tuple; 6] = [
    ("none", "main", true, true),
    ("other", "main", true, true),
    ("human", "main", false, true),
    ("restricted", "restricted", true, false),
    ("restricted", "main", true, true),
    ("agent", "restricted", true, true),
];

/// Each of `bound`'s admission cases that no case of `cases` pins, as a
/// line naming the route and the case. A case pins its tuple when the node
/// must answer it as the Python does (`same`); a refused tuple may also be
/// pinned by a deliberate difference (`rust_differs`). A `not_ported` case
/// pins nothing: it only says the node doesn't serve it yet.
/// The owner-succession routes on a group the store holds and the core
/// doesn't (store and core out of step): the node's failure, `500
/// internal`, never the caller's. The Python answers `400` "malformed
/// request" there, its catch-all's answer to the core's `ValueError`; the
/// succession vectors leave that group out.
#[tokio::test]
async fn the_succession_routes_answer_a_group_without_core_state_as_the_nodes_failure() {
    const NO_CORE: &str = "BBBBBBBBBBBBBBBBBBBBBA";
    let mut file = load("runtime-api-routes-succession.json");
    let start = file["start"].as_u64().unwrap();
    file["setup"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!([
            "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, \
         last_own_commit_at, hidden, tier) VALUES (?, 'no core', 'p', 'a', 'active', ?, ?, 0, 0)",
            [NO_CORE, start, start],
        ]));
    let (_dir, node, tokens) = node(&file);
    let router = Router::new(node);
    let g = format!("/v0/groups/{NO_CORE}/succession");
    for (method, target, body) in [
        ("GET", g.clone(), String::new()),
        (
            "POST",
            format!("{g}/vote"),
            r#"{"new_owner": "ac:v0:peer"}"#.to_owned(),
        ),
        ("POST", format!("{g}/withdraw"), String::new()),
        ("POST", format!("{g}/present"), String::new()),
    ] {
        let case = serde_json::json!({
            "method": method, "target": target, "who": "human", "socket": "main",
            "human_allowed": true, "restricted_allowed": true, "body": body, "accept": "",
        });
        let got = answer(&router, &case, &head_text(&case, &tokens)).await;
        assert_eq!(
            (got.status, pyjson::dumps(&got.payload).as_str()),
            (500, r#"{"code": "internal", "message": "internal error"}"#),
            "{method} {target}"
        );
    }
}

fn missing_admission_cases(cases: &[Value], bound: &[&str]) -> Vec<String> {
    let mut seen: BTreeMap<String, BTreeSet<(String, String, bool, bool)>> = BTreeMap::new();
    for case in cases {
        let Found::Route(entry, _, _) = routes::find(
            case["method"].as_str().unwrap(),
            case["target"].as_str().unwrap(),
        ) else {
            continue;
        };
        let tuple = (
            case["who"].as_str().unwrap().to_owned(),
            case["socket"].as_str().unwrap().to_owned(),
            case["human_allowed"].as_bool().unwrap(),
            case["restricted_allowed"].as_bool().unwrap(),
        );
        let refused = REFUSED.iter().any(|(w, s, h, r)| {
            (*w, *s, *h, *r) == (tuple.0.as_str(), tuple.1.as_str(), tuple.2, tuple.3)
        });
        let pins = match case["kind"].as_str().unwrap() {
            "same" => true,
            "rust_differs" => refused,
            _ => false,
        };
        if pins {
            seen.entry(entry.handler.clone()).or_default().insert(tuple);
        }
    }
    let mut missing = Vec::new();
    for handler in bound {
        let pinned = seen.get(*handler).cloned().unwrap_or_default();
        for (who, socket, human, restricted) in ADMITTED.iter().chain(&REFUSED) {
            if !pinned.contains(&((*who).into(), (*socket).into(), *human, *restricted)) {
                missing.push(format!(
                    "{handler}: no case of the {who} token on the {socket} socket \
                     (human allowed {human}, restricted allowed {restricted})"
                ));
            }
        }
    }
    missing
}

fn all_cases() -> Vec<Value> {
    files()
        .iter()
        .flat_map(|name| load(name)["cases"].as_array().unwrap().clone())
        .collect()
}

/// Every bound route has each admission case pinned in some file, the
/// restricted tier's among them: a route can't be bound without its
/// refusals, and the answers of the callers it lets in, pinned.
#[test]
fn every_bound_route_has_its_admission_cases() {
    assert_eq!(
        missing_admission_cases(&all_cases(), &router::bound()),
        Vec::<String>::new()
    );
}

/// The check fails a route whose admitted callers' cases are there only as
/// cases the node isn't held to: not ported, or a deliberate difference.
#[test]
fn admission_cases_the_node_isnt_held_to_pin_nothing() {
    let route = |handler: &str| -> Vec<Value> {
        all_cases()
            .into_iter()
            .filter(|c| {
                matches!(
                    routes::find(c["method"].as_str().unwrap(), c["target"].as_str().unwrap()),
                    Found::Route(e, _, _) if e.handler == handler
                )
            })
            .collect()
    };
    let events = route("_events");
    assert!(missing_admission_cases(&events, &["_events"]).is_empty());
    for kind in ["not_ported", "rust_differs"] {
        // The admitted callers' answers, there only as `kind`.
        let weakened: Vec<Value> = events
            .iter()
            .cloned()
            .map(|mut c| {
                if c["kind"] == "same" {
                    c["kind"] = kind.into();
                }
                c
            })
            .collect();
        let missing = missing_admission_cases(&weakened, &["_events"]);
        for (who, socket, human, restricted) in ADMITTED {
            let line = format!(
                "the {who} token on the {socket} socket (human allowed {human}, restricted \
                 allowed {restricted})"
            );
            assert!(
                missing.iter().any(|m| m.contains(&line)),
                "{kind}: {who} on {socket} counted: {missing:?}"
            );
        }
        // A refusal recorded as a deliberate difference still pins it.
        let refused_missing = missing.iter().filter(|m| {
            REFUSED.iter().any(|(w, s, h, r)| {
                m.contains(&format!(
                    "the {w} token on the {s} socket (human allowed {h}, restricted allowed {r})"
                ))
            })
        });
        assert_eq!(
            refused_missing.count() == 0,
            kind == "rust_differs",
            "{kind}: {missing:?}"
        );
    }
    // Dropping the admitted callers' cases altogether is caught too.
    let dropped: Vec<Value> = events
        .into_iter()
        .filter(|c| !(c["who"] == "agent" && c["socket"] == "main"))
        .collect();
    assert!(!missing_admission_cases(&dropped, &["_events"]).is_empty());
}

fn error_json(e: &ApiError) -> Value {
    serde_json::json!({"status": e.status, "code": e.code, "message": e.message})
}

/// The parameter readers, against the Python's.
#[test]
fn the_parameter_readers_read_as_the_pythons() {
    let readers = &load("runtime-api-routes-reads.json")["readers"];
    for case in readers["fields"].as_array().unwrap() {
        let body = pyjson::loads(case["body"].as_str().unwrap().as_bytes(), 64).unwrap();
        let default = &case["default"];
        let got: Result<Value, ApiError> = match case["reader"].as_str().unwrap() {
            "str" => str_field(&body, "k", default.as_str()).map(Value::from),
            "int" => int_field(&body, "k", default.as_i64().unwrap()).map(Value::from),
            "opt_str" => opt_str(&body, "k").map(Value::from),
            "opt_bool" => opt_bool(&body, "k").map(Value::from),
            other => panic!("reader {other}"),
        };
        let got = match got {
            Ok(v) => serde_json::json!({"value": v}),
            Err(e) => serde_json::json!({"error": error_json(&e)}),
        };
        let mut want = case.clone();
        for k in ["reader", "body", "default"] {
            want.as_object_mut().unwrap().remove(k);
        }
        assert_eq!(got, want, "{case}");
    }
    for case in readers["query_ints"].as_array().unwrap() {
        let query: Vec<(String, String)> = case["raw"]
            .as_str()
            .map(|raw| vec![("k".to_owned(), raw.to_owned())])
            .unwrap_or_default();
        let got = match params::query_int(&Params::new(&[], &query), "k") {
            Ok(v) => serde_json::json!({"value": v}),
            Err(e) => serde_json::json!({"error": error_json(&e)}),
        };
        let mut want = case.clone();
        want.as_object_mut().unwrap().remove("raw");
        assert_eq!(got, want, "{case}");
    }
}
