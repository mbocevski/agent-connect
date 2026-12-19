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
use agentconnect_runtime::api_server::router::{BOUND, Router};
use agentconnect_runtime::api_server::routes::{self, Found};
use agentconnect_runtime::api_server::{Answer, Conn, Routes};
use agentconnect_runtime::config::Config;
use agentconnect_runtime::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::identity::Seeded;
use agentconnect_runtime::node::{Node, Options};
use agentconnect_runtime::platform::{
    Clock, FakeClock, KeyStore, MemoryKeyStore, NativeTransport, SqlValue, Storage, TokioTimer,
};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::tokens::{API_TOKEN_FILE, HUMAN_TOKEN_FILE, RESTRICTED_TOKEN_FILE};
use serde_json::Value;
use sha2::{Digest, Sha256};

type Native = Node<NativeTransport, TokioTimer>;

/// The route groups' files.
const FILES: &[&str] = &["runtime-api-routes-reads.json"];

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

/// A node over a copy of the data-directory fixture, as the file's
/// Python runtime was opened, its setup rows written; and its tokens by
/// kind, drawn here.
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
            Ok(())
        })
        .unwrap();
    (dir, Arc::new(node), tokens)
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
            router.run(routed, body).await
        }
        Err(answer) => answer,
    }
}

/// Every case of every file, against the node.
#[tokio::test]
async fn the_node_answers_each_bound_route_as_the_python_does() {
    for name in FILES {
        let file = load(name);
        let (_dir, node, tokens) = node(&file);
        let router = Router::new(node);
        for case in file["cases"].as_array().unwrap() {
            let label = format!("{name}: {}", case["name"].as_str().unwrap());
            let got = answer(&router, case, &head_text(case, &tokens)).await;
            let body = pyjson::dumps(&got.payload);
            match case["kind"].as_str().unwrap() {
                "same" => {
                    let want = &case["answer"];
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

/// The admission cases each bound route must have.
const MATRIX: [(&str, &str, bool, bool); 9] = [
    ("none", "main", true, true),
    ("other", "main", true, true),
    ("agent", "main", true, true),
    ("human", "main", true, true),
    ("human", "main", false, true),
    ("restricted", "restricted", true, true),
    ("restricted", "restricted", true, false),
    ("restricted", "main", true, true),
    ("agent", "restricted", true, true),
];

/// Every bound route has each admission case in some file, the restricted
/// tier's among them: a route can't be bound without its refusals pinned.
#[test]
fn every_bound_route_has_its_admission_cases() {
    let mut seen: BTreeMap<String, BTreeSet<(String, String, bool, bool)>> = BTreeMap::new();
    for name in FILES {
        for case in load(name)["cases"].as_array().unwrap() {
            let Found::Route(entry, _, _) = routes::find(
                case["method"].as_str().unwrap(),
                case["target"].as_str().unwrap(),
            ) else {
                continue;
            };
            seen.entry(entry.handler.clone()).or_default().insert((
                case["who"].as_str().unwrap().to_owned(),
                case["socket"].as_str().unwrap().to_owned(),
                case["human_allowed"].as_bool().unwrap(),
                case["restricted_allowed"].as_bool().unwrap(),
            ));
        }
    }
    for handler in BOUND {
        let cases = seen.get(*handler).cloned().unwrap_or_default();
        for (token, socket, human, restricted) in MATRIX {
            assert!(
                cases.contains(&(token.into(), socket.into(), human, restricted)),
                "{handler}: no case of the {token} token on the {socket} socket \
                 (human allowed {human}, restricted allowed {restricted})"
            );
        }
    }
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
