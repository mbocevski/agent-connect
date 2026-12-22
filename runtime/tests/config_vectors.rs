//! Contract vector `testdata/runtime-config.json`: the Rust config makes
//! of each case's tables, environment and file what the Python runtime
//! made, every field and what the methods derive, or refuses it with the
//! same message.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use agentconnect_core::rng::Rng;
use agentconnect_runtime::config::Config;
use serde_json::{Value, json};

fn cases() -> Vec<Value> {
    let raw = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-config.json"
    ));
    let doc: Value = serde_json::from_str(raw).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

#[test]
fn every_case_matches_the_python() {
    let cases = cases();
    assert!(cases.len() > 100);
    let mut wrong = Vec::new();
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let environ: BTreeMap<String, String> =
            serde_json::from_value(case["environ"].clone()).unwrap();
        let got = Config::from_tables(
            case["tables"].as_object().unwrap(),
            case["root_owned"].as_bool().unwrap(),
            Path::new(case["file"].as_str().unwrap()),
            &environ,
        );
        let got = match got {
            Ok(cfg) => {
                let mut derived = json!({
                    "adapter_names": cfg.adapter_names(),
                    "a2a_enabled": cfg.a2a_enabled(),
                    "socket_path": cfg.socket_path().to_string_lossy(),
                });
                if let (Some(http), Some(ws)) = (cfg.relay_http(), cfg.relay_ws()) {
                    derived["relay_http"] = json!(http);
                    derived["relay_ws"] = json!(ws);
                }
                json!({"config": {"fields": cfg.to_json(), "derived": derived}})
            }
            Err(e) => json!({"error": e.to_string()}),
        };
        let want = match case.get("error") {
            Some(e) => json!({"error": e}),
            None => json!({"config": case["config"]}),
        };
        if got != want {
            wrong.push(format!("{name}:\n  got  {got}\n  want {want}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} cases differ:\n{}",
        wrong.len(),
        cases.len(),
        wrong.join("\n")
    );
}

/// A URL may carry a password or a token, and the error goes to a log: a
/// refused one isn't shown, whatever it is refused for. The vectors have the
/// messages.
#[test]
fn a_refused_url_is_not_shown() {
    let bytes: [u8; 12] = Rng::for_test("config/refused-url").array().unwrap();
    let secret = bytes.iter().fold("pw".to_owned(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    });
    let rest = format!("/{secret}?token={secret}#{secret}");
    let env = BTreeMap::from([("HOME".to_owned(), "/home/a".to_owned())]);
    let relay = |url: &str| json!({"relay": {"url": url}});
    let webhook = |url: &str| json!({"webhook": {"callback_url": url}});
    let remote = |url: &str| json!({"webhook": {"callback_url": url, "allow_remote": true}});
    let agent = |url: &str| json!({"a2a": {"local_agent_url": url}});
    // A valid key of the vectors', so that the refusal is the URL's.
    let keys = cases()
        .iter()
        .find(|c| c["name"] == "a directory on plain http off loopback")
        .map(|c| c["tables"]["directory"][0]["keys"].clone())
        .unwrap();
    let directory = |url: &str| {
        json!({"directory": [{
            "host": "directory.example.org",
            "keys": keys,
            "url": url,
        }]})
    };
    let user = format!("u:{secret}@");
    let cases = [
        relay(&format!(" wss://{user}relay.example.org{rest}")),
        relay(&format!("wss://{user}[::1{rest}")),
        relay(&format!("https://{user}relay.example.org{rest}")),
        relay(&format!("{secret}://relay.example.org{rest}")),
        relay(&format!("{user}relay.example.org{rest}")),
        relay(&format!("wss://{rest}")),
        relay(&format!("ws://{user}relay.example.org{rest}")),
        relay(&format!("wss://{user}relay.example.org:{secret}{rest}")),
        relay(&format!("wss://u:{secret}/x@relay.example.org{rest}")),
        json!({"relay": {"host": format!("https://{user}relay.example.org{rest}")}}),
        json!({"directory": [{"host": format!("https://{user}directory.example.org{rest}"), "keys": []}]}),
        webhook(&format!("http://{user}127.0.0.1{rest} ")),
        webhook(&format!("http://{user}127.0.0.1]{rest}")),
        webhook(&format!("ftp://{user}127.0.0.1{rest}")),
        webhook(&format!("http://{user}127.0.0.1{rest}")),
        webhook(&format!("https://hooks.example.org{rest}")),
        remote(&format!("http://hooks.example.org{rest}")),
        agent(&format!(" http://{user}127.0.0.1{rest}")),
        agent(&format!("http://{user}[::1{rest}")),
        agent(&format!("ftp://{user}127.0.0.1{rest}")),
        agent(&format!("http://{user}127.0.0.1{rest}")),
        agent(&format!("http://agent.example.org{rest}")),
        agent(&format!("http://127.0.0.1:{secret}{rest}")),
        directory(&format!(" https://{user}directory.example.org{rest}")),
        directory(&format!("https://{user}[::1{rest}")),
        directory(&format!("http://{user}directory.example.org{rest}")),
        directory(&format!("https://{user}directory.example.org")),
        directory(&format!("https://directory.example.org?token={secret}")),
        directory(&format!("https://directory.example.org#{secret}")),
        directory(&format!("https://directory.example.org/{secret}")),
    ];
    let shown: Vec<String> = cases
        .iter()
        .map(|tables| {
            let file = Path::new("/home/a/config.toml");
            let e = Config::from_tables(tables.as_object().unwrap(), false, file, &env)
                .expect_err("a refused URL");
            format!("{e} {e:?}")
        })
        .filter(|e| e.contains(&secret))
        .collect();
    assert!(shown.is_empty(), "{}", shown.join("\n"));
}

/// A relative file path is taken from the working directory, as
/// `os.path.abspath` takes it (not in the shared vectors: the two runs'
/// directories differ).
#[test]
fn a_relative_file_path_is_taken_from_the_working_directory() {
    let env = BTreeMap::from([("HOME".to_owned(), "/home/a".to_owned())]);
    let tables = json!({"api": {"socket": "s.sock"}});
    let cfg = Config::from_tables(
        tables.as_object().unwrap(),
        false,
        Path::new("conf/config.toml"),
        &env,
    )
    .unwrap();
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(cfg.api_socket, Some(cwd.join("conf/s.sock")));
}

/// The REST URL a caller sets (the Python's keyword override) wins, without
/// its trailing slash; and without HOME in the given environment the
/// process's is used.
#[test]
fn an_explicit_rest_url_and_the_process_home() {
    let mut cfg = Config::from_tables(
        &serde_json::Map::new(),
        false,
        Path::new("/c/config.toml"),
        &BTreeMap::new(),
    )
    .unwrap();
    assert!(cfg.data_dir.ends_with(".local/share/agentconnect"));
    assert_eq!(cfg.relay_http(), None);
    cfg.relay_rest_url = Some("https://rest.example.org/".into());
    assert_eq!(
        cfg.relay_http().as_deref(),
        Some("https://rest.example.org")
    );
}
