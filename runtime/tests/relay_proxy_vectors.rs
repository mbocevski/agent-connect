//! `testdata/runtime-relay-proxy.json`: for each environment and relay URL,
//! the proxy the relay's WebSocket and REST clients take, as the Python
//! runtime's `websockets` and `httpx` take it.

use agentconnect_runtime::platform::proxy::{Choice, Env, rest_proxy, ws_proxy};
use serde_json::{Value, json};

/// A choice as the vectors write it.
fn written(choice: &Choice) -> Value {
    match choice {
        Choice::Direct => json!({"direct": true}),
        Choice::Proxy(p) => json!({"proxy": {
            "scheme": p.scheme,
            "host": p.host,
            "port": p.port,
            "auth": p.auth.as_ref().map(|a| a.as_str()),
        }}),
        Choice::Refused(raised) => json!({"raises": raised}),
    }
}

#[test]
fn each_client_takes_the_proxy_the_python_takes() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-relay-proxy.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 500);
    let mut wrong = Vec::new();
    for case in cases {
        let env = Env::of(
            case["env"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned())),
        );
        let url = case["url"].as_str().unwrap();
        let rest = if let Some(rest) = url.strip_prefix("wss") {
            format!("https{rest}")
        } else {
            format!("http{}", &url[2..])
        };
        let ws = written(&ws_proxy(&env, url));
        let http = written(&rest_proxy(&env, &rest));
        let want_rest = case.get("rust_rest").unwrap_or(&case["rest"]);
        if ws != case["ws"] || http != *want_rest {
            wrong.push(format!(
                "{} {url}: ws {ws} want {}; rest {http} want {}",
                case["env"], case["ws"], want_rest
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {}:\n{}",
        wrong.len(),
        cases.len(),
        wrong.join("\n")
    );
}
