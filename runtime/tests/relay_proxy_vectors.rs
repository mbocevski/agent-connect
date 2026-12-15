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
    // Every environment with every URL: `table[e][u]` names the outcome.
    let envs = v["envs"].as_array().unwrap();
    let urls = v["urls"].as_array().unwrap();
    let outcomes = v["outcomes"].as_array().unwrap();
    let table = v["table"].as_array().unwrap();
    assert_eq!(table.len(), envs.len());
    let mut wrong = Vec::new();
    let mut cases = 0;
    for (e, row) in envs.iter().zip(table) {
        let env = Env::of(
            e.as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned())),
        );
        let row = row.as_array().unwrap();
        assert_eq!(row.len(), urls.len());
        for (url, at) in urls.iter().zip(row) {
            let url = url.as_str().unwrap();
            let outcome = &outcomes[usize::try_from(at.as_u64().unwrap()).unwrap()];
            let rest = if let Some(rest) = url.strip_prefix("wss") {
                format!("https{rest}")
            } else {
                format!("http{}", &url[2..])
            };
            let ws = written(&ws_proxy(&env, url));
            let http = written(&rest_proxy(&env, &rest));
            let want_rest = outcome.get("rust_rest").unwrap_or(&outcome["rest"]);
            if ws != outcome["ws"] || http != *want_rest {
                wrong.push(format!(
                    "{e} {url}: ws {ws} want {}; rest {http} want {}",
                    outcome["ws"], want_rest
                ));
            }
            cases += 1;
        }
    }
    assert!(cases > 3000, "{cases}");
    assert!(
        wrong.is_empty(),
        "{} of {}:\n{}",
        wrong.len(),
        cases,
        wrong.join("\n")
    );
}
