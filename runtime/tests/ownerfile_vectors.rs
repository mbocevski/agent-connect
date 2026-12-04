//! Contract vector `testdata/runtime-ownerfile.json`: the Rust runtime
//! picks the addresses a host named by untrusted text may be dialled at as
//! the Python runtime does (`agentconnect.ownerfile.public_addresses`):
//! what it looks up, which answers it keeps, in which order (ADR-011; the
//! Python side is `daemon/tests/test_discovery_vectors.py`).

use std::collections::HashMap;
use std::net::IpAddr;

use agentconnect_runtime::ownerfile::public_addresses;
use agentconnect_runtime::platform::{MemoryPinnedTransport, TransportError};
use serde_json::{Value, json};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-ownerfile.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[tokio::test]
async fn the_addresses_kept_are_the_pythons() {
    let v = vectors();
    let cases = v["public_addresses"].as_array().unwrap();
    for case in cases {
        let host = case["host"].as_str().unwrap();
        let port = u16::try_from(case["port"].as_u64().unwrap()).unwrap();
        // The resolver answers the absolute name the Python one was asked.
        let mut names = HashMap::new();
        if let Some(answer) = case["resolves_to"].as_array() {
            let addresses: Vec<IpAddr> = answer
                .iter()
                .map(|a| a.as_str().unwrap().parse().unwrap())
                .collect();
            names.insert(format!("{}.", host.trim_end_matches('.')), addresses);
        }
        let net = MemoryPinnedTransport::new(names, |_, _| {
            Err(TransportError::Request("no requests here".into()))
        });
        match public_addresses(&net, host, port).await {
            Ok(kept) => {
                let kept: Vec<String> = kept.iter().map(ToString::to_string).collect();
                assert_eq!(json!(kept), case["public"], "{case}");
            }
            Err(_) => assert_eq!(case["error"], true, "{case}"),
        }
        let lookups: Vec<Value> = net
            .lookups()
            .into_iter()
            .map(|(name, port)| json!([name, port]))
            .collect();
        assert_eq!(Value::Array(lookups), case["lookups"], "{case}");
    }
    // Literals, kept and refused, names with mixed answers, and a name that
    // doesn't resolve are all in the file.
    let any = |pred: &dyn Fn(&Value) -> bool| cases.iter().any(pred);
    assert!(any(
        &|c| c["lookups"] == json!([]) && c["public"] != json!([])
    ));
    assert!(any(
        &|c| c["lookups"] == json!([]) && c["public"] == json!([])
    ));
    assert!(any(&|c| c["error"] == true));
    assert!(any(&|c| {
        let (all, kept) = (&c["resolves_to"], &c["public"]);
        all.as_array()
            .is_some_and(|a| a.len() > kept.as_array().map_or(0, Vec::len))
            && kept.as_array().is_some_and(|k| !k.is_empty())
    }));
}
