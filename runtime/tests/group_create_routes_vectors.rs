//! The local API's create route asks the engine for what the Python
//! handlers ask, or refuses as they do (`runtime-group-create-routes.json`).

use std::path::Path;

use agentconnect_runtime::group_routes::create_request;
use agentconnect_runtime::pyjson::Json;
use serde_json::{Value, json};

#[test]
fn a_create_request_asks_what_the_pythons_asks() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-group-create-routes.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (mut called, mut refused) = (0, 0);
    for (n, case) in vectors["cases"].as_array().unwrap().iter().enumerate() {
        let got = match create_request(case["scope"] == "human", &Json::from(&case["body"])) {
            Ok(call) => {
                called += 1;
                json!({"call": {
                    "name": call.name,
                    "purpose": call.purpose,
                    "policy": call.policy.as_ref().map(Value::from),
                }})
            }
            Err(e) => {
                refused += 1;
                json!({"refused": {"status": e.status, "code": e.code, "message": e.message}})
            }
        };
        let want = match (case.get("call"), case.get("refused")) {
            (Some(c), _) => json!({"call": c}),
            (_, Some(r)) => json!({"refused": r}),
            _ => panic!("case {n} answers nothing"),
        };
        assert_eq!(got, want, "case {n}: {case}");
    }
    assert!(
        called > 0 && refused > 0,
        "{called} called, {refused} refused"
    );
}
