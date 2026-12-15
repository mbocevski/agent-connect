//! The local API's knock routes read a request as the Python server's
//! handlers do (`testdata/runtime-knock-routes.json`): each case's body,
//! taken by `knocks::routes`, asks the knock service what the handler
//! asked it, or is refused with the handler's answer.

use std::path::Path;

use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::knocks::routes::{self, Who};
use agentconnect_runtime::pyjson::Json;
use serde_json::{Value, json};

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-knock-routes.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn error(e: &ApiError) -> Value {
    json!({"status": e.status, "code": e.code, "message": e.message})
}

/// The call the Python handler made of its stand-in service, as the
/// vectors record it: its name, positional arguments and keywords.
fn call(name: &str, args: Value, kw: Value) -> Value {
    json!([{"call": name, "args": args, "kw": kw}])
}

fn answer(route: &str, who: Who, body: &Json) -> Result<Value, ApiError> {
    Ok(match route {
        "search" => {
            let s = routes::search(body)?;
            call(
                "directory_search",
                json!([s.directory, s.q, s.skill]),
                json!({}),
            )
        }
        "inspect" => {
            let i = routes::inspect(body)?;
            call(
                "knock_inspect",
                json!([i.listing]),
                json!({"domain_check": i.domain_check}),
            )
        }
        "knock" => {
            let k = routes::knock(who, body)?;
            let mut kw = json!({
                "display_name": k.display_name,
                "domain_check": k.domain_check,
                "listing_sha256": k.listing_sha256,
                "note": k.note,
            });
            match who {
                Who::Human => {
                    kw["human"] = json!(true);
                    kw["owner_domain"] = json!(k.owner_domain);
                    call("knock", json!([k.listing]), kw)
                }
                Who::Agent => {
                    assert_eq!(k.owner_domain, None, "the agent names no owner domain");
                    call("agent_knock", json!([k.listing]), kw)
                }
            }
        }
        "knocks" => call("knocks", json!([]), json!({})),
        "claimed" => call("claimed_domain", json!([]), json!({})),
        "claim" => call("claim_domain", json!([routes::claim(body)?]), json!({})),
        other => panic!("no route {other}"),
    })
}

#[test]
fn the_knock_routes_read_a_request_as_the_python_does() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 60, "the vectors cover the routes");
    for case in cases {
        let route = case["route"].as_str().unwrap();
        let who = match case["scope"].as_str().unwrap() {
            "human" => Who::Human,
            "agent" => Who::Agent,
            other => panic!("no scope {other}"),
        };
        let body = Json::from(&case["body"]);
        match (answer(route, who, &body), case.get("error")) {
            (Ok(got), None) => assert_eq!(got, case["calls"], "{case}"),
            (Err(got), Some(want)) => {
                assert_eq!(&error(&got), want, "{case}");
                assert_eq!(case["calls"], json!([]), "a refusal calls nothing: {case}");
            }
            (got, want) => panic!("{case}: got {got:?}, the Python {want:?}"),
        }
    }
}

/// What `GET /v0/listing` answers each token: the listing's status, and for
/// the human's token alone, on a listing, the pending knocks and the dropped
/// count (`_listing_status`).
#[test]
fn the_listing_route_answers_each_token_as_the_python_does() {
    let v = vectors();
    let cases = v["listing"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for case in cases {
        let who = match case["scope"].as_str().unwrap() {
            "human" => Who::Human,
            _ => Who::Agent,
        };
        let got = routes::listing_status(
            case["status"].clone(),
            who,
            usize::try_from(case["pending"].as_u64().unwrap()).unwrap(),
            case["dropped"].as_u64().unwrap(),
        );
        assert_eq!(got, case["answer"], "{case}");
    }
}
