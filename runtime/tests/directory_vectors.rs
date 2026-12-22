//! Contract vector `testdata/runtime-directory.json`: the Rust runtime's
//! directory client answers what the Python runtime's
//! (`agentconnect.directory_client`) answers for the same inputs (ADR-011;
//! the Python side is `daemon/tests/test_discovery_vectors.py`).

use agentconnect_runtime::directory::{
    self, DirectoryError, MAX_ANSWER_BYTES, clean_detail, owner_state,
};
use agentconnect_runtime::platform::{HttpRequest, HttpResponse};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-directory.json"
    );
    let text = std::fs::read_to_string(path).unwrap();
    // An answer nested as deep as the runtime reads is past serde_json's
    // default recursion limit.
    let mut de = serde_json::Deserializer::from_str(&text);
    de.disable_recursion_limit();
    serde::Deserialize::deserialize(&mut de).unwrap()
}

fn b64(text: &Value) -> Vec<u8> {
    agentconnect_core::encoding::b64_decode(text.as_str().unwrap(), "vector").unwrap()
}

fn str_of(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn error_json(e: &DirectoryError) -> Value {
    serde_json::json!({
        "code": e.code,
        "status": e.status,
        "detail": e.detail,
        "kind": e.kind,
        "transient": e.transient(),
        "maybe_accepted": e.maybe_accepted(),
        "text": e.to_string(),
    })
}

fn response(answer: &Value) -> HttpResponse {
    let mut body = b64(&answer["body"]);
    let pad = usize::try_from(answer["pad"].as_u64().unwrap()).unwrap();
    body.extend(std::iter::repeat_n(b' ', pad));
    HttpResponse {
        status: u16::try_from(answer["status"].as_u64().unwrap()).unwrap(),
        headers: answer["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| (str_of(&h[0]).to_owned(), str_of(&h[1]).to_owned()))
            .collect(),
        body,
    }
}

fn request_json(r: &HttpRequest) -> Value {
    serde_json::json!({
        "method": r.method,
        "url": r.url,
        "headers": r.headers.iter().map(|(k, v)| [k, v]).collect::<Vec<_>>(),
        "body": agentconnect_core::encoding::b64(&r.body),
    })
}

#[test]
fn the_limits_are_the_pythons() {
    let v = vectors();
    assert_eq!(v["limits"]["max_answer_bytes"], MAX_ANSWER_BYTES);
    assert_eq!(
        v["limits"]["max_listing_bytes"],
        agentconnect_core::listing::MAX_LISTING_BYTES
    );
}

#[test]
fn details_are_cleaned_as_the_python_cleans_them() {
    for case in vectors()["clean_detail"].as_array().unwrap() {
        assert_eq!(clean_detail(str_of(&case["text"])), case["clean"], "{case}");
    }
}

#[test]
fn owner_states_are_read_as_the_python_reads_them() {
    for case in vectors()["owner_state"].as_array().unwrap() {
        let answer = case["answer"].as_object().unwrap();
        assert_eq!(
            owner_state(answer).map_or(Value::Null, Value::from),
            case["state"],
            "{case}"
        );
    }
}

#[test]
fn errors_are_classified_as_the_python_classifies_them() {
    for case in vectors()["errors"].as_array().unwrap() {
        let args = case["args"].as_array().unwrap();
        let e = DirectoryError::new(
            str_of(&args[0]),
            u16::try_from(args[1].as_u64().unwrap()).unwrap(),
            str_of(&args[2]),
        );
        let mut want = case.clone();
        want.as_object_mut().unwrap().remove("args");
        assert_eq!(error_json(&e), want, "{case}");
    }
}

#[test]
fn calls_send_and_read_what_the_python_sends_and_reads() {
    let v = vectors();
    let calls = v["calls"].as_array().unwrap();
    for case in calls {
        let url = str_of(&case["url"]);
        let made = match str_of(&case["call"]) {
            "publish" => Ok(directory::publish_request(url, &b64(&case["body"]))),
            "withdraw" => Ok(directory::withdraw_request(url, &b64(&case["body"]))),
            "fetch_listing" => directory::fetch_listing_request(url, str_of(&case["name"])),
            "search" => Ok(directory::search_request(
                url,
                case["q"].as_str(),
                case["skill"].as_str(),
            )),
            other => panic!("unknown call {other}"),
        };
        let request = match made {
            Ok(request) => request,
            Err(e) => {
                assert!(case["request"].is_null(), "{case}");
                assert_eq!(error_json(&e), case["error"], "{case}");
                continue;
            }
        };
        assert_eq!(request_json(&request), case["request"], "{case}");
        let answer = response(&case["answer"]);
        let outcome = if case["call"] == "search" {
            directory::search_answer(&answer).map(Value::Object)
        } else if case["call"] == "fetch_listing" {
            directory::listing_answer(&answer)
                .map(|body| Value::from(agentconnect_core::encoding::hex(&Sha256::digest(body))))
        } else {
            directory::write_answer(&answer).map(Value::Object)
        };
        match outcome {
            Ok(got) => assert_eq!(got, case["ok"], "{case}"),
            Err(e) => assert_eq!(error_json(&e), case["error"], "{case}"),
        }
    }
    // Every way out is in the file: success, a refusal of ours before the
    // request, and an error after it, for each call.
    let searched =
        |pred: &dyn Fn(&Value) -> bool| calls.iter().any(|c| c["call"] == "search" && pred(c));
    assert!(searched(&|c| c.get("ok").is_some()) && searched(&|c| c.get("error").is_some()));
    for call in ["publish", "withdraw", "fetch_listing"] {
        let of = |pred: &dyn Fn(&Value) -> bool| calls.iter().any(|c| c["call"] == call && pred(c));
        assert!(of(&|c| c.get("ok").is_some()), "{call}");
        assert!(
            of(&|c| c.get("error").is_some() && !c["request"].is_null()),
            "{call}"
        );
    }
}

/// Every code a directory answers with comes through a refused publish or
/// search as itself, with its status; only `conflict` and `rate_limited`
/// make a 4xx worth trying again.
#[test]
fn every_directory_code_comes_through_a_refusal() {
    // Spelled out, so a code dropped from the runtime's list shows here.
    let codes = [
        "bad_door",
        "bad_listing",
        "bad_request",
        "bad_signature",
        "bad_token",
        "conflict",
        "internal",
        "name_held",
        "not_found",
        "not_vouched",
        "owner_revoked",
        "rate_limited",
        "stale_seq",
        "stale_ts",
        "token_revoked",
        "too_large",
        "unavailable",
        "unknown_key",
        "withdrawn",
        "wrong_directory",
        "wrong_identity",
        "wrong_relay",
    ];
    for code in codes {
        for status in [409, 503] {
            let refused = agentconnect_runtime::platform::HttpResponse {
                status,
                headers: vec![("content-type".into(), "application/json".into())],
                body: format!(r#"{{"code": "{code}"}}"#).into_bytes(),
            };
            let transient = status == 503 || matches!(code, "conflict" | "rate_limited");
            for e in [
                directory::write_answer(&refused).unwrap_err(),
                directory::search_answer(&refused).unwrap_err(),
            ] {
                assert_eq!(
                    (e.code.as_str(), e.status, e.transient()),
                    (code, status, transient)
                );
            }
        }
    }
}
