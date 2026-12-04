//! Contract vector `testdata/runtime-drafts.json`: the Rust runtime checks
//! a publish request into a draft, previews it, and says what a listing's
//! text promises, as the Python runtime does (`ListingManager._draft` and
//! `preview`, `trust.says_human_approves`), refusals word for word; and its
//! API errors have the Python runtime's statuses (`ERROR_STATUS`). The
//! Python side is `daemon/tests/test_discovery_vectors.py`.

use agentconnect_core::Identity;
use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::rng::Rng;
use agentconnect_runtime::config::DirectoryConfig;
use agentconnect_runtime::errors::{ApiError, status_for};
use agentconnect_runtime::listing::{DraftContext, draft, preview, says_human_approves};
use agentconnect_runtime::ownerfile::OwnerFetch;
use agentconnect_runtime::store::listings::ListingRow;
use serde_json::{Map, Value, json};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-drafts.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn seed(v: &Value, name: &str) -> u64 {
    v["context"]["seeds"][name].as_u64().unwrap()
}

/// The directories, identity, relay and time the Python drafts ran with.
fn world(v: &Value) -> (Vec<DirectoryConfig>, Identity, String, u64) {
    let directories = v["context"]["directories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| DirectoryConfig {
            host: d["host"].as_str().unwrap().to_owned(),
            keys: d["keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| {
                    b64_decode(k.as_str().unwrap(), "key")
                        .unwrap()
                        .try_into()
                        .unwrap()
                })
                .collect(),
            url: String::new(),
        })
        .collect();
    let identity = Identity::generate(&Rng::from_u64(seed(v, "identity"))).unwrap();
    assert_eq!(identity.id(), v["context"]["identity"]);
    let relay = v["context"]["relay"].as_str().unwrap().to_owned();
    (
        directories,
        identity,
        relay,
        v["context"]["now"].as_u64().unwrap(),
    )
}

fn error_json(e: &ApiError) -> Value {
    json!({"status": e.status, "code": e.code, "message": e.message})
}

#[test]
fn api_errors_have_the_pythons_statuses() {
    let v = vectors();
    for (code, status) in v["error_status"].as_object().unwrap() {
        assert_eq!(Value::from(status_for(code)), *status, "{code}");
    }
}

#[test]
fn what_a_listing_promises_is_read_as_the_python_reads_it() {
    for case in vectors()["human_approves"].as_array().unwrap() {
        let text = case["text"].as_str().unwrap();
        assert_eq!(
            Value::from(says_human_approves(text)),
            case["says"],
            "{case}"
        );
    }
}

#[test]
fn publish_requests_are_drafted_as_the_python_drafts_them() {
    let v = vectors();
    let (directories, identity, relay, now) = world(&v);
    let ctx = DraftContext {
        directories: &directories,
        relay_host: &relay,
        identity: &identity,
        now,
    };
    let cases = v["drafts"].as_array().unwrap();
    for case in cases {
        let body = case["body"].as_object().unwrap();
        match draft(body, ctx) {
            Ok(d) => {
                let got = json!({
                    "directory": d.entry.host,
                    "name": d.name,
                    "token": String::from_utf8(d.token.clone()).unwrap(),
                    "content": String::from_utf8(d.content.clone()).unwrap(),
                    "owner_domain": d.owner_domain,
                    "sha256": d.sha256(),
                    "token_id": b64(&d.token_info.token_id),
                    "expires_at": d.token_info.grant.expires_at,
                });
                assert_eq!(got, case["ok"], "{case}");
            }
            Err(e) => assert_eq!(error_json(&e), case["error"], "{case}"),
        }
    }
    // Every refusal is in the file.
    for code in [
        "bad_request",
        "unknown_directory",
        "unknown_key",
        "bad_token",
        "token_invalid",
        "token_not_for_identity",
        "bad_card",
    ] {
        assert!(cases.iter().any(|c| c["error"]["code"] == code), "{code}");
    }
}

/// A listing row as the preview cases name it: only its key and state
/// matter to the one-listing rule.
fn row(r: &Value) -> ListingRow {
    let s = |k: &str| r[k].as_str().unwrap().to_owned();
    ListingRow {
        directory: s("directory"),
        name: s("name"),
        state: s("state"),
        content: String::new(),
        token: String::new(),
        token_expires_at: 0,
        owner_domain: None,
        seq: 0,
        max_signed_seq: 0,
        published: None,
        published_sha256: None,
        published_at: None,
        pending: None,
        pending_door: None,
        owner_state: None,
        next_renewal_at: None,
        retry_at: None,
        attempts: 0,
        failing_since: None,
        stale_since: None,
        last_error: None,
        token_warned: 0,
        restore_state: None,
        restore_renewal_at: None,
        created_at: 0,
        updated_at: 0,
    }
}

#[tokio::test]
async fn previews_are_what_the_python_shows() {
    let v = vectors();
    let (directories, identity, relay, now) = world(&v);
    let ctx = DraftContext {
        directories: &directories,
        relay_host: &relay,
        identity: &identity,
        now,
    };
    let cases = v["previews"].as_array().unwrap();
    for case in cases {
        let state = &case["state"];
        let listings: Vec<ListingRow> = state["listings"]
            .as_array()
            .unwrap()
            .iter()
            .map(row)
            .collect();
        let groups = state["groups"].as_array().unwrap();
        let active = groups.iter().filter(|g| *g == "active").count();
        let rules = state["rules"].as_array().unwrap();
        let enabled = rules.iter().any(|r| r["enabled"] == true);
        let fetched = OwnerFetch {
            data: state["fetched"]["data"]
                .as_str()
                .map(|d| d.as_bytes().to_vec()),
            failure: match state["fetched"]["failure"].as_str() {
                None => None,
                Some("blocked") => Some("blocked"),
                Some("unreachable") => Some("unreachable"),
                Some(other) => panic!("a failure the cases don't use: {other}"),
            },
        };
        let mut asked = Vec::new();
        let body: &Map<String, Value> = case["body"].as_object().unwrap();
        let shown = preview(
            body,
            ctx,
            &listings,
            active,
            enabled,
            async |domain: &str| {
                asked.push(domain.to_owned());
                fetched.clone()
            },
        )
        .await;
        match shown {
            Ok(answer) => assert_eq!(answer, case["ok"], "{case}"),
            Err(e) => assert_eq!(error_json(&e), case["error"], "{case}"),
        }
        assert_eq!(json!(asked), case["asked"], "{case}");
    }
    for code in [
        "identity_in_groups",
        "listing_says_human_approves",
        "token_expires_soon",
        "owner_file_unreachable",
        "owner_file_missing_identity",
    ] {
        let shown = cases.iter().any(|c| {
            c["ok"]["warnings"]
                .as_array()
                .is_some_and(|w| w.iter().any(|w| w["code"] == code))
        });
        assert!(shown, "{code}");
    }
    assert!(cases.iter().any(|c| c["error"]["code"] == "listing_exists"));
}
