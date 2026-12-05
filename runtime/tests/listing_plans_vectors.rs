//! Contract vector `testdata/runtime-listing-plans.json`: what each step of
//! the owner's listing makes of it in the Rust runtime (`listing::plan`)
//! is what the Python runtime's `ListingManager` writes and raises: the
//! row's fields, the doors' states, and each event's kind, cause and data,
//! the data compared as the JSON text it is stored as. The Python side is
//! `daemon/tests/test_discovery_vectors.py`.

use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_runtime::config::DirectoryConfig;
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::listing::plan::{self, Plan};
use agentconnect_runtime::platform::SqlValue;
use agentconnect_runtime::pyjson;
use agentconnect_runtime::store::doors::DoorRow;
use agentconnect_runtime::store::listings::ListingRow;
use serde_json::{Value, json};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-listing-plans.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn now(v: &Value) -> i64 {
    v["context"]["now"].as_i64().unwrap()
}

fn directories(v: &Value) -> Vec<DirectoryConfig> {
    v["context"]["directories"]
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
        .collect()
}

fn blob(v: &Value) -> Option<Vec<u8>> {
    v.get("blob")
        .map(|b| b64_decode(b.as_str().unwrap(), "blob").unwrap())
}

fn opt_str(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

fn row(r: &Value) -> ListingRow {
    let s = |k: &str| r[k].as_str().unwrap().to_owned();
    let n = |k: &str| r[k].as_i64().unwrap();
    ListingRow {
        directory: s("directory"),
        name: s("name"),
        state: s("state"),
        content: s("content"),
        token: s("token"),
        token_expires_at: n("token_expires_at"),
        owner_domain: opt_str(&r["owner_domain"]),
        seq: n("seq"),
        max_signed_seq: n("max_signed_seq"),
        published: blob(&r["published"]),
        published_sha256: opt_str(&r["published_sha256"]),
        published_at: r["published_at"].as_i64(),
        pending: blob(&r["pending"]),
        pending_door: opt_str(&r["pending_door"]),
        owner_state: opt_str(&r["owner_state"]),
        next_renewal_at: r["next_renewal_at"].as_i64(),
        retry_at: r["retry_at"].as_i64(),
        attempts: n("attempts"),
        failing_since: r["failing_since"].as_i64(),
        stale_since: r["stale_since"].as_i64(),
        last_error: opt_str(&r["last_error"]),
        token_warned: n("token_warned"),
        restore_state: opt_str(&r["restore_state"]),
        restore_renewal_at: r["restore_renewal_at"].as_i64(),
        created_at: n("created_at"),
        updated_at: n("updated_at"),
    }
}

fn rows(v: &Value) -> Vec<ListingRow> {
    v.as_array().unwrap().iter().map(row).collect()
}

fn door(d: &Value) -> DoorRow {
    DoorRow {
        door_id: d["door_id"].as_str().unwrap().to_owned(),
        directory: d["directory"].as_str().unwrap().to_owned(),
        name: d["name"].as_str().unwrap().to_owned(),
        expires_at: d["expires_at"].as_i64().unwrap(),
        created_at: d["created_at"].as_i64().unwrap(),
        state: d["state"].as_str().unwrap().to_owned(),
    }
}

fn doors(v: &Value) -> Vec<DoorRow> {
    v.as_array()
        .map_or_else(Vec::new, |a| a.iter().map(door).collect())
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        SqlValue::Blob(b) => json!({"blob": b64(b)}),
        SqlValue::Real(_) => panic!("no listing column holds a float"),
    }
}

/// A plan as the Python manager's writes: the doors' states, then the row's
/// update (if it sets anything); and its events.
fn as_python(plan: &Plan, row: &ListingRow) -> (Value, Value) {
    let mut writes: Vec<Value> = plan
        .doors
        .iter()
        .map(|(id, state)| json!(["door", id, state]))
        .collect();
    if !plan.fields.is_empty() {
        let fields: serde_json::Map<String, Value> = plan
            .fields
            .iter()
            .map(|(k, v)| ((*k).to_owned(), cell(v)))
            .collect();
        writes.push(json!(["listing", row.directory, row.name, fields]));
    }
    let events = plan
        .events
        .iter()
        .map(|e| json!([e.kind, e.cause, pyjson::dumps(&e.data)]))
        .collect();
    (Value::Array(writes), Value::Array(events))
}

fn check(plan: &Plan, row: &ListingRow, case: &Value) {
    let (writes, events) = as_python(plan, row);
    assert_eq!(writes, case["writes"], "writes: {case}");
    assert_eq!(events, case["events"], "events: {case}");
}

fn error_json(e: &ApiError) -> Value {
    json!({"status": e.status, "code": e.code, "message": e.message})
}

#[test]
fn a_failure_is_retried_as_the_python_retries_it() {
    let v = vectors();
    for case in v["retry_later"].as_array().unwrap() {
        let r = row(&case["row"]);
        let plan = plan::retry_later(
            &r,
            &doors(&case["doors"]),
            case["code"].as_str().unwrap(),
            case["report"].as_bool().unwrap(),
            now(&v),
        );
        check(&plan, &r, case);
    }
}

#[test]
fn a_refused_publish_is_put_back_as_the_python_puts_it() {
    let v = vectors();
    for case in v["restore"].as_array().unwrap() {
        let r = row(&case["row"]);
        let plan = plan::restore(&r, case["code"].as_str().unwrap(), now(&v)).unwrap();
        check(&plan, &r, case);
    }
}

#[test]
fn a_renewal_stops_as_the_python_stops_it() {
    let v = vectors();
    for case in v["stop_renewing"].as_array().unwrap() {
        let r = row(&case["row"]);
        let plan = plan::stop_renewing(
            &r,
            &doors(&case["doors"]),
            case["code"].as_str().unwrap(),
            now(&v),
        );
        check(&plan, &r, case);
    }
}

#[test]
fn a_listing_is_published_as_the_python_records_it() {
    let v = vectors();
    for case in v["published"].as_array().unwrap() {
        let r = row(&case["row"]);
        let plan = plan::published(
            &r,
            &door(&case["door"]),
            &doors(&case["doors"]),
            case["answer"].as_object().unwrap(),
            now(&v),
        )
        .unwrap();
        check(&plan, &r, case);
    }
}

#[test]
fn an_expired_token_ends_the_listing_as_in_the_python() {
    let v = vectors();
    for case in v["expire"].as_array().unwrap() {
        let r = row(&case["row"]);
        check(&plan::expire(&r, now(&v)), &r, case);
    }
}

#[test]
fn the_token_warning_and_door_checks_are_the_pythons() {
    let v = vectors();
    for case in v["token_warning"].as_array().unwrap() {
        let r = row(&case["row"]);
        check(
            &plan::token_warning(&r, now(&v)).unwrap_or_default(),
            &r,
            case,
        );
    }
    for case in v["door_checks"].as_array().unwrap() {
        let r = row(&case["row"]);
        let plan = plan::door_checks(&r, &doors(&case["doors"]), now(&v)).unwrap_or_default();
        check(&plan, &r, case);
    }
}

#[test]
fn a_pinned_key_is_recognised_as_in_the_python() {
    let v = vectors();
    let dirs = directories(&v);
    for case in v["key_still_pinned"].as_array().unwrap() {
        let r = row(&case["row"]);
        assert_eq!(
            Value::from(plan::key_still_pinned(&r, &dirs)),
            case["result"],
            "{case}"
        );
    }
}

#[test]
fn a_withdrawal_starts_from_the_row_the_python_picks() {
    let v = vectors();
    for case in v["withdraw_target"].as_array().unwrap() {
        let listings = rows(&case["rows"]);
        let got = plan::withdraw_target(
            &listings,
            case["force"].as_bool().unwrap(),
            case["human"].as_bool().unwrap(),
        );
        match got {
            Err(e) => assert_eq!(error_json(&e), case["error"], "{case}"),
            Ok(picked) => {
                assert_eq!(
                    json!([picked.directory, picked.name, picked.state]),
                    case["picked"],
                    "{case}"
                );
                let plan = plan::withdrawing(picked, now(&v)).unwrap_or_default();
                let (writes, _) = as_python(&plan, picked);
                assert_eq!(writes, case["writes"], "{case}");
            }
        }
    }
}

/// The end of a withdrawal round, from what the directory answered: a
/// retry for an answer that says "not now", else `withdrawn` with the error
/// it leaves (the doors' closing is the manager's).
#[test]
fn a_withdrawal_ends_as_the_python_ends_it() {
    let v = vectors();
    for case in v["withdrawn"].as_array().unwrap() {
        let r = row(&case["row"]);
        let ds = doors(&case["doors"]);
        let forced = case["force"].as_bool().unwrap();
        let outcome = case["outcome"].as_str();
        let sent = r.max_signed_seq > 0 && !forced;
        let plan = match outcome {
            Some(code @ ("stale_ts" | "timeout")) if sent => {
                plan::retry_later(&r, &ds, code, false, now(&v))
            }
            _ => {
                let error = match (forced, outcome) {
                    (true, _) => Some("forced"),
                    (false, None | Some("not_found")) => None,
                    (false, Some(code)) => Some(code),
                };
                let seq = if sent && outcome.is_none() {
                    7
                } else {
                    r.max_signed_seq
                };
                plan::withdrawn(&r, seq, forced, error, ds.len(), now(&v))
            }
        };
        let (writes, events) = as_python(&plan, &r);
        let listing_writes: Vec<Value> = case["writes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|w| w[0] == "listing")
            .cloned()
            .collect();
        assert_eq!(writes, Value::Array(listing_writes), "{case}");
        assert_eq!(events, case["events"], "{case}");
    }
}

#[test]
fn the_status_is_what_the_python_shows() {
    let v = vectors();
    for case in v["status"].as_array().unwrap() {
        let listings = rows(&case["rows"]);
        let all = doors(&case["doors"]);
        let got = plan::status(
            &listings,
            |r| {
                all.iter()
                    .filter(|d| d.directory == r.directory && d.name == r.name)
                    .cloned()
                    .collect()
            },
            "ac:v0:me",
            "fingerprint",
            now(&v),
        );
        let mut want = case["result"].clone();
        if let Some(listing) = want.get_mut("listing").and_then(Value::as_object_mut) {
            // The identity is the runtime's own; the rest is the row's.
            listing.insert("identity".into(), json!("ac:v0:me"));
            listing.insert("fingerprint".into(), json!("fingerprint"));
        }
        assert_eq!(got, want, "{case}");
    }
}

#[test]
fn the_next_due_time_is_the_pythons() {
    let v = vectors();
    for case in v["next_due"].as_array().unwrap() {
        let retry = case["close_retry"].as_object().unwrap();
        let got = plan::next_due(
            &doors(&case["doors"]),
            |id| retry.get(id).map(|r| r[0].as_i64().unwrap()),
            &rows(&case["rows"]),
            now(&v),
        );
        assert_eq!(json!(got), case["result"], "{case}");
    }
}

#[test]
fn the_backoffs_and_the_error_record_are_the_pythons() {
    // 60 s doubling to an hour; a close 5 minutes doubling to an hour.
    let delays: Vec<i64> = (1..=8).map(plan::retry_delay).collect();
    assert_eq!(delays, [60, 120, 240, 480, 960, 1920, 3600, 3600]);
    assert_eq!(plan::retry_delay(40), 3600);
    let closes: Vec<i64> = (0..5).map(plan::close_delay).collect();
    assert_eq!(closes, [300, 600, 1200, 2400, 3600]);
    assert_eq!(plan::close_delay(40), 3600);
    assert_eq!(
        plan::error_json("timeout", 5),
        r#"{"code": "timeout", "at": 5}"#
    );
    assert!(plan::due(None, 5) && plan::due(Some(5), 5) && !plan::due(Some(6), 5));
}
