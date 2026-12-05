//! Contract vector `testdata/runtime-floor-rules.json`: the Rust runtime's
//! floor rules answer as the Python runtime's (`agentconnect.runtime.floor`,
//! SPEC §9.3): the effective moderator, an epoch's floor facts, who may
//! grant, the register write a `control.floor` makes, the fold, the
//! `floor_changed` data and whom a message triggers
//! (`engine.addressed_to_me`). The Python side is
//! `daemon/tests/test_floor_vectors.py` (ADR-011).

use agentconnect_runtime::floor::{
    FLOOR_KIND, Facts, Grant, Key, MAX_ID_LEN, PAST_EPOCHS, Write, WriteKind, addressed_to_me,
    effective_moderator, facts_of, floor_event, floor_write, fold,
};
use agentconnect_runtime::pyjson;
use agentconnect_runtime::schemas::MAX_FLOOR_COUNTER;
use serde_json::{Map, Value, json};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-floor-rules.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn cases(name: &str) -> Vec<Value> {
    let cases = vectors()[name].as_array().unwrap().clone();
    assert!(!cases.is_empty(), "{name}: no cases");
    cases
}

fn object(v: &Value) -> &Map<String, Value> {
    v.as_object().unwrap()
}

fn opt_str(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

fn key(v: &Value) -> Key {
    let k = v.as_array().unwrap();
    Key {
        epoch: k[0].as_u64().unwrap(),
        counter: k[1].as_u64().unwrap(),
        sender: k[2].as_str().unwrap().to_owned(),
        instance: k[3].as_str().unwrap().to_owned(),
    }
}

fn key_json(k: &Key) -> Value {
    json!([k.epoch, k.counter, k.sender, k.instance])
}

/// A policy as the core gives it: its text, read with members in order.
fn policy(v: &Value) -> pyjson::Json {
    let text = v.as_str().unwrap();
    pyjson::loads(text.as_bytes(), text.len()).unwrap()
}

fn facts_json(f: &Facts) -> Value {
    json!({
        "mode": Value::from(&f.mode),
        "moderator": Value::from(&f.moderator),
        "owner": Value::from(&f.owner),
        "effective": f.effective,
        "identities": f.identities,
    })
}

fn facts(v: &Value) -> Facts {
    let json = |v: &Value| serde_json::from_value(v.clone()).unwrap();
    Facts {
        mode: json(&v["mode"]),
        moderator: json(&v["moderator"]),
        owner: json(&v["owner"]),
        effective: opt_str(&v["effective"]),
        identities: strings(&v["identities"]),
    }
}

#[test]
fn the_constants_are_the_pythons() {
    let c = &vectors()["constants"];
    assert_eq!(c["floor_kind"], FLOOR_KIND);
    assert_eq!(c["past_epochs"], PAST_EPOCHS);
    assert_eq!(c["max_id_len"], MAX_ID_LEN);
    assert_eq!(c["max_floor_counter"], MAX_FLOOR_COUNTER);
}

#[test]
fn the_facts_are_the_pythons() {
    for case in cases("facts") {
        let policy = policy(&case["policy"]);
        let members = strings(&case["identities"]);
        assert_eq!(
            effective_moderator(&policy, &members),
            opt_str(&case["effective"]),
            "{case}"
        );
        let got = facts_of(&policy, &members);
        assert_eq!(facts_json(&got), case["facts"], "{case}");
        for (identity, may) in object(&case["may_grant"]) {
            assert_eq!(got.may_grant(identity), may.as_bool().unwrap(), "{case}");
        }
    }
}

#[test]
fn the_writes_are_the_pythons() {
    for case in cases("writes") {
        let grant = Grant::from_body(object(&case["body"]));
        assert_eq!(grant.is_some(), !case["shaped"].is_null(), "{case}");
        let Some(grant) = grant else { continue };
        assert_eq!(Value::Object(grant.to_body()), case["shaped"], "{case}");
        let facts = (!case["facts"].is_null()).then(|| facts(&case["facts"]));
        let got = floor_write(
            facts.as_ref(),
            case["epoch"].as_u64().unwrap(),
            case["sender"].as_str().unwrap(),
            case["instance"].as_str().unwrap(),
            &grant,
        );
        let got = got.map(|(k, holder)| json!([key_json(&k), holder]));
        assert_eq!(got.unwrap_or(Value::Null), case["write"], "{case}");
    }
}

#[test]
fn the_folds_are_the_pythons() {
    for case in cases("folds") {
        let writes: Vec<Write> = case["writes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| Write {
                key: key(&json!(w.as_array().unwrap()[..4])),
                kind: WriteKind::parse(w[4].as_str().unwrap()).unwrap(),
                holder: opt_str(&w[5]),
            })
            .collect();
        let source = (!case["source"].is_null()).then(|| key(&case["source"]));
        let (holder, source) = fold(opt_str(&case["holder"]), source, &writes);
        let got = json!([holder, source.as_ref().map(key_json)]);
        assert_eq!(got, case["folded"], "{case}");
    }
}

#[test]
fn the_events_are_the_pythons() {
    for case in cases("events") {
        let facts = facts_of(&policy(&case["policy"]), &strings(&case["identities"]));
        let data = floor_event(
            &facts,
            case["holder"].as_str(),
            case["by"].as_str().unwrap(),
            case["reason"].as_str().unwrap(),
        );
        assert_eq!(Value::from(&data), case["data"], "{case}");
        assert_eq!(
            pyjson::dumps(&data),
            case["text"].as_str().unwrap(),
            "{case}"
        );
    }
}

#[test]
fn whom_a_message_triggers_is_the_pythons() {
    for case in cases("addressed") {
        let got = addressed_to_me(
            case["floor"].as_str().unwrap(),
            object(&case["inner"]),
            case["me"].as_str().unwrap(),
            case["my_instance"].as_str().unwrap(),
            case["moderator"].as_str(),
            case["holder"].as_str(),
            case["sender"].as_str(),
        );
        assert_eq!(got, case["addressed"].as_bool().unwrap(), "{case}");
    }
}

#[test]
fn a_write_kind_is_one_of_three() {
    for kind in [WriteKind::Grant, WriteKind::Reset, WriteKind::Drop] {
        assert_eq!(WriteKind::parse(kind.as_str()), Some(kind));
    }
    assert_eq!(WriteKind::parse("grants"), None);
}
