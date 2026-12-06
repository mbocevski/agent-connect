//! Contract vector `testdata/runtime-trust-rules.json`: a standing rule's
//! shape in Rust is the Python's (`agentconnect.runtime.trust`, ADR-007):
//! each kind's fields as validation keeps or refuses them (every message
//! byte for byte), whether a change narrows or widens a rule, the caps,
//! profile and purpose checks, a connection's lifetime, the notes, and the
//! hashes a rule and a change preview are known by, over canonical JSON
//! spelled as Python spells it. The Python side is
//! `daemon/tests/test_trust_vectors.py` (ADR-011).
//!
//! The file is read with its objects' members in order: a check's first
//! refusal and a stored field's text depend on it.

use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::trust::{
    self, CAP_LIMITS, KIND_ORDER, KINDS, SINGLETON_KINDS, canonical, check_accept_agent, kind,
    lifetime, narrows, notes, plan_hash, profile, profile_values, purpose, rule_hash, spec_of,
    widens,
};
use serde_json::{Value, json};

fn vectors() -> Json {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-trust-rules.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn cases<'a>(v: &'a Json, name: &str) -> &'a [Json] {
    match v.get(name) {
        Some(Json::Array(items)) => {
            assert!(!items.is_empty(), "{name}: no cases");
            items
        }
        _ => panic!("{name}: no cases"),
    }
}

fn val(j: Option<&Json>) -> Value {
    j.map_or(Value::Null, Value::from)
}

fn text(j: &Json, name: &str) -> Json {
    let s = val(j.get(name));
    serde_json::from_str(s.as_str().unwrap()).unwrap()
}

fn error(e: &ApiError) -> Value {
    json!([e.status, e.code, e.message])
}

fn spec(case: &Json) -> &'static trust::KindSpec {
    kind(val(case.get("kind")).as_str().unwrap()).unwrap()
}

#[test]
fn the_constants_are_the_pythons() {
    let v = vectors();
    let c = val(v.get("constants"));
    assert_eq!(
        c["daily_connections_ceiling"],
        trust::DAILY_CONNECTIONS_CEILING
    );
    assert_eq!(c["max_purpose_chars"], trust::MAX_PURPOSE_CHARS);
    assert_eq!(c["cap_limits"], json!(CAP_LIMITS));
    assert_eq!(c["kind_order"], json!(KIND_ORDER));
    assert_eq!(c["singleton_kinds"], json!(SINGLETON_KINDS));
    assert_eq!(c["max_pins"], trust::MAX_PINS);
    assert_eq!(c["max_owner_domains"], trust::MAX_OWNER_DOMAINS);
    assert_eq!(c["max_introducers"], trust::MAX_INTRODUCERS);
    assert_eq!(c["probing_warning"], trust::PROBING_WARNING);
    assert_eq!(c["open_door_sentence"], trust::OPEN_DOOR_SENTENCE);
    let caps = |c: trust::Caps| {
        json!({
            "new_per_hour": c.new_per_hour,
            "new_per_day": c.new_per_day,
            "open_at_once": c.open_at_once,
            "lifetime_secs": c.lifetime_secs,
        })
    };
    let kinds: Vec<Value> = KINDS
        .iter()
        .map(|k| {
            json!({
                "name": k.name,
                "default_caps": caps(k.default_caps),
                "ceilings": caps(k.ceilings),
                "anchor": k.anchor,
            })
        })
        .collect();
    assert_eq!(c["kinds"], Value::from(kinds));
}

#[test]
fn each_kinds_fields_are_kept_or_refused_as_the_python_does() {
    let v = vectors();
    for case in cases(&v, "validate") {
        let raw = case.get("raw").unwrap();
        match trust::fields(raw, spec(case)) {
            Ok(fields) => {
                // The order too: a rule's fields are stored as this text.
                assert_eq!(Some(&fields), case.get("fields"), "{}", val(Some(case)));
            }
            Err(e) => assert_eq!(error(&e), val(case.get("error")), "{}", val(Some(case))),
        }
    }
}

#[test]
fn narrowing_is_the_pythons() {
    let v = vectors();
    for case in cases(&v, "narrows") {
        let (old, new) = (val(case.get("old")), val(case.get("new")));
        assert_eq!(
            json!(narrows(spec(case), &old, &new)),
            val(case.get("narrows")),
            "{}",
            val(Some(case))
        );
    }
}

#[test]
fn caps_are_kept_or_refused_as_the_python_does() {
    let v = vectors();
    for case in cases(&v, "caps") {
        let mut raw = case.get("raw").unwrap().clone();
        // The restricted changes in their written order (the first refused).
        if case.get("restricted_text").is_some()
            && let Json::Object(members) = &mut raw
        {
            for (k, value) in members.iter_mut() {
                if k == "restricted" {
                    *value = text(case, "restricted_text");
                }
            }
        }
        match trust::caps(&raw, spec(case)) {
            Ok(caps) => assert_eq!(Some(&caps), case.get("caps"), "{}", val(Some(case))),
            Err(e) => assert_eq!(error(&e), val(case.get("error")), "{}", val(Some(case))),
        }
    }
}

#[test]
fn profiles_purposes_and_kinds_are_checked_as_the_python_does() {
    let v = vectors();
    for case in cases(&v, "profiles") {
        let got = profile(&val(case.get("raw")), spec(case));
        match got {
            Ok(p) => assert_eq!(json!(p), val(case.get("profile")), "{}", val(Some(case))),
            Err(e) => assert_eq!(error(&e), val(case.get("error")), "{}", val(Some(case))),
        }
    }
    for case in cases(&v, "purposes") {
        match purpose(&val(case.get("raw"))) {
            Ok(p) => assert_eq!(json!(p), val(case.get("purpose")), "{}", val(Some(case))),
            Err(e) => assert_eq!(error(&e), val(case.get("error")), "{}", val(Some(case))),
        }
    }
    for case in cases(&v, "kinds") {
        match spec_of(&val(case.get("raw"))) {
            Ok(k) => assert_eq!(json!(k.name), val(case.get("kind")), "{}", val(Some(case))),
            Err(e) => assert_eq!(error(&e), val(case.get("error")), "{}", val(Some(case))),
        }
    }
}

#[test]
fn a_rules_lifetime_notes_and_profile_are_the_pythons() {
    let v = vectors();
    for case in cases(&v, "rules") {
        let rule = val(case.get("rule"));
        assert_eq!(
            json!(lifetime(Some(&rule)).unwrap()),
            val(case.get("lifetime")),
            "{rule}"
        );
        assert_eq!(json!(notes(&rule)), val(case.get("notes")), "{rule}");
        assert_eq!(
            json!(profile_values(&rule["caps"])),
            val(case.get("profile_values")),
            "{rule}"
        );
        let accept = check_accept_agent(&rule).err().map(|e| error(&e));
        assert_eq!(json!(accept), val(case.get("accept_agent")), "{rule}");
    }
    assert_eq!(lifetime(None), Ok(None));
}

/// A stored lifetime that isn't an integer reads as Python's `int()` reads
/// it, or is an error: never no lifetime (a connection that lives for
/// ever). One past an `i64` is an error too.
#[test]
fn a_stored_lifetime_that_isnt_an_integer_is_pythons_int_or_an_error() {
    let v = vectors();
    let all = cases(&v, "lifetimes");
    assert!(all.iter().any(|c| c.get("error").is_some()));
    for case in all {
        let rule = val(case.get("rule"));
        match case.get("error") {
            Some(_) => assert!(lifetime(Some(&rule)).is_err(), "{rule}"),
            None => assert_eq!(
                json!(lifetime(Some(&rule)).unwrap()),
                val(case.get("lifetime")),
                "{rule}"
            ),
        }
    }
    for past in [
        json!(1e300),
        json!(-1e300),
        json!(u64::MAX),
        json!("99999999999999999999"),
    ] {
        let rule = json!({"caps": {"lifetime_secs": past}, "profile": "standard"});
        assert!(lifetime(Some(&rule)).is_err(), "{rule}");
    }
}

#[test]
fn widening_is_the_pythons() {
    let v = vectors();
    for case in cases(&v, "widens") {
        let (before, after) = (val(case.get("before")), val(case.get("after")));
        let spec = kind(before["kind"].as_str().unwrap()).unwrap();
        assert_eq!(
            json!(widens(&before, &after, spec)),
            val(case.get("widens")),
            "{}",
            val(Some(case))
        );
    }
}

#[test]
fn rule_and_preview_hashes_are_the_pythons_byte_for_byte() {
    let v = vectors();
    for case in cases(&v, "rule_hash") {
        let rule = text(case, "rule_text");
        let content = match &rule {
            Json::Object(m) => Json::Object(
                m.iter()
                    .filter(|(k, _)| k != "created_at" && k != "changed_at")
                    .cloned()
                    .collect(),
            ),
            other => other.clone(),
        };
        assert_eq!(
            json!(canonical(&content)),
            val(case.get("canonical")),
            "{rule:?}"
        );
        assert_eq!(
            json!(rule_hash(Some(&rule))),
            val(case.get("hash")),
            "{rule:?}"
        );
    }
    assert_eq!(rule_hash(None), None);
    for case in cases(&v, "plan_hash") {
        let before = text(case, "before_text");
        let got = plan_hash(
            val(case.get("action")).as_str().unwrap(),
            val(case.get("name")).as_str().unwrap(),
            Some(&before).filter(|b| !matches!(b, Json::Null)),
            &text(case, "after_text"),
            &text(case, "moves_text"),
        );
        assert_eq!(json!(got), val(case.get("hash")), "{}", val(Some(case)));
    }
}
