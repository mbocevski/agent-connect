//! Contract vector `testdata/runtime-trust-evaluation.json`: the rules
//! decide what the Python's `agentconnect.runtime.evaluation` decides
//! (`decide`, `still_approves`), scenario by scenario, each on its own copy
//! of the data-directory fixture set up by the same store calls. A scripted
//! scenario for each boundary (the rules' order, the anchor walk's stops,
//! every cap at and around its limit and window, the clock going
//! backwards, a rule removed and made again, the checks before an approval
//! is carried out), then seeded random ones. The Python side is
//! `daemon/tests/test_trust_vectors.py`.

use std::path::{Path, PathBuf};

use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::evaluation::{
    Decision, RELAY_QUOTA_KEY, decide, evaluate, still_approves,
};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::trust::{self, AutoConnection, RuleRow};
use agentconnect_runtime::store::{Store, kv};
use agentconnect_runtime::trust::{Introduced, Request};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn open() -> (tempfile::TempDir, Store<SqlCipherStorage>) {
    let dir = tempfile::tempdir().unwrap();
    for name in ["mls.sqlite3", "daemon.sqlite3"] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let data = DataDir::open(dir.path(), &keys).unwrap();
    (dir, Store::new(data.daemon))
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => panic!("a setup value: {other}"),
    }
}

fn opt(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

fn request(v: &Value) -> Request {
    Request {
        via: v["via"].as_str().unwrap().into(),
        identity: v["identity"].as_str().unwrap().into(),
        directory: opt(&v["directory"]),
        name: opt(&v["name"]),
        invite_id: opt(&v["invite_id"]),
        group_id: opt(&v["group_id"]),
        pinned_only: v["pinned_only"].as_bool().unwrap(),
        owner_domain: opt(&v["owner_domain"]),
        owner_check: opt(&v["owner_check"]),
        or_introduced: v["or_introduced"].as_bool().unwrap(),
        introductions: v["introductions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| Introduced {
                intro_id: i["intro_id"].as_str().unwrap().into(),
                introducer: i["introducer"].as_str().unwrap().into(),
                origin: i["origin"].as_str().unwrap().into(),
                verified: i["verified"].as_bool().unwrap(),
                eligible: i["eligible"].as_bool().unwrap(),
            })
            .collect(),
    }
}

/// A rule from its text, its caps and fields kept in their order.
fn rule_of(text: &str) -> RuleRow {
    let v: Value = serde_json::from_str(text).unwrap();
    let ordered: Json = serde_json::from_str(text).unwrap();
    RuleRow {
        name: v["name"].as_str().unwrap().into(),
        kind: v["kind"].as_str().unwrap().into(),
        enabled: v["enabled"].as_bool().unwrap(),
        created_at: v["created_at"].as_i64().unwrap(),
        changed_at: v["changed_at"].as_i64().unwrap(),
        caps: ordered.get("caps").unwrap().clone(),
        profile: v["profile"].as_str().unwrap().into(),
        purpose: v["purpose"].as_str().map(str::to_owned),
        fields: ordered.get("fields").unwrap().clone(),
    }
}

fn auto_of(v: &Value) -> AutoConnection {
    let s = |k: &str| v[k].as_str().unwrap().to_owned();
    let o = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    AutoConnection {
        group_id: s("group_id"),
        identity: s("identity"),
        rule: s("rule"),
        anchor: s("anchor"),
        via: s("via"),
        request_id: s("request_id"),
        rule_hash: s("rule_hash"),
        approved_at: v["approved_at"].as_i64().unwrap(),
        expires_at: v.get("expires_at").and_then(Value::as_i64),
        ended_at: v.get("ended_at").and_then(Value::as_i64),
        display_name: o("display_name"),
        note: o("note"),
        directory: o("directory"),
        name: o("name"),
        ending: o("ending"),
        instances: o("instances"),
        owner_domain: o("owner_domain"),
        mailbox_id: o("mailbox_id"),
        introducer: o("introducer"),
        intro_id: o("intro_id"),
        intro_group: o("intro_group"),
    }
}

/// A rule as the Python store hands it out, for its hash.
fn row_json(r: &RuleRow) -> Json {
    let text = |s: &str| Json::String(s.to_owned());
    Json::Object(vec![
        ("name".into(), text(&r.name)),
        ("kind".into(), text(&r.kind)),
        ("enabled".into(), Json::Bool(r.enabled)),
        ("created_at".into(), Json::Number(r.created_at.into())),
        ("changed_at".into(), Json::Number(r.changed_at.into())),
        ("caps".into(), r.caps.clone()),
        ("profile".into(), text(&r.profile)),
        (
            "purpose".into(),
            r.purpose.as_deref().map_or(Json::Null, text),
        ),
        ("fields".into(), r.fields.clone()),
    ])
}

fn decision_json(d: &Decision) -> Value {
    json!({
        "approval": d.approval.as_ref().map(|a| json!({
            "rule": a.rule, "anchor": a.anchor, "hash": a.hash,
        })),
        "drop": d.drop,
        "capped": d.capped.iter().map(|(r, c)| json!([r, c])).collect::<Vec<_>>(),
        "pending": d.pending,
    })
}

fn step(tx: &mut dyn Tx, s: &Value) -> Result<Value, StorageError> {
    let a = &s["args"];
    let st = |k: &str| a[k].as_str().unwrap().to_owned();
    let i = |k: &str| a[k].as_i64().unwrap();
    let b = |k: &str| a[k].as_bool().unwrap();
    let mut fresh = || s["fresh_key"].as_str().unwrap().to_owned();
    Ok(match s["op"].as_str().unwrap() {
        "put_rule" => {
            trust::put_rule(tx, &rule_of(a["rule_text"].as_str().unwrap()))?;
            Value::Null
        }
        "delete_rule" => {
            trust::delete_rule(tx, &st("name"))?;
            Value::Null
        }
        "delete_uses" => {
            trust::delete_uses(tx, &st("rule"))?;
            Value::Null
        }
        "add_use" => {
            trust::add_use(tx, &st("rule"), i("at"))?;
            Value::Null
        }
        "add_open" => {
            trust::add_open_identity(tx, &st("rule"), &st("identity"), i("at"), &mut fresh)?;
            Value::Null
        }
        "add_auto" => trust::add_auto(tx, &auto_of(&a["row"]))?.into(),
        "sql" => {
            let params: Vec<SqlValue> = a["params"]
                .as_array()
                .unwrap()
                .iter()
                .map(sql_value)
                .collect();
            tx.execute(a["sql"].as_str().unwrap(), &params)?;
            Value::Null
        }
        "kv_set" => {
            kv::set(tx, &st("key"), &st("value"))?;
            Value::Null
        }
        "decide" => {
            let req = request(&a["request"]);
            let decided = decide(tx, &req, b("active"), i("now"), b("restricted"), &mut fresh)?;
            if !b("restricted") {
                // `evaluate` is the decision's approval, without the tier.
                let approval = evaluate(tx, &req, b("active"), i("now"), &mut fresh)?;
                assert_eq!(approval, decided.approval);
            }
            decision_json(&decided)
        }
        "still" => still_approves(
            tx,
            &request(&a["request"]),
            &st("rule"),
            &st("digest"),
            b("active"),
            b("restricted"),
        )?
        .into(),
        other => panic!("unknown op {other}"),
    })
}

#[test]
fn the_rules_decide_as_the_pythons_do() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(testdata("runtime-trust-evaluation.json")).unwrap(),
    )
    .unwrap();
    let scenarios = v["scenarios"].as_array().unwrap();
    assert!(scenarios.len() > 30);
    let mut decided = 0;
    for sc in scenarios {
        let name = sc["name"].as_str().unwrap();
        let (_dir, store) = open();
        store
            .transaction(|tx| {
                for row in sc["setup"].as_array().unwrap() {
                    let params: Vec<SqlValue> =
                        row[1].as_array().unwrap().iter().map(sql_value).collect();
                    tx.execute(row[0].as_str().unwrap(), &params)?;
                }
                Ok(())
            })
            .unwrap();
        for (i, s) in sc["steps"].as_array().unwrap().iter().enumerate() {
            let got = store.transaction(|tx| step(tx, s)).unwrap();
            assert_eq!(got, s["result"], "{name} step {i}: {s}");
            decided += usize::from(matches!(s["op"].as_str(), Some("decide" | "still")));
        }
    }
    assert!(decided > 100, "{decided}");
}

/// A stored rule or quota the Python couldn't read (`int()` of caps that
/// aren't whole numbers, of a quota that isn't a time) makes it raise, so
/// nothing is approved: the Rust answers with an error, not a decision.
#[test]
fn an_unreadable_rule_or_quota_approves_nothing() {
    let pinned = r#"{"name": "a-pin", "kind": "pinned", "enabled": true, "created_at": 0,
        "changed_at": 0, "caps": CAPS, "profile": "standard", "purpose": null,
        "fields": {"entries": [{"identity": "ac:v0:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}}"#;
    let knock = Request {
        via: "knock".into(),
        identity: "ac:v0:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        ..Request::default()
    };
    let good = r#"{"new_per_hour": 2, "new_per_day": 3, "open_at_once": 2, "lifetime_secs": null}"#;
    let mut fresh = || unreachable!("no open rule here");
    for (caps, quota) in [
        (
            r#"{"new_per_hour": "2", "new_per_day": 3, "open_at_once": 2, "lifetime_secs": null}"#,
            None,
        ),
        (
            r#"{"new_per_hour": 2, "new_per_day": 3, "open_at_once": 2.5, "lifetime_secs": null}"#,
            None,
        ),
        (good, Some("soon")),
    ] {
        let (_dir, store) = open();
        let got = store.transaction(|tx| {
            trust::put_rule(tx, &rule_of(&pinned.replace("CAPS", caps)))?;
            if let Some(q) = quota {
                kv::set(tx, RELAY_QUOTA_KEY, q)?;
            }
            Ok(decide(tx, &knock, true, 0, false, &mut fresh))
        });
        assert!(
            matches!(got, Ok(Err(StorageError::Corrupt(_)))),
            "{caps} {quota:?}"
        );
    }
    // A rule whose fields aren't its kind's shape ends the walk with an
    // error, though a later rule would approve: here an owner-domain rule
    // whose domains are a string, ahead of an open rule for the listing.
    let corrupt = r#"{"name": "c-domain", "kind": "owner_domain", "enabled": true,
        "created_at": 0, "changed_at": 0, "caps": CAPS, "profile": "standard",
        "purpose": null, "fields": {"domains": "example.com", "on_revoke": "remove"}}"#;
    let open_rule = r#"{"name": "the-door", "kind": "open", "enabled": true,
        "created_at": 0, "changed_at": 0, "caps": CAPS, "profile": "standard",
        "purpose": null, "fields": {"directory": "directory.example.org", "name": "door"}}"#;
    let at_the_door = Request {
        via: "knock".into(),
        identity: knock.identity.clone(),
        directory: Some("directory.example.org".into()),
        name: Some("door".into()),
        owner_domain: Some("example.com".into()),
        owner_check: Some("failed".into()),
        ..Request::default()
    };
    let mut drawn = || "00".repeat(32);
    let (_dir, store) = open();
    let decided = store
        .transaction(|tx| {
            trust::put_rule(tx, &rule_of(&corrupt.replace("CAPS", good)))?;
            trust::put_rule(tx, &rule_of(&open_rule.replace("CAPS", good)))?;
            Ok(decide(tx, &at_the_door, true, 0, false, &mut drawn))
        })
        .unwrap();
    assert!(
        matches!(decided, Err(StorageError::Corrupt(_))),
        "{decided:?}"
    );
    // still_approves reads the rule's fields the same way, once the rule's
    // own hash has matched.
    let (_dir, store) = open();
    let row = rule_of(&corrupt.replace("CAPS", good));
    let stored = store
        .transaction(|tx| {
            trust::put_rule(tx, &row)?;
            Ok(trust::rule(tx, "c-domain")?.unwrap())
        })
        .unwrap();
    let hash = agentconnect_runtime::trust::rule_hash(Some(&row_json(&stored))).unwrap();
    let still = store
        .transaction(|tx| {
            Ok(still_approves(
                tx,
                &at_the_door,
                "c-domain",
                &hash,
                true,
                false,
            ))
        })
        .unwrap();
    assert!(matches!(still, Err(StorageError::Corrupt(_))), "{still:?}");
    // The same rule, readable, approves.
    let (_dir, store) = open();
    let got = store
        .transaction(|tx| {
            trust::put_rule(tx, &rule_of(&pinned.replace("CAPS", good)))?;
            decide(tx, &knock, true, 0, false, &mut fresh)
        })
        .unwrap();
    assert_eq!(got.approval.unwrap().rule, "a-pin");
}
