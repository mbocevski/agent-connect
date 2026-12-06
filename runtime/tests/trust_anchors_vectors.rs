//! Contract vector `testdata/runtime-trust-anchors.json`: each kind's anchor
//! check in Rust answers as the Python's (`KindSpec.match`,
//! `agentconnect.runtime.trust`, ADR-007 Decision 1) for seeded knocks and
//! joins near each rule's anchor: its identity, fingerprint, domain or
//! listing, an owner-file check before, after and against, and
//! introductions eligible, verified and from either origin or not. The
//! Python side is `daemon/tests/test_trust_vectors.py` (ADR-011).

use agentconnect_runtime::trust::{Anchor, Introduced, NOT_INTRODUCERS, Request, anchor, kind};
use serde_json::{Value, json};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-trust-anchors.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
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

#[test]
fn the_anchors_and_their_names_are_the_pythons() {
    let v = vectors();
    let all = [
        Anchor::Holds,
        Anchor::NotCovered,
        Anchor::Unproven,
        Anchor::Pending,
    ];
    assert_eq!(
        v["anchors"],
        json!(all.iter().map(|a| a.as_str()).collect::<Vec<_>>())
    );
    let mut not = NOT_INTRODUCERS.to_vec();
    not.sort_unstable();
    assert_eq!(v["not_introducers"], json!(not));
}

#[test]
fn each_kinds_anchor_holds_as_the_pythons_does() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    for outcome in ["holds", "not_covered", "unproven", "pending"] {
        assert!(cases.iter().any(|c| c["anchor"] == outcome), "{outcome}");
    }
    for case in cases {
        let spec = kind(case["kind"].as_str().unwrap()).unwrap();
        let got = anchor(spec, &case["fields"], &request(&case["request"])).unwrap();
        assert_eq!(got.as_str(), case["anchor"], "{case}");
    }
}

/// Fail closed: a rule whose stored fields aren't its kind's shape gives no
/// anchor at all but the error the Python raises. Every recorded case whose
/// anchor holds is tried again with each field given a value of no type it
/// takes: each is refused. And a key the row lacks takes the
/// kind's default: an introductions rule without `require_verified` and an
/// introducer who isn't verified is not covered (the review's case: that
/// key read as `false` let it through).
#[test]
fn fields_not_of_the_kinds_shape_are_refused() {
    let v = vectors();
    let mut tried = 0;
    for case in v["cases"].as_array().unwrap() {
        if case["anchor"] != "holds" {
            continue;
        }
        let spec = kind(case["kind"].as_str().unwrap()).unwrap();
        let req = request(&case["request"]);
        for key in case["fields"].as_object().unwrap().keys() {
            let mut fields = case["fields"].clone();
            fields[key] = json!([[]]);
            let got = anchor(spec, &fields, &req).unwrap_err();
            assert_eq!(got.code, "bad_request", "{key} {case}");
            tried += 1;
        }
    }
    assert!(tried > 50, "{tried}");
    let spec = kind("introductions").unwrap();
    let introducer = format!("ac:v0:{}", "B".repeat(43));
    let req = Request {
        via: "knock".into(),
        identity: format!("ac:v0:{}", "C".repeat(43)),
        introductions: vec![Introduced {
            intro_id: "i1".into(),
            introducer: introducer.clone(),
            origin: "human".into(),
            verified: false,
            eligible: true,
        }],
        ..Request::default()
    };
    let missing = json!({"from": [introducer], "accept_agent": false});
    assert_eq!(
        anchor(spec, &missing, &req).unwrap().as_str(),
        "not_covered"
    );
    // Verified, the same rule holds: the default is require_verified, not
    // "never".
    let mut verified = req;
    verified.introductions[0].verified = true;
    assert_eq!(anchor(spec, &missing, &verified).unwrap().as_str(), "holds");
    // Fields that aren't an object at all: an open rule's listing compared
    // with a knock that names none would otherwise read as the same.
    let open = kind("open").unwrap();
    let knock = Request {
        via: "knock".into(),
        identity: format!("ac:v0:{}", "C".repeat(43)),
        ..Request::default()
    };
    for odd in [json!("x"), json!([]), json!(null)] {
        let got = anchor(open, &odd, &knock).unwrap_err();
        assert_eq!(got.message, "fields must be an object", "{odd}");
    }
}
