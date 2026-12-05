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
        let got = anchor(spec, &case["fields"], &request(&case["request"]));
        assert_eq!(got.as_str(), case["anchor"], "{case}");
    }
}
