//! Contract vector `testdata/runtime-agent-card-sig.json`: a received Agent
//! Card's signatures are checked as the Python runtime checks them
//! (`card_keys`): the keys a JWKS document pins, and each card's status and
//! problem under them, with the Rust runtime's answer where it deliberately
//! differs. The Python side is `daemon/tests/test_runtime_vectors.py`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use agentconnect_runtime::agent_card::parse_card;
use agentconnect_runtime::card_keys::{self, CardKeys, Status};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::schemas::normalize;
use serde::Deserialize;
use serde_json::Value;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn body(text: &str) -> Json {
    let mut de = serde_json::Deserializer::from_str(text);
    de.disable_recursion_limit();
    Json::deserialize(&mut de).unwrap()
}

fn status(s: Status) -> &'static str {
    match s {
        Status::Unsigned => "unsigned",
        Status::Unverified => "unverified",
        Status::Verified => "verified",
        Status::Invalid => "invalid",
    }
}

fn vectors() -> Value {
    serde_json::from_str(&std::fs::read_to_string(testdata("runtime-agent-card-sig.json")).unwrap())
        .unwrap()
}

/// The keys a document pins, with their algorithms, as `load_jwks` keeps
/// them; a document it raises on is refused, and so are, deliberately and in
/// Rust only, one holding a private key and one without a usable key.
fn keysets(v: &Value) -> BTreeMap<String, Option<CardKeys>> {
    let refused: Vec<&str> = v["rust_refused"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_str().unwrap())
        .collect();
    let mut out = BTreeMap::new();
    for (name, doc) in v["keysets"].as_object().unwrap() {
        let loaded = CardKeys::parse(&doc.to_string());
        let python = &v["loaded"][name];
        if refused.contains(&name.as_str()) {
            assert!(loaded.is_err(), "{name}: refused in Rust");
            out.insert(name.clone(), None);
            continue;
        }
        if python.get("raises").is_some() {
            assert!(loaded.is_err(), "{name}: the Python raises {python}");
            out.insert(name.clone(), None);
            continue;
        }
        let keys = loaded.unwrap_or_else(|e| panic!("{name}: {e}"));
        let got: BTreeMap<String, String> = keys
            .algorithms()
            .map(|(k, a)| (k.to_owned(), a.to_owned()))
            .collect();
        let want: BTreeMap<String, String> = python
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, a)| (k.clone(), a.as_str().unwrap().to_owned()))
            .collect();
        assert_eq!(got, want, "{name}");
        out.insert(name.clone(), Some(keys));
    }
    out
}

#[test]
fn the_pinned_keys_load_as_the_python_loads_them() {
    let v = vectors();
    let sets = keysets(&v);
    assert!(sets.len() >= 10, "the keysets are there");
}

/// A key counts as usable exactly when a card signed with it verifies: one of
/// each kind, each with a card it signed alone.
#[test]
fn a_key_is_usable_exactly_when_a_card_it_signed_verifies() {
    let v = vectors();
    let entries = v["keysets"]["kinds"]["keys"].as_array().unwrap();
    let keys = CardKeys::parse(&v["keysets"]["kinds"].to_string()).unwrap();
    let unused: Vec<usize> = keys.unused().iter().map(|u| u.entry).collect();
    let cases = v["cases"].as_array().unwrap();
    let cards: Vec<_> = cases.iter().filter(|c| c["keyset"] == "kinds").collect();
    assert_eq!(cards.len(), entries.len(), "one card for each key");
    for ((entry, key), case) in (1..).zip(entries).zip(cards) {
        let kid = key["kid"].as_str().unwrap();
        let card = parse_card(&body(case["body"].as_str().unwrap())).unwrap();
        let (protected, _) = &card.signatures()[0];
        let header = agentconnect_core::encoding::b64_decode(protected, "header").unwrap();
        let header: Value = serde_json::from_slice(&header).unwrap();
        assert_eq!(header["kid"], kid, "the card of this key");
        let verified = keys.status(&card) == Status::Verified;
        assert_eq!(verified, !unused.contains(&entry), "{kid}: {unused:?}");
        // Alone in a file, it is refused exactly when it isn't usable.
        let alone = serde_json::json!({"keys": [key]}).to_string();
        assert_eq!(CardKeys::parse(&alone).is_ok(), verified, "{kid} alone");
    }
}

/// An Ed25519 key that is no point of the curve, or one of small order (which
/// takes a signature anybody can make), is no usable key: beside a usable one
/// it is told, stays pinned, and no card verifies with it.
#[test]
fn an_ed25519_key_that_is_no_good_point_is_never_usable() {
    let v = vectors();
    let entries = v["keysets"]["points"]["keys"].as_array().unwrap();
    assert!(entries.len() >= 14, "the keys are there");
    let keys = CardKeys::parse(&v["keysets"]["points"].to_string()).unwrap();
    let told: Vec<_> = keys.unused().iter().map(|u| (u.entry, u.reason)).collect();
    let reason = "its `x` is no Ed25519 key that is safe to use";
    let expected: Vec<_> = (2..=entries.len()).map(|entry| (entry, reason)).collect();
    assert_eq!(told, expected, "every one but the first");
    assert_eq!(keys.algorithms().count(), entries.len(), "all stay pinned");
    for (entry, key) in (1..).zip(entries).skip(1) {
        let alone = serde_json::json!({"keys": [key]}).to_string();
        let refused = CardKeys::parse(&alone).unwrap_err();
        assert_eq!(
            refused,
            card_keys::KeysError::NoUsableKey(card_keys::Unused { entry: 1, reason }),
            "entry {entry}"
        );
    }
    let cards = v["cases"].as_array().unwrap().iter();
    let cards: Vec<_> = cards.filter(|c| c["keyset"] == "points").collect();
    assert_eq!(cards.len(), entries.len(), "one card for each key");
    for (i, case) in cards.into_iter().enumerate() {
        let card = parse_card(&body(case["body"].as_str().unwrap())).unwrap();
        let expected = if i == 0 {
            Status::Verified
        } else {
            Status::Invalid
        };
        assert_eq!(keys.status(&card), expected, "card {i}");
    }
}

#[test]
fn a_cards_signatures_are_checked_as_the_python_checks_them() {
    let v = vectors();
    let sets = keysets(&v);
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 90, "the generated cases are there");
    let nothing = CardKeys::default();
    for (i, case) in cases.iter().enumerate() {
        let keyset = case["keyset"].as_str().unwrap();
        // Where the Python pins nothing, this runtime does so only with no
        // file set: its answers are those.
        let none = v["loaded"][keyset]
            .as_object()
            .is_some_and(serde_json::Map::is_empty);
        let Some(keys) = (if none {
            Some(&nothing)
        } else {
            sets[keyset].as_ref()
        }) else {
            continue; // a keyset this runtime refuses: no card is checked
        };
        let want = case.get("rust").unwrap_or(case);
        let text = case["body"].as_str().unwrap();
        let Some(card) = parse_card(&body(text)) else {
            assert_eq!(want["problem"], "malformed", "case {i}");
            continue;
        };
        let got_status = (!keys.is_empty()).then(|| status(keys.status(&card)));
        assert_eq!(got_status, want["status"].as_str(), "case {i}: {text}");
        assert_eq!(
            card_keys::problem(keys, &card),
            want["problem"].as_str().unwrap(),
            "case {i}: {text}"
        );
    }
}

/// A verified card stays verified once the schemas dropped a member they
/// don't know: what is kept is as signed.
#[test]
fn a_signed_card_verifies_after_it_was_normalised() {
    let v = vectors();
    let sets = keysets(&v);
    let mut checked = 0;
    for case in v["cases"].as_array().unwrap() {
        let (Some("verified"), Some(Some(keys))) = (
            case.get("rust").unwrap_or(case)["status"].as_str(),
            sets.get(case["keyset"].as_str().unwrap()),
        ) else {
            continue;
        };
        let signed: Value = serde_json::from_str(case["body"].as_str().unwrap()).unwrap();
        let mut sent = signed.as_object().unwrap().clone();
        sent.insert("future".to_owned(), serde_json::json!({"any": 1}));
        // A card over a cap is refused whole: nothing is left to verify.
        let Some(kept) = normalize("a2a.agent_card", &sent) else {
            continue;
        };
        assert!(!kept.contains_key("future"));
        let card = parse_card(&body(&Value::Object(kept).to_string())).unwrap();
        assert_eq!(status(keys.status(&card)), "verified", "{}", case["body"]);
        checked += 1;
    }
    assert!(checked >= 5, "signed cards went through: {checked}");
}
