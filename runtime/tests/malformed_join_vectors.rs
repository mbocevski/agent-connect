//! Contract vector `testdata/runtime-malformed-join.json`: a malformed join
//! request or Welcome is told to the human as the Python engine tells it
//! (`Engine._malformed_join`, `_malformed_invite`, `_lenient_b64`): the same
//! `ct` read, the same invite named, and the same event, its cause and
//! data.

use std::path::Path;

use agentconnect_core::encoding::{hex, hex_decode};
use agentconnect_runtime::joins::malformed::{
    JoinSecrets, MalformedHost, Unread, lenient_b64, malformed_invite, notice,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

fn vectors() -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-malformed-join.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The case's store and keystore.
struct Case<'a>(&'a Value);

impl MalformedHost for Case<'_> {
    fn invite_known(&self, invite_id: &str) -> Result<bool, Unread> {
        if self.0["store_fails"] == true {
            return Err(Unread);
        }
        Ok(self.0["invites"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i == invite_id))
    }
}

impl JoinSecrets for Case<'_> {
    fn pending_joins(&self) -> Result<Vec<String>, Unread> {
        if self.0["store_fails"] == true {
            return Err(Unread);
        }
        Ok(self.0["pending"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["invite_id"].as_str().unwrap().to_owned())
            .collect())
    }

    fn join_url(&self, invite_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Unread> {
        if self.0["keystore_fails"] == true {
            return Err(Unread);
        }
        Ok(self.0["pending"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["invite_id"] == invite_id)
            .and_then(|p| p["url_hex"].as_str())
            .map(|h| Zeroizing::new(hex_decode(h, "url").unwrap())))
    }
}

#[test]
fn a_ct_is_read_leniently_as_the_python_reads_it() {
    let v = vectors();
    for case in v["lenient"].as_array().unwrap() {
        let got = lenient_b64(Some(&case["value"])).map(|b| hex(&b));
        assert_eq!(got.as_deref(), case["hex"].as_str(), "{}", case["value"]);
    }
}

#[test]
fn a_malformed_join_is_told_as_the_python_tells_it() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    let mut named = 0;
    for (n, case) in cases.iter().enumerate() {
        let kind = case["kind"].as_str().unwrap();
        let raw = lenient_b64(case["env"].get("ct"));
        let invite = malformed_invite(&Case(case), kind, raw.as_deref());
        named += usize::from(invite.is_some());
        let (cause, data) = notice(
            kind,
            case["problem"].as_str().unwrap(),
            invite.as_deref(),
            case["now"].as_i64().unwrap(),
        );
        let got = json!({
            "group_id": null,
            "kind": "relay_misbehaviour",
            "cause": cause,
            "data": Value::from(&data),
        });
        assert_eq!(got, case["event"], "case {n}");
    }
    // Both kinds name an invite somewhere, and leave it unnamed elsewhere.
    assert!(named >= 4 && named < cases.len(), "{named}");
}
