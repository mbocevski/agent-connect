//! Contract vector `testdata/runtime-sas-leaves.json`: the Rust SAS run's
//! limits, texts and checks on what a peer sends are the Python's
//! (`agentconnect.runtime.sas`, SPEC §11): canonical base64url of a given
//! size, a canonical identity and an instance's label.

use agentconnect_runtime::sas::{
    self, ALWAYS_WARNING, OWN_ENDS, SAS_EVENTS, SAS_KINDS, canonical_b64, canonical_identity, label,
};
use serde_json::{Value, json};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-sas-leaves.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn the_limits_and_texts_are_the_pythons() {
    let v = vectors();
    let c = &v["constants"];
    // `control.sas_pair` is newer than the recording.
    assert_eq!(c["kinds"], json!(SAS_KINDS[..3]));
    assert_eq!(SAS_KINDS[3], "control.sas_pair");
    assert_eq!(c["run_timeout_secs"], sas::RUN_TIMEOUT_SECS);
    assert_eq!(c["held_ttl_secs"], sas::HELD_TTL_SECS);
    assert_eq!(c["unpaired_notice_secs"], sas::UNPAIRED_NOTICE_SECS);
    assert_eq!(c["same_window_secs"], sas::SAME_WINDOW_SECS);
    assert_eq!(c["sibling_window_secs"], sas::SIBLING_WINDOW_SECS);
    assert_eq!(c["max_restarts"], sas::MAX_RESTARTS);
    assert_eq!(c["warning_stop"], sas::WARNING_STOP);
    assert_eq!(c["budget"], sas::BUDGET);
    assert_eq!(c["budget_window_secs"], sas::BUDGET_WINDOW_SECS);
    assert_eq!(c["update_defer_secs"], sas::UPDATE_DEFER_SECS);
    assert_eq!(c["max_epoch"], sas::MAX_EPOCH);
    assert_eq!(c["nonce_len"], sas::NONCE_LEN);
    assert_eq!(c["events"], json!(SAS_EVENTS));
    assert_eq!(c["always_warning"], json!(ALWAYS_WARNING));
    assert_eq!(c["own_ends"], json!(OWN_ENDS));
    assert_eq!(c["proposal_pending"], sas::PROPOSAL_PENDING);
    assert_eq!(c["stop_text"], sas::STOP_TEXT);
    assert_eq!(c["unpaired_text"], sas::UNPAIRED_TEXT);
    assert_eq!(c["warning_text"], sas::WARNING_TEXT);
    assert_eq!(c["replicas_text"], sas::REPLICAS_TEXT);
}

#[test]
fn canonical_base64url_is_the_pythons() {
    let v = vectors();
    let cases = v["canonical_b64"].as_array().unwrap();
    assert!(cases.iter().any(|c| !c["bytes"].is_null()));
    for case in cases {
        let size = usize::try_from(case["size"].as_u64().unwrap()).unwrap();
        let got = canonical_b64(&case["value"], size).map(|b| hex(&b));
        assert_eq!(json!(got), case["bytes"], "{case}");
    }
}

#[test]
fn a_canonical_identity_is_the_pythons() {
    let v = vectors();
    let cases = v["canonical_identity"].as_array().unwrap();
    assert!(cases.iter().any(|c| c["canonical"] == true));
    for case in cases {
        assert_eq!(
            canonical_identity(&case["value"]),
            case["canonical"].as_bool().unwrap(),
            "{case}"
        );
    }
}

#[test]
fn an_instance_label_is_the_pythons() {
    for case in vectors()["labels"].as_array().unwrap() {
        assert_eq!(
            label(case["instance"].as_str().unwrap()),
            case["label"].as_str().unwrap(),
            "{case}"
        );
    }
}
