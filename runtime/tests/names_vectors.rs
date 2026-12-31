//! Contract vector `testdata/runtime-names.json`: cleaning a member's
//! display name (`agentconnect_runtime::names::clean`, SPEC §10.5).

#[path = "common/replay.rs"]
mod replay;

use agentconnect_runtime::names::{
    FINGERPRINT_HEX_DIGITS, MAX_NAME_CHARS, SHORT_ID_HEX_DIGITS, clean,
};
use serde_json::json;

const FILE: &str = "runtime-names.json";

#[test]
fn names_are_cleaned_as_recorded() {
    assert_eq!(MAX_NAME_CHARS, 80);
    assert_eq!(SHORT_ID_HEX_DIGITS, 16);
    assert_eq!(FINGERPRINT_HEX_DIGITS, 32);
    replay::check(FILE, &["cleaned"], |case| {
        let raw = case["raw"].as_str().unwrap();
        json!({"cleaned": clean(raw)})
    });
}
