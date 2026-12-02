//! Contract vector `testdata/base64url.json`: relay-sent binary fields are
//! canonical unpadded base64url (SPEC §7.1), and the core's decoder, which
//! the Rust runtime uses for them, decodes and refuses exactly what the
//! Python runtime's `unb64` does. The Python side is
//! `daemon/tests/test_base64url.py`.

use std::fmt::Write as _;

use agentconnect_core::encoding::b64_decode;
use serde_json::Value;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[test]
fn texts_decode_and_refuse_as_listed() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/base64url.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    let mut refused = 0;
    for case in cases {
        let text = case["text"].as_str().unwrap();
        let got = b64_decode(text, "field");
        match case["bytes"].as_str() {
            Some(want) => assert_eq!(got.map(|b| hex(&b)).ok().as_deref(), Some(want), "{text:?}"),
            None => {
                assert!(got.is_err(), "{text:?}");
                refused += 1;
            }
        }
    }
    assert!(refused > 100);
}
