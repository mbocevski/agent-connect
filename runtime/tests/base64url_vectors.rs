//! Contract vector `testdata/base64url.json`: relay-sent binary fields are
//! canonical unpadded base64url (SPEC §7.1), and the core's decoder, which
//! the Rust runtime uses for them, decodes and refuses exactly what the
//! Python runtime's `unb64` does. The Python side is
//! `daemon/tests/test_base64url.py`.

use std::fmt::Write as _;

use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::rng::Rng;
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
            Some(want) => {
                let bytes = got.unwrap_or_else(|e| panic!("{text:?}: {e}"));
                assert_eq!(hex(&bytes), want, "{text:?}");
                // And the encoder writes exactly this text for these bytes.
                assert_eq!(b64(&bytes), text, "{want}");
            }
            None => {
                assert!(got.is_err(), "{text:?}");
                refused += 1;
            }
        }
    }
    assert!(refused > 100);
}

/// What the encoder writes, the decoder reads back, for every length up to
/// three of the encoder's 16-byte blocks: a full quad, one byte over and
/// two bytes over.
#[test]
fn canonical_text_decodes_back() {
    let rng = Rng::for_test("base64url/round-trip");
    for n in 0..48 {
        let mut raw = vec![0u8; n];
        rng.fill(&mut raw).unwrap();
        assert_eq!(b64_decode(&b64(&raw), "field").unwrap(), raw, "{n} bytes");
    }
}
