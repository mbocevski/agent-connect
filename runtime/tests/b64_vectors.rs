//! Contract vector `testdata/runtime-b64.json`: the Rust runtime decodes
//! the relay's base64url texts exactly as the Python runtime does
//! (`agentconnect.relay.unb64`, not strict): the same bytes, and refusing
//! the same texts. The Python side is `daemon/tests/test_runtime_vectors.py`.

use std::fmt::Write as _;

use agentconnect_runtime::pyb64::unb64;
use serde_json::Value;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[test]
fn texts_decode_as_the_python_decodes_them() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/runtime-b64.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 500);
    let (mut decoded, mut refused) = (0, 0);
    for case in cases {
        let text = case["text"].as_str().unwrap();
        match case["bytes"].as_str() {
            Some(want) => {
                assert_eq!(
                    unb64(text).map(|b| hex(&b)).as_deref(),
                    Ok(want),
                    "{text:?}"
                );
                decoded += 1;
            }
            None => {
                assert!(unb64(text).is_err(), "{text:?}: {:?}", unb64(text));
                refused += 1;
            }
        }
    }
    assert!(
        decoded > 100 && refused > 100,
        "{decoded} decoded, {refused} refused"
    );
}
