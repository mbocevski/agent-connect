//! Contract vector `testdata/runtime-older-daemon.json`: whether a pending
//! journal entry was written by a daemon from before commit summaries
//! reported leaves answers as the Python runtime's own
//! `Engine._journalled_by_an_older_daemon` does over the same pending
//! journal (`scripts/runtime_vector_sections/older_daemon.py`).

use std::path::Path;

use agentconnect_runtime::journal::older_daemon;
use serde_json::Value;

#[test]
fn an_older_daemons_entry_is_told_apart_as_the_python_does() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-older-daemon.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 100);
    let mut older = 0;
    for (i, c) in cases.iter().enumerate() {
        let entries: Vec<(&str, &[u8])> = c["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["key"].as_str().unwrap(),
                    e["context"].as_str().unwrap().as_bytes(),
                )
            })
            .collect();
        let got = older_daemon(entries, c["key"].as_str().unwrap());
        assert_eq!(got, c["older"].as_bool().unwrap(), "case {i}: {c}");
        older += usize::from(got);
    }
    assert!(older > 10 && older < cases.len() - 10, "{older}");
}
