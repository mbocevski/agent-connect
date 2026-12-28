//! What ends a rule's connection, or changes what an ending one holds, is in
//! few places, which all ask first whether the group is confirmed. A new place
//! fails here: it goes through `rules::connections::ended`, or is added with
//! the reason why it may do without.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// What is looked for, and the files of `src` that have it.
const PLACES: [(&str, &[&str]); 8] = [
    ("end_auto(", &["rules/connections.rs", "store/trust.rs"]),
    ("end_auto_of(", &["rules/connections.rs", "store/trust.rs"]),
    // Refused before that while the group is unconfirmed.
    ("clear_ending(", &["rules/revoke.rs", "store/trust.rs"]),
    (
        "set_instances(",
        &["rules/connections.rs", "store/trust.rs"],
    ),
    // Records an approval, which is refused until then, or the knocker of a
    // group that the approval has just made.
    (
        "add_auto(",
        &[
            "joins/record.rs",
            "knocks/owner/approve.rs",
            "node/join_requests.rs",
            "store/trust.rs",
        ],
    ),
    ("UPDATE auto_connections", &["store/trust.rs"]),
    ("INTO auto_connections", &["store/trust.rs"]),
    // Old rows that have ended, and those of a group that is deleted.
    (
        "DELETE FROM auto_connections",
        &["store/membership.rs", "store/trust.rs"],
    ),
];

fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if path.is_dir() {
            if name != "tests" {
                sources(&path, found);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            found.push(path);
        }
    }
}

/// `text` without its test modules.
fn code(text: &str) -> String {
    let mut lines = text.lines().peekable();
    let mut out = String::new();
    while let Some(line) = lines.next() {
        let module = |l: &&str| l.contains("mod ") && l.ends_with('{');
        if line == "#[cfg(test)]" && lines.peek().is_some_and(module) {
            assert!(lines.any(|l| l == "}"), "a test module has an end");
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

#[test]
fn a_connection_ends_in_one_place() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&src, &mut files);
    let files: Vec<(String, String)> = files
        .into_iter()
        .map(|path| {
            let name = path.strip_prefix(&src).unwrap().to_str().unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            (name.replace('\\', "/"), code(&text))
        })
        .collect();
    for (what, places) in PLACES {
        let found: BTreeSet<&str> = files
            .iter()
            .filter(|(_, text)| text.contains(what))
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(found, places.iter().copied().collect(), "{what}");
    }
}
