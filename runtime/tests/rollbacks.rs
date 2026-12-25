//! Every rollback goes through the two stores that drop the cached pages
//! after one (`agentconnect_core::provider::drop_cached_pages`): a rollback
//! written anywhere else fails here.

use std::path::{Path, PathBuf};

/// The rollbacks and transactions there are, by file: each ends in
/// `SqliteStore::rollback` or in the runtime's `Sql::run`, which every
/// `Tx::execute` runs under.
const KNOWN: [(&str, usize); 5] = [
    // Ends what a commit that failed left open, for both stores, and drops
    // the cached pages itself before it reads.
    ("core/src/commit_check.rs", 1),
    ("core/src/provider.rs", 2),
    // Only a test's, in the `testing` feature.
    ("runtime-wasm/src/testing.rs", 1),
    ("runtime/src/platform/storage.rs", 2),
    ("runtime/src/store.rs", 1),
];

/// What starts or undoes a transaction, in SQL or in rusqlite, in lower case.
/// The stores' own `transaction` takes a closure; rusqlite's takes nothing.
const SIGNS: [&str; 10] = [
    "rollback to ",
    "\"rollback\"",
    "\"rollback;",
    "or rollback",
    ".savepoint(",
    ".savepoint_with_name(",
    ".transaction()",
    "unchecked_transaction(",
    "transaction_with_behavior(",
    "transaction::new",
];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The lines of `source` that start or undo a transaction, without comments
/// and the unit tests at its end.
fn signs(source: &str) -> usize {
    let shipped = source.split("\nmod tests {").next().unwrap();
    shipped
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
        // In capitals it is SQL, wherever in the statement it stands.
        .filter(|l| l.contains("ROLLBACK") || SIGNS.iter().any(|s| l.to_lowercase().contains(s)))
        .count()
}

#[test]
fn every_rollback_drops_the_cached_pages() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for krate in ["core", "core-py", "runtime", "runtime-wasm"] {
        sources(&root.join(krate).join("src"), &mut files);
    }
    assert!(files.len() > 100, "the sources are there");
    let mut found: Vec<(String, usize)> = files
        .iter()
        .filter(|p| !p.components().any(|c| c.as_os_str() == "tests"))
        .filter(|p| !p.file_stem().unwrap().to_str().unwrap().ends_with("tests"))
        .map(|p| {
            let name = p.strip_prefix(root).unwrap().to_str().unwrap().to_owned();
            (name, signs(&std::fs::read_to_string(p).unwrap()))
        })
        .filter(|(_, n)| *n > 0)
        .collect();
    found.sort();
    let known = KNOWN.map(|(name, n)| (name.to_owned(), n));
    assert_eq!(
        found, known,
        "a rollback outside the stores leaves SQLCipher's wrong pages cached: \
         use the store's own transaction"
    );
}

#[test]
fn a_bare_rollback_is_found() {
    for bare in [
        "conn.execute_batch(\"ROLLBACK\")",
        "conn.execute_batch(\"rollback to x\")",
        "let tx = conn.transaction_with_behavior(b)?;",
        "let tx = Transaction::new(&mut conn, b)?;",
        "conn.savepoint()?",
        "conn.savepoint_with_name(\"x\")?",
        "conn.transaction()?",
        "conn.unchecked_transaction()?",
        "conn.execute_batch(\"DELETE FROM t; ROLLBACK\")",
        "conn.execute_batch(\"ROLLBACK TRANSACTION\")",
        "\"BEGIN SELECT RAISE(ROLLBACK, 'no'); END\"",
    ] {
        assert_eq!(signs(bare), 1, "{bare}");
        assert_eq!(signs(&format!("// {bare}")), 0, "{bare}");
        assert_eq!(signs(&format!("\nmod tests {{\n{bare}")), 0, "{bare}");
    }
}
