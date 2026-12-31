//! A vector file whose expected values this suite writes itself
//! (`"written_by"` in its manifest entry, `TESTING.md`): [`check`] replays the
//! cases and compares, and with `AC_REGENERATE_VECTORS=1` writes the values that
//! are new or differ, names those cases and fails, so that a run that wrote
//! never passes for one that checked.
//!
//! A case with a `differs` member, which says why, keeps values that the Rust is
//! known not to give: they are never written, and the Rust must not give them,
//! so that a mark doesn't outlive its difference.

#![allow(dead_code)] // each test binary uses some of it

use std::fmt::Write as _;
use std::path::Path;

use agentconnect_runtime::pyjson::{self, Json};
use serde_json::Value;

/// How deep a case may nest.
const DEPTH: usize = 64;

/// The mark of a case with a known difference.
pub const DIFFERS: &str = "differs";

/// What [`rewrite`] made of a file.
#[derive(Debug, PartialEq)]
pub struct Rewritten {
    /// The file's new text.
    pub text: String,
    /// The cases that had no expected values yet, by name.
    pub new: Vec<String>,
    /// The cases whose expected values were others, by name.
    pub changed: Vec<String>,
}

/// Replay every case of `testdata/<file>`: `run` answers a case's expected
/// values, an object with each of `outputs`. Write them instead, and fail,
/// with `AC_REGENERATE_VECTORS=1`.
pub fn check(file: &str, outputs: &[&str], mut run: impl FnMut(&Value) -> Value) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(file);
    let text = std::fs::read_to_string(&path).unwrap();
    if std::env::var("AC_REGENERATE_VECTORS").as_deref() == Ok("1") {
        let written = rewrite(&text, outputs, run);
        std::fs::write(&path, &written.text).unwrap();
        panic!(
            "{file}: wrote {} new cases {:?} and changed {} {:?}. Review the diff, then run \
             the tests without AC_REGENERATE_VECTORS. A changed case is a change in \
             behaviour: it needs a test with its expectation written by hand (TESTING.md)",
            written.new.len(),
            written.new,
            written.changed.len(),
            written.changed,
        );
    }
    let vectors: Value = serde_json::from_str(&text).unwrap();
    let items = vectors
        .get("cases")
        .or_else(|| vectors.get("steps"))
        .and_then(Value::as_array)
        .unwrap();
    for (idx, case) in items.iter().enumerate() {
        let fallback = format!("{idx}:{}", case["op"].as_str().unwrap_or("?"));
        let name = case["name"].as_str().unwrap_or(&fallback);
        let answer = run(case);
        if case.get(DIFFERS).is_some() {
            assert!(
                outputs.iter().any(|key| answer.get(*key) != case.get(*key)),
                "{name}: marked {DIFFERS}, and it doesn't: remove the mark"
            );
            continue;
        }
        for key in outputs {
            if case.get(*key).is_none() && answer.get(*key).is_none() {
                continue;
            }
            let expected = case.get(*key).unwrap_or_else(|| {
                panic!("{name}: no {key}: write it with AC_REGENERATE_VECTORS=1 (TESTING.md)")
            });
            let got = answer
                .get(*key)
                .unwrap_or_else(|| panic!("{name}: run did not answer {key}"));
            assert_eq!(got, expected, "{name}: {key}");
        }
    }
}

/// `text`, a vector file with a case to a line, with the expected values
/// (`outputs`) that `run` answers. Only a line whose values are new or differ
/// is written again: every other byte stays as it was recorded, and so does a
/// case with a known difference ([`DIFFERS`]).
pub fn rewrite(text: &str, outputs: &[&str], mut run: impl FnMut(&Value) -> Value) -> Rewritten {
    let (mut new, mut changed) = (Vec::new(), Vec::new());
    let (mut written, mut cases) = (String::new(), 0usize);
    let mut inside = false;
    for line in text.split_inclusive('\n') {
        let body = line.trim_end();
        if !inside || body.starts_with(']') {
            inside = matches!(body, "\"cases\": [" | "\"steps\": [");
            written.push_str(line);
            continue;
        }
        let idx = cases;
        cases += 1;
        let body = body.strip_suffix(',').unwrap_or(body);
        let case: Value = serde_json::from_str(body).expect("a case to a line");
        let name = case["name"].as_str().map_or_else(
            || format!("{idx}:{}", case["op"].as_str().unwrap_or("?")),
            str::to_owned,
        );
        let answer = run(&case);
        let applicable: Vec<&&str> = outputs
            .iter()
            .filter(|key| case.get(**key).is_some() || answer.get(**key).is_some())
            .collect();
        if case.get(DIFFERS).is_some()
            || applicable
                .iter()
                .all(|key| case.get(**key) == answer.get(**key))
        {
            written.push_str(line);
            continue;
        }
        let is_new = applicable.iter().any(|key| case.get(**key).is_none());
        let Json::Object(mut members) = pyjson::loads(body.as_bytes(), DEPTH).unwrap() else {
            panic!("a case is an object");
        };
        for key in applicable {
            let got = answer
                .get(*key)
                .unwrap_or_else(|| panic!("{name}: run did not answer {key}"));
            let value = Json::from(got);
            match members.iter_mut().find(|(k, _)| k == *key) {
                Some((_, kept)) if Value::from(&*kept) == *got => {}
                Some((_, kept)) => *kept = value,
                None => members.push(((**key).to_owned(), value)),
            }
        }
        if is_new {
            new.push(name);
        } else {
            changed.push(name);
        }
        compact(&Json::Object(members), &mut written);
        written.push_str(&line[body.len()..]);
    }
    let all: Value = serde_json::from_str(text).unwrap();
    let total = all
        .get("cases")
        .or_else(|| all.get("steps"))
        .and_then(Value::as_array)
        .unwrap()
        .len();
    assert_eq!(cases, total, "a case to a line");
    Rewritten {
        text: written,
        new,
        changed,
    }
}

/// The vector files' own layout: no blanks, and only what JSON has to escape.
fn compact(value: &Json, out: &mut String) {
    let text = |s: &str| serde_json::to_string(s).unwrap();
    match value {
        Json::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                out.push_str(if i == 0 { "" } else { "," });
                compact(item, out);
            }
            out.push(']');
        }
        Json::Object(members) => {
            out.push('{');
            for (i, (key, item)) in members.iter().enumerate() {
                let comma = if i == 0 { "" } else { "," };
                write!(out, "{comma}{}:", text(key)).unwrap();
                compact(item, out);
            }
            out.push('}');
        }
        Json::String(s) => out.push_str(&text(s)),
        Json::Null => out.push_str("null"),
        Json::Bool(b) => write!(out, "{b}").unwrap(),
        Json::Number(n) => write!(out, "{n}").unwrap(),
    }
}
