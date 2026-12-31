//! What writes a vector file's expected values (`common/replay.rs`).

#[path = "common/replay.rs"]
mod replay;

use replay::{Rewritten, rewrite};
use serde_json::{Value, json};

/// Doubles `n`, and says whether it is above the limit of 10.
fn run(case: &Value) -> Value {
    let n = case["n"].as_i64().unwrap();
    json!({"twice": n * 2, "over": n > 10})
}

const OUTPUTS: [&str; 2] = ["twice", "over"];

fn file(cases: &[&str]) -> String {
    format!(
        "{{\n\"about\": \"doubling\",\n\"cases\": [\n{}\n]\n}}\n",
        cases.join(",\n")
    )
}

#[test]
fn a_file_that_is_right_keeps_every_byte() {
    // Blanks and an escape that the writer wouldn't write itself.
    let text = file(&[
        r#"{"name":"one", "n":1, "twice":2, "over":false}"#,
        r#"{"name":"\u00e9","n":11,"over":true,"twice":22}"#,
        // A known difference is never written over.
        r#"{"name":"marked","n":3,"twice":7,"over":false,"differs":"why"}"#,
    ]);
    let same = Rewritten {
        text: text.clone(),
        new: vec![],
        changed: vec![],
    };
    assert_eq!(rewrite(&text, &OUTPUTS, run), same);
}

#[test]
fn only_the_new_and_changed_cases_are_written_and_named() {
    let kept = r#"{"name":"kept", "n":1, "twice":2, "over":false}"#;
    let text = file(&[
        r#"{"name":"new","n":10}"#,
        kept,
        r#"{"over":true,"name":"changed é","n":2,"twice":4,"z":[1.50,{"b":null,"a":"é"}]}"#,
    ]);
    let written = rewrite(&text, &OUTPUTS, run);
    let want = file(&[
        r#"{"name":"new","n":10,"twice":20,"over":false}"#,
        kept,
        r#"{"over":false,"name":"changed é","n":2,"twice":4,"z":[1.5,{"b":null,"a":"é"}]}"#,
    ]);
    assert_eq!(written.text, want);
    assert_eq!(
        (written.new, written.changed),
        (vec!["new".to_owned()], vec!["changed é".to_owned()])
    );
    // Written once, it is right.
    assert_eq!(rewrite(&want, &OUTPUTS, run).text, want);
}

#[test]
#[should_panic(expected = "a case to a line")]
fn a_file_laid_out_another_way_is_refused() {
    rewrite("{\"cases\": [{\"name\":\"one\",\"n\":1}]}\n", &OUTPUTS, run);
}

#[test]
fn check_and_rewrite_refuse_a_missing_answer_and_skip_absent_pairs() {
    let empty_check = std::panic::catch_unwind(|| {
        replay::check("runtime-names.json", &["cleaned"], |_| json!({}));
    });
    assert!(empty_check.is_err(), "check must reject a vanished output");

    let recorded = file(&[r#"{"name":"one","n":1,"twice":2}"#]);
    let empty_rewrite = std::panic::catch_unwind(|| {
        rewrite(&recorded, &["twice", "optional"], |_| json!({}));
    });
    assert!(
        empty_rewrite.is_err(),
        "rewrite must reject a vanished output"
    );

    // An output absent from both the case and the answer is skipped.
    let kept = rewrite(
        &recorded,
        &["twice", "optional"],
        |c| json!({"twice": c["n"].as_i64().unwrap() * 2}),
    );
    assert_eq!(kept.text, recorded);
}
