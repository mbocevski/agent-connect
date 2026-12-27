//! The Python runtime's tests of its limits, ported, and the a2a-parts
//! vectors (testdata/a2a-parts.json).

use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::rng::Rng;
use proptest::prelude::*;
use serde_json::json;

use super::*;

fn obj(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        other => panic!("not an object: {other}"),
    }
}

fn inner(kind: &str, body: Value) -> Map<String, Value> {
    Map::from_iter([("kind".to_owned(), json!(kind)), ("body".to_owned(), body)])
}

fn problem(message: &Map<String, Value>, size: usize, limits: &Limits) -> Option<&'static str> {
    content_problem(message, size, limits)
}

#[test]
fn part_kinds() {
    for (part, kind) in [
        (json!({"kind": "text", "text": "x"}), "text"),
        (json!({"text": "x"}), "text"),
        (json!({"data": {"a": 1}}), "data"),
        (json!({"file": {"uri": "x"}}), "file"),
        (json!({"raw": "AAAA"}), "file"),
        (json!({"url": "https://x"}), "file"),
        (json!({"text": "x", "data": {}}), "invalid"),
        (json!({}), "invalid"),
        (json!("text"), "invalid"),
        (json!({"text": 1}), "invalid"),
        (json!({"kind": 1, "data": {}}), "invalid"),
        (json!({"kind": "file", "raw": "x"}), "file"),
        (json!({"data": {}, "extra": 1}), "invalid"),
    ] {
        assert_eq!(part_kind(&part).as_str(), kind, "{part}");
    }
}

#[test]
fn content_problems() {
    let limits = Limits::default();
    for (message, size, expected) in [
        (
            inner(
                "a2a.message",
                json!({"parts": [{"text": "hi"}, {"data": {}}]}),
            ),
            10,
            None,
        ),
        (
            inner("a2a.message", json!({"parts": [{"file": {"uri": "x"}}]})),
            10,
            Some("part_kind"),
        ),
        (
            inner("a2a.message", json!({"parts": "x"})),
            10,
            Some("malformed"),
        ),
        (
            inner(
                "a2a.task_artifact",
                json!({"artifact": {"parts": [{"raw": "x"}]}}),
            ),
            10,
            Some("part_kind"),
        ),
        (
            inner("a2a.task_artifact", json!({"artifact": {"parts": 3}})),
            10,
            Some("malformed"),
        ),
        (
            inner("a2a.task_artifact", json!({"artifact": null})),
            10,
            None,
        ),
        (
            inner(
                "a2a.task_status",
                json!({"status": {"message": {"parts": [{"url": "u"}]}}}),
            ),
            10,
            Some("part_kind"),
        ),
        (
            inner(
                "a2a.task_status",
                json!({"status": {"message": {"parts": {}}}}),
            ),
            10,
            Some("malformed"),
        ),
        (
            inner("a2a.task_status", json!({"status": "working"})),
            10,
            None,
        ),
        (inner("a2a.agent_card", json!({"name": "x"})), 10, None),
        (inner("control.pause", json!({"reason": "human"})), 10, None),
        (inner("x.evil", json!({})), 10, Some("unknown_kind")),
        (inner("control.nope", json!({})), 10, Some("unknown_kind")),
        (
            inner("a2a.message", json!({})),
            MAX_MESSAGE_BYTES + 1,
            Some("too_large"),
        ),
        (inner("a2a.message", json!([])), 10, Some("malformed")),
    ] {
        assert_eq!(problem(&message, size, &limits), expected, "{message:?}");
    }
    let no_kind = obj(json!({"kind": 3, "body": {}}));
    assert_eq!(problem(&no_kind, 10, &limits), Some("unknown_kind"));
}

#[test]
fn a_body_the_schema_refuses_is_malformed() {
    let limits = Limits::default();
    let pause = inner("control.pause", json!({"reason": "human"}));
    assert_eq!(content_problem(&pause, 10, &limits), None);
    let smuggled = inner("control.pause", json!({"reason": "human", "text": "x"}));
    assert_eq!(content_problem(&smuggled, 10, &limits), Some("malformed"));
    let wrong = inner("control.pause", json!({"reason": 5}));
    assert_eq!(content_problem(&wrong, 10, &limits), Some("malformed"));
}

#[test]
fn a_file_part_is_held_to_its_size_when_files_are_allowed() {
    let limits = Limits {
        allow_files: true,
        max_file_bytes: 30,
        ..Limits::default()
    };
    // {"raw":"<n x>"} is n + 10 bytes.
    let at = inner("a2a.message", json!({"parts": [{"raw": "x".repeat(20)}]}));
    let over = inner("a2a.message", json!({"parts": [{"raw": "x".repeat(21)}]}));
    assert_eq!(problem(&at, 10, &limits), None);
    assert_eq!(problem(&over, 10, &limits), Some("file_too_large"));
    // Measured as the Python measures it: non-ASCII escaped, six bytes a
    // character (12 for one outside the BMP).
    let wide = inner("a2a.message", json!({"parts": [{"raw": "é".repeat(4)}]}));
    assert_eq!(problem(&wide, 10, &limits), Some("file_too_large"));
}

#[test]
fn the_size_of_a_part_is_pythons_canonical_json() {
    for (value, text) in [
        (
            json!({"b": 1, "a": [true, null, "x"]}),
            r#"{"a":[true,null,"x"],"b":1}"#,
        ),
        (
            json!({"t": "é😀\u{7f}\n\"\\"}),
            r#"{"t":"\u00e9\ud83d\ude00\u007f\n\"\\"}"#,
        ),
        (
            json!([1e16, 1.5e-7, 1e15, 0.0001, 1e-5, -0.0, 2.5]),
            "[1e+16,1.5e-07,1000000000000000.0,0.0001,1e-05,-0.0,2.5]",
        ),
        (
            json!([123_456_789_012_345_678_f64, 1e22, -3, u64::MAX]),
            "[1.2345678901234568e+17,1e+22,-3,18446744073709551615]",
        ),
        (json!("\u{8}\u{c}\r\t\u{1}"), r#""\b\f\r\t\u0001""#),
    ] {
        let mut out = String::new();
        python_canonical(&value, &mut out);
        assert_eq!(out, text);
        assert_eq!(part_size(&value), text.len());
    }
}

/// `levels` nested arrays and objects, alternating.
fn deep(levels: usize) -> Value {
    // Built by hand: `json!` with a variable serializes it, recursively.
    let mut value = json!(0);
    for n in 0..levels {
        value = if n % 2 == 1 {
            Value::Array(vec![value])
        } else {
            Value::Object(Map::from_iter([("a".to_owned(), value)]))
        };
    }
    value
}

fn deep_text(levels: usize) -> String {
    "[".repeat(levels) + &"]".repeat(levels)
}

#[test]
fn depth_is_measured_without_recursing() {
    assert!(!too_deep(&json!(1), 0));
    assert!(!too_deep(&deep(MAX_DEPTH), MAX_DEPTH));
    assert!(too_deep(&deep(MAX_DEPTH + 1), MAX_DEPTH));
    assert!(too_deep(&json!({"a": 1, "b": deep(MAX_DEPTH)}), MAX_DEPTH));
    // Far past any recursion limit; dropping it is iterative too.
    let huge = deep(100_000);
    assert!(too_deep(&huge, MAX_DEPTH));
    drop_deep(huge);
}

/// `serde_json`'s `Value` drops recursively: take a deep one apart by hand.
fn drop_deep(value: Value) {
    let mut stack = vec![value];
    while let Some(v) = stack.pop() {
        match v {
            Value::Array(list) => stack.extend(list),
            Value::Object(map) => stack.extend(map.into_iter().map(|(_, v)| v)),
            _ => {}
        }
    }
}

#[test]
fn hop_is_a_u32() {
    for (value, ok) in [
        (json!(0), true),
        (json!(U32_MAX), true),
        (json!(U32_MAX + 1), false),
        (json!(-1), false),
        (json!(true), false),
        (json!("1"), false),
        (json!(1.0), false),
    ] {
        assert_eq!(valid_hop(&value), ok, "{value}");
    }
}

#[test]
fn parse_inner_refuses_what_is_too_deep_or_not_an_object() {
    let message = json!({"kind": "a2a.message"});
    assert_eq!(
        parse_inner(message.to_string().as_bytes()),
        Some(obj(message.clone()))
    );
    assert_eq!(parse_inner(b"[]"), None);
    assert_eq!(parse_inner(b"{"), None);
    let too_deep_body = json!({"body": deep(MAX_DEPTH)});
    assert_eq!(parse_inner(too_deep_body.to_string().as_bytes()), None);
    assert_eq!(parse_inner(deep_text(200_000).as_bytes()), None);
}

#[test]
fn a_lone_surrogate_anywhere_is_refused_by_the_parser() {
    let at_depth =
        |levels: usize, leaf: &str| -> String { "[".repeat(levels) + leaf + &"]".repeat(levels) };
    let lone = r#""\ud800""#;
    for text in [
        format!(r#"{{"kind": "a2a.message", "body": {{"parts": [{{"text": {lone}}}]}}}}"#),
        r#"{"kind": "a2a.message", "body": {"parts": [{"text": "ok\udfff"}]}}"#.to_owned(),
        format!(r#"{{"kind": "a2a.message", "body": {{"parts": [{{"data": {{{lone}: 1}}}}]}}}}"#),
        format!(
            r#"{{"kind": "a2a.message", "body": {{"parts": [{{"text": "x"}}]}}, "reply_to": [{lone}]}}"#
        ),
        format!(r#"{{"kind": "a2a.message", "body": {{}}, "to": [{lone}]}}"#),
        format!(r#"{{"kind": {lone}, "body": {{}}}}"#),
        format!(r#"{{{lone}: "x", "kind": "a2a.message", "body": {{}}}}"#),
        format!(
            r#"{{"kind": "a2a.message", "body": {{"parts": [{{"data": {}}}]}}}}"#,
            at_depth(MAX_DEPTH - 4, lone)
        ),
        // A key at the deepest level an object can be.
        format!(
            r#"{{"kind": "a2a.message", "body": {{"parts": [{{"data": {}}}]}}}}"#,
            at_depth(MAX_DEPTH - 5, &format!("{{{lone}: 1}}"))
        ),
    ] {
        assert!(text.is_ascii());
        assert_eq!(parse_inner(text.as_bytes()), None, "{text}");
    }
}

#[test]
fn objects_nested_too_deep_are_malformed() {
    let mut value = json!({"a": 1});
    for _ in 0..MAX_DEPTH {
        value = json!({"a": value});
    }
    assert_eq!(inner_problem(&obj(value)), Some("malformed"));
    assert_eq!(inner_problem(&obj(json!({"a": [{"b": "😀"}]}))), None);
}

#[test]
fn a_surrogate_pair_is_a_character() {
    let text = r#"{"kind": "a2a.message", "body": {"parts": [{"text": "😀"}]}}"#;
    let message = parse_inner(text.as_bytes()).unwrap();
    assert_eq!(message["body"]["parts"][0]["text"], "\u{1f600}");
    assert_eq!(inner_problem(&message), None);
}

#[test]
fn inner_text_is_utf8() {
    let utf16: Vec<u8> = r#"{"kind": "x"}"#.encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(parse_inner(&utf16), None);
    assert_eq!(parse_inner(b"{\"kind\": \"\xed\xa0\x80\"}"), None);
}

#[test]
fn depth_is_read_from_json_text_without_parsing_it() {
    for (text, limit, deep_) in [
        (deep_text(64), 64, false),
        (deep_text(65), 64, true),
        (r#"{"a":"#.repeat(65) + "1" + &"}".repeat(65), 64, true),
        ("[[], [], [[]]]".to_owned(), 2, true),
        ("[[], [], []]".to_owned(), 2, false),
        (json!({"a": "[".repeat(1000)}).to_string(), 1, false),
        (
            json!({"a": format!("\"[[[{}", "{".repeat(10))}).to_string(),
            1,
            false,
        ),
        (
            json!({"a": format!("\\{}", "[".repeat(10))}).to_string(),
            1,
            false,
        ),
        (r#"["\\", [[[]]]]"#.to_owned(), 3, true),
        (format!("\"{}", "[".repeat(10)), 3, true),
        ("1".to_owned(), 0, false),
    ] {
        assert_eq!(
            json_too_deep(text.as_bytes(), limit),
            deep_,
            "{text} {limit}"
        );
    }
}

#[test]
fn the_depth_scan_is_linear() {
    let mib = 1 << 20;
    for text in [
        format!("\"{}", "\\\"".repeat(mib)),
        format!("\"{}", "x".repeat(2 * mib)),
        format!("[\"{}]", "\\\"".repeat(mib)),
        "\"".repeat(2 * mib),
        "\\".repeat(2 * mib),
    ] {
        let start = std::time::Instant::now();
        let _ = json_too_deep(text.as_bytes(), MAX_DEPTH);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}

#[test]
fn deep_json_is_refused_before_the_parser_runs() {
    // On a 512 KiB stack (the macOS default for a secondary thread), so a
    // parser that recursed would overflow it.
    let out = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(|| {
            let mut results = Vec::new();
            for depth in [MAX_DEPTH * 2 + 1, 4_000, 10_000, 500_000] {
                let text = format!(r#"{{"kind": "a2a.message", "x": {}}}"#, deep_text(depth));
                results.push(parse_inner(text.as_bytes()).is_none());
                results.push(matches!(
                    loads(text.as_bytes(), MAX_PAYLOAD_DEPTH),
                    Err(LoadError::TooDeep)
                ));
            }
            results
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(out.iter().all(|&refused| refused), "{out:?}");
    assert_eq!(
        loads(br#"{"a": [1]}"#, MAX_DEPTH).unwrap(),
        json!({"a": [1]})
    );
    assert!(matches!(loads(b"\xff", MAX_DEPTH), Err(LoadError::NotUtf8)));
    assert!(matches!(
        loads(b"{} x", MAX_DEPTH),
        Err(LoadError::NotJson(_))
    ));
    // At the payload limit exactly, the parser's own limit doesn't refuse it.
    assert!(loads(deep_text(MAX_PAYLOAD_DEPTH).as_bytes(), MAX_PAYLOAD_DEPTH).is_ok());
}

#[test]
fn loads_refuses_what_isnt_exact_json() {
    for text in [
        "NaN",
        "Infinity",
        "-Infinity",
        "1e400",
        "-1e400",
        "18446744073709551616",
        "-9223372036854775809",
        r#"{"n": 123456789012345678901234567890}"#,
        r#"[1, [2, {"x": -100000000000000000000}]]"#,
        r#""\ud800""#,
        r#""\udc00""#,
        r#"{"\ud800": 1}"#,
        "-0",
        r#"{"hop": -0}"#,
    ] {
        assert!(loads(text.as_bytes(), MAX_DEPTH).is_err(), "{text}");
        let inner = format!(r#"{{"kind": "a2a.message", "x": {text}}}"#);
        assert!(parse_inner(inner.as_bytes()).is_none(), "{text}");
    }
    assert!(matches!(
        loads(b"[18446744073709551616]", MAX_DEPTH),
        Err(LoadError::IntOutOfRange)
    ));
}

#[test]
fn loads_keeps_the_edges_it_can_hold() {
    for (text, want) in [
        ("18446744073709551615", json!(u64::MAX)),
        ("-9223372036854775808", json!(i64::MIN)),
        ("1e-400", json!(0.0)),
        ("-0.0", json!(-0.0)),
        ("1e20", json!(1e20)),
        (
            "12345678901234567890.5",
            json!(12_345_678_901_234_567_890.5_f64),
        ),
        (r#""\ud83d\ude00""#, json!("\u{1f600}")),
        (
            r#"{"s": "123456789012345678901234567890", "\"k": -1}"#,
            json!({"s": "123456789012345678901234567890", "\"k": -1}),
        ),
    ] {
        assert_eq!(loads(text.as_bytes(), MAX_DEPTH).unwrap(), want, "{text}");
    }
    assert!(!int_out_of_range(
        br#""no \" 99999999999999999999999 here""#
    ));
}

#[test]
fn inner_bounds() {
    let long = "x".repeat(MAX_RECIPIENT_LEN);
    let longer = "x".repeat(MAX_RECIPIENT_LEN + 1);
    let many: Vec<&str> = vec!["x"; MAX_RECIPIENTS];
    let too_many: Vec<&str> = vec!["x"; MAX_RECIPIENTS + 1];
    for (fields, expected) in [
        (json!({}), None),
        (
            json!({"hop": U32_MAX, "to": ["*"], "addressee": ["ac:v0:x"]}),
            None,
        ),
        (json!({"hop": U32_MAX + 1}), Some("malformed")),
        (json!({"hop": null}), Some("malformed")),
        (json!({"to": many}), None),
        (json!({"to": too_many}), Some("malformed")),
        (json!({"to": [long]}), None),
        (json!({"to": [longer]}), Some("malformed")),
        (json!({"to": [1]}), Some("malformed")),
        (json!({"to": "*"}), Some("malformed")),
        (json!({"addressee": many}), None),
        (json!({"addressee": too_many}), Some("malformed")),
        (json!({"addressee": [longer]}), Some("malformed")),
        // SPEC §9.3: another shape triggers nobody, and isn't malformed.
        (json!({"addressee": "x"}), None),
        (json!({"addressee": [1]}), None),
        (
            json!({"body": {"parts": [{"data": deep(MAX_DEPTH)}]}}),
            Some("malformed"),
        ),
    ] {
        let mut message = inner("a2a.message", json!({"parts": [{"text": "x"}]}));
        message.extend(obj(fields.clone()));
        assert_eq!(inner_problem(&message), expected, "{fields}");
        assert_eq!(
            problem(&message, 10, &Limits::default()),
            expected,
            "{fields}"
        );
    }
}

fn limiter(clock: &Arc<FakeClock>) -> RateLimiter {
    RateLimiter::new(clock.clone(), MAX_KEYS)
}

fn clock() -> Arc<FakeClock> {
    // 2025-01-01T00:00:00Z.
    Arc::new(FakeClock::new(Duration::from_hours(482_136)))
}

/// A recording limiter hands over what it counted, once; given back, those
/// counts leave their windows, and the rate has room again. A limiter that
/// doesn't record hands over nothing, and a count no longer in its window
/// is given back as nothing.
#[test]
fn counts_taken_are_handed_over_once_and_can_be_given_back() {
    let clock = clock();
    let limits = Limits::default();
    let mut plain = limiter(&clock);
    assert!(plain.allow("g", "a", &limits, Some("id"), "in"));
    assert!(plain.taken().is_empty(), "not recording");
    let mut rl = limiter(&clock).recording();
    assert!((0..SENDER_PER_MINUTE).all(|_| rl.allow("g", "a", &limits, Some("id"), "in")));
    let taken = rl.taken();
    assert_eq!(
        taken.len(),
        3 * SENDER_PER_MINUTE,
        "sender, group and identity windows"
    );
    assert!(rl.taken().is_empty(), "handed over once");
    assert!(!rl.allow("g", "a", &limits, Some("id"), "in"), "full");
    rl.give_back(&taken[..3]);
    assert!(
        rl.allow("g", "a", &limits, Some("id"), "in"),
        "one message's room again"
    );
    rl.forget_group("g");
    rl.give_back(&taken);
    assert!(rl.allow("g", "a", &limits, Some("id"), "in"));
}

/// A count given back is the very one taken, not the window's newest: give
/// back the older of two, and once the older would have slid out the newer
/// still holds its place, so the sender's window doesn't free early.
#[test]
fn a_count_given_back_is_the_one_taken_not_the_newest() {
    let clock = clock();
    let limits = Limits {
        sender_per_minute: 2,
        ..Limits::default()
    };
    let mut rl = limiter(&clock).recording();
    assert!(rl.allow("g", "a", &limits, None, "in"));
    let older = rl.taken();
    clock.advance(Duration::from_secs(30));
    assert!(rl.allow("g", "a", &limits, None, "in"));
    let _newer = rl.taken();
    rl.give_back(&older);
    clock.advance(Duration::from_secs(31));
    assert!(
        rl.allow("g", "a", &limits, None, "in"),
        "the newer holds one place"
    );
    assert!(
        !rl.allow("g", "a", &limits, None, "in"),
        "and only one is left"
    );
}

/// The clock was an hour ahead and is put right: a full window stays full, and
/// for a minute from then on, not an hour more.
#[test]
fn a_clock_put_back_keeps_a_full_window_for_its_length() {
    let clock = clock();
    let limits = Limits::default();
    let mut rl = limiter(&clock);
    let right = clock.now();
    clock.advance(Duration::from_hours(1));
    assert!((0..SENDER_PER_MINUTE).all(|_| rl.allow("g", "a", &limits, None, "in")));
    clock.set(right);
    assert!(!rl.allow("g", "a", &limits, None, "in"), "not reset");
    clock.advance(Duration::from_secs(59));
    assert!(!rl.allow("g", "a", &limits, None, "in"));
    clock.advance(Duration::from_secs(1));
    assert!(rl.allow("g", "a", &limits, None, "in"));
}

/// So do the messages of a drain that skip the rates.
#[test]
fn a_clock_put_back_keeps_a_drains_window_for_its_length() {
    let mut budget = DrainBudget::new(5);
    assert!(budget.take("a", 1, 13_600));
    assert!(!budget.take("a", 1, 10_000));
    assert!(!budget.take("a", 1, 10_000 + DRAIN_WINDOW_SECS - 1));
    assert!(budget.take("a", 1, 10_000 + DRAIN_WINDOW_SECS));
    // A new connection forgets the sender a window after the clock was put back.
    budget.reset(Some(9_000));
    assert!(budget.remembers("a"));
    budget.reset(Some(9_000 + DRAIN_WINDOW_SECS));
    assert!(!budget.remembers("a"));
}

/// Only what is later than now moves.
#[test]
fn none_later_keeps_the_times_that_are_past() {
    let mut times = VecDeque::from([1, 5, 8, 9]);
    none_later(&mut times, 6);
    assert_eq!(times, [1, 5, 6, 6]);
}

#[test]
fn rates_per_sender_and_group() {
    let clock = clock();
    let limits = Limits::default();
    let mut rl = limiter(&clock);
    assert!((0..SENDER_PER_MINUTE).all(|_| rl.allow("g", "a", &limits, None, "in")));
    assert!(!rl.allow("g", "a", &limits, None, "in"));
    assert!(
        rl.allow("other", "a", &limits, None, "in"),
        "groups are independent"
    );
    assert!(
        rl.allow("g", "a", &limits, None, "out"),
        "directions are independent"
    );
    clock.advance(Duration::from_secs(60));
    assert!(rl.allow("g", "a", &limits, None, "in"), "the window slides");
    // The group as a whole: 120 a minute across senders.
    let mut rl = limiter(&clock);
    for s in 0..GROUP_PER_MINUTE / SENDER_PER_MINUTE {
        let sender = format!("s{s}");
        assert!((0..SENDER_PER_MINUTE).all(|_| rl.allow("g", &sender, &limits, None, "in")));
    }
    assert!(!rl.allow("g", "fresh", &limits, None, "in"));
}

#[test]
fn all_instances_of_an_identity_share_three_times_the_rate() {
    let clock = clock();
    let limits = Limits {
        group_per_minute: 10_000,
        ..Limits::default()
    };
    let mut rl = limiter(&clock);
    let cap = SENDER_PER_MINUTE * IDENTITY_RATE_MULTIPLE;
    for i in 0..cap {
        let instance = format!("i{}", i % 4);
        assert!(
            rl.allow("g", &instance, &limits, Some("ac:v0:id"), "in"),
            "{i}"
        );
    }
    assert!(!rl.allow("g", "i9", &limits, Some("ac:v0:id"), "in"));
    assert!(rl.allow("g", "i9", &limits, Some("ac:v0:other"), "in"));
}

fn update(task: &str) -> Value {
    json!({"taskId": task, "status": {"state": "TASK_STATE_WORKING"}})
}

#[test]
fn task_updates_have_their_own_budget() {
    let clock = clock();
    let limits = Limits::default();
    let mut rl = limiter(&clock);
    let allow = |rl: &mut RateLimiter, sender: &str, kind: &str, body: &Value| {
        rl.allow_inner("g", sender, Some(kind), body, &limits, None, "in", true)
    };
    let t1 = update("t1");
    // A long stream for one task is not cut off at the message rate...
    for _ in 0..TASK_PER_MINUTE {
        assert!(allow(&mut rl, "a", "a2a.task_status", &t1));
    }
    // ...but has its own cap.
    assert!(!allow(&mut rl, "a", "a2a.task_artifact", &t1));
    // The task's first update counted as one ordinary message.
    let message = json!({"parts": []});
    for _ in 0..SENDER_PER_MINUTE - 1 {
        assert!(allow(&mut rl, "a", "a2a.message", &message));
    }
    assert!(!allow(&mut rl, "a", "a2a.message", &message));
    // A new task opens with an ordinary message, so it is held to the rate.
    assert!(!allow(
        &mut rl,
        "a",
        "a2a.task_status",
        &json!({"taskId": "t2"})
    ));
    // No taskId, a non-string one, or an oversized one: ordinary messages.
    for body in [
        json!({}),
        json!({"taskId": 7}),
        json!({"taskId": "x".repeat(MAX_TASK_ID + 1)}),
        json!("not a dict"),
    ] {
        assert!(!allow(&mut rl, "a", "a2a.task_status", &body), "{body}");
    }
    // Other senders and groups are unaffected; the window slides.
    assert!(allow(&mut rl, "b", "a2a.task_status", &t1));
    clock.advance(Duration::from_secs(61));
    assert!(allow(&mut rl, "a", "a2a.task_status", &t1));
}

#[test]
fn unrequested_task_updates_get_the_message_rate_in_windows_of_their_own() {
    let clock = clock();
    let limits = Limits::default();
    let mut rl = limiter(&clock);
    let t1 = update("t1");
    let message = json!({"parts": []});
    for n in 0..SENDER_PER_MINUTE {
        let mut body = t1.clone();
        body["n"] = json!(n);
        assert!(rl.allow_inner(
            "g",
            "a",
            Some("a2a.task_status"),
            &body,
            &limits,
            None,
            "in",
            false
        ));
    }
    assert!(!rl.allow_inner(
        "g",
        "a",
        Some("a2a.task_artifact"),
        &t1,
        &limits,
        None,
        "in",
        false
    ));
    // The sender's messages and the task budget are untouched.
    assert!(rl.allow_inner(
        "g",
        "a",
        Some("a2a.message"),
        &message,
        &limits,
        None,
        "in",
        true
    ));
    assert!(rl.allow_inner(
        "g",
        "a",
        Some("a2a.task_status"),
        &t1,
        &limits,
        None,
        "in",
        true
    ));
    // Only task updates can be unrequested.
    for _ in 0..SENDER_PER_MINUTE - 2 {
        assert!(rl.allow_inner(
            "g",
            "a",
            Some("a2a.message"),
            &message,
            &limits,
            None,
            "in",
            false
        ));
    }
}

#[test]
fn windows_are_swept_evicted_and_forgotten() {
    let clock = clock();
    let limits = Limits::default();
    let mut rl = RateLimiter::new(clock.clone(), 300);
    for i in 0..400 {
        assert!(rl.allow(&format!("g{i}"), "a", &limits, None, "in"));
    }
    // Two windows each (sender and group). A sweep runs once the map has
    // doubled since the last one, and evicts the least recently used down
    // to the cap: it never holds more than twice the cap.
    assert!(rl.size() <= 2 * 300, "{}", rl.size());
    assert!(format!("{rl:?}").starts_with("RateLimiter"));
    clock.advance(Duration::from_secs(61));
    for i in 0..SWEEP_FLOOR {
        assert!(rl.allow(&format!("h{i}"), "a", &limits, None, "in"));
    }
    // The ones that slid out went in a sweep.
    assert!(rl.size() <= 2 * 300, "{}", rl.size());
    rl.forget_group("h0");
    assert!(rl.allow("h0", "a", &limits, None, "in"));
    let before = rl.size();
    rl.forget_group("h0");
    assert_eq!(rl.size(), before - 2);
    // A window that isn't there is already forgotten.
    rl.forget(&("nobody".to_owned(), "nothing".to_owned()));
    assert_eq!(rl.size(), before - 2);
}

#[test]
fn the_drain_exemption_is_bounded_per_sender_and_in_all() {
    let mut budget = DrainBudget::new(5);
    assert_eq!(
        (0..3).map(|_| budget.take("a", 2, 0)).collect::<Vec<_>>(),
        [true, true, false]
    );
    assert_eq!(
        (0..2).map(|_| budget.take("b", 2, 0)).collect::<Vec<_>>(),
        [true, true]
    );
    assert!(budget.take("c", 2, 0));
    assert!(!budget.take("c", 2, 0), "the connection total is spent");
    budget.reset(None);
    assert!(budget.take("c", 2, 0), "a new connection has a new total");
    assert_eq!(DrainBudget::default().total, MAX_DRAIN_EXEMPT);
}

#[test]
fn a_drain_exemption_given_back_can_be_taken_again() {
    let mut budget = DrainBudget::new(2);
    assert!(budget.take("a", 1, 0));
    budget.give_back("a");
    assert!(!budget.remembers("a"), "nothing left of it");
    assert!(budget.take("a", 1, 0), "the sender's");
    assert!(budget.take("b", 1, 0), "the connection's total");
    assert!(!budget.take("c", 1, 0));
    budget.give_back("nobody");
    assert!(!budget.take("c", 1, 0), "nothing was taken for it");
}

#[test]
fn reconnecting_doesnt_refill_a_senders_drain_exemption() {
    let mut budget = DrainBudget::new(100);
    assert_eq!(
        (0..3).map(|_| budget.take("a", 2, 0)).collect::<Vec<_>>(),
        [true, true, false]
    );
    for t in [10, 600, DRAIN_WINDOW_SECS - 1] {
        budget.reset(None);
        assert!(!budget.take("a", 2, t), "{t}");
    }
    budget.reset(None);
    assert!(
        budget.take("a", 2, DRAIN_WINDOW_SECS),
        "an hour on, the exemption is back"
    );
}

#[test]
fn a_new_connection_forgets_senders_whose_window_has_passed() {
    let mut budget = DrainBudget::new(10_000);
    for i in 0..500 {
        assert!(budget.take(&format!("g/{i}"), 2, 0));
    }
    budget.reset(Some(DRAIN_WINDOW_SECS - 1));
    assert_eq!(budget.senders(), 500);
    assert!(budget.take("recent", 2, DRAIN_WINDOW_SECS - 1));
    budget.reset(Some(DRAIN_WINDOW_SECS));
    assert_eq!(budget.senders(), 1);
    assert!(budget.remembers("recent"));
    // A refused sender with nothing in its window isn't kept.
    assert!(!budget.take("none", 0, DRAIN_WINDOW_SECS));
    assert!(!budget.remembers("none"));
}

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/a2a-parts.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn parts_from_the_a2a_parts_vectors() {
    let v = vectors();
    let limits = Limits {
        allow_files: true,
        ..Limits::default()
    };
    for case in v["valid"].as_array().unwrap() {
        assert_eq!(part_kind(&case["part"]).as_str(), case["kind"], "{case}");
        let message = inner("a2a.message", json!({"parts": [case["part"]]}));
        assert_eq!(problem(&message, 10, &limits), None, "{case}");
    }
    for case in v["invalid"].as_array().unwrap() {
        assert_eq!(
            part_kind(&case["part"]),
            PartKind::Invalid,
            "{}",
            case["why"]
        );
        let message = inner("a2a.message", json!({"parts": [case["part"]]}));
        assert_eq!(
            problem(&message, 10, &limits),
            Some("malformed"),
            "{}",
            case["why"]
        );
    }
}

/// A random JSON value whose strings are full of brackets, quotes,
/// backslashes and non-ASCII, at most `levels` deep.
fn value_strategy() -> impl Strategy<Value = Value> {
    let text = proptest::collection::vec(
        prop::sample::select(vec![
            '"', '\\', '[', ']', '{', '}', ',', ':', 'a', ' ', '\n', 'é', '😀',
        ]),
        0..12,
    )
    .prop_map(|chars| chars.into_iter().collect::<String>());
    let leaf = prop_oneof![
        text.clone().prop_map(Value::String),
        Just(json!(1)),
        Just(Value::Null),
        Just(json!(true)),
    ];
    leaf.prop_recursive(10, 64, 3, move |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..3).prop_map(Value::Array),
            proptest::collection::vec((text.clone(), inner), 0..3)
                .prop_map(|kv| Value::Object(kv.into_iter().collect())),
        ]
    })
}

fn depth_of(v: &Value) -> usize {
    match v {
        Value::Array(list) => 1 + list.iter().map(depth_of).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(depth_of).max().unwrap_or(0),
        _ => 0,
    }
}

proptest! {
    #[test]
    fn the_depth_scan_agrees_with_the_parser(v in value_strategy(), ascii in any::<bool>()) {
        let text = if ascii {
            let mut out = String::new();
            python_canonical(&v, &mut out);
            out
        } else {
            v.to_string()
        };
        let d = depth_of(&v);
        for limit in [d.saturating_sub(1), d, d + 1] {
            prop_assert_eq!(json_too_deep(text.as_bytes(), limit), d > limit, "{} {}", limit, text);
            prop_assert_eq!(too_deep(&v, limit), d > limit);
        }
        prop_assert_eq!(loads(text.as_bytes(), d).unwrap(), v);
    }

    #[test]
    fn a_rate_window_never_counts_past_its_limit(sends in 1usize..200, step_ms in 0u64..2000) {
        let clock = clock();
        let limits = Limits::default();
        let mut rl = limiter(&clock);
        let mut times: Vec<u64> = Vec::new();
        for _ in 0..sends {
            let now = clock.unix_millis();
            if rl.allow("g", "a", &limits, None, "in") {
                times.push(now);
            }
            let window: Vec<_> = times.iter().filter(|&&t| t + 60_000 > now).collect();
            prop_assert!(window.len() <= SENDER_PER_MINUTE);
            clock.advance(Duration::from_millis(step_ms));
        }
    }
}

#[test]
fn a_seeded_rng_is_available_to_tests() {
    // The property tests above use proptest's own seed; deterministic
    // values elsewhere come from the run's seed.
    assert_eq!(
        Rng::for_test("limits").array::<4>().unwrap(),
        Rng::for_test("limits").array::<4>().unwrap()
    );
}

#[test]
fn floats_read_back_exactly_as_python_reads_them() {
    // The parser rounds correctly (`serde_json`'s `float_roundtrip`), as
    // Python's does: the shortest text of a float reads back as that float.
    let text = "-96507956073662.19";
    let parsed = loads(text.as_bytes(), MAX_DEPTH).unwrap();
    assert_eq!(
        parsed.as_f64().unwrap().to_bits(),
        text.parse::<f64>().unwrap().to_bits()
    );
    assert_eq!(part_size(&parsed), text.len());
}
