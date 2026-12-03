//! Contract vector `testdata/runtime-retention.json`: the Rust runtime
//! keeps the Python runtime's retention limits, and trims its event and
//! attempt tables as `Engine._trim_tables` does. The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::sync::Mutex;

use agentconnect_runtime::inbound::{Failure, Kind};
use agentconnect_runtime::retention::{self, Trimmed, Trimming, trim};
use serde_json::Value;

struct Fake<'a> {
    case: &'a Value,
    calls: Mutex<Vec<String>>,
}

impl Fake<'_> {
    fn call(&self, line: String) -> Result<(), Failure> {
        let mut calls = self.calls.lock().unwrap();
        calls.push(line);
        if self.case["fail_at"].as_u64() == Some(calls.len() as u64 - 1) {
            return Err(Failure {
                kind: Kind::Transient,
                group_id: None,
                reason: "injected".into(),
            });
        }
        Ok(())
    }
}

impl Trimming for Fake<'_> {
    fn events_purge(&self, before: i64, keep: i64) -> Result<(), Failure> {
        self.call(format!("events_purge:{before}:{keep}"))
    }

    fn attempts_purge(&self, before: i64) -> Result<(), Failure> {
        self.call(format!("attempts_purge:{before}"))
    }
}

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-retention.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_limits_are_the_pythons() {
    let v = vectors();
    let limits = &v["limits"];
    for (name, ours) in [
        ("MAX_EVENT_ROWS", retention::MAX_EVENT_ROWS),
        ("RETENTION_EVERY_SECS", retention::RETENTION_EVERY_SECS),
        ("HOP_MEMORY_SECS", retention::HOP_MEMORY_SECS),
        ("DAY_SECS", retention::DAY_SECS),
        (
            "DEFAULT_EVENT_RETENTION_DAYS",
            retention::DEFAULT_EVENT_RETENTION_DAYS,
        ),
        (
            "MAX_EVENT_RETENTION_DAYS",
            retention::MAX_EVENT_RETENTION_DAYS,
        ),
        ("QUEUE_KEEP", retention::QUEUE_KEEP),
        ("FEED_KEEP", retention::FEED_KEEP),
        ("FEED_RETENTION_SECS", retention::FEED_RETENTION_SECS),
        ("HANDLED_KEEP", retention::HANDLED_KEEP),
    ] {
        assert_eq!(limits[name].as_i64(), Some(ours), "{name}");
    }
    assert_eq!(
        limits.as_object().unwrap().len(),
        10,
        "every limit is checked"
    );
}

#[test]
fn the_tables_are_trimmed_as_the_python_trims_them() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 80);
    let mut failures = 0;
    for case in cases {
        let fake = Fake {
            case,
            calls: Mutex::new(Vec::new()),
        };
        let mut trimmed = Trimmed::default();
        let days = case["days"].as_i64().unwrap();
        for (now, want) in case["steps"]
            .as_array()
            .unwrap()
            .iter()
            .zip(case["want"]["steps"].as_array().unwrap())
        {
            let before = fake.calls.lock().unwrap().len();
            let result = trim(&fake, now.as_i64().unwrap(), days, &mut trimmed);
            let calls = fake.calls.lock().unwrap()[before..].to_vec();
            let want_calls: Vec<String> = want["calls"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap().to_owned())
                .collect();
            assert_eq!(calls, want_calls, "{case}");
            assert_eq!(result.is_err(), want["failed"].as_bool().unwrap(), "{case}");
            failures += usize::from(result.is_err());
        }
    }
    assert!(failures > 10, "{failures}");
}
