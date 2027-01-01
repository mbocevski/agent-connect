//! Contract vector `testdata/runtime-tier-budget.json`: a restricted tier's
//! daily budgets (ADR-007 Decision 6) decide as the Python runtime's do. Each
//! step runs the safety policy's `admit` or `outbound` with the budgets of
//! `agentconnect_runtime::budget` over a copy of the data-directory fixture's
//! store, on a fake clock that crosses days, and must give the same decision,
//! the same `tier_budget_exhausted` notices, and the same budgets and notice
//! markers as stored.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::clock::{Clock, FakeClock};
use agentconnect_runtime::budget::{BudgetHost, tier_budget};
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::limits::{MAX_KEYS, RateLimiter};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue};
use agentconnect_runtime::policy::{Budgeted, Decision, Inbound, Outbound, Policy, Settings};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::send::Stop;
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::budgets::{self, Item};
use agentconnect_runtime::tier::{clamp_settings, restricted_limits};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const GROUP: &str = "fIdXQ_h9VnIUKzSKeIp6xw";

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn open() -> (tempfile::TempDir, Store<SqlCipherStorage>) {
    let dir = tempfile::tempdir().unwrap();
    for name in ["mls.sqlite3", "daemon.sqlite3"] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let data = DataDir::open(dir.path(), &keys).unwrap();
    (dir, Store::new(data.daemon))
}

struct Host<'a> {
    store: &'a Store<SqlCipherStorage>,
    clock: Arc<FakeClock>,
    limits: Option<BTreeMap<&'static str, i64>>,
    rule: String,
    calls: RefCell<Vec<String>>,
}

fn stop(e: impl std::fmt::Debug) -> Stop {
    Stop::Error(format!("{e:?}"))
}

impl BudgetHost for Host<'_> {
    fn now(&self) -> i64 {
        i64::try_from(self.clock.unix_millis() / 1000).unwrap()
    }

    fn tier_limits(&self, group_id: &str) -> Result<Option<BTreeMap<&'static str, i64>>, Stop> {
        Ok(self.limits.clone().filter(|_| group_id == GROUP))
    }

    fn tier_rule(&self, _group_id: &str) -> Result<String, Stop> {
        Ok(self.rule.clone())
    }

    fn take(&self, items: &[Item], day: i64) -> Result<bool, Stop> {
        self.store
            .transaction(|tx| budgets::take(tx, items, day))
            .map_err(stop)
    }

    fn kv_get(&self, key: &str) -> Result<Option<String>, Stop> {
        self.store.kv_get(key).map_err(stop)
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), Stop> {
        self.store.kv_set(key, value).map_err(stop)
    }

    fn exhausted(&self, group_id: &str, cause: &str, data: &Value) -> Result<(), Stop> {
        let data = pyjson::dumps(&pyjson::loads(data.to_string().as_bytes(), 8).unwrap());
        let mut calls = self.calls.borrow_mut();
        calls.push(format!(
            "record:{group_id}:tier_budget_exhausted:{cause}:{data}"
        ));
        calls.push(r#"notify:[{"kind": "tier_budget_exhausted"}]"#.into());
        Ok(())
    }
}

fn tables(store: &Store<SqlCipherStorage>) -> (Value, Value) {
    let cell = |v: &SqlValue| match v {
        SqlValue::Integer(i) => json!(i),
        SqlValue::Text(t) => json!(t),
        other => panic!("{other:?}"),
    };
    store
        .transaction(|tx| {
            let budgets = tx.query("SELECT key, day, used FROM tier_budgets ORDER BY key", &[])?;
            let told = tx.query(
                "SELECT key, value FROM kv WHERE key LIKE 'tier/exhausted/%' ORDER BY key",
                &[],
            )?;
            let rows = |rows: Vec<Vec<SqlValue>>| {
                Value::Array(
                    rows.iter()
                        .map(|r| Value::Array(r.iter().map(cell).collect()))
                        .collect(),
                )
            };
            Ok((rows(budgets), rows(told)))
        })
        .unwrap()
}

fn verdict(d: &Decision) -> Value {
    json!([d.verdict.as_str(), d.reason])
}

#[test]
fn the_tier_budgets_decide_as_the_python_does() {
    let text = std::fs::read_to_string(testdata("runtime-tier-budget.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let sequences = v["sequences"].as_array().unwrap();
    assert!(sequences.len() >= 30);
    let (_dir, store) = open();
    for (n, seq) in sequences.iter().enumerate() {
        store
            .transaction(|tx| {
                tx.execute("DELETE FROM tier_budgets", &[])?;
                tx.execute("DELETE FROM kv WHERE key LIKE 'tier/exhausted/%'", &[])
            })
            .unwrap();
        // The Python fake clock's start, 2025-01-01T00:00:00Z.
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let mut limiter = RateLimiter::new(clock.clone(), MAX_KEYS);
        let raw: Json = pyjson::loads(seq["limits"].to_string().as_bytes(), 8).unwrap();
        let limits = restricted_limits(Some(&raw)).unwrap();
        let tier = seq["tier"].as_bool().unwrap();
        let settings = if tier {
            clamp_settings(&Settings::default(), &limits)
        } else {
            Settings::default()
        };
        let host = Host {
            store: &store,
            clock: clock.clone(),
            limits: tier.then_some(limits),
            rule: seq["rule"].as_str().unwrap().into(),
            calls: RefCell::default(),
        };
        for (i, step) in seq["steps"].as_array().unwrap().iter().enumerate() {
            clock.advance(Duration::from_millis(step["advance_ms"].as_u64().unwrap()));
            host.calls.borrow_mut().clear();
            let inner = step["inner"].as_object().unwrap().clone();
            let size = usize::try_from(step["size"].as_u64().unwrap()).unwrap();
            let mut budget = |m: Budgeted<'_>| tier_budget(&host, m).unwrap();
            let mut policy = Policy::new(&settings, &mut limiter).with_budget(&mut budget);
            let decided = if step["op"] == "admit" {
                let m = Inbound {
                    group_id: GROUP.into(),
                    sender: step["sender"].as_str().unwrap().into(),
                    instance: step["instance"].as_str().unwrap().into(),
                    inner,
                    size,
                    owner: None,
                    hop: 0,
                    max_turns: 20,
                    addressed: true,
                    replayed: step["replayed"].as_bool().unwrap(),
                    name_card: false,
                    card_changed: false,
                    card_held: false,
                    card_problem: String::new(),
                    requested: step["requested"].as_bool().unwrap(),
                    progress: false,
                    trigger: false,
                    admitted: false,
                };
                policy
                    .admit(&m, &mut || false)
                    .map_or(Value::Null, |d| verdict(&d))
            } else {
                let m = Outbound {
                    group_id: GROUP.into(),
                    sender: "ac:v0:me".into(),
                    instance: step["instance"].as_str().unwrap().into(),
                    inner,
                    size,
                    internal: step["internal"].as_bool().unwrap(),
                    grant: false,
                    trigger: false,
                };
                verdict(&policy.outbound(&m, &mut |_| None))
            };
            let at = format!("sequence {n} step {i}: {step}");
            assert_eq!(decided, step["decided"], "{at}");
            assert_eq!(json!(host.calls.borrow().clone()), step["calls"], "{at}");
            let (budgets, told) = tables(&store);
            assert_eq!(budgets, step["budgets"], "{at}");
            assert_eq!(told, step["told"], "{at}");
        }
    }
}

#[test]
fn the_vectors_reach_the_boundary_and_the_rollover() {
    let text = std::fs::read_to_string(testdata("runtime-tier-budget.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let steps: Vec<&Value> = v["sequences"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| s["steps"].as_array().unwrap())
        .collect();
    for (verdict, reason) in [
        ("drop", "tier_budget"),
        ("drop", "rate_limited"),
        ("deliver", ""),
    ] {
        assert!(
            steps
                .iter()
                .any(|s| s["decided"] == json!([verdict, reason])),
            "{reason}"
        );
    }
    assert!(
        steps
            .iter()
            .any(|s| !s["calls"].as_array().unwrap().is_empty())
    );
    assert!(steps.iter().any(|s| s["advance_ms"] == 86_400_000));
}

/// Uses stored while the clock was ahead count on the day it is put right:
/// they neither give that day a fresh budget nor stay for the day they were
/// stored with, whether the message fits or not.
#[test]
fn uses_stored_for_a_future_day_count_today() {
    let (_dir, store) = open();
    let item = |key: &str, limit: i64| Item {
        key: key.into(),
        amount: 1,
        limit,
    };
    let took = |items: &[Item], day: i64| store.transaction(|tx| budgets::take(tx, items, day));
    let both = |limit: i64| [item("a", limit), item("b", 9)];
    assert_eq!(took(&both(2), 40), Ok(true));
    assert_eq!(took(&both(2), 10), Ok(true), "one was left");
    assert_eq!(tables(&store).0, json!([["a", 10, 2], ["b", 10, 2]]));
    // A refused message moves them as well, all of its budgets.
    assert_eq!(took(&both(3), 40), Ok(true), "a day ahead is a new one");
    assert_eq!(took(&both(1), 11), Ok(false), "used up today");
    assert_eq!(tables(&store).0, json!([["a", 11, 1], ["b", 11, 1]]));
    assert_eq!(took(&both(1), 12), Ok(true), "and starts again tomorrow");
}

#[test]
fn a_budget_last_used_before_a_day_is_forgotten() {
    let (_dir, store) = open();
    let item = |key: &str| Item {
        key: key.into(),
        amount: 1,
        limit: 9,
    };
    store
        .transaction(|tx| {
            assert!(budgets::take(tx, &[item("old")], 10)?);
            assert!(budgets::take(tx, &[item("new")], 12)?);
            budgets::purge(tx, 12)
        })
        .unwrap();
    let (rows, _) = tables(&store);
    assert_eq!(rows, json!([["new", 12, 1]]));
}

#[test]
fn a_corrupt_total_near_the_top_of_i64_is_over_the_limit() {
    let (_dir, store) = open();
    let taken = store
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO tier_budgets (key, day, used) VALUES ('sends/g', 7, ?)",
                &[SqlValue::Integer(i64::MAX)],
            )?;
            let item = Item {
                key: "sends/g".into(),
                amount: 1,
                limit: 100,
            };
            budgets::take(tx, &[item], 7)
        })
        .unwrap();
    assert!(!taken);
    let (rows, _) = tables(&store);
    assert_eq!(rows, json!([["sends/g", 7, i64::MAX]]));
}
