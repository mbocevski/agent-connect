//! Contract vector `testdata/runtime-owner-domains.json`: the Rust runtime's
//! owner-domain checks give the verdicts the Python runtime's do
//! (`OwnerDomainChecks`: `check`, `standing`, `revoked`, `negative`,
//! `history`, `mark_told`), and fold and store each listing's history as it
//! does, call by call on the same copy of the data-directory fixture (ADR-011:
//! one database for both runtimes).

use std::path::{Path, PathBuf};

use agentconnect_core::encoding::b64;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::owner_domains::{
    self, CHECK_TTL_SECS, FAILURE_GRACE_SECS, FAILURE_NOTICE_SECS, MAX_FETCHES, RECHECK_SECS,
};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::store::owner_domains::{self as table, OwnerDomainHistory};
use agentconnect_runtime::store::{Store, running};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const TABLES: [(&str, &str); 2] = [
    ("owner_domain_fetches", "domain"),
    ("owner_domain_history", "domain, identity, directory, name"),
];

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn vectors() -> Value {
    let text = std::fs::read_to_string(testdata("runtime-owner-domains.json")).unwrap();
    serde_json::from_str(&text).unwrap()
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

/// A stored value as the vectors write it: a BLOB as `{"blob": <b64>}`.
fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        SqlValue::Blob(b) => json!({"blob": b64(b)}),
        SqlValue::Real(_) => panic!("a column these tables don't hold: {v:?}"),
    }
}

fn tables(tx: &dyn Tx) -> Value {
    let mut out = Map::new();
    for (table, order) in TABLES {
        let rows = tx
            .query(&format!("SELECT * FROM {table} ORDER BY {order}"), &[])
            .unwrap();
        let rows: Vec<Value> = rows
            .iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect();
        out.insert(table.into(), Value::Array(rows));
    }
    Value::Object(out)
}

/// A history as the Python store's dict of it.
fn history_json(h: &OwnerDomainHistory) -> Value {
    json!({
        "last_vouched_at": h.last_vouched_at,
        "last_negative_at": h.last_negative_at,
        "last_negative": h.last_negative,
        "latest_at": h.latest_at,
        "latest": h.latest,
        "revoked_told_at": h.revoked_told_at,
    })
}

fn s<'a>(a: &'a Value, key: &str) -> &'a str {
    a[key].as_str().unwrap()
}

fn n(a: &Value, key: &str) -> i64 {
    a[key].as_i64().unwrap()
}

/// One step, run as the Python ran it: its answer (and, for `history`, the
/// negative verdict it stands on).
fn run(tx: &mut dyn Tx, step: &Value) -> Result<(Value, Value), StorageError> {
    let a = &step["args"];
    let listing = || {
        (
            s(a, "domain").to_owned(),
            s(a, "identity").to_owned(),
            s(a, "directory").to_owned(),
            s(a, "name").to_owned(),
        )
    };
    Ok(match step["op"].as_str().unwrap() {
        "put_fetch" => {
            let data = a["data"].as_str().map(str::as_bytes);
            table::put_fetch(tx, s(a, "domain"), n(a, "at"), data, a["failure"].as_str())?;
            (Value::Null, Value::Null)
        }
        "told_failure" => {
            table::told_failure(tx, s(a, "domain"), n(a, "at"))?;
            (Value::Null, Value::Null)
        }
        "check" => {
            let (d, i, dir, name) = listing();
            let got = owner_domains::check(tx, &d, &i, &dir, &name, n(a, "now"))?;
            (json!(got), Value::Null)
        }
        "standing" => {
            let (d, i, dir, name) = listing();
            let got = owner_domains::standing(tx, &d, &i, &dir, &name, n(a, "now"))?;
            (json!(got), Value::Null)
        }
        "revoked" => {
            let (d, i, dir, name) = listing();
            let got = owner_domains::revoked(tx, (&d, &i, &dir, &name), n(a, "now"))?;
            (json!(got), Value::Null)
        }
        "mark_told" => {
            let (d, i, dir, name) = listing();
            owner_domains::mark_told(tx, (&d, &i, &dir, &name), a["at"].as_i64())?;
            (Value::Null, Value::Null)
        }
        "history" => {
            let (d, i, dir, name) = listing();
            let key = (d.as_str(), i.as_str(), dir.as_str(), name.as_str());
            let stored = table::history(tx, key)?;
            let seen = owner_domains::history(tx, key)?;
            (
                stored.as_ref().map_or(Value::Null, history_json),
                json!(owner_domains::negative(&seen)),
            )
        }
        "end" => (Value::Null, Value::Null),
        other => panic!("unknown step {other}"),
    })
}

#[test]
fn the_limits_are_the_pythons() {
    let v = vectors();
    let limits = &v["limits"];
    assert_eq!(limits["check_ttl_secs"], CHECK_TTL_SECS);
    assert_eq!(limits["recheck_secs"], RECHECK_SECS);
    assert_eq!(limits["failure_grace_secs"], FAILURE_GRACE_SECS);
    assert_eq!(limits["max_fetches"], MAX_FETCHES);
    assert_eq!(limits["failure_notice_secs"], FAILURE_NOTICE_SECS);
}

#[test]
fn owner_domain_checks_answer_and_store_what_the_python_does() {
    let v = vectors();
    let (_dir, store) = open();
    let steps = v["steps"].as_array().unwrap();
    for (i, step) in steps.iter().enumerate() {
        let (result, negative) = store.transaction(|tx| run(tx, step)).unwrap();
        assert_eq!(result, step["result"], "step {i}: {step}");
        if step["op"] == "history" {
            assert_eq!(negative, step["negative"], "step {i}: {step}");
        }
        if let Some(want) = step.get("tables") {
            let got = store.transaction(|tx| Ok(tables(tx))).unwrap();
            assert_eq!(&got, want, "step {i}");
        }
    }
    // Every verdict of each check is in the file.
    let seen =
        |op: &str, result: Value| steps.iter().any(|s| s["op"] == op && s["result"] == result);
    for verdict in ["vouches", "does_not_vouch", "revoked", "failed"] {
        assert!(seen("standing", json!(verdict)), "standing {verdict}");
        assert!(seen("check", json!(verdict)), "check {verdict}");
    }
    assert!(seen("check", Value::Null) && seen("standing", Value::Null));
    assert!(seen("revoked", json!(true)) && seen("revoked", json!(false)));
}

/// No history, or one the Python store would never write (a verdict it doesn't know),
/// is an error, not a guess.
#[test]
fn a_history_of_an_unknown_verdict_is_refused() {
    let (_dir, store) = open();
    let key = ("example.com", "ac:v0:x", "directory.example.org", "planner");
    store
        .transaction(|tx| {
            // No fetch has made a history: no answer, not "still vouched".
            assert!(owner_domains::revoked(tx, key, 150).is_err());
            table::put_fetch(tx, key.0, 100, None, Some("blocked"))?;
            for bad in [
                OwnerDomainHistory {
                    latest_at: Some(1),
                    latest: Some("maybe".into()),
                    ..OwnerDomainHistory::default()
                },
                OwnerDomainHistory {
                    latest_at: Some(1),
                    ..OwnerDomainHistory::default()
                },
                OwnerDomainHistory {
                    last_negative_at: Some(1),
                    last_negative: Some("vouches".into()),
                    ..OwnerDomainHistory::default()
                },
                OwnerDomainHistory {
                    last_negative_at: Some(1),
                    ..OwnerDomainHistory::default()
                },
            ] {
                table::put_history(tx, key, &bad)?;
                assert!(owner_domains::check(tx, key.0, key.1, key.2, key.3, 150).is_err());
            }
            tx.execute(
                "UPDATE owner_domain_fetches SET data = 'text' WHERE domain = ?",
                &[SqlValue::Text(key.0.into())],
            )?;
            assert!(table::fetch(tx, key.0).is_err());
            Ok(())
        })
        .unwrap();
}

const DAY: i64 = 86_400;

/// The clock was ahead by 30 days when the domain vouched, and is right
/// again at [`NOW`].
const NOW: i64 = 1_800_000_000;
const AHEAD: i64 = NOW + 30 * DAY;
const KEY: (&str, &str, &str, &str) = (
    "example.com",
    "ac:v0:5VVzLT9cVzcBcCIVq_VuwtfuXwqUzIRGErSB51BJXlY",
    "directory.example.org",
    "planner",
);

/// An owner file that vouches for `identities`.
fn vouching(identities: &[&str]) -> Vec<u8> {
    let entries: Vec<Value> = identities.iter().map(|i| json!({"identity": i})).collect();
    json!({"v": 0, "identities": entries})
        .to_string()
        .into_bytes()
}

fn check(tx: &mut dyn Tx, now: i64) -> Option<&'static str> {
    owner_domains::check(tx, KEY.0, KEY.1, KEY.2, KEY.3, now).unwrap()
}

fn standing(tx: &mut dyn Tx, now: i64) -> Option<String> {
    owner_domains::standing(tx, KEY.0, KEY.1, KEY.2, KEY.3, now).unwrap()
}

/// `identity` vouched for at [`AHEAD`], seen by the checks of that time.
fn vouched_ahead(tx: &mut dyn Tx) {
    table::put_fetch(tx, KEY.0, AHEAD, Some(&vouching(&[KEY.1])), None).unwrap();
    assert_eq!(check(tx, AHEAD), Some("vouches"));
    assert_eq!(standing(tx, AHEAD).as_deref(), Some("vouches"));
}

/// A vouch stored in the future doesn't count until a new check has
/// answered: not for a knock, nor for a decision not yet carried out.
#[test]
fn a_vouch_from_the_future_waits_for_a_new_check() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            vouched_ahead(tx);
            assert_eq!(check(tx, NOW), None);
            assert_eq!(standing(tx, NOW), None);
            table::put_fetch(tx, KEY.0, NOW, Some(&vouching(&[KEY.1])), None)?;
            assert_eq!(check(tx, NOW), Some("vouches"));
            assert_eq!(standing(tx, NOW).as_deref(), Some("vouches"));
            // With a stored time that lies ahead there is no grace for a
            // decision once a fetch fails, however recent the vouch.
            table::put_fetch(tx, KEY.0, NOW + 60, None, Some("unreachable"))?;
            assert_eq!(standing(tx, NOW + 60).as_deref(), Some("failed"));
            Ok(())
        })
        .unwrap();
}

/// An open connection that rests on [`KEY`], so that its vouch is watched.
fn connected(tx: &mut dyn Tx) {
    tx.execute(
        "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
         rule_hash, approved_at, owner_domain, directory, name) \
         VALUES ('g', ?, 'r', 'owner_domain', 'knock', 'q', 'h', ?, ?, ?, ?)",
        &[KEY.1, "", KEY.0, KEY.2, KEY.3]
            .iter()
            .enumerate()
            .map(|(i, v)| match i {
                1 => SqlValue::Integer(NOW),
                _ => SqlValue::Text((*v).into()),
            })
            .collect::<Vec<_>>(),
    )
    .unwrap();
}

/// A vouch from the future gives a new knock no grace. A connection keeps it
/// for the week that is really counted, whichever way the clock was wrong:
/// a failed fetch says nothing against it.
#[test]
fn a_vouch_from_the_future_keeps_a_connection_for_a_counted_week() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            connected(tx);
            vouched_ahead(tx);
            table::put_fetch(tx, KEY.0, NOW, None, Some("unreachable"))?;
            assert_eq!(check(tx, NOW), Some("failed"));
            assert_eq!(standing(tx, NOW).as_deref(), Some("failed"));
            running::pass(tx, NOW, 0)?;
            running::pass(tx, NOW, 60)?;
            assert!(!owner_domains::revoked(tx, KEY, NOW)?);
            running::pass(tx, NOW, 7 * DAY - 1)?;
            assert!(!owner_domains::revoked(tx, KEY, NOW)?);
            running::pass(tx, NOW, 1)?;
            assert!(owner_domains::revoked(tx, KEY, NOW)?);
            // The stored time is as it was.
            let seen = owner_domains::history(tx, KEY)?;
            assert_eq!(seen.last_vouched_at, Some(AHEAD));
            Ok(())
        })
        .unwrap();
}

/// Each vouch begins the week again, though the stored time stays the one from
/// the future; the same fetch read again doesn't.
#[test]
fn a_new_vouch_begins_the_counted_week_again() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            connected(tx);
            vouched_ahead(tx);
            running::pass(tx, NOW, 0)?;
            running::pass(tx, NOW, 0)?;
            running::pass(tx, NOW, 6 * DAY)?;
            table::put_fetch(tx, KEY.0, NOW, Some(&vouching(&[KEY.1])), None)?;
            assert_eq!(check(tx, NOW), Some("vouches"));
            running::pass(tx, NOW, 0)?;
            running::pass(tx, NOW, 0)?;
            running::pass(tx, NOW, 6 * DAY)?;
            assert_eq!(check(tx, NOW), Some("vouches"));
            let seen = owner_domains::history(tx, KEY)?;
            assert_eq!(seen.last_vouched_at, Some(AHEAD));
            assert_eq!(seen.latest_at, Some(NOW));
            table::put_fetch(tx, KEY.0, NOW + 1, None, Some("unreachable"))?;
            assert_eq!(check(tx, NOW + 1), Some("failed"));
            assert!(!owner_domains::revoked(tx, KEY, NOW + 1)?);
            running::pass(tx, NOW, DAY)?;
            assert!(owner_domains::revoked(tx, KEY, NOW + 1)?);
            Ok(())
        })
        .unwrap();
}

/// A vouch while the clock is behind isn't an old one once it is right.
#[test]
fn a_vouch_while_the_clock_is_behind_keeps_the_later_time() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            connected(tx);
            for at in [NOW, NOW - 30 * DAY] {
                table::put_fetch(tx, KEY.0, at, Some(&vouching(&[KEY.1])), None)?;
                assert_eq!(check(tx, at), Some("vouches"));
            }
            table::put_fetch(tx, KEY.0, NOW + 60, None, Some("unreachable"))?;
            assert_eq!(check(tx, NOW + 60), Some("failed"));
            assert!(!owner_domains::revoked(tx, KEY, NOW + 60)?);
            Ok(())
        })
        .unwrap();
}

/// The clock is behind, by an hour or by years, as after a boot without a
/// battery, and the fetch it makes due fails: the connection stays, and once
/// the clock is right its week is the one it had.
#[test]
fn a_clock_that_is_behind_ends_no_connection() {
    for behind in [3600, NOW - 60] {
        let (_dir, store) = open();
        store
            .transaction(|tx| {
                connected(tx);
                table::put_fetch(tx, KEY.0, NOW, Some(&vouching(&[KEY.1])), None)?;
                assert_eq!(check(tx, NOW), Some("vouches"));
                let then = NOW - behind;
                running::pass(tx, then, 0)?;
                table::put_fetch(tx, KEY.0, then, None, Some("unreachable"))?;
                assert_eq!(check(tx, then), Some("failed"));
                assert!(!owner_domains::revoked(tx, KEY, then)?, "{behind}");
                running::pass(tx, then, 3600)?;
                let grace = owner_domains::FAILURE_GRACE_SECS;
                assert!(!owner_domains::revoked(tx, KEY, NOW + grace - 1)?);
                assert!(owner_domains::revoked(tx, KEY, NOW + grace)?);
                let stands = standing(tx, NOW + 3600);
                assert_eq!(stands.as_deref(), Some("vouches"), "{behind}");
                Ok(())
            })
            .unwrap();
    }
}

/// A clock set back by a few minutes right after a fetch changes nothing: a
/// vouch four minutes ahead is fresh, and has its grace for a knock when the
/// next fetch fails. One six minutes ahead isn't and hasn't.
#[test]
fn a_vouch_a_few_minutes_ahead_still_counts() {
    let vouches = Some("vouches");
    for (ahead, counts) in [(240, true), (300, true), (301, false), (360, false)] {
        let (_dir, store) = open();
        let at = NOW + ahead;
        store
            .transaction(|tx| {
                table::put_fetch(tx, KEY.0, at, Some(&vouching(&[KEY.1])), None)?;
                assert_eq!(check(tx, at), vouches);
                assert_eq!(check(tx, NOW), vouches.filter(|_| counts), "{ahead}");
                let stands = standing(tx, NOW);
                assert_eq!(stands.as_deref(), vouches.filter(|_| counts), "{ahead}");
                table::put_fetch(tx, KEY.0, NOW + 1, None, Some("unreachable"))?;
                let now = NOW + 1;
                assert_eq!(check(tx, now), Some("failed"), "{ahead}");
                // A second later, it lies a second less ahead.
                let grace = if ahead - 1 > 300 { "failed" } else { "vouches" };
                assert_eq!(standing(tx, now).as_deref(), Some(grace), "{ahead}");
                Ok(())
            })
            .unwrap();
    }
}

/// A file that no longer names the identity counts at once, also when the
/// vouch before it has a later time.
#[test]
fn a_negative_answer_counts_against_a_vouch_a_few_minutes_ahead() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            let at = NOW + 240;
            table::put_fetch(tx, KEY.0, at, Some(&vouching(&[KEY.1])), None)?;
            assert_eq!(check(tx, at), Some("vouches"));
            table::put_fetch(tx, KEY.0, NOW, Some(&vouching(&[])), None)?;
            for now in [NOW, at, at + 1] {
                assert_eq!(standing(tx, now).as_deref(), Some("does_not_vouch"));
                assert!(owner_domains::revoked(tx, KEY, now)?);
            }
            Ok(())
        })
        .unwrap();
}

/// What the file held against the identity isn't a permission: stored in the
/// future, it stays decisive, through a failed fetch as well.
#[test]
fn a_negative_answer_from_the_future_stays() {
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            table::put_fetch(tx, KEY.0, AHEAD, Some(&vouching(&[])), None)?;
            assert_eq!(standing(tx, NOW).as_deref(), Some("does_not_vouch"));
            table::put_fetch(tx, KEY.0, NOW, None, Some("unreachable"))?;
            assert_eq!(standing(tx, NOW).as_deref(), Some("does_not_vouch"));
            assert!(owner_domains::revoked(tx, KEY, NOW)?);
            table::put_fetch(tx, KEY.0, NOW + 60, Some(&vouching(&[KEY.1])), None)?;
            assert_eq!(standing(tx, NOW + 60).as_deref(), Some("vouches"));
            Ok(())
        })
        .unwrap();
}

/// A domain last fetched in the future is due at once, for a knock that
/// waits on it and for a live connection.
#[test]
fn a_domain_fetched_in_the_future_is_due_at_once() {
    let domains = std::collections::BTreeSet::from(["example.com".to_owned()]);
    let none = std::collections::BTreeSet::new();
    let rules = [owner_domains::Rule {
        name: "r".into(),
        kind: owner_domains::OWNER_DOMAIN.into(),
        enabled: true,
        domains: vec!["example.com".into()],
    }];
    for (waiting, connected) in [(&domains, &none), (&none, &domains)] {
        for (at, due) in [
            (NOW, false),
            (NOW + 240, false),
            (NOW + 360, true),
            (AHEAD, true),
        ] {
            let fetched_at = |_: &str| Some(at);
            let got = owner_domains::due(true, &rules, waiting, connected, fetched_at, NOW);
            assert_eq!(!got.is_empty(), due, "fetched at {at}");
            let next = owner_domains::next_due(waiting, connected, fetched_at, NOW).unwrap();
            assert_eq!(next <= NOW, due, "fetched at {at}");
        }
    }
}
