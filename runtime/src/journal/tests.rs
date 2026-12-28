use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Mutex;

use agentconnect_core::clock::FakeClock;

use super::*;

/// An entry: its key, whether it is a Welcome's, and how finishing it
/// answers.
#[derive(Clone, Debug)]
struct Entry {
    key: &'static str,
    welcome: bool,
    answer: Result<(), Kind>,
}

fn entry(key: &'static str, answer: Result<(), Kind>) -> Entry {
    Entry {
        key,
        welcome: false,
        answer,
    }
}

#[derive(Default)]
struct FakeJournal {
    entries: Vec<Entry>,
    pending_fails: bool,
    /// What `fail_entry` answers.
    entry_goes: bool,
    /// What `fail_entry_bare` answers.
    bare_goes: bool,
    bare: Mutex<Vec<&'static str>>,
    finished: Mutex<Vec<&'static str>>,
    failed: Mutex<Vec<(&'static str, Cause)>>,
}

const CONTEXT: &[u8] = br#"{"env": {"v": 0, "kind": "application", "msg_id": "bQAAAAAAAAAAAAAAAAAAAA", "sender": "SenderMailbox-00000000", "group_id": "ZwAAAAAAAAAAAAAAAAAAAA", "epoch": 1}, "from_relay": true}"#;

impl Journal for FakeJournal {
    type Entry = Entry;

    fn pending(&self) -> Result<Vec<Entry>, Failure> {
        if self.pending_fails {
            return Err(Failure {
                kind: Kind::Transient,
                group_id: None,
                reason: "core".into(),
            });
        }
        Ok(self.entries.clone())
    }

    fn key(&self, entry: &Entry) -> String {
        entry.key.into()
    }

    fn welcome(&self, entry: &Entry) -> bool {
        entry.welcome
    }

    fn context<'e>(&self, _entry: &'e Entry) -> &'e [u8] {
        CONTEXT
    }

    fn finish<'a>(&'a self, entry: &'a Entry, step: Step) -> BoxFuture<'a, Result<(), Failure>> {
        assert!(matches!(step, Step::Message { .. } | Step::Welcome { .. }));
        self.finished.lock().unwrap().push(entry.key);
        let answer = entry.answer.map_err(|kind| Failure {
            kind,
            group_id: Some("g".into()),
            reason: format!("{kind:?}"),
        });
        Box::pin(async move { answer })
    }

    fn fail_entry<'a>(&'a self, entry: &'a Entry, cause: Cause) -> BoxFuture<'a, bool> {
        self.failed.lock().unwrap().push((entry.key, cause));
        let goes = self.entry_goes;
        Box::pin(async move { goes })
    }

    fn set_aside(&self, _: &Entry, _: &Failure) -> bool {
        false
    }

    fn passes_over(&self, _: &Entry) -> bool {
        false
    }

    fn fail_entry_bare<'a>(&'a self, entry: &'a Entry) -> BoxFuture<'a, bool> {
        self.bare.lock().unwrap().push(entry.key);
        let goes = self.bare_goes;
        Box::pin(async move { goes })
    }
}

#[derive(Default)]
struct FakeAttempts(RefCell<HashMap<String, i64>>);

impl Attempts for FakeAttempts {
    fn attempt(&self, key: &str, _now: i64) -> Result<i64, String> {
        let mut counts = self.0.borrow_mut();
        let n = counts.entry(key.into()).or_insert(0);
        *n += 1;
        Ok(*n)
    }

    fn count(&self, key: &str) -> Result<i64, String> {
        Ok(self.0.borrow().get(key).copied().unwrap_or(0))
    }

    fn clear(&self, key: &str) -> Result<(), String> {
        self.0.borrow_mut().remove(key);
        Ok(())
    }
}

fn run(journal: &FakeJournal, attempts: &FakeAttempts) -> Result<(), (Failure, Option<Entry>)> {
    let clock = FakeClock::default();
    let counter = Counter::new(attempts, &clock);
    counter.begin();
    futures_lite(replay(journal, &counter))
}

/// Drive a future that never waits.
fn futures_lite<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn every_entry_is_finished_and_uncounted() {
    let journal = FakeJournal {
        entries: vec![entry("e1", Ok(())), entry("e2", Ok(()))],
        ..FakeJournal::default()
    };
    let attempts = FakeAttempts::default();
    assert!(run(&journal, &attempts).is_ok());
    assert_eq!(*journal.finished.lock().unwrap(), ["e1", "e2"]);
    assert!(attempts.0.borrow().is_empty());
}

#[test]
fn an_entry_past_its_handlings_fails_alone_unreplayed() {
    let journal = FakeJournal {
        entries: vec![entry("e1", Ok(())), entry("e2", Ok(()))],
        entry_goes: true,
        ..FakeJournal::default()
    };
    let attempts = FakeAttempts::default();
    attempts
        .0
        .borrow_mut()
        .insert("e1".into(), MAX_ENTRY_ATTEMPTS);
    assert!(run(&journal, &attempts).is_ok());
    assert_eq!(*journal.failed.lock().unwrap(), [("e1", Cause::Exhausted)]);
    assert_eq!(*journal.finished.lock().unwrap(), ["e2"]);
    assert!(attempts.0.borrow().is_empty());
}

#[test]
fn an_entry_that_cant_be_failed_stays_counted() {
    let journal = FakeJournal {
        entries: vec![entry("e1", Ok(()))],
        ..FakeJournal::default()
    };
    let attempts = FakeAttempts::default();
    attempts
        .0
        .borrow_mut()
        .insert("e1".into(), MAX_ENTRY_ATTEMPTS);
    assert!(run(&journal, &attempts).is_ok());
    assert_eq!(*journal.bare.lock().unwrap(), ["e1"]);
    assert_eq!(attempts.0.borrow()["e1"], MAX_ENTRY_ATTEMPTS + 1);
}

/// An entry whose failure can't be recorded (the store refused) stays
/// counted, and the replay goes on to the next.
#[test]
fn an_entry_that_fails_alone_but_cant_be_failed_stays_counted() {
    let journal = FakeJournal {
        entries: vec![entry("e1", Err(Kind::Fails)), entry("e2", Ok(()))],
        entry_goes: false,
        ..FakeJournal::default()
    };
    let attempts = FakeAttempts::default();
    assert!(run(&journal, &attempts).is_ok());
    assert_eq!(journal.failed.lock().unwrap().len(), 1);
    assert_eq!(*journal.finished.lock().unwrap(), ["e1", "e2"]);
    assert_eq!(attempts.0.borrow()["e1"], 1, "still counted");
}

#[test]
fn an_entry_past_its_handlings_whose_failure_cant_be_recorded_is_settled_bare() {
    let journal = FakeJournal {
        entries: vec![entry("e1", Ok(())), entry("e2", Ok(()))],
        bare_goes: true,
        ..FakeJournal::default()
    };
    let attempts = FakeAttempts::default();
    attempts
        .0
        .borrow_mut()
        .insert("e1".into(), MAX_ENTRY_ATTEMPTS);
    assert!(run(&journal, &attempts).is_ok());
    assert_eq!(*journal.failed.lock().unwrap(), [("e1", Cause::Exhausted)]);
    assert_eq!(*journal.bare.lock().unwrap(), ["e1"]);
    assert_eq!(*journal.finished.lock().unwrap(), ["e2"]);
    assert!(attempts.0.borrow().is_empty());
}

#[test]
fn an_entry_that_fails_alone_is_never_settled_bare() {
    let journal = FakeJournal {
        entries: vec![entry("e1", Err(Kind::Fails))],
        bare_goes: true,
        ..FakeJournal::default()
    };
    let attempts = FakeAttempts::default();
    assert!(run(&journal, &attempts).is_ok());
    assert_eq!(journal.failed.lock().unwrap().len(), 1);
    assert!(
        journal.bare.lock().unwrap().is_empty(),
        "only past its handlings"
    );
    assert_eq!(attempts.0.borrow()["e1"], 1, "still counted");
}

#[test]
fn a_transient_failure_stops_the_replay_at_its_entry() {
    let journal = FakeJournal {
        entries: vec![entry("e1", Err(Kind::Transient)), entry("e2", Ok(()))],
        ..FakeJournal::default()
    };
    let attempts = FakeAttempts::default();
    let (failure, stopped) = run(&journal, &attempts).unwrap_err();
    assert_eq!(failure.kind, Kind::Transient);
    assert_eq!(stopped.unwrap().key, "e1");
    assert_eq!(*journal.finished.lock().unwrap(), ["e1"]);
    assert_eq!(attempts.0.borrow()["e1"], 1, "counted for the worker");
}

#[test]
fn a_failure_that_would_repeat_fails_the_entry_alone_and_the_others_go_on() {
    let journal = FakeJournal {
        entries: vec![entry("e1", Err(Kind::Fails)), entry("e2", Ok(()))],
        entry_goes: true,
        ..FakeJournal::default()
    };
    let attempts = FakeAttempts::default();
    assert!(run(&journal, &attempts).is_ok());
    let failed = journal.failed.lock().unwrap().clone();
    assert!(matches!(&failed[..], [("e1", Cause::Failed(f))] if f.kind == Kind::Fails));
    assert_eq!(*journal.finished.lock().unwrap(), ["e1", "e2"]);
    assert!(attempts.0.borrow().is_empty());
}

#[test]
fn a_welcomes_entry_is_kept_whatever_failed() {
    let mut welcome = entry("w1", Err(Kind::Fails));
    welcome.welcome = true;
    let journal = FakeJournal {
        entries: vec![welcome, entry("e2", Ok(()))],
        ..FakeJournal::default()
    };
    let attempts = FakeAttempts::default();
    let (failure, stopped) = run(&journal, &attempts).unwrap_err();
    assert_eq!(failure.kind, Kind::Kept);
    assert_eq!(stopped.unwrap().key, "w1");
    assert!(journal.failed.lock().unwrap().is_empty());
}

#[test]
fn a_core_that_cant_list_its_entries_stops_the_replay_at_none() {
    let journal = FakeJournal {
        pending_fails: true,
        ..FakeJournal::default()
    };
    let (failure, stopped) = run(&journal, &FakeAttempts::default()).unwrap_err();
    assert_eq!(failure.kind, Kind::Transient);
    assert!(stopped.is_none());
}

#[test]
fn an_entry_counted_by_the_replay_isnt_counted_again_in_the_same_frame() {
    let attempts = FakeAttempts::default();
    let clock = FakeClock::default();
    let counter = Counter::new(&attempts, &clock);
    counter.begin();
    assert_eq!(counter.count(Some("e1")), 1);
    assert_eq!(counter.count(Some("e1")), 1, "read, not counted again");
    counter.begin();
    assert_eq!(counter.count(Some("e1")), 2, "the next frame counts again");
}

#[test]
fn python_truthiness_and_str_of_context_values() {
    for (v, t) in [
        (Value::Null, false),
        (Value::Bool(true), true),
        (serde_json::json!(0), false),
        (serde_json::json!(0.0), false),
        (serde_json::json!(2), true),
        (serde_json::json!(""), false),
        (serde_json::json!("x"), true),
        (serde_json::json!([]), false),
        (serde_json::json!([1]), true),
        (serde_json::json!({}), false),
        (serde_json::json!({"a": 1}), true),
    ] {
        assert_eq!(truthy(&v), t, "{v}");
    }
    assert_eq!(py_str(None), "None");
    assert_eq!(py_str(Some(&Value::Null)), "None");
    assert_eq!(py_str(Some(&serde_json::json!(true))), "True");
    assert_eq!(py_str(Some(&serde_json::json!(false))), "False");
    assert_eq!(py_str(Some(&serde_json::json!("inv"))), "inv");
    assert_eq!(py_str(Some(&serde_json::json!(5))), "5");
    assert_eq!(py_str(Some(&serde_json::json!(2.5))), "2.5");
}

/// A journal that records what a bare settle writes: the entry's message
/// and nothing else. An entry is its context's bytes.
struct Recorded {
    writes: RefCell<Vec<Write>>,
}

impl Bare for Recorded {
    type Entry = Vec<u8>;

    fn key(&self, _: &Vec<u8>) -> String {
        "k".into()
    }

    fn welcome(&self, _: &Vec<u8>) -> bool {
        false
    }

    fn group_id<'e>(&self, _: &'e Vec<u8>) -> &'e [u8] {
        &[]
    }

    fn context<'e>(&self, entry: &'e Vec<u8>) -> &'e [u8] {
        entry
    }

    fn atomically(&self, writes: Vec<Write>) -> BoxFuture<'_, Result<(), String>> {
        self.writes.borrow_mut().extend(writes);
        Box::pin(async { Ok(()) })
    }

    fn consume(&self, _: &str, _: Option<&[u8]>) -> Result<(), String> {
        Ok(())
    }

    fn forget_join_secrets(&self) -> Result<(), String> {
        Ok(())
    }
}

/// A journalled entry settled bare is keyed by its sender as a failure
/// records it: a hostile mailbox (the relay supplies it, whoever the core
/// checked) by its digest, never as it came.
#[test]
fn a_journalled_entry_settled_bare_keys_a_hostile_sender_by_its_digest() {
    let hostile = format!("{}\nforged\u{202e}", "x".repeat(300));
    let env = serde_json::json!({"v": 0, "kind": "application", "msg_id": "m-j",
        "sender": hostile, "group_id": "g", "epoch": 0, "ct": "Y3Q"});
    let journal = Recorded {
        writes: RefCell::new(Vec::new()),
    };
    let entry = serde_json::json!({"env": env}).to_string().into_bytes();
    assert!(futures_lite(fail_entry_bare(&journal, &entry)));
    let writes = journal.writes.borrow();
    let Some(Write::RecordFailed { sender, row, .. }) = writes.first() else {
        panic!("{writes:?}")
    };
    let keyed = crate::envelope::inbox_sender(&crate::failed::sanitized(&env));
    assert_eq!((sender, row), (&keyed, &keyed));
    assert!(!sender.contains("forged"));
}

/// A stop that says nothing about its entry (nothing serves it yet, or the
/// secret store is locked) gives back the handling the replay counted: the
/// entry is replayed on every start and never fails as exhausted. Called
/// alone, with no worker to give the count back. A transient stop stays
/// counted, for the worker.
#[test]
fn a_stop_that_says_nothing_about_its_entry_is_never_counted() {
    for kind in [Kind::NotServed, Kind::WaitsUnbounded] {
        let journal = FakeJournal {
            entries: vec![entry("e1", Err(kind))],
            entry_goes: true,
            ..FakeJournal::default()
        };
        let attempts = FakeAttempts::default();
        for start in 1..=(MAX_ENTRY_ATTEMPTS + 2) {
            let (stopped, at) = run(&journal, &attempts).unwrap_err();
            assert_eq!(stopped.kind, kind, "{kind:?} start {start}");
            assert_eq!(at.map(|e| e.key), Some("e1"));
            assert_eq!(
                attempts.0.borrow().get("e1"),
                None,
                "{kind:?} start {start}"
            );
        }
        assert_eq!(
            *journal.failed.lock().unwrap(),
            [],
            "{kind:?}: never failed"
        );
    }
    let journal = FakeJournal {
        entries: vec![entry("e1", Err(Kind::Transient))],
        ..FakeJournal::default()
    };
    let attempts = FakeAttempts::default();
    assert!(run(&journal, &attempts).is_err());
    assert_eq!(
        attempts.0.borrow()["e1"],
        1,
        "a transient stop stays counted"
    );
}

/// The context of a Welcome that answers a request is read back as that, and
/// what is printed of the step names no envelope.
#[test]
fn a_return_is_read_back_from_its_context() {
    let id = |label: &str| {
        let id: [u8; 16] = agentconnect_core::Rng::for_test(label).array().unwrap();
        agentconnect_core::encoding::b64(&id)
    };
    let (group, msg_id) = (id("return/group"), id("return/message"));
    let env = serde_json::json!({"v": 0, "kind": "welcome_wrapped", "sender": id("return/ann"),
        "msg_id": msg_id, "group_id": group, "epoch": 3});
    let from = envelope::inbox_sender(&env);
    let key = envelope::journal_key(&from, &msg_id);
    let step = step(&key, &return_context(&env), true);
    let printed = format!("{step:?}");
    assert!(matches!(step, Step::Return { sender, .. } if sender == from));
    assert!(printed.starts_with("Return"), "{printed}");
    assert!(!printed.contains(&group), "{printed}");
}
