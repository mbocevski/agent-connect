//! What a person hears of a database that can't work.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentconnect_core::commit_check::COMMIT;
use serde_json::Value;

use super::*;
use crate::log::{Collector, Record};
use crate::node::api::Caller;
use crate::node::test_support::node_on;
use crate::platform::{FakeClock, ManualTimer, NativeTransport, SqlValue};

const IOERR: i32 = 10;
const CORRUPT: i32 = 11;
const FULL: i32 = 13;

type Paced = Node<NativeTransport, ManualTimer>;

struct World {
    _dir: tempfile::TempDir,
    clock: Arc<FakeClock>,
    node: Paced,
}

fn world() -> World {
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (dir, node, _) = node_on(Arc::clone(&clock), timer);
    World {
        _dir: dir,
        clock,
        node,
    }
}

impl World {
    /// The databases the status names, with what it says of each.
    fn status(&self) -> Vec<(String, String)> {
        let status = Value::from(&self.node.status(&Caller::Agent).unwrap());
        let list = status.get("databases_unusable").and_then(Value::as_array);
        list.into_iter()
            .flatten()
            .map(|d| {
                assert!(d["help"].as_str().is_some_and(|h| h.len() > 10), "{d}");
                let text = |k: &str| d[k].as_str().unwrap().to_owned();
                (text("database"), text("problem"))
            })
            .collect()
    }

    /// The `database_unusable` events: file, problem and failures.
    fn events(&self) -> Vec<(String, String, i64)> {
        query_events(&self.node, "database_unusable")
            .iter()
            .map(|d| {
                let text = |k: &str| d[k].as_str().unwrap().to_owned();
                (
                    text("database"),
                    text("problem"),
                    d["failures"].as_i64().unwrap(),
                )
            })
            .collect()
    }

    fn core_fails_once(&self, code: i32) {
        let databases = self.node.databases().unwrap();
        databases.core_faults().fail(COMMIT, code);
        let client = databases.client().lock().unwrap();
        client.try_a_write().unwrap_err();
    }

    fn heal(&self) {
        let databases = self.node.databases().unwrap();
        databases
            .both_faults()
            .into_iter()
            .for_each(StoreFaults::heal);
    }
}

fn query_events(node: &Paced, kind: &str) -> Vec<Value> {
    let sql = format!("SELECT data FROM events WHERE type = '{kind}' ORDER BY seq");
    node.tx(|tx| tx.query(&sql, &[]))
        .unwrap()
        .into_iter()
        .map(|row| match &row[0] {
            SqlValue::Text(text) => serde_json::from_str(text).unwrap(),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// The core's database fails and the runtime's own works: the status answers
/// and names it. It does so until something could be written there again,
/// which the status itself tries, once a minute at most.
#[test]
fn the_status_names_a_database_it_can_do_without() {
    let w = world();
    assert_eq!(w.status(), []);
    w.core_fails_once(FULL);
    let full = [("mls.sqlite3".to_owned(), "the disk is full".to_owned())];
    assert_eq!(w.status(), full);
    w.heal();
    assert_eq!(w.status(), full, "not tried again within a minute");
    w.clock.advance(TRY_EVERY);
    assert_eq!(w.status(), []);
}

/// A page is damaged that only one group needs. That the others write proves
/// nothing, so the status goes on naming the file until nothing has failed
/// for a while.
#[test]
fn a_write_elsewhere_doesnt_mend_a_damaged_page() {
    let w = world();
    let databases = w.node.databases().unwrap();
    let damaged = || {
        w.core_fails_once(CORRUPT);
        databases.core_faults().heal();
    };
    let write = || databases.client().lock().unwrap().try_a_write().unwrap();
    let names = [(
        "mls.sqlite3".to_owned(),
        "the file is damaged or can't be read".to_owned(),
    )];
    damaged();
    for _ in 0..4 {
        write();
        assert_eq!(w.status(), names);
        w.clock.advance(MENDED_AFTER / 2);
        damaged();
    }
    write();
    assert_eq!(w.status(), names);
    w.clock.advance(MENDED_AFTER);
    assert_eq!(w.status(), []);
}

/// However often somebody asks, the human hears once, and an hour later once
/// more with the number of failures since.
#[test]
fn a_failing_database_is_told_once_an_hour() {
    let w = world();
    for _ in 0..50 {
        w.core_fails_once(IOERR);
        w.node.tell_unusable();
    }
    let event = |n| ("mls.sqlite3".to_owned(), "disk I/O error".to_owned(), n);
    assert_eq!(w.events(), [event(1)]);
    w.clock.advance(TELL_EVERY);
    w.node.tell_unusable();
    let events = w.events();
    assert_eq!(events.len(), 2);
    assert!(events[1].2 >= 49, "{events:?}");
}

/// The runtime's own database can't take the event of its own failure: it is
/// recorded once it can.
#[test]
fn the_event_waits_until_it_can_be_recorded() {
    let w = world();
    let databases = w.node.databases().unwrap();
    databases.store().faults().fail("", IOERR);
    w.node.status(&Caller::Agent).unwrap_err();
    w.node.tell_unusable();
    w.heal();
    assert_eq!(w.events(), []);
    w.node.tell_unusable();
    assert_eq!(w.events(), [], "tried again a minute later");
    w.clock.advance(TRY_EVERY);
    w.node.tell_unusable();
    let events = w.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, "daemon.sqlite3");
    assert_eq!(w.status(), []);
}

/// Every hour a node that gets nothing counts its running time, which can
/// write to a database that works again. What was wrong with it is told as it
/// was, not as something nobody knows any more.
#[test]
fn what_was_wrong_is_told_before_the_hourly_count_writes() {
    let w = world();
    let now = SqlValue::Integer(w.node.now_secs() + 86_400);
    let from_the_future = "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, \
         request_id, rule_hash, approved_at) VALUES ('g', 'i', 'r', 'pinned', 'join', 'q', 'h', ?)";
    w.node.tx(|tx| tx.execute(from_the_future, &[now])).unwrap();
    let mut worker = std::pin::pin!(w.node.online_worker());
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(worker.as_mut().poll(&mut context).is_pending());
    w.node.databases().unwrap().store().faults().fail("", FULL);
    w.node.status(&Caller::Agent).unwrap_err();
    w.heal();
    w.node.timer.advance(Duration::from_hours(1));
    assert!(worker.as_mut().poll(&mut context).is_pending());
    let counted = "SELECT 1 FROM kv WHERE key = 'future-times'";
    let counted = w.node.tx(|tx| tx.query(counted, &[])).unwrap();
    assert_eq!(counted.len(), 1, "the count wrote");
    let events = w.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1, "the disk is full");
}

/// The disk was full for a moment, and something is saved before anybody tells
/// of it: the human hears what it was, when, and that it is over.
#[test]
fn a_failure_that_is_over_is_told_as_it_was() {
    let w = world();
    let failed_at = w.node.now_secs();
    w.core_fails_once(FULL);
    w.heal();
    w.clock.advance(Duration::from_mins(20));
    let databases = w.node.databases().unwrap();
    databases.client().lock().unwrap().try_a_write().unwrap();
    assert_eq!(w.status(), []);
    w.node.tell_unusable();
    let told = query_events(&w.node, "database_unusable");
    assert_eq!(
        told,
        [serde_json::json!({
            "database": "mls.sqlite3",
            "problem": "the disk is full",
            "help": "It works again. See that the disk doesn't fill up once more.",
            "failures": 1,
            "over": true,
            "failed_at": failed_at,
        })]
    );
}

/// As an ordinary message does: the runtime's own database fails, and the next
/// thing saved in it clears the failure.
#[test]
fn an_ordinary_write_doesnt_take_the_reason_away() {
    let w = world();
    let databases = w.node.databases().unwrap();
    databases.store().faults().fail("", FULL);
    w.node.tx(|tx| kv::set(tx, "k", "1")).unwrap_err();
    w.heal();
    let sent = Json::from(&serde_json::json!({"text": "hi"}));
    w.node.emit_event(None, "noted", None, &sent).unwrap();
    assert_eq!(databases.store().faults().trouble(), None, "it was cleared");
    w.node.tell_unusable();
    let told = &query_events(&w.node, "database_unusable")[0];
    assert_eq!(told["problem"], "the disk is full");
    assert_eq!(told["over"], true);
}

/// A failure that still goes on is told as such, with what helps now.
#[test]
fn a_failure_that_goes_on_isnt_told_as_over() {
    let w = world();
    w.core_fails_once(FULL);
    w.node.tell_unusable();
    assert_eq!(
        query_events(&w.node, "database_unusable"),
        [serde_json::json!({
            "database": "mls.sqlite3",
            "problem": "the disk is full",
            "help": "Free some disk space: it goes on by itself then.",
            "failures": 1,
        })]
    );
}

/// The log has the file, the problem in the runtime's own words and the number
/// of failures, and nothing else: no path, and nothing that `SQLite` said.
#[test]
fn the_log_names_the_file_and_the_problem() {
    let w = world();
    w.core_fails_once(FULL);
    let records = Arc::new(Mutex::new(Vec::<Record>::new()));
    let kept = Arc::clone(&records);
    let collector = Collector::new(tracing::Level::WARN, move |r| kept.lock().unwrap().push(r));
    tracing::subscriber::with_default(collector, || {
        w.node.tell_unusable();
        w.node.tell_unusable();
    });
    let records = std::mem::take(&mut *records.lock().unwrap());
    let told: Vec<_> = records
        .into_iter()
        .filter(|r| r.event == "database_unusable")
        .map(|r| (r.level, r.fields))
        .collect();
    let fields = [
        ("database", serde_json::json!("mls.sqlite3")),
        ("problem", serde_json::json!("the disk is full")),
        ("count", serde_json::json!(1)),
    ]
    .map(|(name, value)| (name.to_owned(), value));
    assert_eq!(told, [(tracing::Level::WARN, fields.to_vec())]);
}

/// A call or a frame can come as the runtime stops, when its databases are
/// closed already: the failure before says nothing of them any more.
#[tokio::test]
async fn a_stopped_runtime_blames_no_database() {
    let w = world();
    w.core_fails_once(FULL);
    assert_eq!(w.node.unusable_now().len(), 1);
    let file = ("database".to_owned(), Json::String("mls.sqlite3".into()));
    assert_eq!(w.node.blamed()[0], file);
    w.node.stop().await;
    assert!(w.node.databases().is_none());
    w.node.tell_unusable();
    assert_eq!(w.node.unusable_now(), []);
    assert_eq!(w.node.blamed(), []);
}

/// Every text is the runtime's own: a file's name and no path, in a sentence.
#[test]
fn each_problem_has_a_sentence() {
    for trouble in [
        Trouble::Full,
        Trouble::Io,
        Trouble::Damaged,
        Trouble::Refused,
        Trouble::Busy,
        Trouble::Moved,
        Trouble::Other,
    ] {
        for file in FILES {
            let said = Unusable { file, trouble }.sentence();
            assert!(said.starts_with(&format!("{file} can't be used: ")));
            assert!(
                said.ends_with('.') && !said.replace("I/O", "").contains(['/', '\n']),
                "{said}"
            );
        }
    }
}

/// In a browser every problem has words for a web page. Whoever is told of
/// storage or damage is told as well not to clear the site's data, which is
/// how one frees storage there, and which deletes the member.
#[test]
fn a_browser_is_told_nothing_of_disks_and_directories() {
    for trouble in [
        Trouble::Full,
        Trouble::Io,
        Trouble::Damaged,
        Trouble::Refused,
        Trouble::Busy,
        Trouble::Moved,
        Trouble::Other,
    ] {
        let unusable = Unusable {
            file: FILES[0],
            trouble,
        };
        let help = unusable.help(Place::Browser);
        let over = Over::help(trouble, Place::Browser);
        let said = format!("{}. {help} {over}", unusable.problem(Place::Browser)).to_lowercase();
        for word in [
            "disk",
            "director",
            "permission",
            "owner",
            "program",
            "runtime",
        ] {
            assert!(!said.contains(word), "{trouble:?}: {said}");
        }
        assert_eq!(
            help.contains("Don't clear this site's data"),
            trouble != Trouble::Busy,
            "{trouble:?}"
        );
        // Only of what a node in a browser gets over, as its tests show.
        assert_eq!(
            help.contains("by itself"),
            matches!(trouble, Trouble::Full | Trouble::Io),
            "{trouble:?}"
        );
        assert_ne!(help, unusable.help(Place::Native));
        // Once it is over, a tip to make room is the one that leads there.
        assert!(over.starts_with("It works again"));
        assert_eq!(
            over.contains("Don't clear this site's data"),
            matches!(trouble, Trouble::Full | Trouble::Io),
            "{trouble:?}"
        );
    }
}
