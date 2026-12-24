use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::encoding::b64;

use super::*;
use crate::node::test_support::{
    core_store, let_core_delete, node_on, open_at, refuse_core_delete,
};
use crate::platform::{Action, ManualTimer, NativeTransport};
use crate::settle::Settle;

type Timed = Node<NativeTransport, ManualTimer>;

type Place = fn(&World);

/// A node over the data-directory fixture, in one group that is over.
struct World {
    dir: tempfile::TempDir,
    clock: Arc<FakeClock>,
    timer: Arc<ManualTimer>,
    node: Arc<Timed>,
    group: String,
}

fn sql(node: &Timed, sql: &str) {
    node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
}

/// Let the timer's task run until it waits.
async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

impl World {
    fn new() -> Self {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (dir, node, group) = node_on(Arc::clone(&clock), Arc::clone(&timer));
        sql(&node, "UPDATE groups SET status = 'left'");
        Self {
            dir,
            clock,
            timer,
            node: Arc::new(node),
            group,
        }
    }

    /// The core's store refuses to delete a group from now on.
    fn stuck(&self) {
        refuse_core_delete(self.dir.path(), &*self.node.keys);
    }

    fn unstuck(&self) {
        let_core_delete(self.dir.path(), &*self.node.keys);
    }

    fn held(&self) -> bool {
        let gid = b64_decode(&self.group, "group").unwrap();
        let databases = self.node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        client.load_group(&gid).unwrap().is_some()
    }

    fn noted(&self) -> Vec<String> {
        self.node.tx(|tx| noted(tx)).unwrap().into_iter().collect()
    }

    fn run(&self) -> tokio::task::JoinHandle<()> {
        let node = Arc::clone(&self.node);
        tokio::spawn(async move { node.erase_timer().await })
    }

    /// The node stopped, and another started over its data directory.
    fn restarted(mut self) -> Self {
        drop(Arc::into_inner(self.node).expect("nothing else holds the node"));
        let node = open_at(
            self.dir.path(),
            Arc::clone(&self.clock),
            Arc::clone(&self.timer),
        );
        self.node = Arc::new(node.unwrap());
        self
    }
}

/// Every place that erases a group whose row says it is over: what fails
/// there is noted, and the running node erases it once it can, with no
/// restart, no frame and no connection.
#[tokio::test]
async fn what_couldnt_be_erased_is_erased_later() {
    let places: [(&str, Place); 3] = [
        ("a group gone", |w| w.node.forget_group(&w.group)),
        ("a start", |w| w.node.recover()),
        ("a message settled", |w| {
            let gid = b64_decode(&w.group, "group").unwrap();
            Settle::delete_group(&*w.node, &gid);
        }),
    ];
    for (place, erase) in places {
        let w = World::new();
        let timer = w.run();
        settle().await;
        w.stuck();
        erase(&w);
        assert!(w.held(), "{place}");
        assert_eq!(w.noted(), [w.group.as_str()], "{place}");
        settle().await;
        assert!(w.held(), "{place}: still stuck");
        w.unstuck();
        settle().await;
        assert!(w.held(), "{place}: not before the pause is over");
        w.timer.advance(Duration::from_secs(2));
        settle().await;
        assert!(!w.held(), "{place}");
        assert_eq!(w.noted(), Vec::<String>::new(), "{place}");
        timer.abort();
    }
}

/// A test can hold the timer still: its first pass fails at the failpoint,
/// and the group stays, noted, until the pause is over.
#[tokio::test]
async fn a_pass_failed_at_its_failpoint_leaves_the_group_until_the_next() {
    let w = World::new();
    w.node.tx(|tx| note(tx, &w.group, true)).unwrap();
    let points = w.node.failpoints_for_tests();
    points.arm("erase.before_core", Action::Error, 1).unwrap();
    let timer = w.run();
    settle().await;
    assert_eq!(points.fired(), ["erase.before_core"]);
    assert!(w.held());
    assert_eq!(w.noted(), [w.group.as_str()]);
    w.timer.advance(Duration::from_secs(2));
    settle().await;
    assert!(!w.held());
    assert_eq!(w.noted(), Vec::<String>::new());
    timer.abort();
}

/// The transaction that ends a group notes it: a crash after the commit and
/// before the first try loses nothing, even if no row names the group. One
/// that rolls back notes nothing.
#[tokio::test]
async fn a_crash_before_the_first_try_leaves_the_note() {
    let w = World::new();
    w.node
        .transact(None, |t| {
            t.forget_group_later(&w.group);
            Err::<(), _>(crate::node::inbound::storage("roll back"))
        })
        .unwrap_err();
    assert_eq!(w.noted(), Vec::<String>::new());
    let points = w.node.failpoints_for_tests();
    points.arm("receive.after_tx", Action::Crash, 1).unwrap();
    let crashed = catch_unwind(AssertUnwindSafe(|| {
        w.node.transact(None, |t| {
            t.stored(|tx| tx.execute("DELETE FROM groups", &[]).map(drop))?;
            t.forget_group_later(&w.group);
            t.failpoints("receive")
        })
    }));
    assert!(crashed.is_err());
    assert_eq!(points.fired(), ["receive.after_tx"]);
    let w = w.restarted();
    assert!(w.held(), "not tried yet");
    assert_eq!(w.noted(), [w.group.as_str()]);
    let _timer = w.run();
    settle().await;
    assert!(!w.held());
    assert_eq!(w.noted(), Vec::<String>::new());
}

/// With nothing to erase, the timer sleeps until it is woken: no deadline.
#[tokio::test]
async fn a_quiet_node_isnt_woken() {
    let w = World::new();
    let _timer = w.run();
    settle().await;
    assert_eq!(w.timer.waiting(), 0);
    w.stuck();
    w.node.forget_group(&w.group);
    settle().await;
    assert_eq!(w.timer.waiting(), 1);
    w.unstuck();
    w.timer.advance(Duration::from_secs(2));
    settle().await;
    assert!(!w.held());
    assert_eq!(w.timer.waiting(), 0);
}

/// Each failure is followed by a longer pause, of up to five minutes, and
/// the try that succeeds ends them.
#[tokio::test]
async fn the_pause_grows_while_erasing_fails() {
    let w = World::new();
    w.stuck();
    w.node.forget_group(&w.group);
    let _timer = w.run();
    settle().await;
    for _ in 0..12 {
        w.timer.advance(Duration::from_mins(5));
        settle().await;
        assert!(w.held());
        assert_eq!(w.noted(), [w.group.as_str()]);
    }
    w.unstuck();
    w.timer.advance(Duration::from_secs(100));
    settle().await;
    assert!(w.held(), "the pause is at least half of five minutes now");
    w.timer.advance(Duration::from_secs(200));
    settle().await;
    assert!(!w.held());
    assert_eq!(w.noted(), Vec::<String>::new());
}

/// A group that can't be erased holds up none of the others.
#[tokio::test]
async fn one_stuck_group_holds_up_no_other() {
    let w = World::new();
    let other = {
        let databases = w.node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        // The first id the seeded core gives is the fixture's.
        assert!(client.create_group("", "").is_err());
        b64(client.create_group("Other", "").unwrap().group_id())
    };
    w.stuck();
    w.node.erase_group(&w.group);
    w.node.erase_group(&other);
    assert_eq!(w.noted().len(), 2);
    w.unstuck();
    // The one tried first fails. The core's store has ids as JSON lists.
    let first = w.noted().remove(0);
    let gid = b64_decode(&first, "group").unwrap();
    let bytes: Vec<String> = gid.iter().map(ToString::to_string).collect();
    core_store(w.dir.path(), &*w.node.keys)
        .execute_batch(&format!(
            "CREATE TRIGGER one BEFORE DELETE ON openmls_group_data \
             WHEN instr(CAST(OLD.group_id AS TEXT), '{}') \
             BEGIN SELECT RAISE(ABORT, 'no'); END",
            bytes.join(",")
        ))
        .unwrap();
    assert!(!w.node.erase_step());
    assert_eq!(w.noted(), [first]);
}

/// The note outlives the node: the next one erases the group, even one that
/// no row names any more.
#[tokio::test]
async fn a_restart_goes_on_erasing() {
    let w = World::new();
    w.stuck();
    sql(&w.node, "DELETE FROM groups");
    w.node.forget_group(&w.group);
    let w = w.restarted();
    w.node.recover();
    assert!(w.held(), "no row says it is over");
    let _timer = w.run();
    settle().await;
    assert!(w.held(), "still stuck");
    w.unstuck();
    w.timer.advance(Duration::from_secs(2));
    settle().await;
    assert!(!w.held());
    assert_eq!(w.noted(), Vec::<String>::new());
}

/// A group joined again before the next try stays, and is noted no longer.
#[tokio::test]
async fn a_group_joined_again_is_never_erased() {
    let w = World::new();
    w.stuck();
    w.node.forget_group(&w.group);
    w.unstuck();
    sql(&w.node, "UPDATE groups SET status = 'active'");
    assert!(w.node.erase_step(), "nothing left to do");
    assert!(w.held());
    assert_eq!(w.noted(), Vec::<String>::new());
    // Nor by the first try, if it was joined again since it ended.
    w.node.forget_group(&w.group);
    assert!(w.held());
}

/// A leave after a mismatch needs the state until it ends, and erases it
/// itself then.
#[tokio::test]
async fn a_leave_under_way_keeps_the_state() {
    let w = World::new();
    w.stuck();
    w.node.forget_group(&w.group);
    w.unstuck();
    let now = w.node.now_secs();
    w.node
        .tx(|tx| mismatch_leave::begin(tx, &w.group, now))
        .unwrap();
    assert!(w.node.erase_step());
    assert!(w.held());
    assert_eq!(w.noted(), Vec::<String>::new());
}

/// Nothing of the group is left in the core's store, the epochs' keys
/// included.
#[tokio::test]
async fn no_row_of_the_group_is_left() {
    let w = World::new();
    let count = || -> Vec<(String, i64)> {
        let core = core_store(w.dir.path(), &*w.node.keys);
        let names: Vec<String> = core
            .prepare(
                "SELECT m.name FROM sqlite_master m WHERE m.type = 'table' AND EXISTS \
                 (SELECT 1 FROM pragma_table_info(m.name) c WHERE c.name = 'group_id')",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let rows = |name: &String| {
            let sql = format!("SELECT COUNT(*) FROM {name}");
            core.query_row(&sql, [], |r| r.get(0)).unwrap()
        };
        names.iter().map(|n| (n.clone(), rows(n))).collect()
    };
    let rows_of = |table: &str| count().into_iter().find(|(n, _)| n == table).unwrap().1;
    assert!(rows_of("openmls_group_data") > 0);
    assert!(rows_of("openmls_epoch_keys_pairs") > 0);
    w.stuck();
    w.node.forget_group(&w.group);
    assert!(
        rows_of("openmls_epoch_keys_pairs") > 0,
        "a try that fails deletes nothing"
    );
    w.unstuck();
    assert!(w.node.erase_step());
    for (table, rows) in count() {
        assert_eq!(rows, 0, "{table}");
    }
}

/// While the store fails too, the group is kept in memory, and noted or
/// erased once it works again.
#[tokio::test]
async fn a_store_that_fails_loses_no_group() {
    let w = World::new();
    sql(&w.node, "ALTER TABLE kv RENAME TO kv_away");
    w.stuck();
    w.node.forget_group(&w.group);
    assert!(!w.node.erase_step());
    sql(&w.node, "ALTER TABLE kv_away RENAME TO kv");
    assert_eq!(w.noted(), Vec::<String>::new());
    assert!(!w.node.erase_step());
    assert_eq!(w.noted(), [w.group.as_str()]);
    w.unstuck();
    assert!(w.node.erase_step());
    assert!(!w.held());
}

/// A note that is no list of groups keeps nothing from being erased, and is
/// replaced by the next; an id that is none is dropped from it.
#[tokio::test]
async fn a_note_that_makes_no_sense_is_replaced() {
    let w = World::new();
    for value in ["'{'", "x'ff'", "'[\"not an id\"]'"] {
        sql(
            &w.node,
            &format!("INSERT OR REPLACE INTO kv (key, value) VALUES ('{KEY}', {value})"),
        );
        assert!(w.node.erase_step(), "{value}");
    }
    sql(
        &w.node,
        &format!("INSERT OR REPLACE INTO kv (key, value) VALUES ('{KEY}', '{{')"),
    );
    w.stuck();
    w.node.forget_group(&w.group);
    assert_eq!(w.noted(), [w.group.as_str()]);
}

/// The log says which error it was, and never the text of the store's: it
/// may name a file.
#[test]
fn the_log_names_the_error_without_its_text() {
    let storage = |text: &str| core_error(&CoreError::Storage(text.into()));
    assert_eq!(
        storage("unable to open database file: /home/a/mls.sqlite3"),
        "storage: unable to open database file"
    );
    assert_eq!(storage("near /home/a: syntax error"), "storage");
    assert_eq!(core_error(&CoreError::StorageKey), "storage key");
    assert_eq!(core_error(&CoreError::Rng), "rng");
    assert_eq!(core_error(&CoreError::Internal("why")), "internal: why");
    assert_eq!(core_error(&CoreError::Malformed("x")), "malformed");
}
