//! Writes that SQLite itself refuses while incoming data is processed, table
//! by table: each is the store's failure and never the message's, and nothing
//! is used up. `tests/store_failure.rs` fails OpenMLS's calls one by one,
//! reads included, but only pretends to.

use std::time::Duration;

use super::*;
use crate::clock::FakeClock;
use crate::identity::Identity;
use crate::provider::{DbKey, MemoryStore, SqliteStore};

fn client<S: Store>(label: &str, store: S, clock: &Arc<FakeClock>) -> Client<S> {
    let rng = Rng::for_test(&format!("refusal-{label}"));
    let id = Identity::generate(&rng).unwrap();
    let instance = id.create_instance(&rng, clock.as_ref()).unwrap();
    Client::new(store, rng, instance, clock.clone()).unwrap()
}

struct Added {
    invite: Invite,
    welcome: Vec<u8>,
    commit: Vec<u8>,
}

fn add<S: Store>(by: &Client<MemoryStore>, group: &mut Group, joiner: &Client<S>) -> Added {
    let hour = Duration::from_hours(1);
    let invite = Invite::create(by.rng(), by.clock(), "r.example", hour).unwrap();
    let request = joiner.create_join_request(invite.secret(), "j").unwrap();
    let verified = by
        .verify_join_request(&request, &invite, &request.mailbox_id)
        .unwrap();
    let out = group.add_member(by, &verified, &invite, true).unwrap();
    group.confirm_pending_commit(by, &out.msg_id).unwrap();
    Added {
        invite,
        welcome: out.welcome.unwrap(),
        commit: out.commit,
    }
}

fn join<S: Store>(b: &Client<S>, added: &Added) -> Result<Group> {
    let meta = InviteMeta::expected(added.invite.secret().id(), "g", "p");
    b.join_from_wrapped_welcome(added.invite.secret(), &meta, &added.welcome)
}

/// A's group with C, and B on a real database, invited and not yet joined.
struct World {
    a: Client<MemoryStore>,
    c: Client<MemoryStore>,
    b: Client<SqliteStore>,
    ga: Group,
    gc: Group,
    added: Added,
    _dir: tempfile::TempDir,
}

fn world() -> World {
    let clock = Arc::new(FakeClock::default());
    let a = client("a", MemoryStore::new(), &clock);
    let c = client("c", MemoryStore::new(), &clock);
    let dir = tempfile::tempdir().unwrap();
    let key = DbKey::generate(&Rng::for_test("refusal-db")).unwrap();
    let store = SqliteStore::open(&dir.path().join("b.db"), &key).unwrap();
    let b = client("b", store, &clock);
    let mut ga = a.create_group("g", "p").unwrap();
    let first = add(&a, &mut ga, &c);
    let mut gc = join(&c, &first).unwrap();
    let added = add(&a, &mut ga, &b);
    gc.process(&c, &added.commit).unwrap();
    World {
        a,
        c,
        b,
        ga,
        gc,
        added,
        _dir: dir,
    }
}

/// B's `step` on what `make` made for it, once for each write to each table,
/// which SQLite refuses: how many it ran into. Each is a storage error that
/// uses nothing up: the same step succeeds after it.
fn refused(
    make: impl Fn(&mut World) -> Vec<u8>,
    step: impl Fn(&World, &[u8]) -> Result<()>,
) -> usize {
    let tables: Vec<String> = world()
        .b
        .store()
        .conn_for_testing()
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .unwrap()
        .query_map((), |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let mut refused = 0;
    for table in &tables {
        for write in ["INSERT", "UPDATE", "DELETE"] {
            let mut w = world();
            let ct = make(&mut w);
            let sql = |s: &str| w.b.store().conn_for_testing().execute_batch(s).unwrap();
            sql(&format!(
                "CREATE TEMP TRIGGER refuse BEFORE {write} ON main.\"{table}\" \
                 BEGIN SELECT RAISE(ABORT, 'refused'); END"
            ));
            let tried = step(&w, &ct);
            sql("DROP TRIGGER refuse");
            if let Err(e) = tried {
                assert!(matches!(e, Error::Storage(_)), "{write} {table}: {e:?}");
                step(&w, &ct).unwrap();
                refused += 1;
            }
        }
    }
    refused
}

fn process(w: &World, ct: &[u8]) -> Result<()> {
    let mut group = w.b.load_group(w.ga.group_id())?.unwrap();
    group.process(&w.b, ct).map(drop)
}

#[test]
fn a_refused_write_isnt_a_bad_welcome() {
    let join = |w: &World, _: &[u8]| join(&w.b, &w.added).map(drop);
    assert!(refused(|_| Vec::new(), join) > 3);
}

/// What `kind` makes is refused by no write to B's store as a bad one.
fn a_refused_write_isnt_a_bad(kind: fn(&mut World) -> Vec<u8>) {
    let make = |w: &mut World| {
        join(&w.b, &w.added).unwrap();
        kind(w)
    };
    assert!(refused(make, process) > 0);
}

#[test]
fn a_refused_write_isnt_a_bad_message() {
    a_refused_write_isnt_a_bad(hello);
}

#[test]
fn a_refused_write_isnt_a_bad_proposal() {
    a_refused_write_isnt_a_bad(|w| w.gc.propose_leave(&w.c).unwrap());
}

#[test]
fn a_refused_write_isnt_a_bad_commit() {
    a_refused_write_isnt_a_bad(|w| w.ga.update(&w.a).unwrap().commit);
}

/// Once the store failed, a step's answer is the store's error, whatever it
/// was before; one that is the store's already keeps its kind and its text.
/// Without a failure every answer stays as it is.
#[test]
fn a_step_answers_a_store_that_failed_with_the_stores_error() {
    let w = world();
    let answers = || {
        [
            Ok(()),
            Err(Error::Mls("bad message".into())),
            Err(Error::Storage("disk full".into())),
            Err(Error::StorageKey),
        ]
        .map(|out| w.b.settled(out).map_err(|e| format!("{e:?}")))
    };
    let [fine, message, storage, key] = answers();
    assert_eq!(fine, Ok(()));
    assert_eq!(message, Err(r#"Mls("bad message")"#.into()));

    let refused = rusqlite::Error::InvalidQuery;
    w.b.store_faults().note(&refused);
    let failed: Result<(), String> =
        Err(r#"Storage("the store failed while the message was processed")"#.into());
    assert_eq!(
        answers(),
        [failed.clone(), failed, storage.clone(), key.clone()]
    );
    assert_eq!(storage, Err(r#"Storage("disk full")"#.into()));
    assert_eq!(key, Err("StorageKey".into()));
}

/// B's `step` fails at `point`, and what it did can't be undone, for as many
/// tries as `undos`. The same step then succeeds as if it were the first.
fn outlasts_a_failed_undo(
    point: &str,
    undos: usize,
    w: &mut World,
    step: &mut dyn FnMut(&mut World) -> Result<()>,
) {
    let error = crate::failpoint::Action::Error;
    w.b.failpoints().arm(point, error, 1).unwrap();
    let faults = w.b.store_faults().clone();
    let ioerr = rusqlite::ffi::SQLITE_IOERR;
    faults.fail_some(crate::provider::UNDO, ioerr, 0, undos);
    let refused = step(w).unwrap_err();
    let at = format!("{point}, {undos}");
    assert!(matches!(refused, Error::Storage(_)), "{at}: {refused:?}");
    faults.heal();
    assert_eq!(step(w), Ok(()), "{at}");
}

/// How often an undo fails: only itself, also when it is tried again at once,
/// and for as long as the disk does.
const UNDOS: [usize; 3] = [1, 2, usize::MAX];

fn hello(w: &mut World) -> Vec<u8> {
    let instance = w.a.instance();
    let inner = serde_json::json!({"v": 0, "seq": 1, "sender": instance.identity(),
        "instance_id": instance.cert().instance_id_hex(), "to": ["*"], "hop": 0,
        "origin": "agent", "kind": "a2a.message", "body": {"parts": [{"text": "hi"}]}});
    w.ga.seal(&w.a, inner.to_string().as_bytes()).unwrap()
}

/// What comes from the relay is processed once, with the group in memory or
/// loaded again, and journalled or not: a step that couldn't be undone is
/// never taken for one that was saved, and uses no key up.
#[test]
fn an_undo_that_fails_uses_up_nothing_that_came() {
    let kinds: [fn(&mut World) -> Vec<u8>; 3] = [
        hello,
        |w| w.gc.propose_leave(&w.c).unwrap(),
        |w| w.ga.update(&w.a).unwrap().commit,
    ];
    let points = [
        "process.before_mls",
        "process.after_mls",
        "process.before_commit",
    ];
    for (kind, make) in kinds.into_iter().enumerate() {
        let merges = (kind == 2).then_some("process.after_merge");
        for point in points.into_iter().chain(merges) {
            for undos in UNDOS {
                for (journalled, again) in [(false, false), (false, true), (true, true)] {
                    let mut w = world();
                    let mut group = join(&w.b, &w.added).unwrap();
                    let ct = make(&mut w);
                    let sender = if kind == 1 {
                        w.c.instance()
                    } else {
                        w.a.instance()
                    };
                    let sender = sender.mailbox_id().clone();
                    let before = group.epoch();
                    outlasts_a_failed_undo(point, undos, &mut w, &mut |w| {
                        if again {
                            group = w.b.load_group(w.ga.group_id())?.unwrap();
                        }
                        if !journalled {
                            return group.process(&w.b, &ct).map(drop);
                        }
                        let done = group.process_journaled(&w.b, "k", &sender, b"", &ct)?;
                        assert!(!done.replayed, "{point}, {undos}");
                        Ok(())
                    });
                    let stored = w.b.load_group(w.ga.group_id()).unwrap().unwrap();
                    let epoch = before + u64::from(kind == 2);
                    assert_eq!((group.epoch(), stored.epoch()), (epoch, epoch));
                    let kept = w.b.journal_pending().unwrap().len();
                    assert_eq!(kept, usize::from(journalled));
                }
            }
        }
    }
}

/// The same for the node's own commit once the relay took it, for the end of
/// a journalled step, and for a join.
#[test]
fn an_undo_that_fails_uses_up_no_step_of_ones_own() {
    for undos in UNDOS {
        for point in ["confirm.after_merge", "confirm.before_commit"] {
            let mut w = world();
            let mut group = join(&w.b, &w.added).unwrap();
            let before = group.epoch();
            let msg_id = group.update(&w.b).unwrap().msg_id;
            outlasts_a_failed_undo(point, undos, &mut w, &mut |w| {
                group = w.b.load_group(w.ga.group_id())?.unwrap();
                let done = group.confirm_pending_commit_journaled(&w.b, &msg_id, "k", b"")?;
                assert!(!done.replayed, "{point}, {undos}");
                Ok(())
            });
            let stored = w.b.load_group(w.ga.group_id()).unwrap().unwrap();
            assert_eq!(stored.epoch(), before + 1, "{point}, {undos}");
        }

        let mut w = world();
        let mut group = join(&w.b, &w.added).unwrap();
        let ct = hello(&mut w);
        let sender = w.a.instance().mailbox_id().clone();
        let gid = w.ga.group_id().to_vec();
        group
            .process_journaled(&w.b, "k", &sender, b"", &ct)
            .unwrap();
        outlasts_a_failed_undo("consume.before_commit", undos, &mut w, &mut |w| {
            assert!(w.b.journal_consume(Some(&gid), "k")?, "{undos}");
            Ok(())
        });
        assert_eq!(w.b.journal_pending().unwrap().len(), 0, "{undos}");

        for point in ["join.after_stage", "join.before_commit"] {
            let mut w = world();
            outlasts_a_failed_undo(point, undos, &mut w, &mut |w| {
                join(&w.b, &w.added).map(drop)
            });
            let ct = hello(&mut w);
            assert_eq!(process(&w, &ct), Ok(()), "{point}, {undos}");
        }
    }
}
