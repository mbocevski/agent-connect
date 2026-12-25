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

#[test]
fn a_refused_write_isnt_a_bad_message() {
    let kinds: [fn(&mut World) -> Vec<u8>; 3] = [
        |w| {
            let instance = w.a.instance();
            let inner = serde_json::json!({"v": 0, "seq": 1, "sender": instance.identity(),
                "instance_id": instance.cert().instance_id_hex(), "to": ["*"], "hop": 0,
                "origin": "agent", "kind": "a2a.message", "body": {"parts": [{"text": "hi"}]}});
            w.ga.seal(&w.a, inner.to_string().as_bytes()).unwrap()
        },
        |w| w.gc.propose_leave(&w.c).unwrap(),
        |w| w.ga.update(&w.a).unwrap().commit,
    ];
    for kind in kinds {
        let make = |w: &mut World| {
            join(&w.b, &w.added).unwrap();
            kind(w)
        };
        assert!(refused(make, process) > 0);
    }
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
