//! What the listing vectors don't reach: the events' `Recording` over the
//! round's transaction, beyond what `emit` asks of it, and `Debug`.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use sha2::{Digest, Sha256};

use super::{
    ApiError, DirectoryError, ListingError, ListingManager, MAX_IDLE_PASSES, RelayError, after_pass,
};
use crate::backoff::Backoff;
use crate::data_dir::{DB_KEY, DataDir};
use crate::emit::Recording;
use crate::emit::stored;
use crate::inbound::{Failure, Kind};
use crate::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage, StorageError};
use crate::pyjson::Json;
use crate::store::Store;
use agentconnect_core::rng::Rng;

/// The engine's answers, and how often the events worker was woken.
#[derive(Default)]
struct Engine {
    woken: Cell<u32>,
    pulsed: Cell<u32>,
}

impl Recording for Engine {
    fn now(&self) -> i64 {
        0
    }

    fn hidden_from_agent(&self, group_id: Option<&str>) -> Result<bool, Failure> {
        Ok(group_id == Some("hidden"))
    }

    fn visible_to_restricted(&self, group_id: &str) -> Result<bool, Failure> {
        Ok(group_id == "shared")
    }

    fn add_event(
        &self,
        _: Option<&str>,
        _: &str,
        _: &Json,
        _: i64,
        _: &str,
        _: bool,
        _: bool,
    ) -> Result<bool, Failure> {
        unreachable!("the transaction's own")
    }

    fn event_notified(&self, _: &str) -> Result<bool, Failure> {
        unreachable!("the transaction's own")
    }

    fn agent_visible(&self, _: &str) -> Result<bool, Failure> {
        unreachable!("the transaction's own")
    }

    fn mark_notified(&self, _: &str) -> Result<(), Failure> {
        unreachable!("the transaction's own")
    }

    fn wake_events(&self) {
        self.woken.set(self.woken.get() + 1);
    }

    fn pulse(&self) {
        self.pulsed.set(self.pulsed.get() + 1);
    }
}

fn store() -> (tempfile::TempDir, Store<SqlCipherStorage>) {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/data-dir");
    let dir = tempfile::tempdir().unwrap();
    for name in ["mls.sqlite3", "daemon.sqlite3"] {
        std::fs::copy(fixture.join(name), dir.path().join(name)).unwrap();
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

/// The recording writes its events in the transaction under way and
/// reads a group's flags there too, never through the engine (a node
/// answers through a transaction of its own, which would wait on this one):
/// a group with no row is hidden from the agent and not the restricted
/// tier's, failing closed; a tier group is the tier's. The engine is told
/// once it commits.
#[test]
fn the_recording_writes_and_reads_in_the_transaction() {
    let (_dir, store) = store();
    let engine = Engine::default();
    store
        .transaction(|tx| {
            let r = crate::emit::InTx {
                tx: RefCell::new(tx),
                engine: &engine,
                now: 7,
            };
            assert_eq!(r.now(), 7);
            // A listing's events have no group; the agent sees them.
            assert!(!r.hidden_from_agent(None).unwrap());
            assert!(r.hidden_from_agent(Some("gone")).unwrap());
            assert!(!r.visible_to_restricted("gone").unwrap());
            let data = Json::Null;
            assert!(
                r.add_event(None, "listing_published", &data, 7, "e1", true, false)
                    .unwrap()
            );
            assert!(
                !r.add_event(None, "listing_published", &data, 7, "e1", true, false)
                    .unwrap()
            );
            assert!(r.agent_visible("e1").unwrap());
            assert!(!r.event_notified("e1").unwrap());
            r.mark_notified("e1").unwrap();
            assert!(r.event_notified("e1").unwrap());
            r.wake_events();
            r.pulse();
            Ok(())
        })
        .unwrap();
    assert_eq!((engine.woken.get(), engine.pulsed.get()), (1, 1));
    store
        .transaction(|tx| {
            crate::store::membership::add(tx, &tier_group("g-tier"))?;
            let r = crate::emit::InTx {
                tx: RefCell::new(tx),
                engine: &engine,
                now: 7,
            };
            assert!(r.hidden_from_agent(Some("g-tier")).unwrap());
            assert!(r.visible_to_restricted("g-tier").unwrap());
            Ok(())
        })
        .unwrap();
}

/// A restricted tier's group, `group_id`.
fn tier_group(group_id: &str) -> crate::store::membership::NewGroup {
    crate::store::membership::NewGroup {
        group_id: group_id.to_owned(),
        name: "tier".into(),
        purpose: String::new(),
        policy: Json::Object(Vec::new()),
        adapter: String::new(),
        status: "active".into(),
        out_of_sync: false,
        out_of_sync_reason: None,
        epoch: 0,
        created_at: 7,
        last_own_commit_at: 7,
        msgs_since_commit: 0,
        hidden: false,
        origin: None,
        adapters: None,
        tier: true,
    }
}

/// An event row the store can't read (a blob where its flag goes) fails
/// what reads it alone: reading it again finds the same.
#[test]
fn an_event_row_the_store_cant_read_is_not_retried() {
    let (_dir, store) = store();
    let engine = Engine::default();
    let failure = store
        .transaction(|tx| {
            let r = crate::emit::InTx {
                tx: RefCell::new(tx),
                engine: &engine,
                now: 7,
            };
            r.add_event(None, "listing_published", &Json::Null, 7, "e1", true, false)
                .unwrap();
            r.tx.borrow_mut().execute(
                "UPDATE events SET notified = X'01' WHERE event_id = 'e1'",
                &[],
            )?;
            Ok(r.event_notified("e1").unwrap_err())
        })
        .unwrap();
    assert_eq!(
        (failure.kind, failure.reason.as_str()),
        (Kind::Fails, "CorruptRow")
    );
}

#[test]
fn a_store_failure_is_retried_and_debug_shows_nothing() {
    let failure = stored(StorageError::Backend("locked".into()));
    assert_eq!(failure.kind, Kind::Transient);
    assert_eq!(failure.group_id, None);
    let manager = ListingManager {
        host: (),
        doors: Mutex::new(HashMap::new()),
        close_retry: Mutex::new(HashMap::new()),
        withdrawn_doors: Mutex::new(HashMap::new()),
        lock: tokio::sync::Mutex::new(()),
        woken: std::sync::atomic::AtomicBool::new(false),
        wake: tokio::sync::Notify::new(),
        withdrawals: std::sync::atomic::AtomicU64::new(0),
    };
    assert_eq!(format!("{manager:?}"), "ListingManager { .. }");
}

#[test]
fn the_worker_waits_for_what_is_due_and_never_spins() {
    let mut backoff = Backoff::new(1.0, 300.0, 2.0, Rng::from_u64(3)).unwrap();
    let mut busy = 0;
    // Nothing due: it waits for a wake-up; something later: until then.
    assert_eq!(after_pass(100, None, false, &mut backoff, &mut busy), None);
    assert_eq!(
        after_pass(100, Some(160), false, &mut backoff, &mut busy),
        Some(160.0)
    );
    assert_eq!(busy, 0);
    // Work due at once runs at once, MAX_IDLE_PASSES times; then a second's
    // pause, and the count starts again.
    for _ in 0..MAX_IDLE_PASSES {
        assert_eq!(
            after_pass(100, Some(90), false, &mut backoff, &mut busy),
            Some(90.0)
        );
    }
    assert_eq!(
        after_pass(100, Some(100), false, &mut backoff, &mut busy),
        Some(101.0)
    );
    assert_eq!(busy, 0);
    // A failed pass: after the backoff (a second, doubling, with jitter).
    let first = after_pass(100, None, true, &mut backoff, &mut busy).unwrap();
    assert!((100.5..=101.0).contains(&first), "{first}");
    let second = after_pass(100, None, true, &mut backoff, &mut busy).unwrap();
    assert!((101.0..=102.0).contains(&second), "{second}");
    // A pass that succeeds resets it.
    after_pass(100, None, false, &mut backoff, &mut busy);
    let again = after_pass(100, None, true, &mut backoff, &mut busy).unwrap();
    assert!((100.5..=101.0).contains(&again), "{again}");
}

#[test]
fn a_listing_that_must_exist_and_does_not_is_an_error() {
    let (_dir, store) = store();
    let got = store.transaction(|tx| {
        Ok(crate::store::listings::get_existing(tx, "directory.example.org", "nobody").is_err())
    });
    assert!(got.unwrap());
}

/// A step's failure is logged by its kind alone, a fixed word: the text of
/// each can name the directory, the listing or what the relay said.
#[test]
fn every_failure_of_a_step_has_its_kind() {
    let text = "marzipan".to_owned();
    let failures = [
        (ListingError::Api(ApiError::new(409, &text, &*text)), "api"),
        (
            ListingError::Relay(RelayError::NotConnected(text.clone())),
            "relay",
        ),
        (
            ListingError::Directory(DirectoryError::new(&text, 409, &text)),
            "directory",
        ),
        (
            ListingError::Storage(StorageError::Backend(text.clone())),
            "storage",
        ),
        (
            ListingError::Failpoint(crate::platform::FailpointError(text.clone())),
            "failpoint",
        ),
        (
            ListingError::Core(agentconnect_core::Error::Malformed("marzipan")),
            "core",
        ),
        (
            ListingError::Event(Failure {
                kind: Kind::Fails,
                reason: text,
                group_id: None,
            }),
            "event",
        ),
        (ListingError::NoDoorKey, "no_door_key"),
    ];
    for (e, kind) in failures {
        assert_eq!(e.kind(), kind);
    }
}
