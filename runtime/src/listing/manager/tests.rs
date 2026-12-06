//! What the listing vectors don't reach: the events' `Recording` over the
//! round's transaction, beyond what `emit` asks of it, and `Debug`.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use sha2::{Digest, Sha256};

use super::{InTx, ListingManager, stored};
use crate::data_dir::{DB_KEY, DataDir};
use crate::emit::Recording;
use crate::inbound::{Failure, Kind};
use crate::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage, StorageError};
use crate::pyjson::Json;
use crate::store::Store;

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

#[test]
fn the_recording_writes_in_the_transaction_and_asks_the_engine_the_rest() {
    let (_dir, store) = store();
    let engine = Engine::default();
    store
        .transaction(|tx| {
            let r = InTx {
                tx: RefCell::new(tx),
                engine: &engine,
                now: 7,
            };
            assert_eq!(r.now(), 7);
            // A listing's events have no group; the agent sees them.
            assert!(!r.hidden_from_agent(None).unwrap());
            assert!(r.hidden_from_agent(Some("hidden")).unwrap());
            assert!(r.visible_to_restricted("shared").unwrap());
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
    };
    assert_eq!(format!("{manager:?}"), "ListingManager { .. }");
}

#[test]
fn a_listing_that_must_exist_and_does_not_is_an_error() {
    let (_dir, store) = store();
    let got = store.transaction(|tx| {
        Ok(crate::store::listings::get_existing(tx, "directory.example.org", "nobody").is_err())
    });
    assert!(got.unwrap());
}
