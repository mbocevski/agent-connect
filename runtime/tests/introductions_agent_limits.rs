//! The agent's limits on introducing hold when another request lands while
//! one is being signed: the count and the human's leave are read again in
//! the transaction that queues it, so a fifth introduction in a day, or one
//! the human stopped meanwhile, is never queued.

use std::cell::Cell;
use std::path::{Path, PathBuf};

use agentconnect_core::encoding::b64;
use agentconnect_core::introduction::Origin;
use agentconnect_core::rng::Rng;
use agentconnect_runtime::admissions::Instance;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::introductions::{
    self, AGENT_ALLOWED_KEY, Asker, DecidingHost, IntroductionError, IntroductionsHost, Member,
};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, StorageError, Tx,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::{Store, kv};
use sha2::{Digest, Sha256};

const NOW: i64 = 1_800_000_000;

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

fn identity(label: &str) -> String {
    format!(
        "ac:v0:{}",
        b64(&Rng::for_test(label).array::<32>().unwrap())
    )
}

/// What another request does to the store while one is signed.
type Meanwhile = Box<dyn Fn(&mut dyn Tx) -> Result<(), StorageError>>;

/// A host whose signing lets `meanwhile` change the store first, as another
/// request would.
struct Racing {
    store: Store<SqlCipherStorage>,
    group: String,
    me: String,
    peer: String,
    meanwhile: Meanwhile,
    queued: Cell<usize>,
}

impl DecidingHost for Racing {
    fn now(&self) -> i64 {
        NOW
    }
    fn me(&self) -> String {
        self.me.clone()
    }
    fn rules_active(&self) -> bool {
        true
    }
    fn members(&self, _: &dyn Tx, _: &str) -> Result<Vec<Member>, StorageError> {
        Ok([&self.me, &self.peer]
            .into_iter()
            .map(|i| Member {
                identity: i.clone(),
                instances: Vec::new(),
            })
            .collect())
    }
    fn confirmed(&self, _: &dyn Tx, _: &str, _: &Instance) -> Result<bool, StorageError> {
        Ok(true)
    }
    fn group_status(&self, _: &dyn Tx, _: &str) -> Result<Option<String>, StorageError> {
        Ok(Some("active".to_owned()))
    }
    fn told(
        &self,
        _: &mut dyn Tx,
        _: &str,
        _: &str,
        _: &Json,
    ) -> Result<Option<Json>, StorageError> {
        unreachable!("introduce records no event")
    }
    fn notify_soon(&self, _: Vec<Json>) {}
}

impl IntroductionsHost for Racing {
    fn audit_drop(&self, _: &mut dyn Tx, _: &str, _: &str, _: &str) -> Result<(), StorageError> {
        unreachable!("introduce audits nothing")
    }
    fn refuse_if_ending(&self, _: &str) -> Result<(), ApiError> {
        Ok(())
    }
    fn is_stale(&self, _: &str) -> bool {
        false
    }
    fn require_rules_active(&self) -> Result<(), ApiError> {
        Ok(())
    }
    fn create_introduction(
        &self,
        _: &[u8],
        _: &str,
        _: &str,
        _: u64,
        _: u64,
        _: Origin,
    ) -> Result<Vec<u8>, String> {
        self.store
            .transaction(|tx| (self.meanwhile)(tx))
            .map_err(|e| e.to_string())?;
        Ok(br#"{"intro_id": "i", "expires_at": 1800003600}"#.to_vec())
    }
    fn inner(&self, _: &str, body: &Json, _: &[String], _: &str, _: i64) -> Json {
        body.clone()
    }
    fn msg_id(&self) -> String {
        "m".to_owned()
    }
    fn enqueue_app(&self, _: &mut dyn Tx, _: &str, _: &Json, _: &str) -> Result<(), StorageError> {
        self.queued.set(self.queued.get() + 1);
        Ok(())
    }
    fn transaction(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        self.store.transaction(|tx| f(tx))
    }
}

fn racing(sent: &[i64], meanwhile: Meanwhile) -> (tempfile::TempDir, Racing) {
    let (dir, store) = open();
    let group = b64(&Rng::for_test("agent-limits/group").array::<16>().unwrap());
    let times: Vec<String> = sent.iter().map(ToString::to_string).collect();
    store
        .transaction(|tx| {
            kv::set(tx, AGENT_ALLOWED_KEY, &format!("[\"{group}\"]"))?;
            kv::set(
                tx,
                &format!("introductions/agent_sent/{group}"),
                &format!("[{}]", times.join(", ")),
            )
        })
        .unwrap();
    let host = Racing {
        store,
        group,
        me: identity("agent-limits/me"),
        peer: identity("agent-limits/peer"),
        meanwhile,
        queued: Cell::new(0),
    };
    (dir, host)
}

fn refused(got: Result<Json, IntroductionError>) -> (u16, String) {
    match got {
        Err(IntroductionError::Api(e)) => (e.status, e.code),
        other => panic!("not refused: {other:?}"),
    }
}

#[test]
fn a_fifth_introduction_that_lands_meanwhile_isnt_queued() {
    // Three today; another request takes the fourth while this one signs.
    let (_dir, mut h) = racing(&[NOW - 30, NOW - 20, NOW - 10], Box::new(|_| Ok(())));
    let key = format!("introductions/agent_sent/{}", h.group);
    h.meanwhile = Box::new(move |tx| {
        kv::set(
            tx,
            &key,
            &format!("[{}, {}, {}, {}]", NOW - 30, NOW - 20, NOW - 10, NOW),
        )
    });
    let got = introductions::introduce(&h, Asker::Agent, &h.group.clone(), &identity("c"), false);
    assert_eq!(refused(got), (429, "rate_limited".to_owned()));
    assert_eq!(h.queued.get(), 0);
}

#[test]
fn an_introduction_the_human_stopped_meanwhile_isnt_queued() {
    let (_dir, mut h) = racing(&[], Box::new(|_| Ok(())));
    h.meanwhile = Box::new(|tx| kv::set(tx, AGENT_ALLOWED_KEY, "[]"));
    let group = h.group.clone();
    let got = introductions::introduce(&h, Asker::Agent, &group, &identity("c"), false);
    assert_eq!(refused(got), (403, "human_only".to_owned()));
    assert_eq!(h.queued.get(), 0);
}

#[test]
fn without_a_race_the_agent_introduces_and_counts_it() {
    let (_dir, h) = racing(&[NOW - 10], Box::new(|_| Ok(())));
    let group = h.group.clone();
    introductions::introduce(&h, Asker::Agent, &group, &identity("c"), false).unwrap();
    assert_eq!(h.queued.get(), 1);
    let kept = h
        .store
        .transaction(|tx| kv::get(tx, &format!("introductions/agent_sent/{group}")))
        .unwrap();
    assert_eq!(
        kept.as_deref(),
        Some(format!("[{}, {NOW}]", NOW - 10).as_str())
    );
}

#[test]
fn an_agent_introduces_nobody_in_a_group_it_is_leaving() {
    let leave = |tx: &mut dyn Tx, group: &str| kv::set(tx, &format!("leaving/{group}"), "1");
    // Before it asked, or while the introduction is signed.
    for meanwhile in [false, true] {
        let (_dir, mut h) = racing(&[], Box::new(|_| Ok(())));
        let group = h.group.clone();
        if meanwhile {
            let group = group.clone();
            h.meanwhile = Box::new(move |tx| leave(tx, &group));
        } else {
            h.store.transaction(|tx| leave(tx, &group)).unwrap();
        }
        let got = introductions::introduce(&h, Asker::Agent, &group, &identity("c"), false);
        assert_eq!(refused(got), (409, "leaving".to_owned()), "{meanwhile}");
        assert_eq!(h.queued.get(), 0, "{meanwhile}");
    }
}
