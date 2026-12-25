//! Contract vector `testdata/runtime-welcome.json`: a Welcome on the joiner's
//! side in the Rust runtime (`welcome::on_welcome_env`, with the frames parked
//! before it) answers what the Python runtime's engine answers
//! (`_on_welcome_env`, `_on_welcome`, `_finish_welcome`, `_rejoin_target`,
//! `_park`), case by case on the same copy of the data-directory fixture, with
//! the keystore, the core, the knocks and the groups' rejoin scripted as the
//! recorder scripts them. Each case compares what was raised, the calls made
//! in order, the events, the frames released and still parked, and the joins,
//! groups, inbox and kv rows after.
//!
//! One difference is deliberate: a refused Welcome's `join_failed` tells
//! the core error's kind, where the Python tells the first 80 characters of
//! its text (which may quote what a peer sent).

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::{Error as CoreError, InviteLink, Rejoin};
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::groups::rejoin::Before;
use agentconnect_runtime::groups::roles::Known;
use agentconnect_runtime::inbound::{Failure, Kind};
use agentconnect_runtime::joins::malformed::Unread;
use agentconnect_runtime::platform::{
    FailpointError, KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::{Store, events};
use agentconnect_runtime::welcome::{self, GroupMeta, JoinTx, JoinerHost, Parked};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The recorder's clock (`gen.START + 90_000`).
const NOW: i64 = 1_735_689_600 + 90_000;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn read(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(testdata(name)).unwrap()).unwrap()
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

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Invite n's URL, from `invite-kdf.json`'s case n, as the recorder makes
/// it (never written into the vectors).
fn invite_url(kdf: &Value, n: usize) -> String {
    let case = &kdf["cases"][n];
    format!(
        "https://relay.example.org/i/{}#v=0&s={}",
        b64(&hex(case["invite_id"].as_str().unwrap())),
        b64(&hex(case["invite_secret"].as_str().unwrap()))
    )
}

/// The core refusal a case scripts, and the kind `join_failed` tells.
fn scripted(answer: &str) -> CoreError {
    match answer {
        "transient" => CoreError::Storage("scripted".into()),
        "duplicate" => CoreError::Duplicate,
        _ => CoreError::MetaMismatch,
    }
}

struct Host<'c> {
    store: Store<SqlCipherStorage>,
    case: &'c Value,
    kdf: &'c Value,
    calls: RefCell<Vec<Value>>,
}

impl Host<'_> {
    fn call(&self, call: Value) {
        self.calls.borrow_mut().push(call);
    }
}

fn stored(e: StorageError) -> Failure {
    Failure {
        kind: Kind::Transient,
        group_id: None,
        reason: e.to_string(),
    }
}

impl JoinerHost for Host<'_> {
    type Storage = SqlCipherStorage;

    fn store(&self) -> &Store<SqlCipherStorage> {
        &self.store
    }
    fn now(&self) -> i64 {
        NOW
    }
    fn me(&self) -> String {
        "ac:v0:node".into()
    }
    fn display_name(&self) -> String {
        "node".into()
    }
    fn default_adapter(&self) -> String {
        "a2a".into()
    }
    fn join_url(&self, invite_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Unread> {
        let name = format!("join/{invite_id}");
        self.call(json!(["read_join_url", name]));
        let answer = self.case["keystore"].get(&name).and_then(Value::as_str);
        let url = match answer {
            None => return Ok(None),
            Some("locked") => return Err(Unread),
            Some("bad_url") => "not an invite url".to_owned(),
            Some(url) => invite_url(self.kdf, url[4..].parse().unwrap()),
        };
        Ok(Some(Zeroizing::new(url.into_bytes())))
    }
    fn failpoint(&self, _: &str) -> Result<(), FailpointError> {
        Ok(())
    }
    fn join(
        &self,
        link: &InviteLink,
        meta: &[u8],
        wrapped: &[u8],
        (key, context): (&str, &[u8]),
        known: &[Vec<u8>],
        rejoin: Option<&Rejoin>,
        _: &[Vec<u8>], // the Python left no group again: not in its calls
    ) -> Result<Vec<u8>, CoreError> {
        let mut known: Vec<String> = known.iter().map(|g| b64(g)).collect();
        known.sort();
        self.call(json!([
            "core_join",
            link.secret().id_b64(),
            String::from_utf8(meta.to_vec()).unwrap(),
            b64(wrapped),
            key,
            String::from_utf8(context.to_vec()).unwrap(),
            known,
            rejoin.map(|r| json!([b64(&r.group_id), r.created_by, r.roster])),
        ]));
        match self.case["core"].as_str().unwrap() {
            "joined" => Ok(hex(self.case["gid"].as_str().unwrap())),
            other => Err(scripted(other)),
        }
    }
    fn refused_leave(&self, _: &str) -> Result<Option<Json>, Failure> {
        Ok(None)
    }
    fn wake_outbox(&self) {}
    fn group_meta(&self, gid: &[u8]) -> Result<GroupMeta, CoreError> {
        self.call(json!(["core_meta", b64(gid)]));
        Ok(GroupMeta {
            name: "Trip".into(),
            purpose: "Plan".into(),
            created_by: "ac:v0:creator".into(),
        })
    }
    fn group_epoch(&self, gid: &[u8]) -> Result<i64, CoreError> {
        self.call(json!(["core_epoch", b64(gid)]));
        Ok(1)
    }
    fn journal_consume(&self, key: &str) -> Result<(), Failure> {
        self.call(json!(["journal_consume", key]));
        Ok(())
    }
    fn knock_welcome(&self, _: &Value, wrapped: &[u8]) -> Result<Option<String>, Failure> {
        self.call(json!(["knocks_on_welcome", b64(wrapped)]));
        Ok(self.case["knock"].as_str().map(str::to_owned))
    }
    fn apply(
        &self,
        _: Option<&agentconnect_runtime::emit::Scope>,
        body: &mut dyn FnMut(&dyn JoinTx) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        let later = RefCell::new(Vec::new());
        let mut failure = None;
        let done = self.store.transaction(|tx| {
            let t = Fake {
                host: self,
                tx: RefCell::new(tx),
                later: &later,
            };
            body(&t).map_err(|f| {
                failure = Some(f);
                StorageError::Backend("rolled back".into())
            })
        });
        if let Some(f) = failure {
            return Err(f);
        }
        done.map_err(stored)?;
        // Once it committed, in the order deferred (`Engine._apply`).
        for call in later.take() {
            self.call(call);
        }
        Ok(())
    }
    fn ack(&self, msg_id: &str) {
        self.call(json!(["ack", msg_id]));
    }
    fn pulse(&self) {}
}

/// A join's transaction in the case's store, its deferred work kept for
/// after the commit.
struct Fake<'h, 'c, 't> {
    host: &'h Host<'c>,
    tx: RefCell<&'t mut dyn Tx>,
    later: &'h RefCell<Vec<Value>>,
}

impl JoinTx for Fake<'_, '_, '_> {
    fn stored(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), Failure> {
        f(&mut **self.tx.borrow_mut()).map_err(stored)
    }
    fn emit(&self, group_id: Option<&str>, kind: &str, data: &Json) -> Result<(), Failure> {
        let id = format!("e-{}", self.host.calls.borrow().len());
        events::add(
            &mut **self.tx.borrow_mut(),
            group_id,
            kind,
            data,
            NOW,
            &id,
            true,
            false,
        )
        .map(drop)
        .map_err(stored)
    }
    fn rejoined(&self, group_id: &str, meta: &GroupMeta) -> Result<Before, Failure> {
        self.host
            .call(json!(["groups_rejoined", group_id, meta.name]));
        Ok(Before {
            owner: None,
            members: Vec::new(),
            known: Known::default(),
        })
    }
    fn tell_rejoined(&self, group_id: &str, _: &Before, inviter: &str) -> Result<(), Failure> {
        self.host
            .call(json!(["groups_tell_rejoined", group_id, inviter]));
        Ok(())
    }
    fn tell_roles_held(&self, _: &str) -> Result<(), Failure> {
        Ok(()) // the Python told nothing here: not one of the recorded calls
    }
    fn refresh(&self, group_id: &str) -> Result<(), Failure> {
        self.host.call(json!(["refresh", group_id]));
        Ok(())
    }
    fn forget_secret_later(&self, name: &str) {
        self.later
            .borrow_mut()
            .push(json!(["delete_join_url", name]));
    }
    fn wake_freshness_later(&self) {
        self.later.borrow_mut().push(json!(["freshness_wake"]));
    }
    fn send_capabilities(&self, group_id: &str) -> Result<(), Failure> {
        self.host.call(json!(["send_capabilities", group_id]));
        Ok(())
    }
    fn send_card(&self, group_id: &str, to: &[&str]) -> Result<(), Failure> {
        self.host.call(json!(["send_card", group_id, to]));
        Ok(())
    }
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(t) => json!(t),
        other => panic!("{other:?}"),
    }
}

fn rows(store: &Store<SqlCipherStorage>, sql: &str, params: &[SqlValue]) -> Value {
    let rows = store.transaction(|tx| tx.query(sql, params)).unwrap();
    Value::Array(
        rows.iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect(),
    )
}

fn seed(store: &Store<SqlCipherStorage>, seed: &Value) {
    store
        .transaction(|tx| {
            for statement in seed.as_array().unwrap() {
                let params: Vec<SqlValue> = statement[1]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| match v {
                        Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
                        Value::String(s) => SqlValue::Text(s.clone()),
                        other => panic!("{other}"),
                    })
                    .collect();
                tx.execute(statement[0].as_str().unwrap(), &params)?;
            }
            Ok(())
        })
        .unwrap();
}

/// The Python exception type a failure stands for.
fn raised(failure: &Failure) -> &str {
    match failure.kind {
        Kind::WaitsUnbounded => "KeystoreError",
        Kind::Transient => "TransientError",
        _ => failure.reason.as_str(),
    }
}

/// The events since `after`, as the recorder keeps them; a `join_failed`
/// reason compared as the scripted error's kind.
fn events_since(store: &Store<SqlCipherStorage>, after: &Value) -> Vec<Value> {
    rows(
        store,
        "SELECT group_id, type, data FROM events WHERE seq > ? ORDER BY seq",
        &[SqlValue::Integer(after[0][0].as_i64().unwrap())],
    )
    .as_array()
    .unwrap()
    .iter()
    .map(|r| {
        json!({
            "group_id": r[0],
            "kind": r[1],
            "data": serde_json::from_str::<Value>(r[2].as_str().unwrap()).unwrap(),
        })
    })
    .collect()
}

#[test]
fn a_welcome_is_handled_as_the_python_handles_it() {
    let vectors = read("runtime-welcome.json");
    let kdf = read("invite-kdf.json");
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 80);
    for (i, case) in cases.iter().enumerate() {
        let (_dir, store) = open();
        seed(&store, &case["seed_sql"]);
        let before = rows(&store, "SELECT COALESCE(MAX(seq), 0) FROM events", &[]);
        let host = Host {
            store,
            case,
            kdf: &kdf,
            calls: RefCell::new(Vec::new()),
        };
        let mut parked = Parked::default();
        for p in case["parked"].as_array().unwrap() {
            let env = json!({"sender": p[1], "msg_id": p[2], "group_id": p[0]});
            parked.park(p[0].as_str().unwrap(), &env);
        }
        let kept: Map<String, Value> = parked
            .kept()
            .into_iter()
            .map(|(g, frames)| {
                let frames = frames.into_iter().map(|(s, m)| json!([s, m])).collect();
                (g, Value::Array(frames))
            })
            .collect();
        let at = |what: &str| format!("case {i}: {what}");
        assert_eq!(Value::Object(kept), case["parked_kept"], "{}", at("parked"));

        let answered = welcome::on_welcome_env(&host, &case["env"]);
        let released: Vec<Value> = match &answered {
            Ok(Some(group_id)) => parked
                .release(group_id)
                .iter()
                .map(|e| json!([e["sender"], e["msg_id"]]))
                .collect(),
            _ => Vec::new(),
        };
        let raised = answered.as_ref().err().map(raised);
        assert_eq!(json!(raised), case["raised"], "{}", at("raised"));
        let want: Vec<&Value> = case["calls"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c[0] != "applied")
            .collect();
        let calls = host.calls.borrow().clone();
        assert_eq!(calls.iter().collect::<Vec<_>>(), want, "{}", at("calls"));
        let mut events = case["events"].as_array().unwrap().clone();
        for e in &mut events {
            if e["kind"] == "join_failed" {
                let kind = scripted(case["core"].as_str().unwrap()).kind();
                e["data"]["reason"] = json!(kind.as_str());
            }
        }
        assert_eq!(
            events_since(&host.store, &before),
            events,
            "{}",
            at("events")
        );
        assert_eq!(json!(released), case["released"], "{}", at("released"));
        let after = &case["after"];
        let store = &host.store;
        for (table, sql) in [
            (
                "joins",
                "SELECT invite_id, status, group_id FROM joins ORDER BY invite_id",
            ),
            (
                "groups",
                "SELECT group_id, name, purpose, status, out_of_sync, epoch, adapter \
                 FROM groups ORDER BY group_id",
            ),
            (
                "inbox",
                "SELECT sender, msg_id, group_id, state FROM inbox ORDER BY seq",
            ),
            (
                "kv",
                "SELECT key, value FROM kv WHERE key = 'welcome_waiting' \
                 OR key LIKE 'join_rejoin/%' OR key LIKE 'group_creator/%' ORDER BY key",
            ),
        ] {
            assert_eq!(rows(store, sql, &[]), after[table], "{}", at(table));
        }
    }
}

/// The recorder's invites are `invite-kdf.json`'s, in order: each one's id
/// is the id of the URL the replay builds for it.
#[test]
fn the_vectors_invites_are_the_kdf_vectors() {
    let vectors = read("runtime-welcome.json");
    let kdf = read("invite-kdf.json");
    for (n, invite) in vectors["invites"].as_array().unwrap().iter().enumerate() {
        let link = InviteLink::parse(&invite_url(&kdf, n)).unwrap();
        assert_eq!(json!(link.secret().id_b64()), invite["invite_id"]);
        let wrapped = hex(kdf["cases"][n]["wrapped_welcome"]["wrapped"]
            .as_str()
            .unwrap());
        assert!(link.secret().unwrap_welcome(&wrapped).is_ok());
        let _ = b64_decode(invite["gid"].as_str().unwrap(), "gid").unwrap();
    }
}
