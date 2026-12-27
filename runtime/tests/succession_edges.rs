//! Succession's edges the Python-recorded vectors don't reach: a commit's
//! summary or policy the runtime can't read as a succession, and a vote this
//! daemon kept that no longer reads as one. Each is refused, never read as
//! nobody's succession, round 0 or no vote.

use std::cell::RefCell;

use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::platform::{MemoryStorage, SqlValue, Storage as _, StorageError, Tx};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::{self, succession::VoteRow};
use agentconnect_runtime::succession::{self, SuccessionError, SuccessionHost};
use agentconnect_runtime::tokens::HumanDigest;
use serde_json::{Value, json};

const GROUP: &str = "AAAAAAAAAAAAAAAAAAAAAA";
const ME: &str = "ac:v0:me";

/// A host for these paths: the store, the clock, who this is and the
/// group's policy, and what it was told. Any other call is one these paths
/// never make.
struct Stub {
    db: MemoryStorage,
    policy: Vec<u8>,
    emitted: RefCell<Vec<String>>,
    data: RefCell<Vec<Value>>,
}

impl Stub {
    fn new(policy: &Value) -> Self {
        let db = MemoryStorage::new();
        agentconnect_runtime::store::schema::prepare(&db).unwrap();
        Self {
            db,
            policy: policy.to_string().into_bytes(),
            emitted: RefCell::new(Vec::new()),
            data: RefCell::new(Vec::new()),
        }
    }
}

impl SuccessionHost for Stub {
    fn now(&self) -> i64 {
        1_735_689_600
    }
    fn me(&self) -> String {
        ME.to_owned()
    }
    fn instance_id_hex(&self) -> String {
        unreachable!()
    }
    fn policy(&self, _: &str) -> Result<Vec<u8>, StorageError> {
        Ok(self.policy.clone())
    }
    // Not in the recorded calls: nobody in the cases is in a browser.
    fn only_in_browsers(&self, _: &str, _: &str) -> Result<bool, StorageError> {
        Ok(false)
    }
    fn audit(
        &self,
        _: &mut dyn Tx,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<(), StorageError> {
        unreachable!()
    }
    fn told(
        &self,
        _: &mut dyn Tx,
        _: &str,
        _: &str,
        _: &str,
        _: &Json,
    ) -> Result<Option<Json>, StorageError> {
        unreachable!()
    }
    fn notify_soon(&self, _: Vec<Json>) {
        unreachable!()
    }
    fn emit(&self, _: &str, kind: &str, data: &Json) -> Result<(), StorageError> {
        self.emitted.borrow_mut().push(kind.to_owned());
        self.data.borrow_mut().push(serde_json::Value::from(data));
        Ok(())
    }
    fn wake_groups(&self) {
        unreachable!()
    }
    fn enqueue_commit(&self, _: &mut dyn Tx, _: &str, _: &Json) -> Result<(), StorageError> {
        unreachable!()
    }
    fn enqueue_app(&self, _: &mut dyn Tx, _: &str, _: &Json, _: &str) -> Result<(), StorageError> {
        unreachable!()
    }
    fn msg_id(&self) -> String {
        unreachable!()
    }
    fn inner(&self, _: &str, _: &Json, _: &[String], _: &str, _: i64) -> Json {
        unreachable!()
    }
    fn refuse_if_ending(&self, _: &str) -> Result<(), ApiError> {
        Ok(())
    }
    fn group_or_raise(&self, _: &str) -> Result<(), ApiError> {
        unreachable!()
    }
    fn sign_vote(&self, _: &[u8], _: &[u8], _: &str, _: u64, _: u64) -> Result<Vec<u8>, String> {
        unreachable!()
    }
    fn transaction(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        self.db.transaction(|tx| f(tx))
    }
}

/// The summary of a commit that moved the owner from `ac:v0:old` to
/// `ac:v0:new`, the round going from 1 to `round`, by `committer` at
/// `epoch`.
fn summary(round: Value, committer: Option<&str>, epoch: Option<i64>) -> Value {
    let before = json!({"owner": "ac:v0:old", "succession_round": 1}).to_string();
    // The round's text as the core wrote it, so a float or a big number
    // keeps its form.
    let after = format!(r#"{{"owner": "ac:v0:new", "succession_round": {round}}}"#);
    let mut s = json!({"policy_changed": true, "previous_policy": before, "policy": after});
    if let Some(c) = committer {
        s["committer"] = json!({"identity": c});
    }
    if let Some(e) = epoch {
        s["epoch"] = json!(e);
    }
    s
}

/// A succession is told once, for a complete summary. One that names no
/// committer, or no epoch, is refused rather than told as a succession by
/// nobody or at epoch 0.
#[test]
fn a_succession_summary_without_its_committer_or_epoch_is_refused() {
    let h = Stub::new(&json!({}));
    assert_eq!(
        succession::after_commit(&h, GROUP, &summary(json!(2), None, Some(7))),
        Err(StorageError::Backend("summary: no committer".into()))
    );
    assert_eq!(
        succession::after_commit(&h, GROUP, &summary(json!(2), Some("ac:v0:admin"), None)),
        Err(StorageError::Backend("summary: no epoch".into()))
    );
    assert!(h.emitted.borrow().is_empty(), "nothing told");
    succession::after_commit(&h, GROUP, &summary(json!(2), Some("ac:v0:admin"), Some(7))).unwrap();
    assert_eq!(*h.emitted.borrow(), ["owner_succeeded"]);
}

/// A vote by `voter` for the replacement `summary` commits.
fn kept(voter: &str) -> VoteRow {
    VoteRow {
        group_id: GROUP.into(),
        voter: voter.into(),
        old_owner: "ac:v0:old".into(),
        new_owner: "ac:v0:new".into(),
        round: 1,
        seq: 0,
        expires_at: i64::MAX,
        vote: b"{}".to_vec(),
        received_at: 0,
    }
}

/// The voters told are the ones the commit carried. The kept votes may be
/// gone by then: the core has the new policy before the commit's follow-ups
/// run, and whatever checks the votes in between drops every one of them.
#[test]
fn a_succession_tells_the_voters_its_commit_carried() {
    let h = Stub::new(&json!({}));
    for voter in ["ac:v0:one", "ac:v0:two"] {
        h.db.transaction(|tx| store::succession::put(tx, &kept(voter)))
            .unwrap();
    }
    // Between the core's merge and the follow-up, as the group timer or a
    // status read does: the votes no longer pass, and go.
    h.db.transaction(|tx| {
        assert!(succession::valid_votes(&h, tx, GROUP)?.is_empty());
        assert!(store::succession::votes(tx, GROUP)?.is_empty());
        Ok::<_, StorageError>(())
    })
    .unwrap();
    let mut s = summary(json!(2), Some("ac:v0:admin"), Some(7));
    s["voters"] = json!(["ac:v0:one", "ac:v0:two"]);
    succession::after_commit(&h, GROUP, &s).unwrap();
    assert_eq!(
        h.data.borrow()[0]["voters"],
        json!(["ac:v0:one", "ac:v0:two"])
    );
}

/// A policy's round reads as the Python's `int()` reads one the core
/// wrote: a float, a number past i64 or a string is refused, naming the
/// field, never taken as a round that would or wouldn't follow the last.
#[test]
fn a_round_that_isnt_an_integer_is_refused() {
    let h = Stub::new(&json!({}));
    for round in ["1.5", "18446744073709551615", "\"2\""] {
        let round: Value = serde_json::from_str(round).unwrap_or_else(|_| json!(round));
        let got = succession::after_commit(
            &h,
            GROUP,
            &summary(round.clone(), Some("ac:v0:admin"), Some(7)),
        );
        assert_eq!(
            got,
            Err(StorageError::Backend(
                "succession_round: not an integer".into()
            )),
            "{round}"
        );
    }
    assert!(h.emitted.borrow().is_empty(), "nothing told");
}

/// A vote this daemon kept that no longer reads as a vote stops its next
/// vote as a corrupt row: it is never replaced as if there were none.
#[test]
fn a_corrupt_kept_vote_stops_the_next_vote() {
    let policy = json!({
        "owner": "ac:v0:owner",
        "admins": [ME],
        "succession": {"quorum": 1},
    });
    let h = Stub::new(&policy);
    h.db.transaction(|tx| {
        tx.execute(
            "INSERT INTO succession_votes (group_id, voter, old_owner, new_owner, round, \
             seq, expires_at, vote, received_at) VALUES (?, ?, ?, ?, 0, 0, 0, ?, 0)",
            &[
                SqlValue::Text(GROUP.into()),
                SqlValue::Text(ME.into()),
                SqlValue::Text("ac:v0:owner".into()),
                SqlValue::Text(ME.into()),
                SqlValue::Blob(b"not a vote".to_vec()),
            ],
        )
        .map(drop)
    })
    .unwrap();
    let token = "human token";
    let digest = HumanDigest::for_tests(token);
    let human = digest.admit(token).unwrap();
    let got = succession::vote(&human, &h, GROUP, ME, None);
    assert!(
        matches!(
            got,
            Err(SuccessionError::Storage(StorageError::Corrupt(ref c))) if c == "succession_votes.vote"
        ),
        "{got:?}"
    );
}
