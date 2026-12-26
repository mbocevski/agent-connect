//! Each step over a store whose commit reports an error, as the browser's
//! can: one that was saved is done, one that wasn't can be repeated, and one
//! nobody can tell about ends the store.

use std::path::PathBuf;
use std::time::Duration;

use super::*;
use crate::clock::FakeClock;
use crate::commit_check::{COMMIT, COMMIT_SAVED, COMMIT_UNREADABLE};
use crate::identity::Identity;
use crate::knock::Door;
use crate::provider::{DbKey, MemoryStore, SqliteStore};

const IOERR: i32 = rusqlite::ffi::SQLITE_IOERR;

fn client<S: Store>(label: &str, store: S, clock: &Arc<FakeClock>) -> Client<S> {
    let rng = Rng::for_test(&format!("commit-check-{label}"));
    let id = Identity::generate(&rng).unwrap();
    let instance = id.create_instance(&rng, clock.as_ref()).unwrap();
    Client::new(store, rng, instance, clock.clone()).unwrap()
}

/// `a`, and `b` over a store that asks after a failed commit.
struct World {
    a: Client<MemoryStore>,
    b: Client<SqliteStore>,
    path: PathBuf,
    key: DbKey,
    _dir: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let clock = Arc::new(FakeClock::default());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("b.db");
        let key = DbKey::generate(&Rng::for_test("commit-check-db")).unwrap();
        let store = SqliteStore::open(&path, &key).unwrap();
        Self {
            a: client("a", MemoryStore::new(), &clock),
            b: client("b", store.asking_for_testing(), &clock),
            path,
            key,
            _dir: dir,
        }
    }

    /// `step` on `b`'s store with a commit that goes as `fault` says.
    fn with<T>(&self, fault: &'static str, step: impl FnOnce() -> T) -> T {
        let faults = self.b.store_faults();
        faults.fail(fault, IOERR);
        let out = step();
        faults.heal();
        out
    }

    /// A Welcome to a group of `a`'s for `b`, by an invite.
    fn invited(&self) -> (Group, Invite, Vec<u8>) {
        let mut ga = self.a.create_group("g", "p").unwrap();
        let hour = Duration::from_hours(1);
        let invite = Invite::create(self.a.rng(), self.a.clock(), "r.example", hour).unwrap();
        let request = self.b.create_join_request(invite.secret(), "b").unwrap();
        let verified = self
            .a
            .verify_join_request(&request, &invite, &request.mailbox_id)
            .unwrap();
        let out = ga.add_member(&self.a, &verified, &invite, true).unwrap();
        ga.confirm_pending_commit(&self.a, &out.msg_id).unwrap();
        (ga, invite, out.welcome.unwrap())
    }

    fn join(&self, invite: &Invite, welcome: &[u8]) -> Result<Group> {
        let meta = InviteMeta::expected(invite.secret().id(), "g", "p");
        self.b
            .join_from_wrapped_welcome(invite.secret(), &meta, welcome)
    }

    /// A group of the two.
    fn joined(&self) -> (Group, Group) {
        let (ga, invite, welcome) = self.invited();
        let gb = self.join(&invite, &welcome).unwrap();
        (ga, gb)
    }

    /// `b`'s group as its store has it.
    fn stored(&self, id: &[u8]) -> Option<Group> {
        self.b.load_group(id).unwrap()
    }

    /// `b`'s store let go and opened again: its group's epoch there.
    fn epoch_after_a_restart(self, id: &[u8]) -> Option<u64> {
        drop(self.b);
        let store = SqliteStore::open(&self.path, &self.key).unwrap();
        MlsGroup::load(
            crate::provider::Provider::new(store, Rng::for_test("commit-check-again"))
                .unwrap()
                .storage(),
            &GroupId::from_slice(id),
        )
        .unwrap()
        .map(|g| g.epoch().as_u64())
    }
}

fn inner(c: &Client<impl Store>, text: &str) -> Vec<u8> {
    serde_json::json!({"v": 0, "seq": 1, "sender": c.instance().identity(),
        "instance_id": c.instance().cert().instance_id_hex(), "to": ["*"], "hop": 0,
        "origin": "agent", "kind": "a2a.message", "body": {"parts": [{"text": text}]}})
    .to_string()
    .into_bytes()
}

#[test]
fn a_join_whose_commit_was_saved_is_done() {
    let w = World::new();
    let (ga, invite, welcome) = w.invited();
    let failed = w.with(COMMIT, || w.join(&invite, &welcome));
    assert!(matches!(failed, Err(Error::Storage(_))), "{failed:?}");
    assert!(w.stored(ga.group_id()).is_none());
    let gb = w.with(COMMIT_SAVED, || w.join(&invite, &welcome)).unwrap();
    assert_eq!(gb.epoch(), ga.epoch());
    assert_eq!(w.stored(ga.group_id()).unwrap().epoch(), ga.epoch());
}

/// The same for the join by a knock, journalled as the runtime does it.
#[test]
fn a_knocks_join_whose_commit_was_saved_is_done() {
    let w = World::new();
    let now = w.a.now();
    let door = Door::generate(w.a.rng(), now).unwrap();
    let (sealed, knock) =
        w.b.create_knock(door.id(), door.public_key(), "bob", None)
            .unwrap();
    let opened = door.open_knock(door.id(), &sealed, now).unwrap();
    let verified = w.a.verify_knock(opened).unwrap();
    let expected = KnockExpectation {
        identity: w.a.instance().identity().to_owned(),
        name: "g".to_owned(),
    };
    let mut ga = w.a.create_group("g", "p").unwrap();
    let out = ga.add_knocker(&w.a, &verified).unwrap();
    ga.confirm_pending_commit(&w.a, &out.msg_id).unwrap();
    let welcome = out.welcome.unwrap();
    let join = || {
        w.b.join_knock_journaled(&knock, &expected, &welcome, "k", b"ctx")
            .map(|j| (j.value.epoch(), j.replayed))
    };

    let failed = w.with(COMMIT, join);
    assert!(matches!(failed, Err(Error::Storage(_))), "{failed:?}");
    assert!(w.stored(ga.group_id()).is_none());
    assert_eq!(w.b.journal_pending().unwrap().len(), 0);
    assert_eq!(w.with(COMMIT_SAVED, join), Ok((ga.epoch(), false)));
    assert_eq!(w.b.journal_pending().unwrap().len(), 1);
    // The relay delivers it again: the same join, once.
    assert_eq!(join(), Ok((ga.epoch(), true)));
}

/// A message, a commit of another's and one of its own, made and confirmed:
/// the group in memory is where the store is, whichever way the commit went.
#[test]
fn a_group_step_whose_commit_was_saved_is_done() {
    let w = World::new();
    let (mut ga, mut gb) = w.joined();
    let id = ga.group_id().to_vec();
    for fault in [COMMIT, COMMIT_SAVED] {
        let saved = fault == COMMIT_SAVED;
        let text = ga.seal(&w.a, &inner(&w.a, fault)).unwrap();
        assert_eq!(w.with(fault, || gb.process(&w.b, &text)).is_ok(), saved);
        // Its key is used up only if it was saved.
        assert_eq!(gb.process(&w.b, &text).is_ok(), !saved);

        let commit = ga.update(&w.a).unwrap();
        ga.confirm_pending_commit(&w.a, &commit.msg_id).unwrap();
        let done = w.with(fault, || gb.process(&w.b, &commit.commit));
        assert_eq!(done.is_ok(), saved);
        assert_eq!(gb.epoch() == ga.epoch(), saved);
        assert_eq!(w.stored(&id).unwrap().epoch(), gb.epoch());
        if !saved {
            gb.process(&w.b, &commit.commit).unwrap();
        }

        let made = w.with(fault, || gb.update(&w.b));
        assert_eq!(made.is_ok(), saved);
        let own = made.unwrap_or_else(|_| gb.update(&w.b).unwrap());
        let confirmed = w.with(fault, || gb.confirm_pending_commit(&w.b, &own.msg_id));
        assert_eq!(confirmed.is_ok(), saved);
        if !saved {
            gb.confirm_pending_commit(&w.b, &own.msg_id).unwrap();
        }
        ga.process(&w.a, &own.commit).unwrap();
        assert_eq!(gb.epoch(), ga.epoch());
        assert_eq!(w.stored(&id).unwrap().epoch(), ga.epoch());

        // What it seals is sent, so its key counts.
        let sealed = w.with(fault, || gb.seal(&w.b, &inner(&w.b, fault)));
        assert_eq!(sealed.is_ok(), saved);
        let sealed = sealed.unwrap_or_else(|_| gb.seal(&w.b, &inner(&w.b, fault)).unwrap());
        ga.process(&w.a, &sealed).unwrap();
    }
}

/// Nobody can tell whether it was saved: the step says so, no other begins,
/// and the store opened again has it.
#[test]
fn a_step_of_unknown_outcome_ends_the_store() {
    let w = World::new();
    let (mut ga, mut gb) = w.joined();
    let id = ga.group_id().to_vec();
    let commit = ga.update(&w.a).unwrap();
    ga.confirm_pending_commit(&w.a, &commit.msg_id).unwrap();
    let unknown = w.with(COMMIT_UNREADABLE, || gb.process(&w.b, &commit.commit));
    assert_eq!(unknown.unwrap_err(), Error::OutcomeUnknown);
    let after = gb.process(&w.b, &commit.commit);
    assert_eq!(after.unwrap_err(), Error::OutcomeUnknown);
    assert_eq!(
        gb.seal(&w.b, &inner(&w.b, "late")).unwrap_err(),
        Error::OutcomeUnknown
    );
    assert_eq!(w.epoch_after_a_restart(&id), Some(ga.epoch()));
}

/// A group that couldn't be loaded after a step was undone is ahead of the
/// store: the next step loads it first.
#[test]
fn a_group_ahead_of_the_store_is_loaded_before_its_next_step() {
    let w = World::new();
    let (mut ga, mut gb) = w.joined();
    let commit = ga.update(&w.a).unwrap();
    ga.confirm_pending_commit(&w.a, &commit.msg_id).unwrap();
    let before = gb.epoch();
    // OpenMLS writes and reads all through a step: the step ends in a store
    // that fails from its commit on.
    let faults = w.b.store_faults();
    let undone = gb.atomically(&w.b, |g| {
        let done = g.process_inner(&w.b, &commit.commit)?;
        faults.fail("", IOERR);
        drop(done);
        Err::<(), _>(Error::Storage("undone".into()))
    });
    assert!(undone.is_err());
    assert_eq!(gb.epoch(), ga.epoch(), "ahead: it couldn't be loaded");
    let still = gb.process(&w.b, &commit.commit);
    assert!(matches!(still, Err(Error::Storage(_))), "{still:?}");
    faults.heal();
    let sealed = gb.seal(&w.b, &inner(&w.b, "from the old epoch")).unwrap();
    assert_eq!(gb.epoch(), before, "loaded first");
    drop(sealed);
    gb.process(&w.b, &commit.commit).unwrap();
    assert_eq!(gb.epoch(), ga.epoch());
}
