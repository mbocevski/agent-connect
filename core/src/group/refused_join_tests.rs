//! Leaving the group of a Welcome that is refused (SPEC §9.1, "Rejoining"):
//! the leave another member can commit, the group on record that stays as it
//! was, the KeyPackage that is used up whatever comes of it, and the cases
//! in which no leave may be made.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::*;
use crate::clock::FakeClock;
use crate::commit_check::{COMMIT, COMMIT_SAVED, COMMIT_UNREADABLE};
use crate::failpoint::Action;
use crate::identity::Identity;
use crate::provider::{DbKey, MemoryStore, SqliteStore, UNDO};

const KEY: &str = "a/1";
const POINT: &str = "refused_join.before_commit";

fn instance(label: &str, clock: &Arc<FakeClock>) -> Instance {
    let rng = Rng::for_test(&format!("refused-{label}"));
    let id = Identity::generate(&rng).unwrap();
    id.create_instance(&rng, clock.as_ref()).unwrap()
}

fn client(label: &str, clock: &Arc<FakeClock>) -> Client<MemoryStore> {
    let rng = Rng::for_test(&format!("refused-{label}-client"));
    Client::new(
        MemoryStore::new(),
        rng,
        instance(label, clock),
        clock.clone(),
    )
    .unwrap()
}

struct Welcomed {
    invite: Invite,
    meta: InviteMeta,
    wrapped: Vec<u8>,
    commit: Vec<u8>,
}

fn invite<S: Store>(by: &Client<MemoryStore>, group: &mut Group, joiner: &Client<S>) -> Welcomed {
    let invite =
        Invite::create(by.rng(), by.clock(), "r.example", Duration::from_secs(60)).unwrap();
    let req = joiner.create_join_request(invite.secret(), "j").unwrap();
    let v = by
        .verify_join_request(&req, &invite, &req.mailbox_id)
        .unwrap();
    let out = group.add_member(by, &v, &invite, true).unwrap();
    group.confirm_pending_commit(by, &out.msg_id).unwrap();
    let meta = InviteMeta::expected(invite.secret().id(), "g", "p");
    Welcomed {
        invite,
        meta,
        wrapped: out.welcome.unwrap(),
        commit: out.commit,
    }
}

/// A's group with C and B, on a real database for B. B was removed and never
/// heard of it: it holds the group as it was.
struct World {
    clock: Arc<FakeClock>,
    a: Client<MemoryStore>,
    c: Client<MemoryStore>,
    b: Client<SqliteStore>,
    ga: Group,
    gc: Group,
    gid: Vec<u8>,
    epoch: u64,
    dir: tempfile::TempDir,
    db_key: DbKey,
}

fn world() -> World {
    let clock = Arc::new(FakeClock::default());
    let (a, c) = (client("a", &clock), client("c", &clock));
    let dir = tempfile::tempdir().unwrap();
    let db_key = DbKey::generate(&Rng::for_test("refused-db")).unwrap();
    let b = Client::new(
        SqliteStore::open(&dir.path().join("b.db"), &db_key).unwrap(),
        Rng::for_test("refused-b-client"),
        instance("b", &clock),
        clock.clone(),
    )
    .unwrap();
    let mut ga = a.create_group("g", "p").unwrap();
    let w = invite(&a, &mut ga, &c);
    let mut gc = c
        .join_from_wrapped_welcome(w.invite.secret(), &w.meta, &w.wrapped)
        .unwrap();
    let w = invite(&a, &mut ga, &b);
    gc.process(&c, &w.commit).unwrap();
    let gb = b
        .join_from_wrapped_welcome(w.invite.secret(), &w.meta, &w.wrapped)
        .unwrap();
    let (gid, epoch) = (gb.group_id().to_vec(), gb.epoch());
    let mut world = World {
        clock,
        a,
        c,
        b,
        ga,
        gc,
        gid,
        epoch,
        dir,
        db_key,
    };
    world.remove_b();
    world
}

impl World {
    fn remove_b(&mut self) {
        let out = self
            .ga
            .remove(&self.a, self.b.instance().identity())
            .unwrap();
        self.ga
            .confirm_pending_commit(&self.a, &out.msg_id)
            .unwrap();
        self.gc.process(&self.c, &out.commit).unwrap();
    }

    fn invite_b(&mut self) -> Welcomed {
        let w = invite(&self.a, &mut self.ga, &self.b);
        self.gc.process(&self.c, &w.commit).unwrap();
        w
    }

    fn known(&self) -> Vec<Vec<u8>> {
        vec![self.gid.clone()]
    }

    /// B meets the Welcome by a plain accept.
    fn refuse(&self, w: &Welcomed) -> Error {
        self.join(w, None, &[]).unwrap_err()
    }

    fn join(&self, w: &Welcomed, rejoin: Option<&Rejoin>, in_use: &[Vec<u8>]) -> Result<Group> {
        join_as(&self.b, w, &self.known(), rejoin, in_use)
    }

    fn rejoin(&self) -> Rejoin {
        Rejoin {
            group_id: self.gid.clone(),
            created_by: self.a.instance().identity().to_owned(),
            roster: vec![self.a.instance().identity().to_owned()],
            joined_at: None,
        }
    }

    fn lists_b(&self) -> [bool; 2] {
        [&self.ga, &self.gc].map(|g| {
            g.members()
                .unwrap()
                .iter()
                .any(|m| m.identity == self.b.instance().identity())
        })
    }

    /// The one leave B has to send.
    fn leave(&self) -> Vec<u8> {
        let [refused] = <[RefusedJoin; 1]>::try_from(self.b.refused_joins().unwrap()).unwrap();
        assert_eq!(
            (refused.key.as_str(), &*refused.context),
            (KEY, &b"ctx"[..])
        );
        refused.leave
    }

    /// B holds the group it had on record, at the epoch it had.
    fn untouched(&self) {
        let kept = self.b.load_group(&self.gid).unwrap().unwrap();
        assert_eq!(kept.epoch(), self.epoch);
    }

    /// B as it would start again from the files as they are now, as after a
    /// kill: the database and its rollback journal.
    fn killed(&self, n: u32) -> Client<SqliteStore> {
        let suffixed = |p: &Path, s: &str| PathBuf::from(format!("{}{s}", p.display()));
        let (from, to) = (
            self.dir.path().join("b.db"),
            self.dir.path().join(format!("b{n}.db")),
        );
        for s in ["", "-journal", "-wal"] {
            if suffixed(&from, s).exists() {
                std::fs::copy(suffixed(&from, s), suffixed(&to, s)).unwrap();
            }
        }
        Client::new(
            SqliteStore::open(&to, &self.db_key).unwrap(),
            Rng::for_test(&format!("refused-b-again-{n}")),
            instance("b", &self.clock),
            self.clock.clone(),
        )
        .unwrap()
    }
}

fn join_as<S: Store>(
    b: &Client<S>,
    w: &Welcomed,
    known: &[Vec<u8>],
    rejoin: Option<&Rejoin>,
    in_use: &[Vec<u8>],
) -> Result<Group> {
    b.join_journaled_or_leave(
        w.invite.secret(),
        &w.meta,
        &w.wrapped,
        KEY,
        b"ctx",
        known,
        rejoin,
        in_use,
    )
    .map(|j| j.value)
}

/// Every row B's database holds of the group on record and of its KeyPackages.
fn rows(b: &Client<SqliteStore>) -> Vec<(String, Vec<String>)> {
    let conn = &b.store().conn_for_testing();
    let mut tables = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap();
    let tables: Vec<String> = tables
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    tables
        .into_iter()
        .map(|t| {
            let mut q = conn.prepare(&format!("SELECT * FROM {t}")).unwrap();
            let n = q.column_count();
            let mut found: Vec<String> = q
                .query_map([], |r| {
                    Ok((0..n)
                        .map(|i| format!("{:?}", r.get_ref_unwrap(i)))
                        .collect::<Vec<_>>()
                        .join("|"))
                })
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            found.sort();
            (t, found)
        })
        .collect()
}

#[test]
fn any_member_can_commit_the_leave_of_a_refused_join() {
    let mut w = world();
    let again = w.invite_b();
    assert_eq!(w.lists_b(), [true, true]);
    assert_eq!(w.refuse(&again), Error::GroupIdInUse);
    let leave = w.leave();
    let header = peek_header(&leave).unwrap();
    assert_eq!(
        (header.group_id, header.epoch),
        (w.gid.clone(), w.ga.epoch())
    );
    let name = w.b.instance().identity().to_owned();
    for (g, c) in [(&mut w.ga, &w.a), (&mut w.gc, &w.c)] {
        let Event::LeaveProposed(m) = g.process(c, &leave).unwrap() else {
            panic!("not a leave");
        };
        assert_eq!(m.identity, name);
    }
    // C is a plain member: no permission to remove is needed.
    let out = w.gc.commit_pending_proposals(&w.c).unwrap();
    w.gc.confirm_pending_commit(&w.c, &out.msg_id).unwrap();
    w.ga.process(&w.a, &out.commit).unwrap();
    assert_eq!(w.lists_b(), [false, false]);
    w.untouched();
}

#[test]
fn the_group_on_record_is_the_same_to_the_byte_and_can_be_rejoined() {
    let mut w = world();
    let before = rows(&w.b);
    let again = w.invite_b();
    w.refuse(&again);
    let after = rows(&w.b);
    // All that is new is the entry with the leave, and the KeyPackage's
    // record as used up.
    for ((table, was), (_, is)) in before.iter().zip(&after) {
        match table.as_str() {
            "agentconnect_journal" => assert_eq!((was.len(), is.len()), (0, 1)),
            "agentconnect_records" => assert!(was.iter().all(|r| is.contains(r)), "{table}"),
            _ => assert!(was == is, "{table} changed"),
        }
    }
    w.untouched();
    let out = {
        let leave = w.leave();
        w.ga.process(&w.a, &leave).unwrap();
        w.gc.process(&w.c, &leave).unwrap();
        w.ga.commit_pending_proposals(&w.a).unwrap()
    };
    w.ga.confirm_pending_commit(&w.a, &out.msg_id).unwrap();
    w.gc.process(&w.c, &out.commit).unwrap();
    assert!(w.b.journal_consume(None, KEY).unwrap());
    let again = w.invite_b();
    let rejoin = w.rejoin();
    let gb =
        w.b.join_journaled_or_leave(
            again.invite.secret(),
            &again.meta,
            &again.wrapped,
            "a/2",
            b"ctx",
            &w.known(),
            Some(&rejoin),
            &[],
        )
        .unwrap()
        .value;
    assert_eq!(gb.epoch(), w.ga.epoch());
    assert_eq!(w.b.refused_joins().unwrap().len(), 0);
}

#[test]
fn a_repeat_gives_the_refusal_again_and_the_same_leave() {
    let mut w = world();
    let again = w.invite_b();
    w.refuse(&again);
    let leave = w.leave();
    assert_eq!(w.refuse(&again), Error::GroupIdInUse);
    assert_eq!(w.leave(), leave);
    // It joined nothing: no entry for those that finish a join.
    assert_eq!(w.b.journal_pending().unwrap().len(), 0);
    // The group on record may go meanwhile, its journal with it.
    w.b.load_group(&w.gid)
        .unwrap()
        .unwrap()
        .delete(&w.b)
        .unwrap();
    assert_eq!(w.leave(), leave);
    assert!(w.b.journal_consume(None, KEY).unwrap());
    assert_eq!(w.b.refused_joins().unwrap().len(), 0);
    assert_eq!(w.refuse(&again), Error::Duplicate);
}

#[test]
fn a_rejoin_whose_welcome_is_another_group_leaves_that_one() {
    let mut w = world();
    let again = w.invite_b();
    for (rejoin, why) in [
        (
            Rejoin {
                group_id: b"another group id".to_vec(),
                ..w.rejoin()
            },
            "group_id",
        ),
        (
            Rejoin {
                created_by: "ac:v0:someone".into(),
                ..w.rejoin()
            },
            "created_by",
        ),
        (
            Rejoin {
                roster: Vec::new(),
                ..w.rejoin()
            },
            "inviter",
        ),
    ] {
        // Each on its own copy: the Welcome is used up by the first.
        let b = w.killed(u32::try_from(why.len()).unwrap());
        let refused = || join_as(&b, &again, &w.known(), Some(&rejoin), &[]).unwrap_err();
        assert_eq!(refused(), Error::RejoinMismatch(why));
        assert_eq!(refused(), Error::RejoinMismatch(why));
        let kept = b.refused_joins().unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].error, Error::RejoinMismatch(why));
        assert_eq!(peek_header(&kept[0].leave).unwrap().group_id, w.gid);
        assert_eq!(b.load_group(&w.gid).unwrap().unwrap().epoch(), w.epoch);
    }
}

#[test]
fn a_group_in_use_is_never_left() {
    let mut w = world();
    let again = w.invite_b();
    // The human asked to rejoin another group: what counts is the id inside
    // the Welcome.
    let other = Rejoin {
        group_id: b"another group id".to_vec(),
        ..w.rejoin()
    };
    let e = w.join(&again, Some(&other), &w.known()).unwrap_err();
    assert_eq!(e, Error::RejoinMismatch("group_id"));
    assert_eq!(w.b.refused_joins().unwrap().len(), 0);
    w.untouched();
    let again = {
        w.remove_b();
        w.invite_b()
    };
    let e = w.join(&again, None, &w.known()).unwrap_err();
    assert_eq!(e, Error::GroupIdInUse);
    assert_eq!(w.b.refused_joins().unwrap().len(), 0);
    w.untouched();
}

#[test]
fn a_welcome_that_fails_another_check_is_used_up_without_a_leave() {
    let mut w = world();
    let mut again = w.invite_b();
    let shown = std::mem::replace(
        &mut again.meta,
        InviteMeta::expected(again.invite.secret().id(), "another name", "p"),
    );
    assert_eq!(w.refuse(&again), Error::GroupIdInUse);
    assert_eq!(w.b.refused_joins().unwrap().len(), 0);
    w.untouched();
    // Not even the right name opens it now.
    again.meta = shown;
    assert_ne!(w.refuse(&again), Error::GroupIdInUse);
    assert_eq!(w.b.refused_joins().unwrap().len(), 0);
}

/// The false group's one commit: B added, as the owner and its only instance.
fn invite_as_owner(by: &Client<MemoryStore>, group: &mut Group, joiner: &World) -> Welcomed {
    use openmls::prelude::{KeyPackageIn, ProtocolVersion};
    let invite =
        Invite::create(by.rng(), by.clock(), "r.example", Duration::from_secs(60)).unwrap();
    let req = joiner.b.create_join_request(invite.secret(), "j").unwrap();
    let kp = KeyPackageIn::tls_deserialize_exact(req.key_package.as_slice())
        .unwrap()
        .validate(by.provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let policy = GroupPolicy {
        owner: joiner.b.instance().identity().to_owned(),
        ..group.policy().unwrap()
    };
    let extensions = group.context_extensions(&policy).unwrap();
    let bundle = group
        .mls
        .commit_builder()
        .propose_adds([kp])
        .propose_group_context_extensions(extensions)
        .unwrap()
        .load_psks(by.provider.storage())
        .unwrap()
        .build(
            by.provider.rand(),
            by.provider.crypto(),
            &by.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&by.provider)
        .unwrap();
    let welcome = wire(&bundle.to_welcome_msg().unwrap()).unwrap();
    Welcomed {
        meta: InviteMeta::expected(invite.secret().id(), "g", "p"),
        wrapped: invite.secret().wrap_welcome(by.rng(), &welcome).unwrap(),
        invite,
        commit: Vec::new(),
    }
}

#[test]
fn the_owners_last_instance_has_no_leave_to_send() {
    let w = world();
    let mallory = client("m", &w.clock);
    let mut gm = mallory
        .create_group_with_id_for_testing("g", "p", &w.gid)
        .unwrap();
    let as_owner = invite_as_owner(&mallory, &mut gm, &w);
    // It opens, and only then can't be left.
    let b = w.killed(1);
    let opening = Joining::Refused {
        invite: as_owner.invite.secret(),
        expected: &as_owner.meta,
        in_use: &[],
    };
    let mut opened = b.join_inner(&opening, &as_owner.wrapped).unwrap();
    assert_eq!(
        opened.propose_leave(&b).unwrap_err(),
        Error::NotPermitted(OWNER_MUST_TRANSFER)
    );
    assert_eq!(w.refuse(&as_owner), Error::GroupIdInUse);
    assert_eq!(w.b.refused_joins().unwrap().len(), 0);
    assert_eq!(w.b.journal_pending().unwrap().len(), 0);
    w.untouched();
}

#[test]
fn a_kill_before_the_commit_gives_the_welcome_back() {
    // After the opening was rolled back, and before the refusal's commit.
    for (n, point) in (1..).zip(["refused_join.opened", POINT]) {
        let mut w = world();
        let again = w.invite_b();
        let before = rows(&w.b);
        w.b.failpoints().arm(point, Action::Panic, 1).unwrap();
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.refuse(&again))).unwrap_err();
        let b = w.killed(n);
        assert!(rows(&b) == before, "{point}: something was kept");
        assert_eq!(
            join_as(&b, &again, &w.known(), None, &[]).unwrap_err(),
            Error::GroupIdInUse
        );
        let leave = b.refused_joins().unwrap().remove(0).leave;
        assert!(matches!(
            w.ga.process(&w.a, &leave),
            Ok(Event::LeaveProposed(_))
        ));
    }
}

/// What fails in the opening fails again on every try: the Welcome is used
/// up all the same, or it would never be settled.
#[test]
fn a_library_that_panics_on_the_opening_only_costs_the_leave() {
    let mut w = world();
    let again = w.invite_b();
    w.b.failpoints()
        .arm("join.after_stage", Action::Panic, 1)
        .unwrap();
    assert_eq!(w.refuse(&again), Error::GroupIdInUse);
    assert_eq!(w.b.failpoints().fired(), ["join.after_stage"]);
    assert_eq!(w.b.refused_joins().unwrap(), []);
    w.untouched();
    // The KeyPackage is gone.
    assert!(!matches!(
        w.refuse(&again),
        Error::GroupIdInUse | Error::Storage(_)
    ));
}

#[test]
fn a_kill_after_the_commit_keeps_the_leave() {
    let mut w = world();
    let again = w.invite_b();
    w.refuse(&again);
    let kept = w.b.refused_joins().unwrap();
    let b = w.killed(1);
    // The same bytes under the same id.
    assert_eq!(b.refused_joins().unwrap(), kept);
    assert_eq!(
        join_as(&b, &again, &w.known(), None, &[]).unwrap_err(),
        Error::GroupIdInUse
    );
    assert_eq!(b.refused_joins().unwrap(), kept);
}

#[test]
fn a_store_that_fails_uses_nothing_up() {
    for (point, action) in [
        (POINT, Action::Error),
        (POINT, Action::Panic),
        ("refused_join.opened", Action::Error),
    ] {
        let mut w = world();
        let again = w.invite_b();
        let before = rows(&w.b);
        w.b.failpoints().arm(point, action, 1).unwrap();
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.refuse(&again)));
        if let Ok(e) = failed {
            assert!(matches!(e, Error::Storage(_)), "{point}: {e:?}");
        }
        assert_eq!(w.b.failpoints().fired(), [point]);
        assert!(rows(&w.b) == before, "{point}: something was kept");
        // The next try is the first one.
        assert_eq!(w.refuse(&again), Error::GroupIdInUse);
        w.leave();
        w.untouched();
    }
}

#[test]
fn the_leave_of_a_false_group_does_nothing_in_the_real_one() {
    let mut w = world();
    let real = w.invite_b();
    let mallory = client("m", &w.clock);
    let mut gm = mallory
        .create_group_with_id_for_testing("g", "p", &w.gid)
        .unwrap();
    // The false group is brought to the epoch the real one has.
    while gm.epoch() + 1 < w.ga.epoch() {
        let mut policy = gm.policy().unwrap();
        policy.max_members = if policy.max_members == 7 { 8 } else { 7 };
        let out = gm.set_policy(&mallory, &policy).unwrap();
        gm.confirm_pending_commit(&mallory, &out.msg_id).unwrap();
    }
    let false_one = invite(&mallory, &mut gm, &w.b);
    assert_eq!(gm.epoch(), w.ga.epoch());
    assert_eq!(w.refuse(&false_one), Error::GroupIdInUse);
    let leave = w.leave();
    assert!(w.ga.process(&w.a, &leave).is_err());
    assert_eq!(w.ga.pending_leaves().unwrap().len(), 0);
    assert_eq!(w.lists_b(), [true, true]);
    w.untouched();
    drop(real);
}

/// Whichever call of the store fails, in the join that is refused, the
/// opening for the leave or the refusal that is kept, nothing is used up and
/// the whole refusal runs again: also where OpenMLS gives the failure as the
/// Welcome's, or as a key that isn't there. So it does after a rollback that
/// failed, the full one that follows it too.
#[test]
fn whatever_call_of_the_store_fails_the_whole_refusal_runs_again() {
    const IOERR: i32 = 10;
    let mut w = world();
    let again = w.invite_b();
    let mut n = 0;
    // How many calls of each kind the refusal makes.
    let mut made = Vec::new();
    for (name, times) in [("", 1), (UNDO, 2)] {
        for skip in 0.. {
            // A fault that fired whatever `skip` says would never let it end.
            assert!(skip < 300, "{name:?} still fails after {skip} calls");
            n += 1;
            let b = w.killed(n);
            let faults = b.store_faults();
            let before = rows(&b);
            faults.fail_some(name, IOERR, skip, times);
            let e = join_as(&b, &again, &w.known(), None, &[]).unwrap_err();
            faults.heal();
            if faults.outages() == 0 {
                assert_eq!(e, Error::GroupIdInUse);
                made.push(skip);
                break;
            }
            let case = format!("call {skip} of {name:?}");
            assert!(matches!(e, Error::Storage(_)), "{case}: {e:?}");
            // A transaction that couldn't be undone is, before the next one.
            Tx::begin(b.store()).unwrap().rollback().unwrap();
            assert!(rows(&b) == before, "{case}: something was kept");
            assert_eq!(
                join_as(&b, &again, &w.known(), None, &[]).unwrap_err(),
                Error::GroupIdInUse,
                "{case}"
            );
            assert_eq!(b.refused_joins().unwrap().len(), 1, "{case}");
        }
    }
    // The join and its repeat, and the opening; the two rollbacks.
    assert!(made[0] > 30 && made[1] == 2, "{made:?}");
}

/// The refusal's commit reports an error, in a store that asks what became of
/// it, as the browser's does. One that was saved is the refusal, and one that
/// wasn't is run again. One nobody can tell about is neither: the caller gets
/// that error, not the refusal, and the store takes nothing more until it is
/// opened again, where the refusal is with its one leave.
#[test]
fn a_refusal_nobody_knows_to_be_saved_isnt_told_as_one() {
    const IOERR: i32 = 10;
    let mut w = world();
    let again = w.invite_b();
    let refuse = |b: &Client<SqliteStore>, fault| {
        b.store_faults().set_lone();
        b.store_faults().fail(fault, IOERR);
        let e = join_as(b, &again, &w.known(), None, &[]).unwrap_err();
        b.store_faults().heal();
        e
    };

    let b = w.killed(1);
    let before = rows(&b);
    let e = refuse(&b, COMMIT);
    assert!(matches!(e, Error::Storage(_)), "{e:?}");
    assert!(rows(&b) == before, "something was kept");

    let b = w.killed(2);
    assert_eq!(refuse(&b, COMMIT_SAVED), Error::GroupIdInUse);
    assert_eq!(b.refused_joins().unwrap().len(), 1);

    assert_eq!(refuse(&w.b, COMMIT_UNREADABLE), Error::OutcomeUnknown);
    // Not even the leave can be marked as sent: it has ended.
    let settled = w.b.journal_consume(None, KEY);
    assert_eq!(settled.unwrap_err(), Error::OutcomeUnknown);
    let b = w.killed(3);
    let kept = b.refused_joins().unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].error, Error::GroupIdInUse);
    let e = join_as(&b, &again, &w.known(), None, &[]).unwrap_err();
    assert_eq!(e, Error::GroupIdInUse);
    assert_eq!(b.refused_joins().unwrap(), kept, "the same leave, once");
    let held = b.load_group(&w.gid).unwrap().unwrap();
    assert_eq!(held.epoch(), w.epoch);
}

/// A database that can't grow, at each size from the one it has to the one
/// the whole of it needs: either nothing is used up, and the Welcome gives its
/// leave once there is room, or the leave is kept.
#[test]
fn a_full_disk_uses_nothing_up() {
    let mut w = world();
    // The group has grown since, so that it needs more room than the one held.
    for n in 0..6 {
        let joiner = client(&format!("j{n}"), &w.clock);
        let added = invite(&w.a, &mut w.ga, &joiner);
        w.gc.process(&w.c, &added.commit).unwrap();
    }
    let again = w.invite_b();
    let pages = |b: &Client<SqliteStore>| -> i64 {
        let conn = b.store().conn_for_testing();
        conn.query_row("PRAGMA page_count", (), |r| r.get(0))
            .unwrap()
    };
    let limit = |b: &Client<SqliteStore>, n: i64| {
        let conn = b.store().conn_for_testing();
        conn.query_row(&format!("PRAGMA max_page_count = {n}"), (), |_| Ok(()))
            .unwrap();
    };
    let mut full = 0;
    for n in 0.. {
        assert!(n < 300, "the disk is still full with {n} pages more");
        let b = w.killed(n);
        let conn = b.store().conn_for_testing();
        conn.execute_batch("VACUUM").unwrap(); // no free pages to use
        let before = rows(&b);
        limit(&b, pages(&b) + i64::from(n));
        let e = join_as(&b, &again, &w.known(), None, &[]).unwrap_err();
        let kept = b.refused_joins().unwrap().len();
        if e == Error::GroupIdInUse {
            assert_eq!(kept, 1, "{n} pages more: used up without a leave");
            break;
        }
        full += 1;
        assert!(matches!(e, Error::Storage(_)), "{n} pages more: {e:?}");
        assert_eq!(kept, 0);
        assert!(rows(&b) == before, "{n} pages more: something was kept");
        limit(&b, 1 << 30);
        assert_eq!(
            join_as(&b, &again, &w.known(), None, &[]).unwrap_err(),
            Error::GroupIdInUse
        );
        assert_eq!(b.refused_joins().unwrap().len(), 1);
    }
    assert!(full > 0, "the disk was never full");
}

/// A group on record that doesn't read any more can't be opened over, now or
/// on a later try: the Welcome is refused at once, only without a leave.
/// Regression: that was taken for a store that can't work, and the Welcome
/// came again and again.
#[test]
fn an_unreadable_group_on_record_only_costs_the_leave() {
    let mut w = world();
    let again = w.invite_b();
    let conn = w.b.store().conn_for_testing();
    let damaged = conn
        .execute("UPDATE openmls_group_data SET group_data = x'00'", ())
        .unwrap();
    assert!(damaged > 0);
    let outages = w.b.store_faults().outages();
    assert_eq!(w.refuse(&again), Error::GroupIdInUse);
    assert_eq!(w.b.store_faults().outages(), outages);
    assert_eq!(w.b.refused_joins().unwrap(), []);
    // The KeyPackage is gone.
    assert!(!matches!(
        w.refuse(&again),
        Error::GroupIdInUse | Error::Storage(_)
    ));
}

/// The core joined by a Welcome that the caller hasn't recorded yet, so it
/// doesn't list the group as in use: another Welcome for the group is refused
/// without a leave, which would take this instance out of it again.
/// Regression: the leave was made.
#[test]
fn a_join_not_recorded_yet_is_never_left() {
    let mut w = world();
    let again = w.invite_b();
    let rejoined = w.join(&again, Some(&w.rejoin()), &[]).unwrap();
    w.remove_b();
    let other = w.invite_b();
    let refused = w.b.join_journaled_or_leave(
        other.invite.secret(),
        &other.meta,
        &other.wrapped,
        "other",
        b"ctx",
        &w.known(),
        None,
        &[],
    );
    assert_eq!(refused.unwrap_err(), Error::GroupIdInUse);
    assert_eq!(w.b.refused_joins().unwrap(), []);
    let held = w.b.load_group(&w.gid).unwrap().unwrap();
    assert_eq!(held.epoch(), rejoined.epoch());
    // Once it is recorded, what the caller lists decides.
    assert!(w.b.journal_consume(None, KEY).unwrap());
}

/// A member that only reads has a leaf whose lifetime is over: the leave of a
/// refused join is made all the same (SPEC §6.3).
#[test]
fn a_refused_join_is_left_in_a_group_with_an_expired_leaf() {
    let mut w = world();
    let reader = client("reader", &w.clock);
    super::leaf_lifetime_tests::add_long_ago(&w.a, &mut w.ga, &reader);
    let again = invite(&w.a, &mut w.ga, &w.b);
    assert_eq!(w.refuse(&again), Error::GroupIdInUse);
    let leave = w.leave();
    assert!(matches!(
        w.ga.process(&w.a, &leave),
        Ok(Event::LeaveProposed(_))
    ));
    let out = w.ga.commit_pending_proposals(&w.a).unwrap();
    w.ga.confirm_pending_commit(&w.a, &out.msg_id).unwrap();
    assert!(!w.lists_b()[0]);
    w.untouched();
}

#[test]
fn a_refused_welcome_must_be_refused_the_same_way_again() {
    let why = Refusal::Inviter;
    let again = |e: Error| refused_again::<()>(Err(e), why);
    assert_eq!(again(why.error()), Ok(why.error()));
    let store = || Error::Storage("full".into());
    assert_eq!(again(store()), Err(store()));
    assert_eq!(again(Error::Rng), Err(Error::Rng));
    // Nothing else can happen to the same state, so none of it is passed on:
    // neither another refusal nor another error, nor a join.
    let cant = Err(Error::Internal("a Welcome was refused, then not"));
    assert_eq!(again(Error::GroupIdInUse), cant);
    assert_eq!(again(Error::Duplicate), cant);
    assert_eq!(refused_again(Ok(()), why), cant);
}

/// `group` as if it had started in `epoch`, reloaded.
fn at_epoch(c: &Client<MemoryStore>, group: &Group, epoch: u64) -> Group {
    use openmls::prelude::GroupContext;
    use openmls_traits::storage::StorageProvider as _;

    let (id, storage) = (group.mls.group_id(), c.provider.storage());
    let context: GroupContext = storage.group_context(id).unwrap().unwrap();
    let mut json = serde_json::to_value(&context).unwrap();
    assert_eq!(json["epoch"], group.epoch());
    json["epoch"] = epoch.into();
    let context: GroupContext = serde_json::from_value(json).unwrap();
    storage.write_context(id, &context).unwrap();
    let group = c.load_group(id.as_slice()).unwrap().unwrap();
    assert_eq!(group.epoch(), epoch);
    group
}

/// An invite's Welcome in an epoch beyond the protocol's integers (SPEC §6.3)
/// is refused, and nothing but its KeyPackage is gone. Regression: a member
/// joined in the last epoch there is, and its next commit panicked, or started
/// at 0 again.
#[test]
fn a_welcome_past_the_last_epoch_is_refused() {
    let last = crate::encoding::MAX_SAFE_INTEGER;
    let past = Error::InvalidGroupContext("epoch out of range");
    for epoch in [last, last + 1, u64::MAX] {
        let mut w = world();
        let d = Client::new(
            SqliteStore::open(&w.dir.path().join("d.db"), &w.db_key).unwrap(),
            Rng::for_test("refused-d-client"),
            instance("d", &w.clock),
            w.clock.clone(),
        )
        .unwrap();
        w.ga = at_epoch(&w.a, &w.ga, epoch - 1);
        let new = invite(&w.a, &mut w.ga, &d);
        let kept = |c: &Client<SqliteStore>| {
            let mut kept = rows(c);
            kept.retain(|(table, _)| table != "openmls_key_packages");
            kept
        };
        let before = kept(&d);
        let joined = d.join_from_wrapped_welcome(new.invite.secret(), &new.meta, &new.wrapped);
        if epoch == last {
            assert_eq!(joined.unwrap().epoch(), last);
        } else {
            assert_eq!(joined.unwrap_err(), past, "{epoch}");
            assert_eq!(kept(&d), before, "{epoch}");
        }

        // B has the group on record: it rejoins, or meets it by a plain accept.
        for rejoins in [true, false] {
            w.ga = at_epoch(&w.a, &w.ga, epoch - 1);
            let again = invite(&w.a, &mut w.ga, &w.b);
            let rejoin = rejoins.then(|| w.rejoin());
            let joined = w.join(&again, rejoin.as_ref(), &[]);
            if epoch == last && rejoins {
                assert_eq!(joined.unwrap().epoch(), last);
                break;
            }
            let want = if rejoins { &past } else { &Error::GroupIdInUse };
            assert_eq!(&joined.unwrap_err(), want, "{epoch}");
            assert_eq!(w.b.refused_joins().unwrap().len(), 0, "{epoch}: no leave");
            w.untouched();
            // Out again for the next round, from an epoch that has a next one.
            w.ga = at_epoch(&w.a, &w.ga, 1);
            let out = w.ga.remove(&w.a, w.b.instance().identity()).unwrap();
            w.ga.confirm_pending_commit(&w.a, &out.msg_id).unwrap();
        }
    }
}
