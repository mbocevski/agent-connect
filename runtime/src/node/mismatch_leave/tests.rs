//! The leave after a mismatch on the node, one pass at a time, against
//! another member that commits with the real core. Whole nodes over a relay
//! are the harness's (`harness/tests/test_mismatch_leave.py`).

#![allow(clippy::cast_precision_loss)] // unix seconds

use serde_json::{Value, json};

use agentconnect_core::clock::FakeClock;
use agentconnect_core::failpoint::Action;
use agentconnect_core::rng::Rng;
use agentconnect_core::{Identity, Invite, InviteMeta, MemoryStore};

use super::*;
use crate::commit::Refusal;
use crate::groups::proposal::{ProposalHost, run_proposal};
use crate::node::outbox::tests::{Memory, connected, next, query, say, write};
use crate::node::proposals::Proposer;
use crate::node::test_support::{let_core_delete, refuse_core_delete};
use crate::outbox::Refused;
use crate::platform::{ManualTimer, MemoryTransport, Peer, SqlValue, Storage as _};
use crate::receive::{Dispatching as _, Lookups as _};
use crate::send::{BoxFuture, Ran, Stop};
use crate::tokens::HumanDigest;

const TOKEN: &str = "the human's token";
/// How long the leave is tried (SPEC §11.5), written out so that a changed
/// `KEEP_SECS` shows.
const A_DAY: i64 = 86_400;

/// A point a step waits at while the test holds it there.
#[derive(Default)]
pub(super) struct Pause {
    held: std::sync::atomic::AtomicBool,
    reached: tokio::sync::Notify,
    go: tokio::sync::Notify,
}

impl Pause {
    pub(super) async fn here(&self) {
        if self.held.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.reached.notify_one();
            self.go.notified().await;
        }
    }

    /// Hold the next step that comes here.
    fn hold(&self) {
        self.held.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The node in a group of another member's, which commits for the test.
pub(in crate::node) struct World {
    dir: tempfile::TempDir,
    pub(in crate::node) node: Memory,
    pub(in crate::node) peer: Peer,
    pub(in crate::node) them: Client<MemoryStore>,
    pub(in crate::node) theirs: Group,
    pub(in crate::node) id: String,
}

/// What a pass did with the relay's answers: the frames it sent.
type Sent = Vec<Value>;

impl World {
    /// The node joined `them`, caught up with the relay.
    pub(in crate::node) async fn new() -> Self {
        Self::with(false).await
    }

    /// [`World::new`] in a group whose leaves list what 0.2.0 lists, the node
    /// upgraded since.
    pub(in crate::node) async fn upgraded() -> Self {
        Self::with(true).await
    }

    async fn with(older: bool) -> Self {
        let (dir, node, _, peer) = connected().await;
        let rng = Rng::for_test("node/mismatch-leave them");
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let instance = Identity::generate(&rng)
            .unwrap()
            .create_instance(&rng, clock.as_ref())
            .unwrap();
        let mut them = Client::new(
            MemoryStore::new(),
            Rng::for_test("node/mismatch-leave their client"),
            instance,
            clock,
        )
        .unwrap();
        if older {
            them.list_as_0_2_0_for_testing();
            let databases = node.databases().unwrap();
            (databases.client().lock().unwrap()).list_as_0_2_0_for_testing();
        } else {
            // Or the node, told to, would keep no old key of its leaf.
            them.list_resync_for_testing();
        }
        let mut theirs = them.create_group("Trip", "Plan").unwrap();
        join(&node, &them, &mut theirs, "welcome");
        {
            let databases = node.databases().unwrap();
            let mut client = databases.client().lock().unwrap();
            client.journal_consume(None, "welcome").unwrap();
            client.list_as_now_for_testing();
        }
        let id = b64(theirs.group_id());
        let policy = String::from_utf8(theirs.policy().unwrap().to_json().unwrap()).unwrap();
        write(
            &node,
            &format!("UPDATE groups SET group_id = '{id}', policy = '{policy}'"),
        );
        node.caught_up(node.link.connections());
        Self {
            dir,
            node,
            peer,
            them,
            theirs,
            id,
        }
    }

    /// [`World::new`], the mismatch reported.
    async fn reported() -> Self {
        let w = Self::new().await;
        w.report().await;
        w
    }

    async fn report(&self) {
        let proof = HumanDigest::for_tests(TOKEN);
        let human = proof.admit(TOKEN).unwrap();
        self.node
            .sas_mismatch(&human, &self.id, None)
            .await
            .unwrap();
        assert_eq!(self.state(), "pending");
    }

    fn record(&self) -> Value {
        let rows = query(
            &self.node,
            "SELECT value FROM kv WHERE key LIKE 'mismatch_leave/%'",
        );
        let [row] = rows.as_slice() else {
            panic!("{rows:?}")
        };
        let SqlValue::Text(text) = &row[0] else {
            panic!("{rows:?}")
        };
        serde_json::from_str(text).unwrap()
    }

    fn state(&self) -> String {
        self.record()["state"].as_str().unwrap().to_owned()
    }

    /// The outcomes the human was told.
    fn told(&self) -> Vec<String> {
        query(
            &self.node,
            "SELECT json_extract(data, '$.outcome') FROM events WHERE type = 'mismatch_leave'",
        )
        .into_iter()
        .map(|row| match &row[0] {
            SqlValue::Text(outcome) => outcome.clone(),
            other => panic!("{other:?}"),
        })
        .collect()
    }

    /// The leave is over with `outcome`: told once, the core's state gone.
    fn over(&self, outcome: &str) {
        assert_eq!(self.state(), outcome);
        assert_eq!(self.told(), [outcome]);
        assert!(!self.held(), "the group's state is erased");
        assert!(!self.node.keeps_for_leave(&self.id).unwrap());
    }

    fn held(&self) -> bool {
        self.core(|client, gid| client.load_group(gid).unwrap().is_some())
    }

    fn core<R>(&self, f: impl FnOnce(&Client<SqliteStore>, &[u8]) -> R) -> R {
        let databases = self.node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        f(&client, self.theirs.group_id())
    }

    /// Another connection to the core's database, to take a table away.
    fn core_db(&self) -> rusqlite::Connection {
        let key = self.node.keys().get(crate::data_dir::DB_KEY).unwrap();
        agentconnect_core::provider::open_keyed(
            &self.dir.path().join(crate::data_dir::MLS_DB),
            &agentconnect_core::DbKey::from_bytes(&key.unwrap()).unwrap(),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        )
        .unwrap()
    }

    fn view(&self) -> Value {
        let v = self.node.tx(|tx| view(tx, &self.id)).unwrap();
        Value::from(&v)
    }

    fn epoch(&self) -> u64 {
        self.core(|client, gid| client.load_group(gid).unwrap().unwrap().epoch())
    }

    /// One pass, the relay answering its sends with `answers`, each
    /// `accepted` or an error code. What it sent, and when the next is due.
    async fn pass(&mut self, answers: &[&str]) -> (Sent, Option<f64>) {
        let (node, peer) = (&self.node, &mut self.peer);
        let relay = async {
            let mut sent = Vec::new();
            for answer in answers {
                let frame = next(peer).await;
                let msg_id = &frame["env"]["msg_id"];
                say(
                    peer,
                    &if *answer == "accepted" {
                        json!({"t": "accepted", "msg_id": msg_id})
                    } else {
                        json!({"t": "error", "code": answer, "msg_id": msg_id})
                    },
                );
                sent.push(frame["env"].clone());
            }
            sent
        };
        let (due, sent) = tokio::join!(node.mismatch_leave_step(), relay);
        assert!(peer.from_runtime.is_empty(), "nothing else is sent");
        (sent, due.unwrap())
    }

    /// `them` commits `out`; the envelope the relay forwards.
    pub(in crate::node) fn commit(&mut self, out: &agentconnect_core::group::CommitOut) -> Value {
        self.theirs
            .confirm_pending_commit(&self.them, &out.msg_id)
            .unwrap();
        self.forwarded("commit", out.epoch, &out.msg_id, &out.commit)
    }

    pub(in crate::node) fn update(&mut self) -> Value {
        let out = self.theirs.update(&self.them).unwrap();
        self.commit(&out)
    }

    pub(in crate::node) fn forwarded(
        &self,
        kind: &str,
        epoch: u64,
        msg_id: &str,
        ct: &[u8],
    ) -> Value {
        json!({
            "v": 0, "kind": kind, "group_id": self.id, "epoch": epoch, "msg_id": msg_id,
            "sender": self.them.instance().mailbox_id(), "ct": b64(ct),
        })
    }

    /// `them` receives the leave `sent` proposed and commits it.
    fn commit_leave(&mut self, sent: &Sent) -> Value {
        for env in sent {
            let ct = b64_decode(env["ct"].as_str().unwrap(), "ct").unwrap();
            self.theirs.process(&self.them, &ct).unwrap();
        }
        let out = self.theirs.commit_pending_proposals(&self.them).unwrap();
        self.commit(&out)
    }

    fn follow(&self, env: &Value) {
        assert!(self.node.follows(&self.id).unwrap());
        self.node.follow_for_leave(&self.id, env).unwrap();
    }

    fn advance(&self, secs: i64) {
        self.node
            .timer
            .advance(Duration::from_secs(secs.unsigned_abs()));
    }
}

/// The node joins `theirs` in the core, by a Welcome journalled as `key`
/// and not recorded yet.
fn join(node: &Memory, them: &Client<MemoryStore>, theirs: &mut Group, key: &str) {
    let invite = Invite::create(
        them.rng(),
        them.clock(),
        "relay.example.org",
        Duration::from_hours(1),
    )
    .unwrap();
    let databases = node.databases().unwrap();
    let core = databases.client().lock().unwrap();
    let request = core.create_join_request(invite.secret(), "node").unwrap();
    let verified = them
        .verify_join_request(&request, &invite, &request.mailbox_id)
        .unwrap();
    let out = theirs.add_member(them, &verified, &invite, true).unwrap();
    theirs.confirm_pending_commit(them, &out.msg_id).unwrap();
    let rejoin = agentconnect_core::group::Rejoin {
        group_id: theirs.group_id().to_vec(),
        created_by: them.instance().identity().to_owned(),
        roster: vec![them.instance().identity().to_owned()],
        joined_at: None,
    };
    core.join_journaled_rejoining(
        invite.secret(),
        &InviteMeta::expected(invite.secret().id(), "Trip", "Plan"),
        out.welcome.as_ref().unwrap(),
        key,
        b"{}",
        &[],
        Some(&rejoin),
    )
    .unwrap();
}

fn kinds(sent: &Sent) -> Vec<&str> {
    sent.iter().map(|e| e["kind"].as_str().unwrap()).collect()
}

/// `control.leave` and the proposal go out, once in the epoch; the commit
/// of the removal ends the leave: told, the state erased, and the view says
/// so.
#[tokio::test]
async fn a_leave_is_sent_once_and_ends_with_its_commit() {
    let mut w = World::reported().await;
    let (sent, due) = w.pass(&["accepted", "accepted"]).await;
    assert_eq!(kinds(&sent), ["application", "proposal"]);
    let until = w.record()["until"].as_i64().unwrap();
    assert_eq!(until, w.node.now_secs() + KEEP_SECS);
    assert_eq!(due, Some(until as f64));
    let (again, _) = w.pass(&[]).await;
    assert!(again.is_empty(), "once in an epoch");
    let view = |w: &World| {
        let v = w.node.tx(|tx| view(tx, &w.id)).unwrap();
        Value::from(&v)
    };
    assert_eq!(view(&w), json!({"state": "pending", "until": until}));
    let commit = w.commit_leave(&sent);
    w.node.handle_env(&commit).await.unwrap();
    assert_eq!(next(&mut w.peer).await["t"], "ack");
    w.over("through");
    assert_eq!(view(&w), json!({"state": "through", "until": until}));
    // Over: nothing is followed, sent or told again.
    assert!(!w.node.follows(&w.id).unwrap());
    w.node.end_leave(&w.id, State::TimedOut).unwrap();
    assert_eq!(w.told(), ["through"]);
    assert_eq!(w.pass(&[]).await, (vec![], None));
}

/// Another member's commit lands first: the leave is proposed again in the
/// new epoch, the notice not repeated. The old commit delivered again
/// changes nothing.
#[tokio::test]
async fn a_commit_in_between_has_the_leave_proposed_again() {
    let mut w = World::reported().await;
    let (first, _) = w.pass(&["accepted", "epoch_conflict"]).await;
    let update = w.update();
    w.follow(&update);
    let (second, _) = w.pass(&["accepted"]).await;
    assert_eq!(kinds(&second), ["proposal"]);
    assert_ne!(first[1]["epoch"], second[0]["epoch"]);
    w.follow(&update);
    assert_eq!(w.state(), "pending");
    let commit = w.commit_leave(&second);
    w.follow(&commit);
    w.over("through");
}

/// The relay's "not now", its silence and a link that went down: the same
/// bytes again after a backoff. The wait for an answer is bounded.
#[tokio::test]
async fn what_the_relay_didnt_take_is_sent_again() {
    let mut w = World::reported().await;
    let (first, due) = w.pass(&["storage_full"]).await;
    let now = w.node.now_secs() as f64;
    assert!(due.is_some_and(|at| at > now && at <= now + 2.0), "{due:?}");
    assert_eq!(w.pass(&[]).await.0, Sent::new(), "waits its backoff out");
    w.advance(2);
    let (second, _) = w.pass(&["accepted", "rate_limited"]).await;
    assert_eq!(second[0], first[0]);
    w.advance(5);
    // No answer: the pass ends after `ANSWER_SECS`.
    let base = w.node.timer.waiting();
    let (node, peer) = (&w.node, &mut w.peer);
    let silent = async {
        let frame = next(peer).await;
        while node.timer.waiting() == base {
            tokio::task::yield_now().await;
        }
        node.timer
            .advance(Duration::from_secs(ANSWER_SECS.unsigned_abs()));
        frame["env"].clone()
    };
    let (done, third) = tokio::join!(node.mismatch_leave_step(), silent);
    done.unwrap();
    assert_eq!(third, second[1]);
    w.advance(300);
    let (last, _) = w.pass(&["accepted"]).await;
    assert_eq!(last, [third]);
}

/// A notice the relay refuses for good doesn't stop the proposal; one
/// refused for its epoch waits for the next commit.
#[tokio::test]
async fn a_refused_notice_doesnt_stop_the_leave() {
    let mut w = World::reported().await;
    let (sent, _) = w.pass(&["epoch_conflict"]).await;
    assert_eq!(kinds(&sent), ["application"]);
    let update = w.update();
    w.follow(&update);
    let (sent, _) = w.pass(&["bad_request", "accepted"]).await;
    assert_eq!(kinds(&sent), ["application", "proposal"]);
}

/// Nothing is sent while the node catches up, or in a group the core joined
/// again: its record goes with the rejoin.
#[tokio::test]
async fn nothing_is_sent_behind_or_in_a_new_membership() {
    let mut w = World::reported().await;
    w.node.caught_up(0);
    assert_eq!(w.pass(&[]).await.0, Sent::new());
    w.node.caught_up(w.node.link.connections());
    // Removed and added again, the Welcome not recorded yet.
    let out = w.theirs.remove(&w.them, &w.node.me()).unwrap();
    w.commit(&out);
    join(&w.node, &w.them, &mut w.theirs, "again");
    let epoch = w.epoch();
    assert!(!w.node.follows(&w.id).unwrap());
    assert_eq!(w.pass(&[]).await.0, Sent::new());
    // Nor by a pass that was under way when it joined.
    let group = w.node.leaves_under_way().unwrap().remove(0).0;
    w.node.advance_leave(&group).await.unwrap();
    let next = w.node.next_env(&w.id, epoch, Step::Proposal).unwrap();
    assert!(matches!(next, Next::Nothing));
    w.node.end_leave(&w.id, State::TimedOut).unwrap();
    assert!(w.held(), "the new membership's state stays");
}

/// The state that couldn't be erased at a leave's end is erased later, but
/// not once the core has joined the group again, recorded or not yet.
#[tokio::test]
async fn a_state_that_wasnt_erased_goes_unless_joined_again() {
    for rejoined in [false, true] {
        let mut w = World::reported().await;
        let out = w.theirs.remove(&w.them, &w.node.me()).unwrap();
        w.commit(&out);
        refuse_core_delete(w.dir.path(), &*w.node.keys);
        w.node.end_leave(&w.id, State::TimedOut).unwrap();
        assert_eq!(w.told(), ["timed_out"]);
        assert!(!w.node.erase_step());
        assert!(w.held());
        let_core_delete(w.dir.path(), &*w.node.keys);
        if rejoined {
            join(&w.node, &w.them, &mut w.theirs, "again");
            assert!(!w.node.erase_step(), "the Welcome isn't recorded yet");
            assert!(w.held());
            write(&w.node, "UPDATE groups SET status = 'active'");
            w.core(|client, _| client.journal_consume(None, "again").unwrap());
        }
        assert!(w.node.erase_step());
        assert_eq!(w.held(), rejoined);
    }
}

/// A damaged entry of the journal may be a join of the group: nothing is done
/// with what the core holds of it.
#[tokio::test]
async fn a_damaged_entry_may_be_a_join_of_the_group() {
    let w = World::reported().await;
    let core = w.core_db();
    let took = || {
        let left = w.node.in_left_group(&w.id, |_, _| Ok(()));
        !matches!(left.unwrap(), Left::JoinedAgain)
    };
    assert!(took());
    core.execute_batch(
        "INSERT INTO agentconnect_journal (scope, key, group_id, hash, at, result) \
         VALUES (X'00', 'k', X'00', 'h', 0, X'00')",
    )
    .unwrap();
    assert!(!took());
    core.execute_batch("DELETE FROM agentconnect_journal WHERE key = 'k'")
        .unwrap();
    assert!(took());
}

/// A first try leaves the state to a leave under way, as a later one does.
#[tokio::test]
async fn no_try_erases_the_state_of_a_leave_under_way() {
    let w = World::reported().await;
    w.node.erase_group(&w.id);
    assert!(w.held());
    w.node.end_leave(&w.id, State::TimedOut).unwrap();
    assert!(!w.held(), "its end does");
}

/// A rejoin whose bookkeeping failed for good is a membership all the same:
/// the group is active and out of sync, so nothing erases its keys, and what
/// was left of the old membership's mismatch is over.
#[tokio::test]
async fn a_rejoin_that_couldnt_be_recorded_keeps_its_keys() {
    let waiting = json!({"epoch": 1, "at": 5, "transfer": {"new_owner": "x", "confirmed": false}});
    for (kept, told) in [(waiting.to_string(), 1), ("not json".to_owned(), 0)] {
        let mut w = World::reported().await;
        let out = w.theirs.remove(&w.them, &w.node.me()).unwrap();
        w.commit(&out);
        let id = w.id.clone();
        w.node
            .tx(|tx| {
                crate::node::erase::note(tx, &id, true)?;
                crate::store::kv::set(tx, &format!("sas_mismatch/{id}"), &kept)
            })
            .unwrap();
        write(&w.node, "DELETE FROM events");
        join(&w.node, &w.them, &mut w.theirs, "again");
        let entry = w.core(|c, _| c.journal_pending().unwrap()).remove(0);
        assert!(crate::journal::fail_entry_bare(&w.node, &entry).await);
        assert_eq!(w.core(|c, _| c.journal_pending().unwrap().len()), 0);
        assert!(w.node.erase_step());
        w.node.recover();
        assert!(w.held(), "the new membership's");
        assert_eq!(
            query(&w.node, "SELECT status, out_of_sync FROM groups"),
            [[SqlValue::Text("active".into()), SqlValue::Integer(1)]]
        );
        let count = |sql: &str| query(&w.node, sql) != [[SqlValue::Integer(0)]];
        assert!(!count(
            "SELECT COUNT(*) FROM kv WHERE key LIKE '%mismatch%'"
        ));
        assert!(count("SELECT COUNT(*) FROM members"));
        assert_eq!(
            query(
                &w.node,
                "SELECT COUNT(*) FROM events WHERE type = 'sas_mismatch' AND data NOT LIKE '%\"at\"%'"
            ),
            [[SqlValue::Integer(told)]]
        );
    }
}

/// A leave under way goes on while a rejoin of its group is pending: the
/// commits of the old membership are followed, though the record of the group
/// doesn't move with them. What comes after them, for the new membership,
/// waits for the Welcome and doesn't end the leave.
#[tokio::test]
async fn a_pending_rejoin_doesnt_stop_the_leave() {
    let mut w = World::reported().await;
    w.pass(&["accepted", "accepted"]).await;
    let target = json!({"group_id": w.id, "created_by": "x", "roster": []}).to_string();
    let meta = crate::pyjson::loads(b"{}", 8).unwrap();
    w.node
        .tx(|tx| {
            crate::store::invites::add_join(tx, "again", &meta, "Bob", 0)?;
            kv::set(
                tx,
                &format!("{}/again", crate::invites::REJOIN_KEY),
                &target,
            )
        })
        .unwrap();
    for _ in 0..2 {
        let (before, update) = (w.epoch(), w.update());
        w.node.route_env(&update).await.unwrap();
        assert_eq!(w.epoch(), before + 1, "followed");
    }
    let _missed = w.update();
    let ahead = w.update();
    let acks = w.node.acks_sent();
    w.node.route_env(&ahead).await.unwrap();
    assert_eq!(w.node.acks_sent(), acks, "it waits, unacked");
    assert!(w.node.any_parked());
    assert_eq!(w.state(), "pending");
}

/// The limit counts from the report. A leave whose time passed while the
/// node was stopped ends at the start, before anything is sent.
#[tokio::test]
async fn the_limit_ends_the_leave() {
    let mut w = World::reported().await;
    w.pass(&["accepted", "accepted"]).await;
    w.advance(A_DAY - 1);
    w.node.recover();
    w.node.expire_mismatch_leaves().unwrap();
    assert!(w.held(), "one second left");
    w.advance(1);
    assert!(!w.node.keeps_for_leave(&w.id).unwrap());
    let (_, due) = w.pass(&[]).await;
    assert_eq!(due, None);
    w.over("timed_out");
}

/// A start after the limit erases the state, then says so.
#[tokio::test]
async fn a_start_after_the_limit_erases_the_state() {
    let w = World::reported().await;
    w.node.recover();
    assert!(w.held(), "a restart in time keeps it");
    w.advance(A_DAY);
    w.node.recover();
    assert!(!w.held());
    w.node.expire_mismatch_leaves().unwrap();
    w.over("timed_out");
}

/// A commit the member can't follow ends the leave: one of a later epoch,
/// and one the core refuses.
#[tokio::test]
async fn a_commit_the_member_cant_follow_ends_the_leave() {
    let mut w = World::reported().await;
    let (_missed, later) = (w.update(), w.update());
    w.follow(&later);
    w.over("cannot_follow");

    let mut w = World::reported().await;
    let mut broken = w.update();
    let mut ct = b64_decode(broken["ct"].as_str().unwrap(), "ct").unwrap();
    *ct.last_mut().unwrap() ^= 1;
    broken["ct"] = b64(&ct).into();
    w.follow(&broken);
    w.over("cannot_follow");
}

/// What isn't a commit of this group by its sender ends nothing and changes
/// nothing: an application message, bytes that aren't MLS, another group's
/// message, and a commit under another member's name.
#[tokio::test]
async fn nothing_else_the_relay_delivers_ends_the_leave() {
    let mut w = World::reported().await;
    let epoch = w.epoch();
    let instance = w.them.instance();
    let inner = json!({
        "v": 0, "seq": 1, "sender": instance.identity(),
        "instance_id": format!("{:016x}", instance.instance_id()),
        "to": ["*"], "hop": 0, "origin": "agent", "kind": "a2a.message", "body": {},
    });
    let application = w
        .theirs
        .seal(&w.them, inner.to_string().as_bytes())
        .unwrap();
    let foreign = {
        let mut other = w.them.create_group("Other", "None").unwrap();
        other.update(&w.them).unwrap().commit
    };
    for (kind, ct) in [
        ("application", &application),
        ("proposal", &application),
        ("commit", &foreign),
        ("commit", &b"not MLS".to_vec()),
    ] {
        let env = w.forwarded(kind, epoch, "m-other", ct);
        w.follow(&env);
    }
    let not_base64 = json!({"ct": "?", "sender": "s"});
    w.follow(&not_base64);
    let update = w.update();
    let mut relabelled = update.clone();
    relabelled["sender"] = w.node.mailbox().into();
    w.follow(&relabelled);
    assert_eq!((w.state().as_str(), w.epoch()), ("pending", epoch));
    w.follow(&update);
    assert_eq!((w.state().as_str(), w.epoch()), ("pending", epoch + 1));
}

/// SPEC 7.1: a commit whose envelope names another kind took no place in
/// the relay's order, and every member drops it: so does the leaver, broken
/// or not. Other content labelled a commit did take the epoch's place, so
/// nobody can follow past it; one of an earlier epoch changes nothing.
#[tokio::test]
async fn a_message_whose_kind_is_wrong_isnt_followed() {
    let mut w = World::reported().await;
    let epoch = w.epoch();
    let update = w.update();
    let ct = b64_decode(update["ct"].as_str().unwrap(), "ct").unwrap();
    let mut broken = ct.clone();
    *broken.last_mut().unwrap() ^= 1;
    for ct in [&ct, &broken] {
        for kind in ["application", "proposal"] {
            let env = w.forwarded(kind, epoch, "m-kind", ct);
            w.follow(&env);
        }
    }
    assert_eq!((w.state().as_str(), w.epoch()), ("pending", epoch));
    w.follow(&update);
    assert_eq!(w.epoch(), epoch + 1, "the real one is followed");

    let instance = w.them.instance();
    let inner = json!({
        "v": 0, "seq": 1, "sender": instance.identity(),
        "instance_id": format!("{:016x}", instance.instance_id()),
        "to": ["*"], "hop": 0, "origin": "agent", "kind": "a2a.message", "body": {},
    });
    let sealed = w
        .theirs
        .seal(&w.them, inner.to_string().as_bytes())
        .unwrap();
    let old = w.forwarded("commit", epoch, "m-old", &sealed);
    w.follow(&old);
    assert_eq!(w.state(), "pending");
    let now = w.forwarded("commit", epoch + 1, "m-now", &sealed);
    w.follow(&now);
    w.over("cannot_follow");
}

/// The proposal's host, with another member's commit followed at one point
/// of the build: as the proposal was made, or as it is about to be stored.
struct Overtaken<'a> {
    node: &'a Memory,
    host: Proposer<'a, MemoryTransport, ManualTimer>,
    gid: Vec<u8>,
    commit: Mutex<Option<Vec<u8>>>,
    at_store: bool,
}

impl Overtaken<'_> {
    fn point(&self, store: bool) {
        if store != self.at_store {
            return;
        }
        if let Some(ct) = self.commit.lock().unwrap().take() {
            let databases = self.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            let mut group = core.load_group(&self.gid).unwrap().unwrap();
            group.process(&core, &ct).unwrap();
        }
    }
}

impl ProposalHost for Overtaken<'_> {
    fn mailbox(&self) -> &str {
        self.host.mailbox()
    }
    fn epoch(&self, group_id: &str) -> Result<i64, Stop> {
        self.host.epoch(group_id)
    }
    fn leaving(&self, group_id: &str) -> Result<bool, Stop> {
        self.host.leaving(group_id)
    }
    fn owner_must_transfer(&self, group_id: &str) -> Result<bool, Stop> {
        self.host.owner_must_transfer(group_id)
    }
    fn blocked<'a>(&'a self, group_id: &'a str) -> BoxFuture<'a, Result<(), Stop>> {
        self.host.blocked(group_id)
    }
    fn members(&self, group_id: &str) -> Result<Vec<Json>, Stop> {
        self.host.members(group_id)
    }
    fn pending_leaves(&self, group_id: &str) -> Result<Vec<Json>, Stop> {
        self.host.pending_leaves(group_id)
    }
    fn propose_leave(&self, group_id: &str) -> Result<Option<(Vec<u8>, i64)>, Stop> {
        let proposed = self.host.propose_leave(group_id);
        self.point(false);
        proposed
    }
    fn left_epoch(&self, group_id: &str, epoch: i64) -> Result<bool, Stop> {
        self.host.left_epoch(group_id, epoch)
    }
    fn new_msg_id(&self) -> Result<String, Stop> {
        self.host.new_msg_id()
    }
    fn update_outbox(&self, seq: i64, payload: &Json) -> Result<(), Stop> {
        self.point(true);
        self.host.update_outbox(seq, payload)
    }
    fn request<'a>(
        &'a self,
        frame: Json,
        msg_id: &'a str,
    ) -> BoxFuture<'a, Result<Result<(), Refusal>, Stop>> {
        self.host.request(frame, msg_id)
    }
    fn refused(&self, seq: i64, code: &str) -> Refused {
        self.host.refused(seq, code)
    }
    fn on_group_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        self.host.on_group_refused(group_id, code)
    }
}

/// An ordinary leave overtaken by a commit while its proposal is built: the
/// commit asks for no other proposal, as this row isn't built yet, so what
/// the row sends is made in the new epoch, and says so.
#[tokio::test]
async fn an_ordinary_leave_overtaken_while_it_is_built_is_proposed_in_the_new_epoch() {
    for at_store in [false, true] {
        let mut w = World::new().await;
        write(
            &w.node,
            &format!(
                "INSERT INTO kv (key, value) VALUES ('leaving/{}', '1')",
                w.id
            ),
        );
        let epoch = w.epoch();
        let ct = w.update()["ct"].as_str().unwrap().to_owned();
        let (row, group) = {
            let databases = w.node.databases().unwrap();
            let read = databases.store().transaction(|tx| {
                let empty = Json::Object(Vec::new());
                let seq = outbox::enqueue(tx, "proposal", Some(&w.id), &empty, 0)?;
                Ok((outbox::get(tx, seq)?, crate::store::groups::get(tx, &w.id)?))
            });
            let (row, group) = read.unwrap();
            (row.unwrap(), group.unwrap())
        };
        let host = Overtaken {
            node: &w.node,
            host: Proposer::new(&w.node),
            gid: w.theirs.group_id().to_vec(),
            commit: Mutex::new(Some(b64_decode(&ct, "ct").unwrap())),
            at_store,
        };
        let relay = async {
            let frame = next(&mut w.peer).await;
            let msg_id = &frame["env"]["msg_id"];
            say(&w.peer, &json!({"t": "accepted", "msg_id": msg_id}));
            frame["env"].clone()
        };
        let (ran, env) = tokio::join!(run_proposal(&host, &row, &group), relay);
        assert_eq!(ran, Ok(Ran::Done));
        let ct = b64_decode(env["ct"].as_str().unwrap(), "ct").unwrap();
        let sent = (
            env["epoch"].as_u64().unwrap(),
            peek_header(&ct).unwrap().epoch,
        );
        assert_eq!(sent, (epoch + 1, epoch + 1), "at_store: {at_store}");
    }
}

/// A failure of the core that may pass has the message tried again.
#[tokio::test]
async fn a_failure_that_may_pass_has_the_message_tried_again() {
    let mut w = World::reported().await;
    let update = w.update();
    w.node.stop().await;
    let failed = w.node.follow_for_leave(&w.id, &update).unwrap_err();
    assert_eq!(failed.kind, Kind::Transient);
}

/// Build an own commit in the core and queue its row, its envelope stored
/// (`sent`) or not.
fn own_commit(w: &World, sent: bool) -> Value {
    let out = w.core(|client, gid| {
        let mut group = client.load_group(gid).unwrap().unwrap();
        group.update(client).unwrap()
    });
    let env = json!({
        "v": 0, "kind": "commit", "group_id": w.id, "epoch": out.epoch, "msg_id": out.msg_id,
        "sender": w.node.mailbox(), "ct": b64(&out.commit), "routing": {"add": [], "remove": []},
    });
    let mut payload = json!({"intent": {"type": "update"}});
    if sent {
        payload["env"] = env.clone();
    }
    write(
        &w.node,
        &format!(
            "INSERT INTO outbox (kind, group_id, payload, created_at) \
             VALUES ('commit', '{}', '{payload}', 0)",
            w.id
        ),
    );
    env
}

/// An own commit that never left is dropped; the leave is proposed.
#[tokio::test]
async fn an_own_commit_never_sent_is_dropped() {
    let mut w = World::new().await;
    own_commit(&w, false);
    w.report().await;
    let epoch = w.epoch();
    let (sent, _) = w.pass(&["accepted", "accepted"]).await;
    assert_eq!(kinds(&sent), ["application", "proposal"]);
    assert_eq!(sent[1]["epoch"], epoch);
}

/// One that may have been taken goes out again, the same bytes under the
/// same id: accepted, it is merged and the leave proposed in its epoch.
#[tokio::test]
async fn an_own_commit_the_relay_may_have_is_sent_again() {
    let mut w = World::new().await;
    let env = own_commit(&w, true);
    w.report().await;
    let epoch = w.epoch();
    let (sent, _) = w.pass(&["internal"]).await;
    assert_eq!(sent, std::slice::from_ref(&env));
    w.advance(2);
    let (sent, _) = w.pass(&["accepted", "accepted", "accepted"]).await;
    assert_eq!(kinds(&sent), ["commit", "application", "proposal"]);
    assert_eq!(sent[0], env);
    assert_eq!(sent[2]["epoch"], epoch + 1);
}

/// Its repeat refused proves nothing: the group's messages decide. Here
/// another member's commit replaces it.
#[tokio::test]
async fn a_refused_repeat_leaves_it_to_the_group() {
    let mut w = World::new().await;
    own_commit(&w, true);
    w.report().await;
    let (sent, _) = w.pass(&["epoch_conflict"]).await;
    assert_eq!(kinds(&sent), ["commit"]);
    let (sent, _) = w.pass(&[]).await;
    assert_eq!(sent, Sent::new(), "not repeated, not dropped");
    let update = w.update();
    w.follow(&update);
    let (sent, _) = w.pass(&["accepted", "accepted"]).await;
    assert_eq!(kinds(&sent), ["application", "proposal"]);
}

/// A mismatch reported while an own commit is under way ends its row,
/// whatever the relay answers, and leaves the commit to the leave: reported
/// before the send, nothing goes out; while its answer is waited for, it
/// stays pending in the core and isn't confirmed.
#[tokio::test]
async fn a_report_ends_the_commit_row_under_way() {
    let mut w = World::new().await;
    write(
        &w.node,
        &format!(
            "INSERT INTO outbox (kind, group_id, payload, created_at) \
             VALUES ('commit', '{}', '{{\"intent\": {{\"type\": \"update\"}}}}', 0)",
            w.id
        ),
    );
    let read = |w: &World| {
        w.node
            .tx(|tx| {
                let row = outbox::in_state(tx, "queued")?.remove(0);
                let group = crate::store::groups::get(tx, &w.id)?.unwrap();
                Ok((row, group))
            })
            .unwrap()
    };
    // While its answer is waited for.
    let (row, group) = read(&w);
    let committer = crate::node::commits::Committer::new(&w.node);
    let (ran, sent) = tokio::join!(committer.run(&row, &group), async {
        let frame = next(&mut w.peer).await;
        let now = w.node.now_secs();
        w.node.tx(|tx| begin(tx, &w.id, now)).unwrap();
        let msg_id = &frame["env"]["msg_id"];
        say(&w.peer, &json!({"t": "accepted", "msg_id": msg_id}));
        frame["env"].clone()
    });
    assert_eq!(ran, Err(crate::send::Stop::LeftMeanwhile));
    assert_eq!(w.record()["commit"], sent, "the leave has it");
    let pending = |w: &World| {
        w.core(|client, gid| {
            let group = client.load_group(gid).unwrap().unwrap();
            group.has_pending_commit()
        })
    };
    assert!(pending(&w), "not confirmed: the leave settles it");
    // Before it is sent again: the row runs with the leave under way.
    let (row, group) = read(&w);
    let ran = committer.run(&row, &group).await;
    assert_eq!(ran, Err(crate::send::Stop::LeftMeanwhile));
    assert!(w.peer.from_runtime.is_empty(), "nothing sent");
}

/// `them` hands ownership to the node, which leaves meanwhile.
fn made_owner(w: &mut World) {
    let commit = owner_commit(w);
    w.follow(&commit);
}

/// `them` hands ownership to the node: the commit, not followed yet.
fn owner_commit(w: &mut World) -> Value {
    let me = w.node.me();
    let policy = w.theirs.policy().unwrap().to_json().unwrap();
    let mut policy: Value = serde_json::from_slice(&policy).unwrap();
    policy["owner"] = me.into();
    let policy = agentconnect_core::GroupPolicy::from_json(policy.to_string().as_bytes()).unwrap();
    let out = w.theirs.set_policy(&w.them, &policy).unwrap();
    w.commit(&out)
}

/// A member made the owner while it leaves hands ownership back, once, and
/// then proposes its leave.
#[tokio::test]
async fn an_owner_made_meanwhile_hands_over_first() {
    let mut w = World::reported().await;
    made_owner(&mut w);
    let (sent, _) = w.pass(&["accepted"]).await;
    assert_eq!(kinds(&sent), ["commit"]);
    let (sent, _) = w.pass(&["accepted", "accepted"]).await;
    assert_eq!(kinds(&sent), ["application", "proposal"]);
}

/// The commit that makes this instance the owner is followed right after a
/// step asked whether it is: the step starts over and hands over first, and
/// doesn't tell the group that it leaves.
#[tokio::test]
async fn an_owner_made_during_a_step_hands_over_first() {
    let mut w = World::reported().await;
    let commit = owner_commit(&mut w);
    let (node, peer) = (&w.node, &mut w.peer);
    let pause = &node.mismatch_leaves.asked_owner;
    pause.hold();
    let step = async {
        tokio::select! {
            done = node.mismatch_leave_step() => done.unwrap(),
            frame = next(peer) => panic!("sent as the owner: {}", frame["env"]["kind"]),
        }
    };
    tokio::join!(step, async {
        pause.reached.notified().await;
        node.follow_for_leave(&w.id, &commit).unwrap();
        pause.go.notify_one();
    });
    let (sent, _) = w.pass(&["accepted"]).await;
    assert_eq!(kinds(&sent), ["commit"]);
    let (sent, _) = w.pass(&["accepted", "accepted"]).await;
    assert_eq!(kinds(&sent), ["application", "proposal"]);
}

/// Ownership is handed over once: made the owner again, the leave ends.
#[tokio::test]
async fn an_owner_made_again_after_the_hand_over_ends_the_leave() {
    let mut w = World::reported().await;
    made_owner(&mut w);
    let (sent, _) = w.pass(&["accepted"]).await;
    assert_eq!(kinds(&sent), ["commit"]);
    let ct = b64_decode(sent[0]["ct"].as_str().unwrap(), "ct").unwrap();
    w.theirs.process(&w.them, &ct).unwrap();
    made_owner(&mut w);
    let (sent, _) = w.pass(&[]).await;
    assert_eq!(sent, Sent::new());
    w.over("no_owner");
}

/// Nobody took over: the leave can't be committed, and ends.
#[tokio::test]
async fn an_owner_whose_hand_over_failed_ends_the_leave() {
    let mut w = World::reported().await;
    made_owner(&mut w);
    let (sent, _) = w.pass(&["bad_request"]).await;
    assert_eq!(kinds(&sent), ["commit"]);
    w.over("no_owner");
}

/// A record that makes no sense is a leave that can't be followed: the
/// state is erased and the human told, at the start or in the next pass.
#[tokio::test]
async fn a_record_that_makes_no_sense_ends_the_leave_and_says_so() {
    let odd = [
        "'{'",
        "'[]'",
        "x'00ff'",
        r#"'{"state": "another", "until": 1}'"#,
        r#"'{"state": "pending"}'"#,
        r#"'{"state": "pending", "until": 9999999999, "refused": false,
            "noticed": false, "handed_over": false, "commit": {}}'"#,
    ];
    for (i, value) in odd.into_iter().enumerate() {
        let mut w = World::reported().await;
        write(
            &w.node,
            &format!("UPDATE kv SET value = {value} WHERE key LIKE 'mismatch_leave/%'"),
        );
        assert!(!w.node.follows(&w.id).unwrap(), "{value}");
        assert_eq!(w.view()["state"], "cannot_follow", "{value}");
        if i % 2 == 0 {
            w.node.recover();
            assert!(!w.held(), "{value}");
            w.node.expire_mismatch_leaves().unwrap();
        } else {
            assert_eq!(w.pass(&[]).await, (vec![], None));
        }
        w.over("cannot_follow");
        assert_eq!(w.record()["until"], w.node.now_secs());
    }
}

/// A store that can't be read decides nothing: the state stays and the
/// leave goes on once it reads again.
#[tokio::test]
async fn a_store_that_cant_be_read_ends_nothing() {
    let mut w = World::reported().await;
    write(&w.node, "ALTER TABLE kv RENAME TO kv_away");
    assert!(w.node.keeps_for_leave(&w.id).is_err());
    w.node.recover();
    assert!(w.node.expire_mismatch_leaves().is_err());
    assert!(w.node.mismatch_leave_step().await.is_err());
    write(&w.node, "ALTER TABLE kv_away RENAME TO kv");
    assert!(w.held(), "nothing is erased");
    assert_eq!((w.state().as_str(), w.told()), ("pending", vec![]));
    let (sent, _) = w.pass(&["accepted", "accepted"]).await;
    assert_eq!(kinds(&sent), ["application", "proposal"]);
    // Asked whether the group's state stays, it says yes rather than guess.
    write(&w.node, "ALTER TABLE kv RENAME TO kv_away");
    assert!(crate::settle::Settle::kept_for_leave(&w.node, &w.id));
}

/// A core database that can't be read sends nothing and ends nothing: the
/// leave is tried again after a backoff.
#[tokio::test]
async fn a_core_that_cant_be_read_has_the_leave_tried_later() {
    let mut w = World::reported().await;
    let core = w.core_db();
    core.execute_batch("ALTER TABLE openmls_group_data RENAME TO group_data_away")
        .unwrap();
    let (sent, due) = w.pass(&[]).await;
    assert_eq!(sent, Sent::new());
    let now = w.node.now_secs() as f64;
    let until = w.record()["until"].as_i64().unwrap() as f64;
    assert!(due.is_some_and(|at| now < at && at < until), "{due:?}");
    core.execute_batch("ALTER TABLE group_data_away RENAME TO openmls_group_data")
        .unwrap();
    assert_eq!((w.state().as_str(), w.told()), ("pending", vec![]));
    w.advance(10);
    let (sent, _) = w.pass(&["accepted", "accepted"]).await;
    assert_eq!(kinds(&sent), ["application", "proposal"]);
}

/// A commit followed during a backoff has what follows go out at once.
#[tokio::test]
async fn a_commit_followed_during_a_backoff_is_answered_at_once() {
    let mut w = World::reported().await;
    let (first, _) = w.pass(&["internal"]).await;
    let (waiting, _) = w.pass(&[]).await;
    assert_eq!(waiting, Sent::new(), "after a backoff");
    let update = w.update();
    w.follow(&update);
    let (sent, _) = w.pass(&["accepted", "accepted"]).await;
    assert_eq!(kinds(&sent), ["application", "proposal"]);
    assert_ne!(sent[0]["epoch"], first[0]["epoch"]);
}

/// The core failing while it takes a commit, in a way that may pass: the
/// commit is tried again and followed then.
#[tokio::test]
async fn a_commit_the_core_fails_on_for_now_is_tried_again() {
    let mut w = World::reported().await;
    let epoch = w.epoch();
    let update = w.update();
    w.core(|client, _| {
        client
            .failpoints()
            .arm("process.before_mls", Action::Error, 1)
            .unwrap();
    });
    let failed = w.node.follow_for_leave(&w.id, &update).unwrap_err();
    assert_eq!(failed.kind, Kind::Transient);
    assert_eq!((w.state().as_str(), w.epoch()), ("pending", epoch));
    w.follow(&update);
    assert_eq!(w.epoch(), epoch + 1);
}

/// The core failing right after it merged the commit with the removal, in a
/// way that may pass: the leave isn't over and the human isn't told until
/// the commit, tried again, is kept.
#[tokio::test]
async fn a_removal_the_core_fails_to_keep_for_now_isnt_one_yet() {
    let mut w = World::reported().await;
    let (sent, _) = w.pass(&["accepted", "accepted"]).await;
    let epoch = w.epoch();
    let removal = w.commit_leave(&sent);
    w.core(|client, _| {
        client
            .failpoints()
            .arm("process.after_merge", Action::Error, 1)
            .unwrap();
    });
    let failed = w.node.follow_for_leave(&w.id, &removal).unwrap_err();
    assert_eq!(failed.kind, Kind::Transient);
    assert_eq!((w.state().as_str(), w.told()), ("pending", vec![]));
    assert_eq!((w.held(), w.epoch()), (true, epoch));
    w.follow(&removal);
    w.over("through");
}

/// The state that couldn't be erased when the leave ended is erased by the
/// next start: the end is recorded and told first, and once.
#[tokio::test]
async fn a_state_that_couldnt_be_erased_goes_at_the_next_start() {
    let w = World::reported().await;
    let core = w.core_db();
    w.advance(KEEP_SECS);
    core.execute_batch("ALTER TABLE agentconnect_records RENAME TO records_away")
        .unwrap();
    w.node.expire_mismatch_leaves().unwrap();
    assert_eq!((w.state().as_str(), w.told().len()), ("timed_out", 1));
    core.execute_batch("ALTER TABLE records_away RENAME TO agentconnect_records")
        .unwrap();
    assert!(w.held(), "still there");
    w.node.recover();
    w.over("timed_out");
}

/// An end decided just before the group was joined again leaves the new
/// membership's state alone.
#[tokio::test]
async fn an_end_never_erases_a_group_that_is_active_again() {
    let w = World::reported().await;
    write(&w.node, "UPDATE groups SET status = 'active'");
    w.node.end_leave(&w.id, State::TimedOut).unwrap();
    assert!(w.held());
}

/// The relay's answer to an own commit comes after the commit's own copy
/// merged it: nothing is left to confirm, and the leave goes on.
#[tokio::test]
async fn an_answer_after_the_own_copy_of_a_commit_changes_nothing() {
    let mut w = World::new().await;
    let env = own_commit(&w, true);
    w.report().await;
    let epoch = w.epoch();
    let (node, peer) = (&w.node, &mut w.peer);
    let relay = async {
        let frame = next(peer).await;
        node.follow_for_leave(&w.id, &env).unwrap();
        say(
            peer,
            &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}),
        );
        for _ in 0..2 {
            let frame = next(peer).await;
            say(
                peer,
                &json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]}),
            );
        }
    };
    let (step, ()) = tokio::join!(node.mismatch_leave_step(), relay);
    step.unwrap();
    assert_eq!(w.epoch(), epoch + 1);
    assert_eq!(w.state(), "pending");
}

/// The state gone from the core before its end was recorded (a crash): the
/// next pass records it.
#[tokio::test]
async fn a_state_gone_before_its_record_ends_the_leave() {
    let mut w = World::reported().await;
    w.core(|client, gid| {
        client
            .load_group(gid)
            .unwrap()
            .unwrap()
            .delete(client)
            .unwrap();
    });
    w.pass(&[]).await;
    w.over("through");
}

/// The timer: a pass at its start, one for a wake, and one when the next is
/// due; a pass that fails is tried again after a backoff.
#[tokio::test]
async fn the_timer_passes_when_woken_and_when_due() {
    let settle = || async {
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
    };
    let mut w = World::reported().await;
    write(&w.node, "ALTER TABLE groups RENAME TO groups_away");
    let node = Arc::new(w.node);
    let task = tokio::spawn({
        let node = Arc::clone(&node);
        async move { node.mismatch_leave_timer().await }
    });
    settle().await;
    write(&node, "ALTER TABLE groups_away RENAME TO groups");
    assert!(w.peer.from_runtime.is_empty(), "every pass failed");
    node.timer.advance(Duration::from_secs(10));
    let notice = next(&mut w.peer).await;
    assert_eq!(notice["env"]["kind"], "application");
    let answer = |frame: &Value, t: &str| {
        let msg_id = &frame["env"]["msg_id"];
        say(
            &w.peer,
            &json!({"t": t, "code": "internal", "msg_id": msg_id}),
        );
    };
    answer(&notice, "error");
    settle().await;
    node.timer.advance(Duration::from_secs(2));
    settle().await;
    answer(&notice, "accepted");
    settle().await;
    let sent: Vec<Value> = std::iter::from_fn(|| w.peer.from_runtime.try_recv().ok())
        .map(|frame| serde_json::from_str(&frame).unwrap())
        .collect();
    let [again, proposal] = sent.as_slice() else {
        panic!("{sent:?}")
    };
    assert_eq!(again["env"], notice["env"]);
    assert_eq!(proposal["env"]["kind"], "proposal");
    assert!(!task.is_finished(), "a failed pass doesn't end it");
    task.abort();
}

/// Not a mismatch, but it needs a peer that may remove this node: its removal
/// merges just before a message is sealed. The message fails at once, not
/// after a backoff, and not as one nobody is left to receive (a control isn't
/// asked that).
#[tokio::test]
async fn a_message_whose_sender_was_just_removed_fails_at_once() {
    for kind in ["control.capabilities", "a2a.message"] {
        just_removed(kind).await;
    }
}

async fn just_removed(kind: &str) {
    let mut w = World::new().await;
    let me = w.node.me();
    let out = w.theirs.remove(&w.them, &me).unwrap();
    let removal = w.commit(&out);
    let payload = json_object! {
        "msg_id": "m-out",
        "inner": json_object! {"kind": kind, "body": Json::Null},
    };
    w.node
        .tx(|tx| crate::store::outbox::enqueue(tx, "app", Some(&w.id), &payload, 0))
        .unwrap();
    let (databases, id) = (w.node.databases().unwrap(), w.theirs.group_id().to_vec());
    let sender = w.them.instance().mailbox_id();
    let removed = std::sync::atomic::AtomicBool::new(false);
    *w.node.outbox.epoch_read.lock().unwrap() = Some(Box::new(move || {
        if !removed.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let client = databases.client().lock().unwrap();
            let mut group = client.load_group(&id).unwrap().unwrap();
            let ct = b64_decode(removal["ct"].as_str().unwrap(), "ct").unwrap();
            group.process_from(&client, &sender, &ct).unwrap();
            assert!(!group.is_active());
        }
    }));
    crate::node::outbox::tests::step(&w.node).await;
    assert_eq!(
        query(&w.node, "SELECT state FROM outbox WHERE kind = 'app'"),
        [[SqlValue::Text("failed".into())]],
        "{kind}"
    );
    assert_eq!(
        query(
            &w.node,
            "SELECT data FROM events WHERE type = 'send_failed'"
        ),
        [[SqlValue::Text(
            r#"{"msg_id": "m-out", "code": "failed", "sent": false}"#.into()
        )]],
        "{kind}"
    );
}
