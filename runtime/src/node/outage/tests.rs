//! A node whose database can't work: no message is lost to it, none is
//! judged by it, and the group's order is kept.

use std::sync::Arc;
use std::task::{Context, Waker};
use std::time::Duration;

use agentconnect_core::encoding::b64;
use agentconnect_core::provider::UNDO;
use agentconnect_core::{
    Client, Group, Identity, Invite, InviteLink, InviteMeta, JoinRequest, MemoryStore, Rng,
};
use serde_json::{Value, json};

use std::collections::BTreeSet;

use super::*;
use crate::backoff::Backoff;
use crate::envelope::named_id;
use crate::inbound::{Attempts as _, Counter, Frames, Inbound, MAX_ENTRY_ATTEMPTS};
use crate::node::test_support::{node_on, open_at};
use crate::platform::{FakeClock, ManualTimer, NativeTransport, SqlValue};

/// SQLite's codes for a disk I/O error, a damaged page and a full disk.
const IOERR: i32 = 10;
const CORRUPT: i32 = 11;
const FULL: i32 = 13;

mod relayed;

type Paced = Node<NativeTransport, ManualTimer>;

struct Peer {
    client: Client<MemoryStore>,
    group: Group,
}

/// A node in a group with two peers, `ann` the owner and `cat`.
struct World {
    dir: tempfile::TempDir,
    clock: Arc<FakeClock>,
    timer: Arc<ManualTimer>,
    node: Arc<Paced>,
    ann: Peer,
    cat: Peer,
}

fn client(clock: &Arc<FakeClock>, label: &str) -> Client<MemoryStore> {
    let rng = Rng::for_test(&format!("outage/{label}"));
    let identity = Identity::generate(&rng).unwrap();
    let instance = identity.create_instance(&rng, clock.as_ref()).unwrap();
    Client::new(MemoryStore::new(), rng, instance, clock.clone()).unwrap()
}

/// `joiner` joins `ann`'s group.
fn joined_by<S: agentconnect_core::Store>(
    ann: &Client<MemoryStore>,
    group: &mut Group,
    joiner: &Client<S>,
) -> (Group, Vec<u8>) {
    let hour = Duration::from_hours(1);
    let invite = Invite::create(ann.rng(), ann.clock(), "relay.example.org", hour).unwrap();
    let link = InviteLink::parse(&invite.url()).unwrap();
    let request = joiner.create_join_request(link.secret(), "x").unwrap();
    let request = JoinRequest::from_json(&request.to_json().unwrap()).unwrap();
    let verified = ann
        .verify_join_request(&request, &invite, &request.mailbox_id)
        .unwrap();
    let out = group.add_member(ann, &verified, &invite, true).unwrap();
    group.confirm_pending_commit(ann, &out.msg_id).unwrap();
    let meta = InviteMeta::expected(invite.secret().id(), "Trip", "Plan");
    let member = joiner
        .join_from_wrapped_welcome(link.secret(), &meta, out.welcome.as_ref().unwrap())
        .unwrap();
    (member, out.commit)
}

fn world() -> World {
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let node = node_on(Arc::clone(&clock), Arc::clone(&timer));
    world_of(clock, timer, node)
}

fn world_of(
    clock: Arc<FakeClock>,
    timer: Arc<ManualTimer>,
    (dir, node, _): (tempfile::TempDir, Paced, String),
) -> World {
    let (ann, cat) = (client(&clock, "ann"), client(&clock, "cat"));
    let mut group = ann.create_group("Trip", "Plan").unwrap();
    let (mut cats, _) = joined_by(&ann, &mut group, &cat);
    let databases = node.databases().unwrap();
    let epoch = {
        let core = databases.client().lock().unwrap();
        let (member, commit) = joined_by(&ann, &mut group, &core);
        cats.process(&cat, &commit).unwrap();
        member.epoch()
    };
    node.tx(|tx| {
        tx.execute(
            "INSERT INTO groups (group_id, name, purpose, policy, adapter, epoch, \
             created_at, last_own_commit_at) VALUES (?, 'Trip', 'Plan', '{}', 'a2a', ?, 0, 0)",
            &[
                SqlValue::Text(b64(group.group_id())),
                SqlValue::Integer(i64::try_from(epoch).unwrap()),
            ],
        )
        .map(drop)
    })
    .unwrap();
    World {
        dir,
        clock,
        timer,
        node: Arc::new(node),
        ann: Peer { client: ann, group },
        cat: Peer {
            client: cat,
            group: cats,
        },
    }
}

impl World {
    fn frame(&self, from: &Peer, kind: &str, msg_id: &str, epoch: u64, ct: &[u8]) -> Value {
        json!({"t": "deliver", "env": {"v": 0, "kind": kind, "msg_id": named_id(msg_id),
            "sender": from.client.instance().mailbox_id(), "group_id": self.group(),
            "epoch": epoch, "ct": b64(ct)}})
    }

    fn group(&self) -> String {
        b64(self.ann.group.group_id())
    }

    fn message(&mut self, msg_id: &str) -> Value {
        self.message_saying(msg_id, msg_id)
    }

    /// A message whose journal entry takes several pages of the core's file.
    fn long_message(&mut self, msg_id: &str) -> Value {
        self.message_saying(msg_id, &"long ".repeat(4000))
    }

    fn message_saying(&mut self, msg_id: &str, text: &str) -> Value {
        let instance = self.ann.client.instance();
        let inner = json!({"v": 0, "seq": 1, "sender": instance.identity(),
            "instance_id": instance.cert().instance_id_hex(), "to": ["*"], "hop": 0,
            "origin": "agent", "kind": "a2a.message", "body": {"parts": [{"text": text}]}});
        let epoch = self.ann.group.epoch();
        let ct = self
            .ann
            .group
            .seal(&self.ann.client, inner.to_string().as_bytes())
            .unwrap();
        self.frame(&self.ann, "application", msg_id, epoch, &ct)
    }

    /// Another group of `ann`'s that the node is in.
    fn another_group(&self) -> Group {
        let mut group = self.ann.client.create_group("Trip", "Plan").unwrap();
        let databases = self.node.databases().unwrap();
        let epoch = {
            let core = databases.client().lock().unwrap();
            joined_by(&self.ann.client, &mut group, &core).0.epoch()
        };
        self.node
            .tx(|tx| {
                tx.execute(
                    "INSERT INTO groups (group_id, name, purpose, policy, adapter, epoch, \
                     created_at, last_own_commit_at) VALUES (?, 'Trip', 'Plan', '{}', 'a2a', ?, 0, 0)",
                    &[
                        SqlValue::Text(b64(group.group_id())),
                        SqlValue::Integer(i64::try_from(epoch).unwrap()),
                    ],
                )
                .map(drop)
            })
            .unwrap();
        group
    }

    /// `make`'s frame, for `group` instead of the node's first one.
    fn within(&mut self, group: &mut Group, make: impl FnOnce(&mut Self) -> Value) -> Value {
        std::mem::swap(&mut self.ann.group, group);
        let frame = make(self);
        std::mem::swap(&mut self.ann.group, group);
        frame
    }

    fn message_in(&mut self, group: &mut Group, msg_id: &str) -> Value {
        self.within(group, |w| w.message(msg_id))
    }

    fn commit_in(&mut self, group: &mut Group, msg_id: &str) -> Value {
        self.within(group, |w| w.commit(msg_id))
    }

    fn commit(&mut self, msg_id: &str) -> Value {
        let epoch = self.ann.group.epoch();
        let out = self.ann.group.update(&self.ann.client).unwrap();
        self.ann
            .group
            .confirm_pending_commit(&self.ann.client, &out.msg_id)
            .unwrap();
        self.frame(&self.ann, "commit", msg_id, epoch, &out.commit)
    }

    fn proposal(&mut self, msg_id: &str) -> Value {
        let epoch = self.cat.group.epoch();
        let ct = self.cat.group.propose_leave(&self.cat.client).unwrap();
        self.frame(&self.cat, "proposal", msg_id, epoch, &ct)
    }

    /// The inbound worker handles `frame` as the node's own does, its pauses
    /// passing at once; how long they took.
    fn take(&self, frame: &Value) -> Duration {
        // As the node's worker: the replay counts with it.
        let shared = Arc::clone(&self.node.inbound.counted);
        let counter = Counter::sharing(&*self.node, self.clock.as_ref(), shared);
        let backoff = Backoff::new(1.0, 300.0, 2.0, Rng::for_test("outage/take")).unwrap();
        let mut worker = Inbound::new(
            &*self.node,
            &counter,
            self.clock.as_ref(),
            self.timer.as_ref(),
            backoff,
        );
        let mut taken = std::pin::pin!(worker.take(frame.clone()));
        let mut waited = Duration::ZERO;
        while taken
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
        {
            assert!(waited < Duration::from_hours(1), "it never ends");
            self.timer.advance(Duration::from_secs(1));
            waited += Duration::from_secs(1);
        }
        waited
    }

    /// `secs` pass, and the kept frames that come due are tried.
    fn later(&self, secs: u64) {
        for _ in 0..secs {
            self.timer.advance(Duration::from_secs(1));
            if let Some(frame) = self.node.kept_due() {
                self.take(&frame);
            }
        }
    }

    /// The drain of `connection` ended.
    fn caught_up(&self, connection: u64) {
        self.take(&json!({"t": crate::relay::CAUGHT_UP, "connection": connection}));
    }

    /// Whether a reconnect was asked for since the last look.
    fn asked(&self) -> bool {
        std::mem::take(&mut super::super::lock(&self.node.inbound.reconnect).asked)
    }

    fn core_fails(&self, code: i32) {
        self.node.databases().unwrap().core_faults().fail("", code);
    }

    fn heal(&self) {
        let databases = self.node.databases().unwrap();
        databases.core_faults().heal();
        databases.store().faults().heal();
    }

    fn rows(&self, sql: &str) -> Vec<Vec<SqlValue>> {
        self.node.tx(|tx| tx.query(sql, &[])).unwrap()
    }

    fn state(&self, msg_id: &str) -> Option<SqlValue> {
        let sql = format!(
            "SELECT state FROM inbox WHERE msg_id = '{}'",
            named_id(msg_id)
        );
        self.rows(&sql).pop().map(|mut row| row.remove(0))
    }

    fn told(&self) -> usize {
        self.rows("SELECT data FROM events WHERE type = 'processing_failed'")
            .len()
    }

    fn in_sync(&self) -> bool {
        self.rows("SELECT 1 FROM groups WHERE out_of_sync != 0")
            .is_empty()
    }

    fn epoch(&self) -> u64 {
        let group = self
            .node
            .tx(|tx| crate::store::groups::get(tx, &self.group()))
            .unwrap();
        group.unwrap().epoch.try_into().unwrap()
    }
}

/// While the core's store fails, a message, a commit and a leave proposal
/// each wait at the relay: not acked, never counted however often they come
/// again, not failed, and the group not out of sync. Each is handled once
/// the store works. The store fails whole, or, as the core's did when it lost
/// messages, only in a call OpenMLS makes once the group is loaded.
#[test]
fn every_kind_of_group_message_outlasts_a_failing_store() {
    type Make = fn(&mut World, &str) -> Value;
    let kinds: [(&str, Make, &'static str); 3] = [
        ("application", World::message, "write_message_secrets"),
        ("commit", World::commit, "encryption_epoch_key_pairs"),
        ("proposal", World::proposal, "write_message_secrets"),
    ];
    for (kind, make, call) in kinds {
        for (call, code) in [("", IOERR), (call, IOERR), (call, CORRUPT), (call, FULL)] {
            let mut w = world();
            let frame = make(&mut w, "m-1");
            let key = Frames::key(&*w.node, &frame).unwrap();
            let databases = w.node.databases().unwrap();
            databases.core_faults().fail(call, code);
            for _ in 0..=MAX_ENTRY_ATTEMPTS {
                w.take(&frame);
            }
            assert_eq!(w.node.acks_sent(), 0, "{kind} {code}: unacked");
            assert_eq!(w.node.count(&key).unwrap(), 0, "{kind} {code}: uncounted");
            assert_eq!(w.state("m-1"), None, "{kind} {code}: not failed");
            assert!(w.in_sync(), "{kind} {code}");
            assert_eq!(w.told(), 1, "{kind} {code}: the human hears once");
            w.heal();
            w.take(&frame);
            assert_eq!(w.node.acks_sent(), 1, "{kind} {code}: acked");
            assert!(w.state("m-1").is_some(), "{kind} {code}: handled");
            assert!(w.in_sync(), "{kind} {code}");
            assert_eq!(w.epoch(), w.ann.group.epoch(), "{kind} {code}");
        }
    }
}

/// The same for the runtime's own database, whether its reads fail or a full
/// disk refuses its writes.
#[test]
fn every_kind_of_group_message_outlasts_a_failure_of_the_runtimes_database() {
    for make in [World::message, World::commit, World::proposal] {
        for (call, code) in [("query", IOERR), ("execute", FULL)] {
            let mut w = world();
            let frame = make(&mut w, "m-1");
            let key = Frames::key(&*w.node, &frame).unwrap();
            let databases = w.node.databases().unwrap();
            databases.store().faults().fail(call, code);
            for _ in 0..=MAX_ENTRY_ATTEMPTS {
                w.take(&frame);
            }
            databases.store().faults().heal();
            assert_eq!(w.node.acks_sent(), 0, "{call}");
            assert_eq!(w.node.count(&key).unwrap(), 0, "{call}");
            assert!(w.in_sync(), "{call}");
            w.take(&frame);
            assert_eq!(w.node.acks_sent(), 1, "{call}");
            assert!(w.state("m-1").is_some(), "{call}");
            assert_eq!(w.epoch(), w.ann.group.epoch(), "{call}");
            assert!(w.in_sync(), "{call}");
        }
    }
}

/// What waited is handled after a restart, which forgets what waited.
#[test]
fn a_message_outlasts_a_restart_during_the_outage() {
    let mut w = world();
    let frame = w.commit("c-1");
    w.core_fails(CORRUPT);
    w.take(&frame);
    assert_eq!(w.node.acks_sent(), 0);
    drop(w.node);
    let opened = open_at(w.dir.path(), Arc::clone(&w.clock), Arc::clone(&w.timer));
    w.node = Arc::new(opened.unwrap());
    w.take(&frame);
    assert_eq!(w.node.acks_sent(), 1);
    assert_eq!(w.epoch(), w.ann.group.epoch());
    assert!(w.in_sync());
}

/// A store that works again while the queue still holds later messages: they
/// wait for the commit before them, or they would come from an epoch ahead
/// and put the group out of sync.
#[test]
fn later_messages_wait_behind_a_commit_the_store_failed_on() {
    let mut w = world();
    let (commit, message) = (w.commit("c-1"), w.message("m-1"));
    w.core_fails(IOERR);
    assert_eq!(w.take(&commit), Duration::ZERO, "tried once");
    w.later(130); // past the 8th try, when the human is told
    w.heal();
    assert_eq!(w.take(&message), Duration::ZERO, "given up at once");
    assert_eq!((w.node.acks_sent(), w.in_sync()), (0, true));
    assert_eq!(w.told(), 1, "the human isn't told of what waits behind");
    assert!(!w.asked(), "nothing to deliver again yet");
    w.later(60);
    assert_eq!(w.node.acks_sent(), 1, "the commit, tried again here");
    // The relay delivers the message again.
    assert!(w.asked());
    w.take(&message);
    assert_eq!((w.node.acks_sent(), w.in_sync()), (2, true));
    assert_eq!(w.state("m-1"), Some(SqlValue::Text("pending".into())));
}

/// A message the relay no longer has is still tried here: it is the only copy
/// left. Its group's others wait for it, and are asked for again once it is
/// handled.
#[test]
fn a_kept_message_that_no_longer_comes_is_still_handled() {
    let mut w = world();
    let (lost, message) = (w.message("m-0"), w.message("m-1"));
    w.core_fails(IOERR);
    w.take(&lost);
    w.take(&message);
    w.caught_up(1);
    assert_eq!((w.node.acks_sent(), w.asked()), (0, false));
    w.heal();
    w.take(&message);
    assert_eq!(w.node.acks_sent(), 0, "behind the first still");
    w.later(2);
    assert_eq!(w.node.acks_sent(), 1);
    assert!(w.state("m-0").is_some());
    assert!(w.asked(), "what waited has to come again");
    w.take(&message);
    assert_eq!(w.node.acks_sent(), 2);
    w.caught_up(2);
    assert!(!w.asked());
}

/// A message that is really bad is acked at once, as before, and holds
/// nothing up: also one a failing store had left waiting.
#[test]
fn a_bad_message_is_still_acked_at_once() {
    let mut w = world();
    let mut bad = w.message("m-bad");
    let ct = bad["env"]["ct"].as_str().unwrap().to_owned();
    let mut raw = agentconnect_core::encoding::b64_decode(&ct, "ct").unwrap();
    *raw.last_mut().unwrap() ^= 1;
    bad["env"]["ct"] = json!(b64(&raw));
    assert_eq!(w.take(&bad), Duration::ZERO);
    assert_eq!((w.node.acks_sent(), w.told()), (1, 0));
    w.core_fails(IOERR);
    w.take(&bad);
    assert_eq!(w.node.acks_sent(), 1, "nothing can be said of it now");
    w.heal();
    let good = w.message("m-good");
    w.take(&bad);
    assert_eq!(w.take(&good), Duration::ZERO);
    assert_eq!(w.node.acks_sent(), 3);
    assert_eq!(w.state("m-bad"), None);
}

/// What a refused message leaves behind is recorded before its ack: a commit
/// refused while the runtime's database can't be written waits, and marks
/// the group out of sync once it can, with one event however often it came.
#[test]
fn a_refused_commit_is_acked_only_once_its_mark_is_kept() {
    let mut w = world();
    let mut bad = w.commit("c-bad");
    let ct = bad["env"]["ct"].as_str().unwrap().to_owned();
    let mut raw = agentconnect_core::encoding::b64_decode(&ct, "ct").unwrap();
    *raw.last_mut().unwrap() ^= 1;
    bad["env"]["ct"] = json!(b64(&raw));
    let databases = w.node.databases().unwrap();
    databases.store().faults().fail("execute", FULL);
    w.take(&bad);
    assert_eq!(w.node.acks_sent(), 0, "nothing of it is recorded");
    w.heal();
    assert!(w.in_sync());
    w.take(&bad);
    assert_eq!((w.node.acks_sent(), w.in_sync()), (1, false));
    w.take(&bad);
    let events = w.rows("SELECT 1 FROM events WHERE type = 'out_of_sync'");
    assert_eq!((w.node.acks_sent(), events.len()), (2, 1));
}

/// The same for a message the relay delivered under another sender: the
/// human's warning about it is recorded before the ack.
#[test]
fn a_message_under_a_wrong_sender_is_acked_only_once_its_warning_is_kept() {
    let mut w = world();
    let mut wrong = w.message("m-1");
    wrong["env"]["sender"] = json!(w.cat.client.instance().mailbox_id());
    let databases = w.node.databases().unwrap();
    databases.store().faults().fail("execute", FULL);
    w.take(&wrong);
    assert_eq!(w.node.acks_sent(), 0);
    w.heal();
    w.take(&wrong);
    let events = w.rows("SELECT 1 FROM events WHERE type = 'relay_misbehaviour'");
    assert_eq!((w.node.acks_sent(), events.len()), (1, 1));
}

/// A message to be refused whose step the core's store can't undo leaves a
/// transaction open. While that can't be ended, the message and the next one
/// wait, uncounted; then the first is refused and the next is handled.
#[test]
fn a_transaction_that_cant_be_undone_loses_nothing() {
    let mut w = world();
    let mut bad = w.message("m-bad");
    let ct = bad["env"]["ct"].as_str().unwrap().to_owned();
    let mut raw = agentconnect_core::encoding::b64_decode(&ct, "ct").unwrap();
    *raw.last_mut().unwrap() ^= 1;
    bad["env"]["ct"] = json!(b64(&raw));
    let good = w.message("m-good");
    let keys = [&bad, &good].map(|frame| Frames::key(&*w.node, frame).unwrap());
    let databases = w.node.databases().unwrap();
    databases.core_faults().fail(UNDO, IOERR);
    w.take(&bad);
    for _ in 0..=MAX_ENTRY_ATTEMPTS {
        w.take(&good);
    }
    w.later(1000);
    assert_eq!(w.node.acks_sent(), 0);
    for key in &keys {
        assert_eq!(w.node.count(key).unwrap(), 0, "uncounted");
    }
    assert_eq!((w.state("m-good"), w.told()), (None, 1));
    w.heal();
    w.later(120);
    assert_eq!((w.node.acks_sent(), w.state("m-bad")), (1, None), "refused");
    w.take(&good);
    assert_eq!(w.node.acks_sent(), 2);
    assert_eq!(w.state("m-good"), Some(SqlValue::Text("pending".into())));
}

/// The human hears of an outage once, whatever the number of messages and
/// connections it lasts for, and again of the next one.
#[test]
fn each_outage_is_told_once() {
    let mut w = world();
    let (first, second) = (w.message("m-1"), w.message("m-2"));
    w.core_fails(IOERR);
    w.take(&first);
    w.later(30);
    assert_eq!(w.told(), 0, "it may pass");
    w.later(1000);
    w.caught_up(0);
    assert_eq!(w.told(), 1);
    w.heal();
    w.later(60);
    assert_eq!(w.node.acks_sent(), 1);
    // The next one, on a later connection.
    w.caught_up(1);
    w.core_fails(IOERR);
    w.take(&second);
    w.later(1000);
    assert_eq!(w.told(), 2);
    let data = w.rows("SELECT DISTINCT data FROM events WHERE type = 'processing_failed'");
    let [row] = &data[..] else { panic!("{data:?}") };
    let SqlValue::Text(data) = &row[0] else {
        panic!("{row:?}")
    };
    let data: Value = serde_json::from_str(data).unwrap();
    assert_eq!(
        data,
        json!({"reason": "StorageError", "database": "mls.sqlite3", "problem": "disk I/O error",
            "help": "Check the disk: it goes on by itself once the file can be used."}),
        "the database, nothing of the message"
    );
}

/// The agent of a restricted group sees the event too, so there it says only
/// that this machine's storage failed. The human has `database_unusable`.
#[test]
fn a_restricted_group_isnt_told_which_database_fails() {
    let mut w = world();
    let sql = "UPDATE groups SET tier = 1";
    w.node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
    let message = w.message("m-1");
    w.core_fails(IOERR);
    w.take(&message);
    w.later(1000);
    let sql = "SELECT data, restricted_seq IS NOT NULL FROM events \
               WHERE type = 'processing_failed'";
    let told = json!({"reason": "StorageError"}).to_string();
    let rows = w.rows(sql);
    let [row] = &rows[..] else { panic!("{rows:?}") };
    let SqlValue::Text(data) = &row[0] else {
        panic!("{row:?}")
    };
    assert_eq!(data.replace(": ", ":"), told);
    assert_eq!(row[1], SqlValue::Integer(1), "its agent sees it");
}

/// A failing store doesn't make the node spin. What is kept is tried here,
/// at growing pauses and then once a minute, on the same connection. What
/// there is no room for is asked for again, and the pauses before those
/// reconnects grow on, though the frames that need no store pass on each
/// connection.
#[test]
fn the_tries_and_reconnects_of_an_outage_are_paced() {
    let mut w = world();
    let mut other = w.another_group();
    let frame = w.message("m-1");
    w.core_fails(IOERR);
    w.take(&frame);
    let mut tries = Vec::new();
    for second in 1..=400 {
        w.timer.advance(Duration::from_secs(1));
        if let Some(frame) = w.node.kept_due() {
            tries.push(second);
            w.take(&frame);
        }
    }
    assert_eq!(tries, [1, 3, 7, 15, 31, 63, 127, 187, 247, 307, 367]);
    assert!(!w.asked(), "the link stays up");

    w.node.outage.state().bytes = MAX_KEPT_BYTES; // no room
    let frame = w.message_in(&mut other, "m-2");
    let mut paces = Vec::new();
    for _ in 0..8 {
        w.take(&frame);
        w.caught_up(0);
        let mut reconnect = super::super::lock(&w.node.inbound.reconnect);
        assert!(std::mem::take(&mut reconnect.asked));
        let backoff = reconnect.backoff.get_or_insert_with(|| {
            Backoff::new(0.5, 60.0, 2.0, Rng::for_test("outage/reconnect")).unwrap()
        });
        paces.push(backoff.next_delay());
    }
    assert!(paces[7] >= 30.0, "{paces:?}");
}

/// Only what a failure of a database may have caused is taken for one: a
/// failure without an outage, and one that says something else, stay as they
/// are.
#[test]
fn a_failure_with_no_outage_is_judged_as_before() {
    let w = world();
    let failure = |kind| Failure {
        kind,
        group_id: None,
        reason: "x".into(),
    };
    let before = w.node.outages();
    for kind in [Kind::Fails, Kind::Transient, Kind::NotServed, Kind::Kept] {
        assert_eq!(w.node.judged(before, failure(kind)), failure(kind));
    }
    w.core_fails(IOERR);
    w.node
        .databases()
        .unwrap()
        .client()
        .lock()
        .unwrap()
        .load_group(&[0; 16])
        .unwrap_err();
    for kind in [Kind::NotServed, Kind::Kept] {
        assert_eq!(w.node.judged(before, failure(kind)), failure(kind));
    }
    for kind in [Kind::Fails, Kind::Transient] {
        let judged = w.node.judged(before, failure(kind));
        assert!(judged.store_fails(), "{judged:?}");
    }
}

/// The relay names the groups, so what waits is bounded. A group with no
/// place is closed all the same for the connection it was refused on: a later
/// message of it doesn't overtake that one when there is room again.
#[test]
fn only_so_many_groups_wait() {
    let outage = Outage::default();
    let now = SystemTime::UNIX_EPOCH;
    let frame = json!({});
    for n in 0..MAX_GROUPS {
        let group = format!("g-{n}");
        let tries = outage.keep(
            (Some(&group), &format!("k-{n}")),
            &frame,
            1,
            Moment::of(now),
            1,
        );
        assert_eq!(tries.is_some(), n < MAX_KEPT, "{n}");
    }
    assert_eq!(
        outage.keep((Some("late"), "k"), &frame, 1, Moment::of(now), 1),
        None
    );
    assert_eq!(outage.state().groups.len(), MAX_GROUPS);
    assert!(outage.shuts("late", 1) && !outage.shuts("late", 2));
    assert_eq!(outage.state().kept.len(), MAX_KEPT);
    assert!(outage.refuses("g-0", "other", Some(1), 1));
    assert!(!outage.refuses("g-0", "k-0", Some(1), 1), "the waiting one");
    // Room again: what was refused still comes before what follows it.
    assert!(outage.settled(Some("g-0"), "k-0", 1), "asked for again");
    assert!(outage.refuses("late", "k-2", Some(1), 1));
    assert!(
        outage.refuses("late", "k", Some(1), 1),
        "on this connection"
    );
    assert!(!outage.refuses("late", "k", Some(2), 2));
}

/// What isn't a group message's frame names no group to wait for.
#[test]
fn only_a_group_message_waits_for_its_group() {
    let env = |kind: &str, group: &str| {
        json!({"t": "deliver", "env": {"kind": kind, "group_id": group,
            "sender": "s", "msg_id": "m"}})
    };
    assert!(group_message(&env("commit", "g")).is_some());
    assert!(group_message(&env("welcome_wrapped", "g")).is_none());
    assert!(group_message(&env("commit", &"g".repeat(65))).is_none());
    assert!(group_message(&json!({"t": "other", "env": env("commit", "g")["env"]})).is_none());
}

/// One group's rows fail for good. Another group's message and commit are
/// handled at once, not after the tries of the first group's.
#[test]
fn one_groups_damaged_rows_dont_delay_another() {
    let mut w = world();
    let mut other = w.another_group();
    let bad = w.message("m-bad");
    w.core_fails(CORRUPT);
    let waited = w.take(&bad);
    w.heal();
    assert_eq!(waited, Duration::ZERO, "tried once, then set aside");
    for frame in [
        w.message_in(&mut other, "m-1"),
        w.commit_in(&mut other, "c-1"),
    ] {
        assert_eq!(w.take(&frame), Duration::ZERO);
    }
    assert_eq!(w.node.acks_sent(), 2, "the other group's");
    assert_eq!(w.state("m-bad"), None);
    assert!(!w.asked(), "the link stays up");
}

/// What a group refused on an earlier connection comes again on this one: it
/// is open once its waiting message is done with.
#[test]
fn a_group_refused_on_an_earlier_connection_is_open_when_settled() {
    let w = world();
    let outage = &w.node.outage;
    let frame = json!({"t": "deliver"});
    let now = w.timer.now();
    assert!(
        outage
            .keep((Some("g"), "k"), &frame, 1, Moment::of(now), 1)
            .is_some()
    );
    assert!(outage.refuses("g", "later", Some(1), 1));
    assert!(!outage.settled(Some("g"), "k", 2), "comes anyway");
    assert!(outage.state().groups.is_empty());
}

/// A message of `group`, as the relay sends it.
fn message_of(group: &str, msg_id: &str) -> (String, Value) {
    let frame = json!({"t": "deliver", "env": {"kind": "application", "group_id": group,
        "msg_id": named_id(msg_id), "sender": "ann", "epoch": 1}});
    (subject(&frame).unwrap().1, frame)
}

/// A message without room for a copy that the relay never delivers again:
/// once the next drain is over its group waits no longer.
#[test]
fn a_message_that_never_comes_again_holds_up_nothing() {
    let (outage, now) = (Outage::default(), SystemTime::UNIX_EPOCH);
    for n in 0..MAX_KEPT {
        let kept = outage.keep((None, &format!("k-{n}")), &json!({}), 1, Moment::of(now), 1);
        assert!(kept.is_some());
    }
    let (key, frame) = message_of("g", "m-1");
    outage.begin(Some(&key), Some(1), None);
    assert_eq!(
        outage.keep((Some("g"), &key), &frame, 1, Moment::of(now), 1),
        None
    );
    assert!(!outage.drained(1), "it failed on this one");
    assert!(outage.shuts("g", 2), "it may come again");
    assert!(outage.drained(2), "it didn't");
    assert!(!outage.shuts("g", 2));
    assert!(!outage.refuses("g", "later", Some(2), 2));
}

/// Past the bound on groups, what found no room to be held for a join is
/// remembered for all the others together, for its connection only.
#[test]
fn what_found_no_room_is_remembered_past_the_bound() {
    let outage = Outage::default();
    outage.begin(None, Some(1), None);
    for n in 0..MAX_GROUPS {
        outage.not_held(&format!("g-{n}"), 1);
    }
    assert!(!outage.holds_no_more("another"));
    outage.not_held("one more", 1);
    assert_eq!(outage.state().unheld.len(), MAX_GROUPS);
    assert!(outage.holds_no_more("one more"));
    assert!(outage.holds_no_more("another"), "it may be the one");
    assert_eq!(outage.joined("one more", 1), (true, None), "comes again");
    outage.begin(None, Some(2), None);
    assert!(!outage.holds_no_more("another"));
}

/// A kept message whose group refused something on its connection isn't tried:
/// both come again, in order, on the next one.
#[test]
fn a_kept_message_waits_for_what_its_group_refused() {
    let (outage, now) = (Outage::default(), SystemTime::UNIX_EPOCH);
    let (first, second) = (message_of("g", "m-1"), message_of("g", "m-2"));
    for (key, frame) in [&first, &second] {
        outage.begin(Some(key), Some(1), None);
        outage.keep((Some("g"), key), frame, 1, Moment::of(now), 1);
    }
    outage.refuse("g", 1);
    assert!(outage.settled(Some("g"), &second.0, 1), "to come again");
    let later = now + Duration::from_mins(1);
    assert_eq!(outage.due(later, 1), None);
    outage.begin(Some(&first.0), Some(2), None);
    let later = later + Duration::from_mins(1);
    let due = outage.due(later, 2).unwrap();
    assert_eq!(subject(&due).unwrap().1, first.0);
}

/// A Welcome that passes a notice of lost messages, which fails for good, is
/// tried right after it, and tells of the same loss.
#[test]
fn a_notice_of_a_loss_that_is_passed_is_told_all_the_same() {
    let (outage, mut now) = (Outage::default(), SystemTime::UNIX_EPOCH);
    let (_, message) = message_of("g", "m-1");
    let notice = marker(&message["env"], "application");
    let key = subject(&notice).unwrap().1;
    let line = Line {
        group: "g".into(),
        known: true,
    };
    outage.begin(Some(&key), Some(1), None);
    outage.keep((Some("g"), &key), &notice, 1, Moment::of(now), 1);
    outage.begin(Some("w"), Some(1), Some(line.clone()));
    assert!(outage.welcome_waits(("g", "w"), 1, |_| false));
    outage.keep((None, "w"), &json!({"w": 1}), 1, Moment::of(now), 0);
    for _ in 1..MAX_TRANSIENT_RETRIES {
        now += LONGEST_PAUSE;
        // The Welcome's turn doesn't come before.
        assert_eq!(outage.due(now, 1), Some(notice.clone()));
        outage.begin(Some(&key), None, None);
        outage.keep((Some("g"), &key), &notice, 1, Moment::of(now), 1);
    }
    assert_eq!(outage.next_try(1), Some(SystemTime::UNIX_EPOCH), "at once");
    assert_eq!(outage.due(now, 1), Some(json!({"w": 1})));
    outage.begin(Some("w"), None, Some(line));
    assert!(!outage.welcome_waits(("g", "w"), 1, |_| false));
    assert_eq!(outage.state().passed["g"], Some(notice));
}

/// What a group refuses while it is closed is noted, to be told of should a
/// join lose it; not what is held here for that join.
#[test]
fn what_is_held_for_a_join_isnt_noted_as_refused() {
    let mut w = world();
    let mut frame = w.message("m-1");
    let group = group_of(&frame).unwrap().to_owned();
    frame[CONNECTION_KEY] = json!(w.node.link.connections());
    w.node.outage.refuse(&group, w.node.link.connections());
    w.node.park(&group, &frame["env"]);
    let noted = || w.node.outage.state().groups[&group].refused.len();
    assert!(w.node.waits_behind(&frame).is_err());
    assert_eq!(noted(), 0);
    frame["env"]["msg_id"] = json!(named_id("m-2"));
    assert!(w.node.waits_behind(&frame).is_err());
    assert_eq!(noted(), 1);
}

/// A message whose envelope is malformed is dropped once it is handled, so a
/// join doesn't lose it, and what a relay wrote into it isn't kept. A notice of
/// a loss has no envelope and is noted.
#[test]
fn a_malformed_message_isnt_noted_as_refused() {
    let mut w = world();
    let sound = w.message("m-1");
    let group = group_of(&sound).unwrap().to_owned();
    let mut malformed = sound.clone();
    malformed["env"]["epoch"] = json!("e".repeat(200_000));
    let notice = marker(&sound["env"], "application");
    let on = w.node.link.connections();
    // Without room for a copy, a message that fails is noted too.
    for n in 0..MAX_KEPT {
        let now = Moment::of(SystemTime::UNIX_EPOCH);
        w.node
            .outage
            .keep((None, &format!("k-{n}")), &json!({}), on, now, 1);
    }
    for (what, frame, expected) in [
        ("malformed", malformed, 0),
        ("sound", sound, 1),
        ("a notice", notice, 1),
    ] {
        let key = subject(&frame).unwrap().1;
        for fails in [false, true] {
            w.node.outage.state().groups.clear();
            if fails {
                let now = Moment::of(SystemTime::UNIX_EPOCH);
                w.node.outage.begin(Some(&key), Some(on), None);
                w.node.outage.keep((Some(&group), &key), &frame, on, now, 1);
            } else {
                let mut frame = frame.clone();
                frame[CONNECTION_KEY] = json!(on);
                w.node.outage.refuse(&group, on);
                assert!(w.node.waits_behind(&frame).is_err(), "{what}");
            }
            let noted = w.node.outage.state().groups[&group].refused.len();
            assert_eq!(noted, expected, "{what}, fails: {fails}");
        }
    }
}

/// Of a notice of a loss only what it is known to say is noted, and only as far
/// as that is well formed. It is noted all the same, also without room for a
/// copy.
#[test]
fn a_relay_cant_make_the_note_of_a_loss_long() {
    let long = "x".repeat(200_000);
    let honest = json!({"t": "queue_overflow", "group_id": "g", "msg_id": named_id("o-1"),
        "epoch": 3, "lost": "handshake"});
    let mut frames = vec![(honest.clone(), honest.clone())];
    for (field, value) in [
        ("msg_id", json!(long)),
        ("msg_id", json!([long])),
        ("epoch", json!(long)),
        ("epoch", json!({ "e": long })),
        ("lost", json!(long)),
        ("more", json!(long)),
    ] {
        let (mut frame, mut noted) = (honest.clone(), honest.clone());
        frame[field] = value;
        if field != "more" {
            noted[field] = json!(null);
        }
        frames.push((frame, noted));
    }
    let line = Line {
        group: "g".into(),
        known: true,
    };
    for (frame, expected) in frames {
        let now = Moment::of(SystemTime::UNIX_EPOCH);
        let outage = Outage::default();
        for n in 0..MAX_KEPT {
            outage.keep((None, &format!("k-{n}")), &json!({}), 1, now, 1);
        }
        let key = subject(&frame).unwrap().1;
        outage.begin(Some(&key), Some(1), None);
        assert_eq!(outage.keep((Some("g"), &key), &frame, 1, now, 1), None);
        outage.begin(Some("w"), Some(1), Some(line.clone()));
        let state = outage.state();
        let shut = &state.groups["g"];
        assert!(shut.waiting.as_ref().unwrap().key.len() <= MAX_KEY);
        assert_eq!(shut.refused.len(), 1);
        assert_eq!(shut.refused[0].lost, expected);
    }
}

/// What a relay writes into an envelope has no limit until it is checked, and
/// the check may have to wait for a database: only a short key is kept of it,
/// still one of its own, and no group with a name that can't be one.
#[test]
fn a_relay_cant_make_a_waiting_key_long() {
    let w = world();
    let long = |last: &str| "x".repeat(200_000) + last;
    let with = |field: &str, last: &str| {
        let (_, mut frame) = message_of("g", "m-1");
        frame["env"][field] = json!(long(last));
        frame
    };
    let mut frames = Vec::new();
    for last in ["a", "b"] {
        frames.extend([with("msg_id", last), with("sender", last)]);
        let mut welcome = with("msg_id", last);
        welcome["env"]["kind"] = json!("welcome_wrapped");
        frames.push(welcome);
        frames.push(json!({"t": "queue_overflow", "group_id": "g", "msg_id": long(last)}));
    }
    let keys: BTreeSet<_> = frames.iter().map(|f| subject(f).unwrap().1).collect();
    assert_eq!(keys.len(), frames.len(), "each its own");
    assert!(keys.iter().all(|key| key.len() <= MAX_KEY));
    let mut welcome = with("group_id", "");
    welcome["env"]["kind"] = json!("welcome_wrapped");
    let key = subject(&welcome).unwrap().1;
    assert!(w.node.line_of(&welcome, &key).is_none());
}

/// While nobody can tell whether refused messages are safe, each is noted, up
/// to the first that surely isn't or the last there is room for, and asked
/// about again when a Welcome passes them. Those of an earlier connection don't
/// count.
#[test]
fn refused_messages_are_asked_about_again() {
    let line = Line {
        group: "g".into(),
        known: true,
    };
    // How many are refused, which surely isn't safe, which turn out to be safe,
    // and which is told of.
    for (many, sure, safe, told) in [
        (3, None, 0..0, Some(0)),
        (3, None, 0..2, Some(2)),
        (3, None, 0..3, None),
        (3, Some(1), 0..1, Some(1)),
        (
            MAX_UNSURE + 5,
            None,
            0..MAX_UNSURE - 1,
            Some(MAX_UNSURE - 1),
        ),
        (
            MAX_UNSURE + 5,
            None,
            0..MAX_UNSURE + 5,
            Some(MAX_UNSURE - 1),
        ),
    ] {
        let what = format!("{many}, {sure:?}, {safe:?}");
        let outage = Outage::default();
        let (failing, failed) = message_of("g", "failing");
        let frames: Vec<_> = (0..many)
            .map(|n| message_of("g", &format!("m-{n}")).1)
            .collect();
        let is_safe = |frame: &Value| {
            // The one that failed, which the group waits for, is safe.
            if frame["env"]["msg_id"] == failed["env"]["msg_id"] {
                return true;
            }
            let of = |n: usize| frames[n]["env"]["msg_id"] == frame["env"]["msg_id"];
            safe.clone().any(of)
        };
        for connection in [1, 2] {
            outage.begin(Some(&failing), Some(connection), None);
            outage.keep(
                (Some("g"), &failing),
                &failed,
                connection,
                Moment::of(SystemTime::UNIX_EPOCH),
                1,
            );
            for (n, frame) in frames.iter().enumerate().skip(usize::from(connection == 1)) {
                outage.begin(Some("m"), Some(connection), None);
                let sure = sure == Some(n);
                outage.state().note_refused("g", frame, connection, sure);
            }
        }
        outage.begin(Some("w"), Some(2), Some(line.clone()));
        let state = outage.state();
        assert!(state.groups["g"].refused.len() <= MAX_UNSURE, "{what}");
        let place = Place {
            group: "g",
            key: "w",
            came: Came {
                connection: 2,
                arrival: state.in_hand.arrival,
            },
        };
        let expected = told.map(|n| marker(&frames[n]["env"], "application"));
        let asked = state.may_lose(&place);
        assert_eq!(first_lost(asked, is_safe), expected, "{what}");
    }
}

/// Frames that are no messages: the replay of the journal is never kept but
/// tried in place, a notice of a loss is never safe from a join, and a Welcome
/// that isn't one belongs to no pending join.
#[test]
fn what_is_no_message_is_told_apart() {
    let w = world();
    let failure = Failure {
        kind: Kind::WaitsUnbounded,
        group_id: None,
        reason: STORE_FAILS.into(),
    };
    let replay = json!({"t": crate::inbound::REPLAY_JOURNAL});
    assert!(!w.node.keep_for_later(&replay, &failure));
    assert!(w.node.outage.state().kept.is_empty());
    let (_, message) = message_of("g", "m-1");
    assert!(!w.node.is_safe(&marker(&message["env"], "application")));
    let welcome = json!({"ct": "*"});
    assert_eq!(w.node.welcome_rejoins(&welcome).unwrap(), None);
}

/// Hands `frame` to the inbound worker; `after_a_try` runs whenever it waits,
/// and once it is done.
fn take_with(w: &World, frame: &Value, after_a_try: &dyn Fn()) {
    let counter = Counter::new(&*w.node, w.clock.as_ref());
    let backoff = Backoff::new(1.0, 300.0, 2.0, Rng::for_test("outage/take")).unwrap();
    let (clock, timer) = (w.clock.as_ref(), w.timer.as_ref());
    let mut worker = Inbound::new(&*w.node, &counter, clock, timer, backoff);
    let mut taken = std::pin::pin!(worker.take(frame.clone()));
    let mut waited = 0;
    let mut context = Context::from_waker(Waker::noop());
    while taken.as_mut().poll(&mut context).is_pending() {
        after_a_try();
        waited += 1;
        assert!(waited < 360, "it never ends");
        w.timer.advance(Duration::from_secs(20));
    }
    after_a_try();
}

/// `m-1` was handled, nothing of it is there twice, and its group is as its
/// members have it; `at` says in which case.
fn handled_once(w: &World, at: &str) {
    let state = w.state("m-1");
    let handled = [
        SqlValue::Text("pending".into()),
        SqlValue::Text("done".into()),
    ];
    assert!(
        state.as_ref().is_some_and(|s| handled.contains(s)),
        "{at}: {state:?}"
    );
    // Told once, however often it was delivered.
    let told = "SELECT 1 FROM transcript";
    assert!(w.rows(told).len() <= 1, "{at}");
    let failed = "SELECT 1 FROM events WHERE type = 'message_failed'";
    assert_eq!(w.rows(failed).len(), 0, "{at}");
    assert!(w.in_sync(), "{at}");
    assert_eq!(w.epoch(), w.ann.group.epoch(), "{at}");
}

/// A walk over every page of a file, as one test for each name: the names
/// share the pages out, so that none of them takes long. A walk gives how
/// many pages were needed, and ends once they are as many as it is told.
/// A share may have none, so the test named last sees that the file has one. It
/// looks at each page, or at one in so many: that is quicker if the first one
/// needed is far in and has others next to it.
macro_rules! shared_out {
    ($walk:ident: $($name:ident)+; $one:ident) => {
        shared_out!($walk: $($name)+; $one by 1);
    };
    ($walk:ident: $($name:ident)+ $(; $one:ident by $step:literal)?) => {
        mod $walk {
            const NAMES: &[&str] = &[$(stringify!($name)),+];

            $(#[test]
            fn $name() {
                let first = NAMES.iter().position(|n| *n == stringify!($name)).unwrap();
                super::$walk((first + 1..).step_by(NAMES.len()), usize::MAX);
            })+

            $(#[test]
            fn $one() {
                assert_eq!(super::$walk((1..).step_by($step), 1), 1);
            })?
        }
    };
}
use shared_out;

/// The pages of a share.
type Pages = std::iter::StepBy<std::ops::RangeFrom<usize>>;

/// `make`'s message, with each of these pages of `file` damaged in turn, for
/// good or until it has been tried once. It is handled, or it waits: never failed,
/// never acked unhandled, the group never out of sync. With the page right
/// again it is handled, once, by the same node. Gives how many pages it needs.
/// If `replayed`, the core has processed the message already and the runtime
/// ended before it finished it: its journal entry is replayed first.
fn outlasts_damaged_pages(
    file: &str,
    make: fn(&mut World, &str) -> Value,
    how_long: &[bool],
    replayed: bool,
    (pages, enough): (Pages, usize),
) -> usize {
    use std::os::unix::fs::FileExt as _;

    const PAGE: usize = 4096;
    let mut w = world();
    let frame = make(&mut w, "m-1");
    if replayed {
        let points = w.node.failpoints_for_tests();
        let fails = crate::platform::Action::Error;
        points.arm("receive.after_core", fails, 100).unwrap();
        w.take(&frame);
        let databases = w.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        assert_eq!(core.journal_pending().unwrap().len(), 1);
    }
    // Closed, so that the files are whole. Each case starts from them.
    let World {
        dir,
        clock,
        timer,
        node,
        ann,
        cat,
    } = w;
    drop(node);
    let files = ["mls.sqlite3", "daemon.sqlite3"].map(|name| {
        let path = dir.path().join(name);
        let bytes = std::fs::read(&path).unwrap();
        (path, bytes)
    });
    let path = dir.path().join(file);
    let bytes = std::fs::read(&path).unwrap();
    let mut peers = (dir, ann, cat);
    let mut needed = 0;
    for page in pages {
        for &once in how_long {
            let Some(right) = bytes.get(page * PAGE..(page + 1) * PAGE) else {
                return needed;
            };
            for (path, bytes) in &files {
                std::fs::write(path, bytes).unwrap();
            }
            let put = |bytes: &[u8]| {
                let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
                file.write_all_at(bytes, (page * PAGE) as u64).unwrap();
            };
            let mut wrong = right.to_vec();
            wrong[100..164].fill(0x5a);
            put(&wrong);
            let opened = open_at(peers.0.path(), Arc::clone(&clock), Arc::clone(&timer));
            let Ok(node) = opened else {
                continue; // read at the start: it says so there
            };
            let (dir, ann, cat) = peers;
            let w = World {
                dir,
                clock: Arc::clone(&clock),
                timer: Arc::clone(&timer),
                node: Arc::new(node),
                ann,
                cat,
            };
            let replay = || {
                if replayed {
                    let mut replay = std::pin::pin!(w.node.replay());
                    let mut context = Context::from_waker(Waker::noop());
                    while replay.as_mut().poll(&mut context).is_pending() {
                        w.timer.advance(Duration::from_secs(20));
                    }
                }
            };
            // More often than a message may fail.
            for _ in 0..=MAX_ENTRY_ATTEMPTS {
                replay();
                take_with(&w, &frame, &|| {
                    if once {
                        put(right);
                    }
                });
                if w.node.acks_sent() > 0 {
                    break;
                }
            }
            let waits = w.node.acks_sent() == 0;
            needed += usize::from(waits);
            let at = format!("{file}, page {page}, once: {once}, waits: {waits}");
            put(right);
            w.clock.advance(Duration::from_mins(5));
            replay();
            take_with(&w, &frame, &|| ());
            assert!(w.node.acks_sent() > 0, "{at}");
            handled_once(&w, &at);
            peers = (w.dir, w.ann, w.cat);
            if needed >= enough {
                return needed;
            }
        }
    }
    needed
}

fn a_message_outlasts_each_damaged_page_of_the_core(pages: Pages, enough: usize) -> usize {
    let make = World::message;
    outlasts_damaged_pages("mls.sqlite3", make, &[false, true], false, (pages, enough))
}
shared_out!(a_message_outlasts_each_damaged_page_of_the_core: a b c d; one_is_needed);

fn a_commit_outlasts_each_damaged_page_of_the_core(pages: Pages, enough: usize) -> usize {
    let make = World::commit;
    outlasts_damaged_pages("mls.sqlite3", make, &[false, true], false, (pages, enough))
}
shared_out!(a_commit_outlasts_each_damaged_page_of_the_core: a b c d e f; one_is_needed);

fn a_proposal_outlasts_each_damaged_page_of_the_core(pages: Pages, enough: usize) -> usize {
    let make = World::proposal;
    outlasts_damaged_pages("mls.sqlite3", make, &[false, true], false, (pages, enough))
}
shared_out!(a_proposal_outlasts_each_damaged_page_of_the_core: a b c d; one_is_needed);

fn a_message_outlasts_each_damaged_page_of_the_runtime(pages: Pages, enough: usize) -> usize {
    let make = World::message;
    outlasts_damaged_pages(
        "daemon.sqlite3",
        make,
        &[false, true],
        false,
        (pages, enough),
    )
}
shared_out!(a_message_outlasts_each_damaged_page_of_the_runtime: a b c d e f g h i j k l; one_is_needed);

fn a_commit_outlasts_each_damaged_page_of_the_runtime(pages: Pages, enough: usize) -> usize {
    outlasts_damaged_pages(
        "daemon.sqlite3",
        World::commit,
        &[false],
        false,
        (pages, enough),
    )
}
shared_out!(a_commit_outlasts_each_damaged_page_of_the_runtime: a b c d e f; one_is_needed);

/// Read wrong once, a page costs no second delivery: a later try of the first
/// finds the database opened again.
fn a_commit_outlasts_each_bad_read_of_the_runtime(pages: Pages, enough: usize) -> usize {
    let waited = outlasts_damaged_pages(
        "daemon.sqlite3",
        World::commit,
        &[true],
        false,
        (pages, enough),
    );
    assert_eq!(waited, 0);
    waited
}
shared_out!(a_commit_outlasts_each_bad_read_of_the_runtime: a b c d e f);

/// The journal entry holds the only copy of a message that the core has
/// processed: read wrong, it is neither replayed as something else nor
/// dropped.
fn a_replayed_message_outlasts_each_damaged_page_of_the_core(pages: Pages, enough: usize) -> usize {
    let make = World::message;
    outlasts_damaged_pages("mls.sqlite3", make, &[false, true], true, (pages, enough))
}
shared_out!(a_replayed_message_outlasts_each_damaged_page_of_the_core: a b c d; one_is_needed by 3);

fn a_replayed_commit_outlasts_each_damaged_page_of_the_core(pages: Pages, enough: usize) -> usize {
    let make = World::commit;
    outlasts_damaged_pages("mls.sqlite3", make, &[false, true], true, (pages, enough))
}
shared_out!(a_replayed_commit_outlasts_each_damaged_page_of_the_core: a b c d e f; one_is_needed);

/// A long entry's later pages read as zeros when they are damaged, without an
/// error: the step waits for them then, and isn't taken for a damaged one, which
/// would be told as lost.
fn a_replayed_long_message_outlasts_each_damaged_page_of_the_core(
    pages: Pages,
    enough: usize,
) -> usize {
    let make = World::long_message;
    outlasts_damaged_pages("mls.sqlite3", make, &[false, true], true, (pages, enough))
}
shared_out!(a_replayed_long_message_outlasts_each_damaged_page_of_the_core: a b c d e f; one_is_needed by 3);

/// A page of a journalled message is damaged, a transaction can't be undone,
/// and the database can't be opened again, all at once. What is cached of the
/// page doesn't pass for the entry, which would be told as lost: it waits,
/// and is finished once the file is right again.
/// Gives how many pages left the database broken.
fn a_replayed_message_outlasts_a_database_that_cant_be_opened_again(
    pages: Pages,
    enough: usize,
) -> usize {
    use std::os::unix::fs::FileExt as _;

    const PAGE: usize = 4096;
    let mut w = world();
    let frame = w.long_message("m-1");
    let points = w.node.failpoints_for_tests();
    let fails = crate::platform::Action::Error;
    points.arm("receive.after_core", fails, 100).unwrap();
    w.take(&frame);
    // Closed, so that the files are whole. Each case starts from them.
    let World {
        dir,
        clock,
        timer,
        node,
        ann,
        cat,
    } = w;
    drop(node);
    let files = ["mls.sqlite3", "daemon.sqlite3"].map(|name| {
        let path = dir.path().join(name);
        let bytes = std::fs::read(&path).unwrap();
        (path, bytes)
    });
    let (path, bytes) = &files[0];
    let away = dir.path().join("away.sqlite3");
    let mut peers = (dir, ann, cat);
    let mut stuck = 0;
    for page in pages {
        let Some(right) = bytes.get(page * PAGE..(page + 1) * PAGE) else {
            return stuck;
        };
        for (path, bytes) in &files {
            std::fs::write(path, bytes).unwrap();
        }
        let put = |bytes: &[u8]| {
            let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            file.write_all_at(bytes, (page * PAGE) as u64).unwrap();
        };
        let mut wrong = right.to_vec();
        wrong[100..164].fill(0x5a);
        put(&wrong);
        let opened = open_at(peers.0.path(), Arc::clone(&clock), Arc::clone(&timer));
        let Ok(node) = opened else {
            continue; // read at the start: it says so there
        };
        let (dir, ann, cat) = peers;
        let w = World {
            dir,
            clock: Arc::clone(&clock),
            timer: Arc::clone(&timer),
            node: Arc::new(node),
            ann,
            cat,
        };
        let replay = || {
            let mut replay = std::pin::pin!(w.node.replay());
            let mut context = Context::from_waker(Waker::noop());
            while replay.as_mut().poll(&mut context).is_pending() {
                w.timer.advance(Duration::from_secs(20));
            }
        };
        let databases = w.node.databases().unwrap();
        let faults = databases.core_faults().clone();
        faults.fail(UNDO, IOERR);
        std::fs::rename(path, &away).unwrap();
        let core = databases.client().lock().unwrap();
        // There is no such entry, so its transaction ends with an undo.
        let _ = core.journal_consume(None, "none");
        drop(core);
        for _ in 0..3 {
            replay();
        }
        let at = format!("page {page}");
        let lost = "SELECT 1 FROM events WHERE type = 'message_failed'";
        assert_eq!(w.rows(lost).len(), 0, "{at}: told as lost");
        stuck += usize::from(faults.broken());

        w.heal();
        std::fs::rename(&away, path).unwrap();
        put(right);
        w.clock.advance(Duration::from_mins(5));
        replay();
        take_with(&w, &frame, &|| ());
        assert!(w.node.acks_sent() > 0, "{at}");
        handled_once(&w, &at);
        peers = (w.dir, w.ann, w.cat);
        if stuck >= enough {
            return stuck;
        }
    }
    stuck
}
shared_out!(a_replayed_message_outlasts_a_database_that_cant_be_opened_again: a b c d; one_is_needed);

/// The core's step for what comes from the relay fails at each of its points,
/// and can't be undone, for a moment or as long as the database fails. The step
/// isn't taken for one that was saved: it is done once, the core and the runtime
/// agree on the group's epoch, and what comes after it is handled.
fn a_step_that_cant_be_undone_is_done_again(make: fn(&mut World, &str) -> Value, points: &[&str]) {
    for point in points {
        for undos in [1, 2, 3, usize::MAX] {
            let at = format!("{point}, {undos}");
            let mut w = world();
            let frame = make(&mut w, "m-1");
            let databases = w.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            let error = agentconnect_core::failpoint::Action::Error;
            core.failpoints().arm(point, error, 1).unwrap();
            drop(core);
            databases.core_faults().fail_some(UNDO, IOERR, 0, undos);
            w.take(&frame);
            w.later(5);
            w.heal();
            w.later(120);
            // The relay's copy, which comes again if it wasn't acked.
            w.take(&frame);
            assert!(w.node.acks_sent() > 0, "{at}");
            handled_once(&w, &at);
            for id in ["m-2", "m-3"] {
                let next = w.message(id);
                w.take(&next);
                w.later(5);
                assert_eq!(w.state(id), Some(SqlValue::Text("pending".into())), "{at}");
            }
            let gid = w.ann.group.group_id();
            let core = databases.client().lock().unwrap();
            let group = core.load_group(gid).unwrap().unwrap();
            assert_eq!(group.epoch(), w.ann.group.epoch(), "{at}");
            assert!(core.journal_pending().unwrap().is_empty(), "{at}");
        }
    }
}

#[test]
fn a_message_that_cant_be_undone_is_done_again() {
    a_step_that_cant_be_undone_is_done_again(
        World::message,
        &[
            "process.before_mls",
            "process.after_mls",
            "process.before_commit",
            "consume.before_commit",
        ],
    );
}

#[test]
fn a_proposal_that_cant_be_undone_is_done_again() {
    a_step_that_cant_be_undone_is_done_again(
        World::proposal,
        &[
            "process.before_mls",
            "process.after_mls",
            "process.before_commit",
            "consume.before_commit",
        ],
    );
}

#[test]
fn a_commit_that_cant_be_undone_before_it_is_merged_is_done_again() {
    a_step_that_cant_be_undone_is_done_again(
        World::commit,
        &["process.before_mls", "process.after_mls"],
    );
}

#[test]
fn a_commit_that_cant_be_undone_once_it_is_merged_is_done_again() {
    a_step_that_cant_be_undone_is_done_again(
        World::commit,
        &[
            "process.after_merge",
            "process.before_commit",
            "consume.before_commit",
        ],
    );
}

/// Whether the message that a Welcome passes is safe is asked without the
/// outage's lock: the store answers that, and what ends a sent message holds
/// the store while it reads the outage's state.
#[test]
fn a_welcome_asks_the_store_without_the_outages_lock() {
    let outage = Outage::default();
    let (failing, failed) = message_of("g", "failing");
    let now = Moment::of(SystemTime::UNIX_EPOCH);
    for _ in 0..MAX_TRANSIENT_RETRIES {
        outage.begin(Some(&failing), Some(1), None);
        outage.keep((Some("g"), &failing), &failed, 1, now, 1);
    }
    let line = Line {
        group: "g".into(),
        known: true,
    };
    outage.begin(Some("w"), Some(1), Some(line));
    outage.state().in_hand.follows = Some(failing);
    let asked = std::cell::Cell::new(0);
    let waits = outage.welcome_waits(("g", "w"), 1, |_| {
        asked.set(asked.get() + 1);
        assert!(outage.state.try_lock().is_ok(), "the lock is free");
        false
    });
    assert_eq!((waits, asked.get()), (false, 1));
    let told = marker(&failed["env"], "application");
    assert_eq!(outage.state().passed["g"], Some(told));
}
