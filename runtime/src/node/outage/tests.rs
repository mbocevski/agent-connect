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
    node: Paced,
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
        node,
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
        let instance = self.ann.client.instance();
        let inner = json!({"v": 0, "seq": 1, "sender": instance.identity(),
            "instance_id": instance.cert().instance_id_hex(), "to": ["*"], "hop": 0,
            "origin": "agent", "kind": "a2a.message", "body": {"parts": [{"text": msg_id}]}});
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
        let counter = Counter::new(&self.node, self.clock.as_ref());
        let backoff = Backoff::new(1.0, 300.0, 2.0, Rng::for_test("outage/take")).unwrap();
        let mut worker = Inbound::new(
            &self.node,
            &counter,
            self.clock.as_ref(),
            self.timer.as_ref(),
            backoff,
        );
        let mut taken = Box::pin(worker.take(frame.clone()));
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
            let key = Frames::key(&w.node, &frame).unwrap();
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
            let key = Frames::key(&w.node, &frame).unwrap();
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
    w.node = open_at(w.dir.path(), Arc::clone(&w.clock), Arc::clone(&w.timer)).unwrap();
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

/// A refused message whose step the core's store can't undo leaves a
/// transaction open. While that can't be ended, the next message waits,
/// uncounted; then it is handled.
#[test]
fn a_transaction_that_cant_be_undone_loses_nothing() {
    let mut w = world();
    let mut bad = w.message("m-bad");
    let ct = bad["env"]["ct"].as_str().unwrap().to_owned();
    let mut raw = agentconnect_core::encoding::b64_decode(&ct, "ct").unwrap();
    *raw.last_mut().unwrap() ^= 1;
    bad["env"]["ct"] = json!(b64(&raw));
    let good = w.message("m-good");
    let key = Frames::key(&w.node, &good).unwrap();
    let databases = w.node.databases().unwrap();
    databases.core_faults().fail(UNDO, IOERR);
    w.take(&bad);
    assert_eq!(w.node.acks_sent(), 1, "refused before the store failed");
    for _ in 0..=MAX_ENTRY_ATTEMPTS {
        w.take(&good);
    }
    assert_eq!(w.node.acks_sent(), 1);
    assert_eq!(w.node.count(&key).unwrap(), 0, "uncounted");
    assert_eq!((w.state("m-good"), w.told()), (None, 1));
    w.heal();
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
    assert_eq!(
        data,
        [[SqlValue::Text(r#"{"reason": "StorageError"}"#.into())]],
        "a code, nothing of the message"
    );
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
        let tries = outage.keep((Some(&group), &format!("k-{n}")), &frame, 1, now, 1);
        assert_eq!(tries.is_some(), n < MAX_KEPT, "{n}");
    }
    assert_eq!(outage.keep((Some("late"), "k"), &frame, 1, now, 1), None);
    assert_eq!(outage.state().groups.len(), MAX_GROUPS);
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
    assert!(outage.keep((Some("g"), "k"), &frame, 1, now, 1).is_some());
    assert!(outage.refuses("g", "later", Some(1), 1));
    assert!(!outage.settled(Some("g"), "k", 2), "comes anyway");
    assert!(outage.state().groups.is_empty());
}
