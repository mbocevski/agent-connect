//! The same with a relay that keeps what isn't acked and delivers it again,
//! in order, on each connection: nothing is lost, overtaken or left waiting.

use std::collections::BTreeSet;
use std::task::Poll;

use agentconnect_core::commit_check::{COMMIT_LOST, COMMIT_UNREADABLE};
use agentconnect_core::knock::Door;
use agentconnect_core::rng::test_seed;

use super::*;
use crate::commit::CommitHost as _;
use crate::node::commits::Committer;
use crate::node::knocker::tests::owner_listing;
use crate::node::test_support::{node_on_keys, open_at_seed};
use crate::platform::{KeyStore, MemoryKeyStore};
use crate::send::Stop;
use crate::store::invites;

/// Numbers from the run's seed.
struct Dice(Rng);

impl Dice {
    fn below(&self, n: u64) -> u64 {
        u64::from_le_bytes(self.0.array().unwrap()) % n
    }

    fn one_in(&self, n: u64) -> bool {
        self.below(n) == 0
    }
}

/// Which database fails now, for every group.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Fails {
    Nothing,
    Core,
    Runtime,
    /// The runtime's, only when it writes: a join is made in the core by then.
    Writes,
    /// The core's, only when it opens a message.
    Messages,
}

/// A world behind a relay.
struct Relayed {
    w: World,
    keys: Arc<MemoryKeyStore>,
    /// What isn't acked, in the order it was sent.
    queued: Vec<Value>,
    /// How many of `queued` this connection has delivered.
    delivered: usize,
    drained: bool,
    acks: Box<dyn FnMut() -> Vec<String>>,
    fails: Fails,
    /// The groups whose rows of the core's fail.
    damaged: BTreeSet<String>,
    /// The group whose rows of the runtime's fail, for its Welcomes too or not.
    unreadable: Option<(String, bool)>,
    /// The Welcomes, with the group each is to, whatever its envelope names.
    welcomes: Vec<(String, String)>,
    /// The groups with a Welcome the relay lost its copy of.
    unwelcomed: BTreeSet<String>,
    /// The last Welcome of a first join.
    first: Option<String>,
    /// The id of a message that fails.
    stuck: Option<&'static str>,
    /// A commit whose outcome nobody can tell ends the node, and it is opened
    /// again.
    unknown: Option<Unknown>,
    /// One read of the runtime's fails while the next frame is handled, after
    /// this many that go well.
    one_read: Option<usize>,
    /// The journal's pending entries can't be read.
    unlisted: bool,
    /// The groups whose joins the core made and nothing can finish, and how
    /// that fails; not for a database.
    unfinished: Vec<(String, Kind)>,
    connections: u64,
}

/// A commit that reports an error, in a database that can't say whether it was
/// saved.
#[derive(Clone, Copy, Debug)]
struct Unknown {
    /// It is one of the core's.
    core: bool,
    saved: bool,
    /// How many commits of a frame's go well before it.
    after: usize,
}

fn msg_id_of(frame: &Value) -> &str {
    let env = frame.get("env").unwrap_or(frame);
    env["msg_id"].as_str().unwrap()
}

impl Relayed {
    fn new() -> Self {
        let keys = Arc::new(MemoryKeyStore::new());
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let node = node_on_keys(
            Arc::clone(&clock),
            Arc::clone(&timer),
            Arc::clone(&keys) as Arc<dyn KeyStore>,
        );
        let mut relayed = Self {
            w: world_of(clock, timer, node),
            keys,
            queued: Vec::new(),
            delivered: 0,
            drained: false,
            acks: Box::new(Vec::new),
            fails: Fails::Nothing,
            damaged: BTreeSet::new(),
            unreadable: None,
            welcomes: Vec::new(),
            unwelcomed: BTreeSet::new(),
            first: None,
            stuck: None,
            unknown: None,
            one_read: None,
            unlisted: false,
            unfinished: Vec::new(),
            connections: 0,
        };
        relayed.connect();
        relayed
    }

    fn connect(&mut self) {
        self.acks = Box::new(self.w.node.link.connects_for_test());
        self.connections += 1;
        self.delivered = 0;
        self.drained = false;
        self.w.asked();
        self.take(&json!({"t": crate::inbound::REPLAY_JOURNAL}));
    }

    /// The node handles `frame`, with what fails now failing, and the relay
    /// drops what it acked.
    fn take(&mut self, frame: &Value) {
        let named = frame.pointer("/env/group_id").and_then(Value::as_str);
        let to = |(id, _): &&(String, String)| is_welcome(frame) && id == msg_id_of(frame);
        let to = self.welcomes.iter().find(to);
        let group = to.map(|(_, group)| group.as_str()).or(named);
        // The replay takes the entries of every group in one frame.
        *crate::node::lock(&self.w.node.outage.damaged_entries) = self
            .damaged
            .iter()
            .map(|id| (id.clone(), true))
            .chain(self.unreadable.clone())
            .collect();
        (*crate::node::lock(&self.w.node.outage.unfinished_joins)).clone_from(&self.unfinished);
        let databases = self.w.node.databases().unwrap();
        if let Some(after) = self.one_read.take() {
            let faults = databases.store().faults();
            faults.fail_some("query", IOERR, after, 1);
        }
        if self.fails == Fails::Core || group.is_some_and(|g| self.damaged.contains(g)) {
            databases.core_faults().fail("", IOERR);
        }
        let welcome = is_welcome(frame);
        let unreadable = self
            .unreadable
            .as_ref()
            .is_some_and(|(id, welcomes)| group == Some(id) && (*welcomes || !welcome));
        let stuck = self
            .stuck
            .is_some_and(|id| frame["env"]["msg_id"] == named_id(id));
        if self.fails == Fails::Runtime || unreadable || stuck {
            databases.store().faults().fail("query", IOERR);
        } else if self.fails == Fails::Writes {
            databases.store().faults().fail("execute", IOERR);
        }
        if self.fails == Fails::Messages {
            databases.core_faults().fail("write_message_secrets", IOERR);
        }
        if let Some(Unknown { core, saved, after }) = self.unknown {
            let faults = if core {
                databases.core_faults()
            } else {
                databases.store().faults()
            };
            faults.set_lone();
            let commit = if saved {
                COMMIT_UNREADABLE
            } else {
                COMMIT_LOST
            };
            faults.fail_some(commit, IOERR, after, 1);
        }
        if self.unlisted {
            let faults = databases.core_faults();
            faults.fail(agentconnect_core::provider::JOURNAL_LIST, IOERR);
        }
        drop(databases);
        self.w.take(frame);
        self.w.heal();
        let acked = (self.acks)();
        let delivered = self.delivered;
        let mut index = 0;
        self.queued.retain(|frame| {
            index += 1;
            let gone = acked.iter().any(|ack| ack == msg_id_of(frame));
            if gone && index <= delivered {
                self.delivered -= 1;
            }
            !gone
        });
        if self.w.node.outcome_unknown() {
            self.unknown = None;
            self.opens_again();
        }
    }

    /// The node ended, as nobody can tell what a commit saved. Its host stops
    /// it and opens it again, with nothing left in memory.
    fn opens_again(&mut self) {
        let (clock, timer) = (Arc::clone(&self.w.clock), Arc::clone(&self.w.timer));
        // The databases must be let go of first: another node stands in.
        let (_dir, other, _) = node_on(Arc::clone(&clock), Arc::clone(&timer));
        let ended = std::mem::replace(&mut self.w.node, Arc::new(other));
        {
            let mut stopping = std::pin::pin!(ended.stop());
            let mut waiting = Context::from_waker(Waker::noop());
            while stopping.as_mut().poll(&mut waiting).is_pending() {
                timer.advance(Duration::from_secs(1));
            }
        }
        drop(ended);
        let keys = Arc::clone(&self.keys) as Arc<dyn KeyStore>;
        let transport = Arc::new(NativeTransport::new().unwrap());
        let (dir, seed) = (self.w.dir.path(), test_seed() ^ (self.connections << 32));
        let opened = open_at_seed(dir, clock, timer, keys, transport, |_| {}, seed);
        self.w.node = Arc::new(opened.unwrap());
        assert!(!self.w.node.outcome_unknown());
        self.connect();
    }

    /// The relay delivers the next frame; `false` if there is none.
    fn deliver(&mut self) -> bool {
        self.try_kept();
        let raw = match self.queued.get(self.delivered) {
            Some(frame) => frame.to_string(),
            None if self.drained => return false,
            None => json!({"t": "drained"}).to_string(),
        };
        if self.delivered < self.queued.len() {
            self.delivered += 1;
        } else {
            self.drained = true;
        }
        let frame = self.w.node.link.receives_for_test(&raw).unwrap();
        self.take(&frame);
        self.try_kept();
        true
    }

    /// A second passes: a kept frame that comes due is tried, and the link
    /// reconnects if the node asked for it.
    fn second(&mut self) {
        self.w.timer.advance(Duration::from_secs(1));
        self.try_kept();
        if self.w.asked() {
            self.connect();
        }
    }

    /// Tries the kept frames whose turn it is, as the worker does before each
    /// frame of the relay's.
    fn try_kept(&mut self) {
        loop {
            if self.fails == Fails::Runtime {
                let databases = self.w.node.databases().unwrap();
                databases.store().faults().fail("query", IOERR);
            }
            let due = self.w.node.kept_due();
            self.w.heal();
            let Some(frame) = due else {
                return;
            };
            self.take(&frame);
        }
    }

    /// Until nothing is left to do, for `seconds` at most.
    fn settle(&mut self, seconds: u64, what: &str) {
        for _ in 0..seconds {
            while self.deliver() {}
            self.second();
            if self.drained && self.queued.is_empty() && self.w.node.next_kept_try().is_none() {
                return;
            }
        }
        panic!(
            "{what}: {} left at the relay, {} kept, groups {:?}",
            self.queued.len(),
            self.w.node.outage.state().kept.len(),
            self.w
                .rows("SELECT group_id, status, epoch, out_of_sync FROM groups"),
        );
    }

    /// The node is caught up on this connection, and nothing waits.
    fn is_caught_up(&self) -> bool {
        self.w.node.drained() == self.w.node.link.connections() && !self.w.node.outage_waits()
    }

    fn send(&mut self, frame: Value) {
        self.queued.push(frame);
    }

    /// Whether the node has a working membership in `group`.
    fn status(&self, group: &Group) -> Option<String> {
        let id = b64(group.group_id());
        let row = self.w.node.tx(|tx| crate::store::groups::get(tx, &id));
        row.unwrap().map(|row| row.status)
    }

    fn me(&self) -> String {
        let databases = self.w.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        core.instance().identity().to_owned()
    }

    /// `ann` removes the node from `group`: the commit.
    fn removal(&mut self, group: &mut Group, msg_id: &str) -> Value {
        let me = self.me();
        self.w.within(group, |w| {
            let epoch = w.ann.group.epoch();
            let out = w.ann.group.remove(&w.ann.client, &me).unwrap();
            w.ann
                .group
                .confirm_pending_commit(&w.ann.client, &out.msg_id)
                .unwrap();
            w.frame(&w.ann, "commit", msg_id, epoch, &out.commit)
        })
    }

    /// The node commits an update of its own in `group`, and stops before
    /// anything but the core has it: the copy the relay sends of it.
    fn own_commit(&mut self, group: &mut Group) -> Value {
        let id = b64(group.group_id());
        let databases = self.w.node.databases().unwrap();
        let out = {
            let core = databases.client().lock().unwrap();
            let mut ours = core.load_group(group.group_id()).unwrap().unwrap();
            ours.update(&core).unwrap()
        };
        let mailbox = self.w.node.mailbox();
        let copy = json!({"t": "deliver", "env": {"v": 0, "kind": "commit",
            "msg_id": out.msg_id, "sender": mailbox, "group_id": id,
            "epoch": group.epoch(), "ct": b64(&out.commit)}});
        let mut env = copy["env"].clone();
        env["ct"] = json!("");
        let env = crate::pyjson::loads(env.to_string().as_bytes(), 8).unwrap();
        let key = envelope::journal_key(&mailbox, &out.msg_id);
        Committer::new(&self.w.node)
            .confirm_pending_commit(&id, &out.msg_id, &key, &env)
            .unwrap();
        group.process(&self.w.ann.client, &out.commit).unwrap();
        copy
    }

    /// The node's human accepts an invite of `ann`'s to `group`, naming it as
    /// one to rejoin if `rejoin`, and `ann` adds the node: the Welcome.
    fn joins(&mut self, group: &mut Group, msg_id: &str, rejoin: bool) -> Value {
        let ann = &self.w.ann.client;
        let day = Duration::from_hours(24);
        let invite = Invite::create(ann.rng(), ann.clock(), "relay.example.org", day).unwrap();
        let id = invite.secret().id_b64();
        let meta = crate::pyjson::loads(
            json!({"invite_id": id, "group_name": "Trip", "purpose": "Plan",
                "inviter_name": "Ann", "protocol": 0})
            .to_string()
            .as_bytes(),
            8,
        )
        .unwrap();
        let now = self.w.node.now_secs();
        let identity = ann.instance().identity();
        let target = json!({"group_id": b64(group.group_id()), "created_by": identity,
            "roster": [identity]});
        let key = format!("{}/{id}", crate::invites::REJOIN_KEY);
        self.w
            .node
            .tx(|tx| {
                if rejoin {
                    kv::set(tx, &key, &target.to_string())?;
                }
                invites::add_join(tx, &id, &meta, "Bob", now)
            })
            .unwrap();
        self.keys
            .put(&format!("join/{id}"), invite.url().as_bytes())
            .unwrap();
        let request = {
            let databases = self.w.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            core.create_join_request(invite.secret(), "Bob").unwrap()
        };
        let request = JoinRequest::from_json(&request.to_json().unwrap()).unwrap();
        let verified = ann
            .verify_join_request(&request, &invite, &request.mailbox_id)
            .unwrap();
        let out = group.add_member(ann, &verified, &invite, true).unwrap();
        group.confirm_pending_commit(ann, &out.msg_id).unwrap();
        let to = (named_id(msg_id), b64(group.group_id()));
        self.welcomes.push(to);
        if !rejoin {
            self.first = Some(named_id(msg_id));
        }
        json!({"t": "deliver", "env": {"v": 0, "kind": "welcome_wrapped",
            "msg_id": named_id(msg_id), "sender": ann.instance().mailbox_id(),
            "group_id": b64(group.group_id()), "ct": b64(&out.welcome.unwrap())}})
    }

    /// The messages of `group` the node has recorded, in the order it did.
    fn recorded(&self, group: &Group) -> Vec<String> {
        let sql = format!(
            "SELECT msg_id FROM inbox WHERE group_id = '{}' ORDER BY seq",
            b64(group.group_id())
        );
        let text = |row: Vec<SqlValue>| match row.into_iter().next() {
            Some(SqlValue::Text(id)) => id,
            other => panic!("{other:?}"),
        };
        self.w.rows(&sql).into_iter().map(text).collect()
    }

    /// The node has all of `sent` in `group`, in order, and is in sync.
    fn has_all(&self, group: &Group, sent: &[String], what: &str) {
        let recorded = self.recorded(group);
        let ours: Vec<_> = recorded.iter().filter(|id| sent.contains(id)).collect();
        assert_eq!(ours, sent.iter().collect::<Vec<_>>(), "{what}");
        let id = b64(group.group_id());
        let row = self.w.node.tx(|tx| crate::store::groups::get(tx, &id));
        let row = row.unwrap().unwrap();
        let epoch = i64::try_from(group.epoch()).unwrap();
        assert_eq!(
            (row.status.as_str(), row.out_of_sync, row.epoch),
            ("active", false, epoch),
            "{what}"
        );
    }
}

fn ids(frames: &[&Value]) -> Vec<String> {
    frames.iter().map(|f| msg_id_of(f).to_owned()).collect()
}

/// A Welcome fails, and a message of the group it joins comes behind it.
/// Once the database works, on the same connection, the kept Welcome is
/// handled and the relay is asked for the message.
#[test]
fn what_a_waiting_welcome_refused_comes_again() {
    for rejoin in [false, true] {
        let mut r = Relayed::new();
        let mut group = if rejoin {
            let mut group = r.w.another_group();
            let removal = r.removal(&mut group, "c-0");
            r.send(removal);
            r.settle(5, "removed");
            assert_eq!(r.status(&group).as_deref(), Some("removed"));
            group
        } else {
            r.w.ann.client.create_group("Trip", "Plan").unwrap()
        };
        let welcome = r.joins(&mut group, "w-1", rejoin);
        let message = r.w.message_in(&mut group, "m-1");
        let commit = r.w.commit_in(&mut group, "c-1");
        let sent = ids(&[&message, &commit]);
        r.fails = Fails::Core;
        let connections = r.connections;
        for frame in [welcome, message, commit] {
            r.send(frame);
        }
        while r.deliver() {}
        assert!(!r.is_caught_up());
        r.fails = Fails::Nothing;
        r.settle(5, "healed");
        assert_eq!(r.connections, connections + 1, "one reconnect");
        r.has_all(&group, &sent, &format!("rejoin {rejoin}"));
        assert!(r.is_caught_up());
    }
}

/// A message of the group failed before the Welcome came. The Welcome waits
/// for it, whether it fails too or could be handled at once, and the message
/// doesn't wait for the Welcome.
#[test]
fn a_welcome_waits_for_what_came_before_it() {
    for welcome_fails in [false, true] {
        let what = format!("the Welcome fails: {welcome_fails}");
        let mut r = Relayed::new();
        let mut group = r.w.another_group();
        let removal = r.removal(&mut group, "c-0");
        r.send(removal);
        r.settle(5, "removed");
        let welcome = r.joins(&mut group, "w-1", true);
        let message = r.w.message_in(&mut group, "m-1");
        let sent = ids(&[&message]);
        r.send(message);
        r.send(welcome);
        r.fails = Fails::Runtime;
        r.deliver();
        assert!(r.w.node.group_waits(&b64(group.group_id())), "{what}");
        if !welcome_fails {
            r.fails = Fails::Nothing;
        }
        r.deliver();
        assert_eq!(r.status(&group).as_deref(), Some("removed"), "{what}");
        r.fails = Fails::Nothing;
        r.settle(30, &what);
        r.has_all(&group, &sent, &what);
    }
}

/// Two Welcomes wait, with a message of the second's group between them, which
/// the first had refused: the second doesn't wait for it for good.
#[test]
fn a_welcome_doesnt_wait_for_what_another_refused() {
    let mut r = Relayed::new();
    let mut back = r.w.another_group();
    let removal = r.removal(&mut back, "c-0");
    r.send(removal);
    r.settle(5, "removed");
    let mut new = r.w.ann.client.create_group("Trip", "Plan").unwrap();
    let first = r.joins(&mut new, "w-1", false);
    let second = r.joins(&mut back, "w-2", true);
    let message = r.w.message_in(&mut back, "m-1");
    let sent = ids(&[&message]);
    r.fails = Fails::Core;
    for frame in [first, message, second] {
        r.send(frame);
    }
    while r.deliver() {}
    r.fails = Fails::Nothing;
    r.settle(30, "healed");
    r.has_all(&new, &[], "the first");
    r.has_all(&back, &sent, "the second");
}

/// One group's rows are damaged for good. Another group's message that failed
/// once gets its turn, and the healthy group is served all the while.
#[test]
fn a_group_damaged_for_good_takes_no_ones_turn() {
    let mut r = Relayed::new();
    let (mut bad, mut once) = (r.w.another_group(), r.w.another_group());
    let (lost, late) = (
        r.w.message_in(&mut bad, "m-bad"),
        r.w.message_in(&mut once, "m-once"),
    );
    r.damaged.insert(b64(bad.group_id()));
    r.damaged.insert(b64(once.group_id()));
    let sent = ids(&[&late]);
    r.send(lost);
    r.send(late);
    while r.deliver() {}
    for _ in 0..500 {
        r.second();
    }
    r.damaged.remove(&b64(once.group_id()));
    for n in 0..60 {
        let healthy = r.w.message(&format!("m-{n}"));
        r.send(healthy);
        while r.deliver() {}
        r.second();
    }
    r.has_all(&once, &sent, "the one that failed for a while");
    assert_eq!(r.queued.len(), 1, "only the damaged group's waits");
    assert_eq!(r.connections, 1, "and the link stayed up");
}

/// Nothing was refused behind a message that waited: once it is handled, the
/// node is caught up on the same connection. Not if a frame of it was given
/// up for another reason.
#[test]
fn caught_up_again_without_a_reconnect() {
    for given_up in [false, true] {
        let mut r = Relayed::new();
        let frame = r.w.message("m-1");
        r.fails = Fails::Core;
        r.send(frame);
        while r.deliver() {}
        assert!(!r.is_caught_up());
        if given_up {
            r.w.node.unsettled();
        }
        r.fails = Fails::Nothing;
        r.settle(5, "healed");
        assert_eq!(r.is_caught_up(), !given_up);
        assert_eq!(r.connections, 1);
    }
}

/// The relay tells that it dropped a message while the runtime's own database
/// fails: the notice waits, unacked, and the loss is told in the end.
#[test]
fn a_loss_told_during_an_outage_isnt_silent() {
    let mut r = Relayed::new();
    let frame = json!({"t": "queue_overflow", "group_id": r.w.group(), "msg_id": "o-1",
        "epoch": 1, "lost": "application"});
    r.fails = Fails::Runtime;
    r.take(&frame);
    assert_eq!(r.w.node.acks_sent(), 0);
    r.fails = Fails::Nothing;
    r.second();
    assert_eq!(r.w.node.acks_sent(), 1);
    let told =
        r.w.rows("SELECT 1 FROM events WHERE type = 'application_gap'");
    assert_eq!(told.len(), 1);
}

/// A copy that still fails when the relay would have dropped the message is
/// given up, and the human hears what was lost. Tries don't put that off. The
/// group's later messages come again then.
#[test]
fn a_copy_isnt_kept_longer_than_the_relay_keeps_a_message() {
    let ttl = u64::try_from(crate::retention::MAILBOX_TTL_SECS).unwrap();
    for commit in [false, true] {
        let mut r = Relayed::new();
        let mut group = r.w.another_group();
        let lost = if commit {
            r.w.commit_in(&mut group, "c-1")
        } else {
            r.w.message_in(&mut group, "m-1")
        };
        let next = r.w.message_in(&mut group, "m-2");
        r.damaged.insert(b64(group.group_id()));
        r.send(lost);
        while r.deliver() {}
        r.w.timer.advance(Duration::from_secs(ttl - 100));
        r.second();
        r.w.timer.advance(Duration::from_secs(90));
        r.second();
        assert_eq!(r.w.node.outage.state().kept.len(), 1, "a try before it");
        // The relay drops it, and has a later one of the group's.
        r.queued.clear();
        r.delivered = 0;
        r.send(next);
        r.deliver();
        assert_eq!(r.queued.len(), 1, "refused");

        r.w.timer.advance(Duration::from_secs(10));
        for _ in 0..3 {
            r.second();
        }
        assert_eq!(r.w.node.next_kept_try(), None);
        let events = |kind: &str| {
            let sql = format!("SELECT 1 FROM events WHERE type = '{kind}'");
            r.w.rows(&sql).len()
        };
        assert_eq!(events("application_gap"), usize::from(!commit));
        assert_eq!(r.w.in_sync(), !commit, "a lost commit isn't silent");
        assert_eq!(r.connections, 2, "the later message is asked for");
        r.damaged.clear();
        r.settle(5, "over");
        assert!(r.is_caught_up());
    }
}

/// A clock that is ahead gives no copy up while the database fails: only what
/// has run counts, until the clock is believed.
#[test]
fn a_clock_ahead_gives_no_copy_up() {
    let ttl = u64::try_from(crate::retention::MAILBOX_TTL_SECS).unwrap();
    let mut r = Relayed::new();
    r.w.node.count_running();
    r.w.node.believe_clock();
    let mut group = r.w.another_group();
    let lost = r.w.message_in(&mut group, "m-1");
    r.damaged.insert(b64(group.group_id()));
    r.send(lost);
    while r.deliver() {}
    r.queued.clear();
    r.delivered = 0;
    let gaps = |r: &Relayed| {
        let sql = "SELECT 1 FROM events WHERE type = 'application_gap'";
        r.w.rows(sql).len()
    };
    r.w.timer
        .set_clock(r.w.timer.now() + Duration::from_secs(ttl + 86_400));
    for _ in 0..3 {
        r.w.timer.advance(Duration::from_secs(100));
        r.second();
    }
    assert_eq!((r.w.node.outage.state().kept.len(), gaps(&r)), (1, 0));
    r.w.timer.advance(Duration::from_secs(ttl));
    for _ in 0..3 {
        r.second();
    }
    assert_eq!(gaps(&r), 1, "its time has run");
}

/// The machine slept for longer than a copy is kept: it is tried once more
/// before it is given up.
#[test]
fn an_old_copy_gets_one_more_try() {
    let ttl = u64::try_from(crate::retention::MAILBOX_TTL_SECS).unwrap();
    let mut r = Relayed::new();
    let frame = r.w.message("m-1");
    r.fails = Fails::Core;
    r.send(frame);
    while r.deliver() {}
    r.queued.clear();
    r.delivered = 0;
    r.fails = Fails::Nothing;
    r.w.timer.advance(Duration::from_secs(ttl + 1000));
    r.second();
    assert!(r.w.state("m-1").is_some(), "handled");
    assert!(r.is_caught_up());
}

/// A commit's copy that is given up is no loss if the group has passed its
/// epoch. A frame of no group is given up too, and told.
#[test]
fn a_copy_given_up_that_loses_nothing_leaves_its_group_in_sync() {
    let ttl = u64::try_from(crate::retention::MAILBOX_TTL_SECS).unwrap();
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    let commit = r.w.commit_in(&mut group, "c-1");
    let mut new = r.w.ann.client.create_group("Trip", "Plan").unwrap();
    let welcome = r.joins(&mut new, "w-1", false);
    r.fails = Fails::Core;
    r.send(commit);
    r.send(welcome);
    while r.deliver() {}
    assert_eq!(r.w.node.outage.state().kept.len(), 2);
    r.queued.clear();
    r.delivered = 0;
    let id = b64(group.group_id());
    let sql = format!("UPDATE groups SET epoch = epoch + 1 WHERE group_id = '{id}'");
    r.w.node.tx(|tx| tx.execute(&sql, &[]).map(drop)).unwrap();
    r.w.timer.advance(Duration::from_secs(ttl));
    (0..5).for_each(|_| r.second());
    assert_eq!(r.w.node.next_kept_try(), None);
    assert!(r.w.in_sync());
    let told =
        r.w.rows("SELECT data FROM events WHERE type = 'processing_failed'");
    assert_eq!(told.len(), 1, "the Welcome's: {told:?}");
}

/// The node's own worker tries a kept frame when it is due, though no frame
/// comes, and between the frames of a flood.
#[test]
fn the_worker_wakes_for_a_kept_frame() {
    let mut r = Relayed::new();
    let mut other = r.w.another_group();
    let frame = r.w.message("m-1");
    let flood: Vec<_> = (0..5)
        .map(|n| r.w.message_in(&mut other, &format!("f-{n}")))
        .collect();
    let (relay, frames) = crate::relay::frame_channel(16, crate::relay::FRAME_QUEUE_BYTES);
    let frames = tokio::sync::Mutex::new(frames);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let mut worker = Box::pin(r.w.node.inbound(&frames));
    let mut poll = || {
        for _ in 0..50 {
            let polled = worker
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending(), "it ended");
        }
    };
    r.w.core_fails(IOERR);
    runtime.block_on(relay.send_for_test(frame));
    poll();
    assert_eq!(r.w.state("m-1"), None);
    r.w.timer.advance(Duration::from_secs(1));
    poll();
    assert_eq!(r.w.node.outage.state().kept[0].tries, 2, "tried again");
    r.w.heal();
    r.w.timer.advance(Duration::from_secs(2));
    for frame in flood {
        runtime.block_on(relay.send_for_test(frame));
    }
    poll();
    let order = r.w.rows("SELECT group_id FROM inbox ORDER BY seq");
    // One frame may be taken at the moment the try comes due, no more.
    let ours = order
        .iter()
        .position(|g| *g == [SqlValue::Text(r.w.group())]);
    assert!(ours.is_some_and(|at| at <= 1), "{ours:?} behind the flood");
    assert_eq!(order.len(), 6);
}

/// The try of a kept frame panics: it is dropped here, and its group's later
/// messages wait for the next connection. Another frame's panic drops
/// nothing.
#[test]
fn a_panic_drops_only_the_frame_that_was_tried() {
    let outage = Outage::default();
    let now = SystemTime::UNIX_EPOCH;
    let later = now + Duration::from_secs(5);
    let frame = json!({});
    outage.begin(Some("k"), Some(1), None);
    outage.keep((Some("g"), "k"), &frame, 1, Moment::of(now), 1);
    assert!(outage.due(later, 1).is_some());
    outage.begin(Some("other"), Some(1), None);
    outage.panicked(1);
    assert_eq!(outage.state().kept.len(), 1, "another frame's");

    let later = later + Duration::from_secs(5);
    assert!(outage.due(later, 1).is_some());
    outage.begin(Some("k"), Some(1), None);
    outage.panicked(1);
    assert_eq!(outage.next_try(1), None);
    assert!(outage.refuses("g", "later", Some(1), 1));
    assert!(!outage.refuses("g", "later", Some(2), 2));
}

/// What the node sends meanwhile: another group's messages go out though the
/// node isn't caught up, and an own commit of the waiting group is put off at
/// once, without holding up the rows of others.
#[tokio::test]
async fn only_the_waiting_groups_own_rows_wait() {
    let mut r = Relayed::new();
    let mut bad = r.w.another_group();
    let (waiting, healthy) = (b64(bad.group_id()), r.w.group());
    let lost = r.w.message_in(&mut bad, "m-bad");
    r.damaged.insert(waiting.clone());
    r.send(lost);
    r.w.node
        .tx(|tx| {
            tx.execute("DELETE FROM outbox", &[])?; // the fixture's
            for group in [&waiting, &healthy] {
                let payload = crate::pyjson::loads(b"{}", 8).unwrap();
                crate::store::outbox::enqueue(tx, "app", Some(group), &payload, 0)?;
            }
            Ok(())
        })
        .unwrap();
    let next = |r: &Relayed| crate::node::outbox::next_group_for_test(&r.w.node);
    assert_eq!(next(&r), None, "the drain isn't handled yet");
    while r.deliver() {}
    assert!(!r.is_caught_up());
    assert_eq!(next(&r).as_ref(), Some(&healthy));

    {
        let own = Committer::new(&r.w.node);
        assert_eq!(
            own.await_earlier_frames(&waiting).await,
            Err(Stop::Transient)
        );
        assert_eq!(own.await_earlier_frames(&healthy).await, Ok(()));
        // The commit that won over one of ours may be what waits here.
        for (group, epoch, waits) in [
            (&waiting, bad.epoch(), Poll::Ready(Err(Stop::Transient))),
            (&healthy, r.w.ann.group.epoch(), Poll::Pending),
        ] {
            let mut won = std::pin::pin!(own.await_epoch(group, epoch));
            let mut waiting = Context::from_waker(Waker::noop());
            assert_eq!(won.as_mut().poll(&mut waiting), waits);
        }
    }
    r.damaged.clear();
    r.settle(70, "healed");
    let own = Committer::new(&r.w.node);
    assert_eq!(own.await_earlier_frames(&waiting).await, Ok(()));
    assert_eq!(next(&r), Some(waiting));
}

/// Damage in the core's file, found while one group's commit waits for the
/// one that won over it: the winner waits for the page, and so does the
/// group's own row, but not the other group, whose steps work on the database
/// opened again. With the page right again the winner is handled.
fn a_damaged_page_under_the_winning_commit_holds_up_one_group(
    pages: Pages,
    enough: usize,
) -> usize {
    use std::os::unix::fs::FileExt as _;

    const PAGE: usize = 4096;
    let mut met = 0;
    for page in pages {
        let at = (page * PAGE) as u64;
        let mut r = Relayed::new();
        let mut bad = r.w.another_group();
        let (ours, healthy) = (b64(bad.group_id()), r.w.group());
        let built = bad.epoch();
        let winner = r.w.commit_in(&mut bad, "c-winner");
        let message = r.w.message("m-1");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(r.w.dir.path().join("mls.sqlite3"))
            .unwrap();
        let mut right = [0; PAGE];
        if file.read_exact_at(&mut right, at).is_err() {
            break; // past the last page
        }
        let mut wrong = right;
        wrong[100..164].fill(0x5a);
        file.write_all_at(&wrong, at).unwrap();
        r.send(winner);
        r.send(message);
        while r.deliver() {}
        // Some pages both groups need, and some neither.
        if r.w.node.group_waits(&ours) && !r.w.node.group_waits(&healthy) {
            met += 1;
            assert!(r.w.state("m-1").is_some(), "page {page}: handled");
            let own = Committer::new(&r.w.node);
            for (group, epoch, waits) in [
                (&ours, built, Poll::Ready(Err(Stop::Transient))),
                (&healthy, r.w.ann.group.epoch(), Poll::Pending),
            ] {
                let mut won = std::pin::pin!(own.await_epoch(group, epoch));
                let mut waiting = Context::from_waker(Waker::noop());
                assert_eq!(won.as_mut().poll(&mut waiting), waits, "page {page}");
            }
        }
        file.write_all_at(&right, at).unwrap();
        r.settle(400, &format!("page {page} right again"));
        let own = Committer::new(&r.w.node);
        let mut won = std::pin::pin!(own.await_epoch(&ours, built));
        let mut waiting = Context::from_waker(Waker::noop());
        let settled = won.as_mut().poll(&mut waiting);
        assert_eq!(settled, Poll::Ready(Ok(())), "page {page}");
        r.is_up_to_date(&bad, &format!("page {page}"));
        assert!(r.w.state("m-1").is_some(), "page {page}");
        if met >= enough {
            break;
        }
    }
    met
}
shared_out!(a_damaged_page_under_the_winning_commit_holds_up_one_group: a b c d; one_is_needed);

/// What fails for good for the group that its human rejoins: its messages, or
/// the rejoin's Welcome too.
#[test]
fn a_group_damaged_for_good_holds_up_no_join() {
    for welcome_fails in [false, true] {
        // The Welcomes come long after the failure, or right behind it.
        for before in [0, 300] {
            let what = format!("the Welcome fails: {welcome_fails}, {before} s after");
            let mut r = Relayed::new();
            let mut bad = r.w.another_group();
            let removal = r.removal(&mut bad, "c-0");
            r.send(removal);
            r.settle(5, "removed");
            let back = r.joins(&mut bad, "w-back", true);
            let lost = r.w.message_in(&mut bad, "m-bad");
            let mut new = r.w.ann.client.create_group("Trip", "Plan").unwrap();
            let welcome = r.joins(&mut new, "w-new", false);
            let message = r.w.message_in(&mut new, "m-new");
            let sent = ids(&[&message]);
            r.unreadable = Some((b64(bad.group_id()), welcome_fails));
            r.send(lost);
            while r.deliver() {}
            (0..before).for_each(|_| r.second());
            for frame in [back, welcome, message] {
                r.send(frame);
            }
            if before > 0 && !welcome_fails {
                // The damage has lasted: nothing waits for it any more.
                while r.deliver() {}
                (0..3).for_each(|_| r.second());
                assert!(r.status(&new).is_some(), "{what}: at once");
            }
            for _ in 0..180 {
                while r.deliver() {}
                r.second();
            }
            r.has_all(&new, &sent, &what);
            let back = if welcome_fails { "removed" } else { "active" };
            assert_eq!(r.status(&bad).as_deref(), Some(back), "{what}");
            r.unreadable = None;
            r.settle(120, &what);
            assert_eq!(r.status(&bad).as_deref(), Some("active"), "{what}");
        }
    }
}

/// A Welcome that should wait, but that there is no room for: it is handled
/// at once, as nothing would try it again.
#[test]
fn a_welcome_without_room_doesnt_wait() {
    let mut r = Relayed::new();
    let mut bad = r.w.another_group();
    let removal = r.removal(&mut bad, "c-0");
    r.send(removal);
    r.settle(5, "removed");
    drop(r.joins(&mut bad, "w-back", true));
    let lost = r.w.message_in(&mut bad, "m-bad");
    let mut new = r.w.ann.client.create_group("Trip", "Plan").unwrap();
    let welcome = r.joins(&mut new, "w-new", false);
    r.unreadable = Some((b64(bad.group_id()), false));
    r.send(lost);
    while r.deliver() {}
    r.w.node.outage.state().bytes = MAX_KEPT_BYTES;
    r.send(welcome);
    while r.deliver() {}
    assert_eq!(r.status(&new).as_deref(), Some("active"));
}

/// The first of two rejoins' Welcomes fails for longer than another Welcome
/// waits: the second waits on, or the first would put the group back.
#[test]
fn a_welcome_never_passes_an_older_one_of_its_group() {
    for full in [false, true] {
        let mut r = Relayed::new();
        let mut group = r.w.another_group();
        let removal = r.removal(&mut group, "c-0");
        r.send(removal);
        r.settle(5, "removed");
        let first = r.joins(&mut group, "w-1", true);
        let again = r.removal(&mut group, "c-1");
        let second = r.joins(&mut group, "w-2", true);
        let message = r.w.message_in(&mut group, "m-1");
        let sent = ids(&[&message]);
        r.unreadable = Some((b64(group.group_id()), true));
        r.send(first);
        while r.deliver() {}
        if full {
            r.w.node.outage.state().bytes = MAX_KEPT_BYTES;
        }
        if !full {
            r.send(again);
        }
        r.send(second);
        if !full {
            r.send(message.clone());
        }
        while r.deliver() {}
        (0..100).for_each(|_| r.second());
        // The second alone would work now, for a while.
        r.stuck = Some("w-1");
        r.unreadable = None;
        for _ in 0..300 {
            while r.deliver() {}
            r.second();
        }
        assert_eq!(r.status(&group).as_deref(), Some("removed"), "full: {full}");
        r.stuck = None;
        if full {
            let mut state = r.w.node.outage.state();
            state.bytes = state.kept.iter().map(|k| k.size).sum();
        }
        r.settle(120, "both");
        assert_eq!(r.status(&group).as_deref(), Some("active"), "full: {full}");
        if full {
            r.send(message);
            r.settle(5, "the message");
        }
        r.has_all(&group, &sent, "both");
    }
}

/// More messages come before a first join's Welcome than are held: the rest
/// come again after it, in order.
#[test]
fn what_found_no_room_before_a_welcome_comes_after_it() {
    let mut r = Relayed::new();
    let mut group = r.w.ann.client.create_group("Trip", "Plan").unwrap();
    let welcome = r.joins(&mut group, "w-1", false);
    let mut sent = Vec::new();
    for n in 0..crate::welcome::MAX_PARKED_PER_GROUP + 20 {
        let frame = r.w.message_in(&mut group, &format!("m-{n}"));
        sent.extend(ids(&[&frame]));
        r.send(frame);
    }
    r.send(welcome);
    r.settle(10, "joined");
    r.has_all(&group, &sent, "in order");
}

/// Messages of groups the node has no record of take every place, or all the
/// room, that a first join's early messages could be held in. Nothing is lost
/// and the group isn't out of sync: they come again after the Welcome.
#[test]
fn others_messages_cost_a_first_join_nothing() {
    for flood in ["groups", "bytes"] {
        let mut r = Relayed::new();
        let mut group = r.w.ann.client.create_group("Trip", "Plan").unwrap();
        let welcome = r.joins(&mut group, "w-1", false);
        let sender = r.w.ann.client.instance().mailbox_id();
        let unknown = |n: usize, group: usize, ct: usize| {
            json!({"t": "deliver", "env": {"v": 0, "kind": "application", "epoch": 1,
                "msg_id": named_id(&format!("x-{n}")), "sender": sender,
                "group_id": b64(&[u8::try_from(group).unwrap(); 16]), "ct": "A".repeat(ct)}})
        };
        if flood == "groups" {
            for n in 0..crate::welcome::MAX_PARKED_GROUPS {
                r.send(unknown(n, n, 4));
            }
        } else {
            // Handled like the first, the others would take seconds.
            let half = crate::relay::MAX_FRAME / 8 * 4 - 1024;
            r.send(unknown(0, 1, half));
            let of = b64(&[1; 16]);
            let mut n = 1;
            for ct in [half, 4096, 4] {
                loop {
                    let next = unknown(n, 1, ct);
                    r.w.node.park(&of, &next["env"]);
                    n += 1;
                    if !r.w.node.is_held(&of, &next) {
                        break;
                    }
                }
            }
            assert!(
                n < crate::welcome::MAX_PARKED_PER_GROUP,
                "no room for bytes"
            );
        }
        while r.deliver() {}
        let early = [
            r.w.message_in(&mut group, "m-1"),
            r.w.commit_in(&mut group, "c-1"),
            r.w.message_in(&mut group, "m-2"),
        ];
        let id = b64(group.group_id());
        for frame in &early {
            r.send(frame.clone());
            while r.deliver() {}
            assert!(!r.w.node.is_held(&id, frame), "{flood}: no room");
        }
        r.send(welcome);
        let last = r.w.message_in(&mut group, "m-3");
        r.send(last.clone());
        // The others stay at the relay as long as they are held.
        r.settle_for(120);
        r.has_all(&group, &ids(&[&early[0], &early[2], &last]), flood);
        assert_eq!(r.told("application_gap"), 0, "{flood}");
    }
}

/// Messages are held for a join, then one more fails, then the Welcome comes.
/// The held ones go first, also those that found no room and come again, and
/// also if one of them fails when it is released.
#[test]
fn what_was_held_for_a_join_goes_before_a_later_message_that_waits() {
    for (held, released_fails) in [
        (3, false),
        (3, true),
        (crate::welcome::MAX_PARKED_PER_GROUP + 2, false),
    ] {
        let what = format!("{held} before it, one fails when released: {released_fails}");
        let mut r = Relayed::new();
        let mut group = r.w.ann.client.create_group("Trip", "Plan").unwrap();
        let welcome = r.joins(&mut group, "w-1", false);
        let mut sent = Vec::new();
        for n in 0..=held {
            let frame = r.w.message_in(&mut group, &format!("m-{n}"));
            sent.extend(ids(&[&frame]));
            r.send(frame);
            if n == held {
                r.fails = Fails::Runtime;
            }
            r.deliver();
        }
        r.fails = Fails::Nothing;
        r.send(welcome);
        if released_fails {
            // The core opens the Welcome, and then no message.
            r.fails = Fails::Messages;
            while r.deliver() {}
            for _ in 0..5 {
                r.second();
            }
            r.fails = Fails::Nothing;
        }
        r.settle(120, &what);
        r.has_all(&group, &sent, &what);
    }
}

impl Relayed {
    /// One group's rows fail for five minutes, everything else works: in the
    /// core's database, or in the runtime's, for its Welcomes too or not.
    fn stays_damaged(&mut self, id: &str, how: u64) {
        match how {
            0 => drop(self.damaged.insert(id.to_owned())),
            n => self.unreadable = Some((id.to_owned(), n == 1)),
        }
        // A replay that fails takes a minute or two of its own.
        let until = self.w.timer.now() + Duration::from_hours(1);
        for _ in 0..300 {
            while self.deliver() {}
            self.second();
            if self.w.timer.now() >= until {
                break;
            }
        }
    }
}

/// The Welcome to a damaged group waits when the whole database fails for a
/// moment: another group's message is refused, as it can't be read whether
/// the Welcome is for that group. It comes though the Welcome never succeeds,
/// and though a second one waits behind that.
#[test]
fn a_welcome_that_never_succeeds_holds_back_no_other_group() {
    // Which rows fail, and whether a second Welcome waits.
    for (how, second) in [(0, false), (0, true), (1, false), (1, true)] {
        let what = format!("rows {how}, a second Welcome: {second}");
        let mut r = Relayed::new();
        let mut bad = r.w.another_group();
        let mut other = r.w.another_group();
        let id = b64(bad.group_id());
        let removal = r.removal(&mut bad, "c-0");
        r.send(removal);
        r.settle(5, "removed");
        let back = r.joins(&mut bad, "w-1", true);
        r.fails = Fails::Runtime;
        r.send(back);
        if second {
            drop(r.removal(&mut bad, "c-1"));
            let again = r.joins(&mut bad, "w-2", true);
            r.send(again);
        }
        let message = r.w.message_in(&mut other, "m-1");
        let sent = ids(&[&message]);
        r.send(message);
        while r.deliver() {}
        r.fails = Fails::Nothing;
        r.stays_damaged(&id, how);
        r.has_all(&other, &sent, &what);
        assert!(r.connections <= 3, "{what}: {}", r.connections);
        // What comes after that long: a message of the group itself, and one
        // that arrives before the first join it is for.
        let own = r.w.message_in(&mut bad, "m-2");
        let late = ids(&[&own]);
        r.send(own);
        let mut new = r.w.ann.client.create_group("Trip", "Plan").unwrap();
        let welcome = r.joins(&mut new, "w-new", false);
        let message = r.w.message_in(&mut new, "m-3");
        let early = ids(&[&message]);
        r.send(message);
        while r.deliver() {}
        let held = r.w.node.any_parked();
        r.send(welcome);
        r.stays_damaged(&id, how);
        assert!(held, "{what}: the new group's, for its Welcome");
        assert!(
            !r.w.node.any_parked(),
            "{what}: the relay has the group's own"
        );
        r.has_all(&new, &early, &what);
        r.unreadable = None;
        r.damaged.clear();
        r.settle(300, &what);
        r.has_all(&bad, &late, &what);
    }
}

impl Relayed {
    /// `seconds` pass, with what fails now failing.
    fn settle_for(&mut self, seconds: u64) {
        for _ in 0..seconds {
            while self.deliver() {}
            self.second();
        }
    }

    /// The daemon restarts, as far as it matters here: what waited in memory is
    /// gone, and the relay delivers again.
    fn restart(&mut self) {
        *self.w.node.outage.state() = State::default();
        self.w.node.clear_parked();
        self.connect();
    }

    /// Runs `sql` on the core's database, to damage its journal.
    fn damages_journal(&self, sql: &str) {
        let key = self.w.node.keys().get(crate::data_dir::DB_KEY).unwrap();
        let core = agentconnect_core::provider::open_keyed(
            &self.w.dir.path().join(crate::data_dir::MLS_DB),
            &agentconnect_core::DbKey::from_bytes(&key.unwrap()).unwrap(),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        )
        .unwrap();
        assert!(core.execute(sql, ()).unwrap() > 0);
    }

    /// The relay has no copy any more of what the node has journalled or
    /// recorded.
    fn loses_copies(&mut self) {
        let node = &self.w.node;
        let (lost, left) = std::mem::take(&mut self.queued)
            .into_iter()
            .partition(|frame| node.is_safe(frame));
        self.queued = left;
        let lost: Vec<Value> = lost;
        let welcomes = self.welcomes.iter();
        let gone = welcomes.filter(|(id, _)| lost.iter().any(|frame| id == msg_id_of(frame)));
        self.unwelcomed.extend(gone.map(|(_, group)| group.clone()));
        self.delivered = self.delivered.min(self.queued.len());
    }

    /// How many events of `kind` there are.
    fn told(&self, kind: &str) -> usize {
        let sql = format!("SELECT 1 FROM events WHERE type = '{kind}'");
        self.w.rows(&sql).len()
    }

    /// The node fell out of sync with `group`.
    fn falls_out_of_sync(&self, group: &Group) {
        let id = b64(group.group_id());
        let sql = format!("UPDATE groups SET out_of_sync = 1 WHERE group_id = '{id}'");
        let node = &self.w.node;
        node.tx(|tx| tx.execute(&sql, &[]).map(drop)).unwrap();
    }
}

/// How long a database fails, in seconds, and whether the connection drops
/// meanwhile.
const SHORT: &[(u64, bool)] = &[
    (20, false),
    (20, true),
    (100, false),
    (100, true),
    (150, false),
    (150, true),
];
const LONG: &[(u64, bool)] = &[(1800, false), (1800, true)];

/// Messages sent before a rejoin that are still at the relay when a database
/// fails are recorded before the Welcome is handled, which would leave them
/// unreadable: however long it failed, for all groups or this one's rows, with
/// a dropped connection or without. The human hears once that it failed.
fn what_came_before_a_rejoin_is_recorded(fails: Fails, one_group: bool, outages: &[(u64, bool)]) {
    for &(outage, reconnect) in outages {
        let what = format!("{fails:?} for {outage} s, reconnect: {reconnect}");
        let mut r = Relayed::new();
        let mut group = r.w.another_group();
        r.falls_out_of_sync(&group);
        let mut frames: Vec<_> = ["m-1", "m-2", "m-3"]
            .iter()
            .map(|id| r.w.message_in(&mut group, id))
            .collect();
        let mut sent = ids(&frames.iter().collect::<Vec<_>>());
        frames.push(r.removal(&mut group, "c-0"));
        frames.push(r.joins(&mut group, "w-1", true));
        let new = r.w.message_in(&mut group, "m-new");
        sent.extend(ids(&[&new]));
        frames.push(new);
        r.fails = fails;
        if one_group {
            r.damaged.insert(b64(group.group_id()));
        }
        for frame in frames {
            r.send(frame);
        }
        for second in 0..outage {
            while r.deliver() {}
            r.second();
            if reconnect && second == outage / 2 {
                r.connect();
            }
        }
        r.fails = Fails::Nothing;
        r.damaged.clear();
        r.settle(400, &what);
        r.has_all(&group, &sent, &what);
        assert_eq!(r.told("application_gap"), 0, "{what}");
        assert!(r.told("processing_failed") <= 1, "{what}: told again");
    }
}

#[test]
fn what_came_before_a_rejoin_outlasts_an_outage_of_the_core() {
    what_came_before_a_rejoin_is_recorded(Fails::Core, false, &[SHORT, LONG].concat());
}

#[test]
fn what_came_before_a_rejoin_outlasts_a_short_outage_of_the_runtime() {
    what_came_before_a_rejoin_is_recorded(Fails::Runtime, false, SHORT);
}

#[test]
fn what_came_before_a_rejoin_outlasts_a_long_outage_of_the_runtime() {
    what_came_before_a_rejoin_is_recorded(Fails::Runtime, false, &LONG[..1]);
}

#[test]
fn what_came_before_a_rejoin_outlasts_a_reconnect_in_a_long_outage_of_the_runtime() {
    what_came_before_a_rejoin_is_recorded(Fails::Runtime, false, &LONG[1..]);
}

#[test]
fn what_came_before_a_rejoin_outlasts_its_groups_damaged_rows() {
    what_came_before_a_rejoin_is_recorded(Fails::Nothing, true, &[SHORT, LONG].concat());
}

/// A message that keeps failing doesn't block its group's rejoin for good. The
/// Welcome passes it, the human hears of the loss, and what came after it is
/// recorded.
#[test]
fn a_rejoin_that_passes_a_message_tells_of_the_loss() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.falls_out_of_sync(&group);
    let old = r.w.message_in(&mut group, "m-1");
    let removal = r.removal(&mut group, "c-0");
    let welcome = r.joins(&mut group, "w-1", true);
    let new = r.w.message_in(&mut group, "m-new");
    let (lost, sent) = (ids(&[&old]), ids(&[&new]));
    r.stuck = Some("m-1");
    for frame in [old, removal, welcome, new] {
        r.send(frame);
    }
    for _ in 0..100 {
        while r.deliver() {}
        r.second();
    }
    assert!(!r.is_caught_up(), "it waits for the message at first");
    r.settle(600, "passed");
    r.has_all(&group, &sent, "after the rejoin");
    assert!(!r.recorded(&group).contains(&lost[0]), "the old one");
    assert_eq!(r.told("application_gap"), 1);
}

/// The relay's notice of a loss waits behind a commit that keeps failing, and
/// the rejoin's Welcome passes both: the human hears of the loss with the
/// rejoin, and of the id and the epoch if they are ones.
#[test]
fn a_rejoin_that_passes_a_notice_tells_of_the_loss() {
    let long = "x".repeat(200_000);
    let id = named_id("o-1");
    for (msg_id, epoch, lost, told) in [
        (json!(id), json!(1), json!("application"), json!([id, 1])),
        (json!(id), json!(1), json!("handshake"), json!([id, 1])),
        (json!(id), json!(long), json!(long), json!([id, null])),
        (json!(long), json!(1), json!(null), json!([null, 1])),
    ] {
        let mut r = Relayed::new();
        let mut group = r.w.another_group();
        r.falls_out_of_sync(&group);
        let removal = r.removal(&mut group, "c-0");
        let welcome = r.joins(&mut group, "w-1", true);
        let new = r.w.message_in(&mut group, "m-new");
        let sent = ids(&[&new]);
        let notice = json!({"t": "queue_overflow", "group_id": b64(group.group_id()),
            "msg_id": msg_id, "epoch": epoch, "lost": lost, "more": long});
        r.stuck = Some("c-0");
        for frame in [removal, notice, welcome, new] {
            r.send(frame);
        }
        r.settle(600, "passed");
        assert!(r.recorded(&group).contains(&sent[0]), "after the rejoin");
        // The first event after the join: the notice comes again later.
        let events = r.w.rows("SELECT type, data FROM events ORDER BY seq");
        let rejoined = |e: &Vec<SqlValue>| e[0] == SqlValue::Text("rejoined".into());
        let at = events.iter().position(rejoined).unwrap();
        let [SqlValue::Text(kind), SqlValue::Text(data)] = &events[at + 1][..] else {
            panic!("no text");
        };
        assert_eq!(kind, "application_gap");
        let data: Value = serde_json::from_str(data).unwrap();
        assert_eq!(json!([data["msg_id"], data["epoch"]]), told);
    }
}

/// The core has processed a message that the runtime can't record yet. It comes
/// again while the journal can't be read, so nobody knows then that it is
/// safe, and later a rejoin's Welcome passes it: it is recorded, not told as
/// lost. One that came behind it is really lost, and is told. Also if the
/// journal can't be read yet when the Welcome comes, and if the daemon restarts
/// before the Welcome is handled, or before the message is recorded.
#[test]
fn a_step_refused_while_the_journal_cant_be_read_isnt_told_as_lost() {
    for (loses, reads_late, restarts) in [
        (false, false, None),
        (false, true, None),
        (false, false, Some(0)),
        (false, false, Some(1)),
        (true, false, None),
        (true, true, None),
        (true, false, Some(0)),
        (true, false, Some(1)),
    ] {
        let what = format!("one is lost: {loses}, late: {reads_late}, restarts: {restarts:?}");
        let mut r = Relayed::new();
        let mut group = r.w.another_group();
        let step = r.w.message_in(&mut group, "m-1");
        let next = r.w.message_in(&mut group, "m-2");
        let removal = r.removal(&mut group, "c-0");
        r.fails = Fails::Writes;
        r.send(step.clone());
        while r.deliver() {}
        assert_eq!(r.w.node.journal_pending().unwrap().len(), 1, "{what}");
        r.fails = Fails::Nothing;
        // The group's messages can't be recorded, its Welcome can be handled.
        r.unreadable = Some((b64(group.group_id()), false));
        r.restart();
        r.unlisted = true;
        if loses {
            r.send(next.clone());
        }
        while r.deliver() {}
        r.unlisted = reads_late;
        r.falls_out_of_sync(&group);
        r.send(removal);
        let welcome = r.joins(&mut group, "w-1", true);
        let new = r.w.message_in(&mut group, "m-new");
        r.send(welcome);
        r.send(new.clone());
        if restarts == Some(0) {
            while r.deliver() {}
            r.restart();
        }
        if reads_late {
            r.settle_for(300);
            assert_eq!(r.told("application_gap"), 0, "{what}: nobody knows yet");
            r.unlisted = false;
        }
        r.settle_for(600);
        assert_eq!(r.told("joined"), 1, "{what}: the Welcome passed it");
        if restarts == Some(1) {
            r.restart();
        }
        r.unreadable = None;
        r.settle(600, &what);
        r.has_all(&group, &ids(&[&step, &new]), &what);
        assert_eq!(r.told("application_gap"), usize::from(loses), "{what}");
        let of_it = format!(
            "SELECT 1 FROM events WHERE type = 'application_gap' AND instr(data, '{}')",
            msg_id_of(&next)
        );
        assert_eq!(r.w.rows(&of_it).len(), usize::from(loses), "{what}");
    }
}

/// A Welcome whose envelope names another group than it joins, by a relay's or
/// a sender's lie, stands in its real group's line all the same: nothing is
/// lost. The named group keeps its own messages.
#[test]
fn a_welcome_under_a_wrong_name_passes_nothing() {
    for (first_join, welcome_fails, waits) in [
        (false, false, true),
        (false, true, true),
        (false, true, false),
        (true, true, false),
        (true, false, false),
    ] {
        let what = format!("first: {first_join}, it fails: {welcome_fails}, one waits: {waits}");
        let mut r = Relayed::new();
        let mut named = r.w.another_group();
        let mut real = if first_join {
            r.w.ann.client.create_group("Trip", "Plan").unwrap()
        } else {
            let group = r.w.another_group();
            r.falls_out_of_sync(&group);
            group
        };
        let mut old = Vec::new();
        if waits {
            old.push(r.w.message_in(&mut real, "m-1"));
            old.push(r.w.message_in(&mut real, "m-2"));
        }
        if !first_join {
            drop(r.removal(&mut real, "c-0"));
        }
        let mut welcome = r.joins(&mut real, "w-1", !first_join);
        welcome["env"]["group_id"] = json!(b64(named.group_id()));
        let new = r.w.message_in(&mut real, "m-new");
        let other = r.w.message_in(&mut named, "m-named");
        let mut sent = ids(&old.iter().collect::<Vec<_>>());
        sent.extend(ids(&[&new]));
        let other_ids = ids(&[&other]);
        r.fails = Fails::Runtime;
        for frame in old {
            r.send(frame);
            r.deliver();
        }
        if !welcome_fails {
            r.fails = Fails::Nothing;
        }
        r.send(welcome);
        r.deliver();
        r.fails = Fails::Nothing;
        r.send(new);
        r.send(other);
        r.settle(400, &what);
        r.has_all(&real, &sent, &what);
        r.has_all(&named, &other_ids, &what);
        assert_eq!(r.told("application_gap"), 0, "{what}");
    }
}

/// The core made the join that loses a message, and the daemon couldn't record
/// it: the loss is told once when it can, by the next try or after a restart,
/// under the Welcome's right name and under a wrong one.
#[test]
fn a_join_finished_later_tells_of_what_it_lost() {
    for (restart, wrong_name) in [(false, false), (false, true), (true, false), (true, true)] {
        let what = format!("restart: {restart}, wrong name: {wrong_name}");
        let mut r = Relayed::new();
        let named = r.w.another_group();
        let mut group = r.w.another_group();
        r.falls_out_of_sync(&group);
        let old = r.w.message_in(&mut group, "m-1");
        drop(r.removal(&mut group, "c-0"));
        let mut welcome = r.joins(&mut group, "w-1", true);
        if wrong_name {
            welcome["env"]["group_id"] = json!(b64(named.group_id()));
        }
        let lost = ids(&[&old]);
        r.stuck = Some("m-1");
        r.fails = Fails::Writes;
        r.send(old);
        r.send(welcome);
        for _ in 0..200 {
            while r.deliver() {}
            r.second();
        }
        let joined =
            r.w.rows("SELECT 1 FROM joins WHERE status = 'joined'")
                .len();
        assert_eq!(joined, 0, "{what}: not recorded yet");
        r.stuck = None;
        if restart {
            r.fails = Fails::Nothing;
            r.restart();
        } else {
            // The message can't be read any more, and goes first.
            r.settle_for(70);
            r.fails = Fails::Nothing;
        }
        r.settle(600, &what);
        r.has_all(&group, &[], &what);
        assert!(!r.recorded(&group).contains(&lost[0]), "{what}: it is lost");
        assert_eq!(r.told("application_gap"), 1, "{what}");
        r.restart();
        r.settle(60, &what);
        assert_eq!(r.told("application_gap"), 1, "{what}: once");
    }
}

/// A damaged group's Welcome stands in another's line until its pending join can
/// be read. What was refused behind it there comes again at once then, though
/// the Welcome itself goes on failing.
#[test]
fn a_welcome_that_leaves_a_line_holds_back_nothing_there() {
    let mut r = Relayed::new();
    let mut named = r.w.another_group();
    let mut bad = r.w.another_group();
    for group in [&mut named, &mut bad] {
        let removal = r.removal(group, "c-0");
        r.send(removal);
        r.settle(5, "removed");
    }
    let mut lied = r.joins(&mut bad, "w-1", true);
    lied["env"]["group_id"] = json!(b64(named.group_id()));
    let welcome = r.joins(&mut named, "w-2", true);
    let message = r.w.message_in(&mut named, "m-1");
    let sent = ids(&[&message]);
    r.unreadable = Some((b64(bad.group_id()), true));
    r.send(lied);
    while r.deliver() {}
    for frame in [message, welcome] {
        r.send(frame);
    }
    r.settle_for(120);
    assert_eq!(r.status(&named).as_deref(), Some("active"), "rejoined");
    r.has_all(&named, &sent, "while the other is damaged");
}

/// Only the envelope tells which group a first join is for. If its Welcome never
/// succeeds and names another group, that one goes on. Only its own rejoin
/// waits, but the human hears of it within minutes, and it is joined once the
/// first Welcome is given up, after as long as the relay keeps a message.
#[test]
fn a_first_join_under_a_wrong_name_delays_a_rejoin_for_a_week_at_most() {
    let mut r = Relayed::new();
    let mut named = r.w.another_group();
    let mut new = r.w.ann.client.create_group("Trip", "Plan").unwrap();
    let mut welcome = r.joins(&mut new, "w-1", false);
    welcome["env"]["group_id"] = json!(b64(named.group_id()));
    r.damaged.insert(b64(new.group_id()));
    let message = r.w.message_in(&mut named, "m-1");
    let mut sent = ids(&[&message]);
    r.send(welcome);
    r.send(message);
    r.settle_for(30);
    r.has_all(&named, &sent, "not delayed");

    let removal = r.removal(&mut named, "c-0");
    let back = r.joins(&mut named, "w-2", true);
    let message = r.w.message_in(&mut named, "m-2");
    sent.extend(ids(&[&message]));
    for frame in [removal, back, message] {
        r.send(frame);
    }
    r.settle_for(180);
    assert_eq!(r.status(&named).as_deref(), Some("removed"), "it waits");
    assert_eq!(r.told("processing_failed"), 1, "the human knows");
    // The relay drops the first Welcome, and keeps what came later.
    r.queued.remove(0);
    r.delivered -= 1;
    let ttl = crate::retention::MAILBOX_TTL_SECS.unsigned_abs();
    r.w.timer.advance(Duration::from_secs(ttl));
    // Not until nothing is left at the relay: the agent read nothing all week,
    // so what comes now stays unacked.
    r.settle_for(30);
    assert_eq!(r.status(&named).as_deref(), Some("active"), "rejoined");
    r.has_all(&named, &sent, "after the rejoin");
    assert_eq!(r.told("application_gap"), 0);
    assert_eq!(r.told("processing_failed"), 2, "that it was given up");
}

/// A Welcome that passes a message gets as far as the core, and the message can
/// be handled again before the join is recorded: what the join lost is told.
#[test]
fn a_join_the_core_made_is_what_tells_of_the_loss() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.falls_out_of_sync(&group);
    let opened = r.w.message_in(&mut group, "m-1");
    let refused = r.w.message_in(&mut group, "m-2");
    let removal = r.removal(&mut group, "c-0");
    let welcome = r.joins(&mut group, "w-1", true);
    let new = r.w.message_in(&mut group, "m-new");
    let (sent, lost) = (ids(&[&opened, &new]), ids(&[&refused]));
    r.fails = Fails::Writes;
    for frame in [opened, refused, removal, welcome, new] {
        r.send(frame);
    }
    for _ in 0..200 {
        while r.deliver() {}
        r.second();
    }
    r.fails = Fails::Nothing;
    r.settle(600, "over");
    r.has_all(&group, &sent, "after the rejoin");
    assert!(!r.recorded(&group).contains(&lost[0]), "it is lost");
    assert_eq!(r.told("application_gap"), 1);
}

/// While the pending joins can't be read, a Welcome under a wrong name stands in
/// the named group's line. Once they can, it stands in its own, and waits there
/// for a message that may be handled again as well.
fn a_welcome_whose_group_was_just_learned_passes_nothing(waits: std::ops::Range<u32>) {
    for wait in waits {
        let mut r = Relayed::new();
        let named = r.w.another_group();
        let mut group = r.w.another_group();
        r.falls_out_of_sync(&group);
        let old = r.w.message_in(&mut group, "m-1");
        let removal = r.removal(&mut group, "c-0");
        let mut welcome = r.joins(&mut group, "w-1", true);
        welcome["env"]["group_id"] = json!(b64(named.group_id()));
        let new = r.w.message_in(&mut group, "m-new");
        let sent = ids(&[&old, &new]);
        r.unreadable = Some((b64(group.group_id()), true));
        r.send(old);
        // The two are tried at different times.
        r.settle_for(100);
        for frame in [removal, welcome, new] {
            r.send(frame);
        }
        for _ in 0..wait {
            while r.deliver() {}
            r.second();
        }
        r.unreadable = None;
        let what = format!("over after {wait} seconds");
        r.settle(600, &what);
        r.has_all(&group, &sent, &what);
        assert_eq!(r.told("application_gap"), 0, "{what}");
    }
}

#[test]
fn a_welcome_whose_group_was_just_learned_passes_nothing_yet() {
    a_welcome_whose_group_was_just_learned_passes_nothing(100..120);
}

#[test]
fn a_welcome_whose_group_was_learned_later_passes_nothing_yet() {
    a_welcome_whose_group_was_just_learned_passes_nothing(120..140);
}

#[test]
fn a_welcome_whose_group_was_learned_last_passes_nothing_yet() {
    a_welcome_whose_group_was_just_learned_passes_nothing(140..160);
}

/// A waiting message that the journal's replay finishes waits no longer: a
/// rejoin after it passes nothing, so no loss is told.
#[test]
fn a_message_the_replay_finishes_waits_no_longer() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.falls_out_of_sync(&group);
    let old = r.w.message_in(&mut group, "m-1");
    let removal = r.removal(&mut group, "c-0");
    let welcome = r.joins(&mut group, "w-1", true);
    let new = r.w.message_in(&mut group, "m-new");
    let sent = ids(&[&old, &new]);
    // The core opened it, and the node couldn't record it.
    r.fails = Fails::Writes;
    r.send(old);
    while r.deliver() {}
    assert!(r.recorded(&group).is_empty(), "not recorded yet");
    r.fails = Fails::Nothing;
    r.stuck = Some("m-1");
    r.connect();
    for frame in [removal, welcome, new] {
        r.send(frame);
    }
    r.settle(600, "replayed");
    r.has_all(&group, &sent, "after the rejoin");
    assert_eq!(r.told("application_gap"), 0);
}

/// The node stopped between the core's part of a step and its own, in two
/// groups, and the database fails for the rows of the first one after it
/// starts again. The other group's step is finished at once and its messages go
/// on. Nothing of the first one is acked meanwhile, and once its rows can be
/// read everything is there, in order.
#[test]
fn a_step_that_fails_after_a_restart_holds_up_only_its_group() {
    let mut r = Relayed::new();
    let (mut bad, mut good) = (r.w.another_group(), r.w.another_group());
    let (b1, g1) = (
        r.w.message_in(&mut bad, "b-1"),
        r.w.message_in(&mut good, "g-1"),
    );
    let (b2, g2) = (
        r.w.message_in(&mut bad, "b-2"),
        r.w.message_in(&mut good, "g-2"),
    );
    let (theirs, ours) = (ids(&[&b1, &b2]), ids(&[&g1, &g2]));
    // The core opened both, and the node couldn't record them.
    r.fails = Fails::Writes;
    r.send(b1);
    r.send(g1);
    while r.deliver() {}
    assert!(r.recorded(&good).is_empty(), "not recorded yet");
    r.fails = Fails::Nothing;
    r.damaged.insert(b64(bad.group_id()));
    let before = r.w.timer.now();
    r.restart();
    assert!(
        r.w.timer.now() < before + Duration::from_secs(1),
        "the start waits for nothing"
    );
    r.has_all(&good, &ours[..1], "at once");
    r.send(b2);
    r.send(g2);
    r.settle_for(20);
    r.has_all(&good, &ours, "while the other one fails");
    assert_eq!(r.recorded(&bad), [""; 0]);
    assert_eq!(r.queued.len(), 2, "neither is acked");
    assert!(!r.is_caught_up());
    r.damaged.clear();
    r.settle(120, "healed");
    r.has_all(&bad, &theirs, "in order");
    assert!(r.is_caught_up());
}

/// A rejoin passed a message that fails for good, and the node was started
/// again before it recorded the join. The message is told as lost once, and
/// holds nothing up: not once the join is finished, whether that works at once
/// or not, and not after another restart, if the relay delivers it again.
#[test]
fn what_a_rejoin_passed_holds_nothing_up_after_a_restart() {
    for unread in [0, 3, 100] {
        let what = format!("the join can't be recorded for {unread} s");
        let mut r = Relayed::new();
        let mut group = r.w.another_group();
        r.falls_out_of_sync(&group);
        let old = r.w.message_in(&mut group, "m-1");
        drop(r.removal(&mut group, "c-0"));
        let welcome = r.joins(&mut group, "w-1", true);
        r.stuck = Some("m-1");
        r.fails = Fails::Writes;
        r.send(old.clone());
        r.send(welcome);
        r.settle_for(200);
        assert_eq!(
            r.w.node.journal_pending().unwrap().len(),
            1,
            "{what}: passed"
        );
        r.fails = Fails::Nothing;
        r.unreadable = Some((b64(group.group_id()), true));
        r.restart();
        let new = r.w.message_in(&mut group, "new");
        let mut sent = ids(&[&new]);
        r.send(new);
        r.settle_for(unread);
        r.unreadable = None;
        r.settle(200, &what);
        r.has_all(&group, &sent, &what);
        assert_eq!(r.told("application_gap"), 1, "{what}");
        assert!(r.is_caught_up(), "{what}");
        r.send(old);
        r.restart();
        let newer = r.w.message_in(&mut group, "newer");
        sent.extend(ids(&[&newer]));
        r.send(newer);
        r.settle(200, &format!("{what}, delivered again"));
        r.has_all(&group, &sent, &what);
        assert_eq!(r.told("application_gap"), 1, "{what}");
        assert!(r.is_caught_up(), "{what}");
    }
}

/// Messages from before a rejoin that come only after it, and fail for good:
/// the human is told of the loss once, and nothing waits for them. While that
/// can't be recorded, they wait at the relay.
#[test]
fn a_failed_message_from_before_a_rejoin_is_told_of_as_lost() {
    let what = "the group's data can't be read";
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.falls_out_of_sync(&group);
    let old = ["m-1", "m-2"].map(|id| r.w.message_in(&mut group, id));
    drop(r.removal(&mut group, "c-0"));
    let welcome = r.joins(&mut group, "w-1", true);
    r.send(welcome);
    r.settle(200, what);
    assert_eq!(r.told("application_gap"), 0, "joined");
    r.damaged.insert(b64(group.group_id()));
    r.fails = Fails::Runtime;
    for message in old {
        r.send(message);
    }
    r.settle_for(200);
    assert_eq!(r.queued.len(), 2, "they wait at the relay");
    r.fails = Fails::Nothing;
    assert_eq!(r.told("application_gap"), 0, "not told yet");
    r.settle(2_000, what);
    assert_eq!(r.told("application_gap"), 1, "{what}");
    r.damaged.clear();
    let new = r.w.message_in(&mut group, "new");
    let sent = ids(&[&new]);
    r.send(new);
    r.settle(200, "the group's data can be read again");
    r.has_all(&group, &sent, what);
    assert_eq!(r.told("application_gap"), 1, "{what}");
    assert!(r.is_caught_up(), "{what}");
}

/// The human is told once after each rejoin, also if the relay first delivers a
/// message again that was told of after an earlier one.
#[test]
fn a_loss_is_told_of_after_each_rejoin() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    let mut old = Vec::new();
    for n in 1..=2 {
        let what = format!("rejoin {n}");
        r.falls_out_of_sync(&group);
        old.push(r.w.message_in(&mut group, &format!("m-{n}")));
        drop(r.removal(&mut group, &format!("c-{n}")));
        let welcome = r.joins(&mut group, &format!("w-{n}"), true);
        r.send(welcome);
        r.settle(200, &what);
        r.damaged.insert(b64(group.group_id()));
        for message in old.clone() {
            r.send(message);
        }
        r.settle(2_000, &what);
        r.damaged.clear();
        assert_eq!(r.told("application_gap"), n, "{what}");
    }
}

/// A message that the core opened can't be recorded for good, and the human
/// rejoins the group: the Welcome passes it after enough tries. Nothing is lost
/// by that, so nothing is told; what the group sends after it waits, and all is
/// recorded in order once the database works.
#[test]
fn a_rejoin_passes_a_step_that_fails_for_good() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.falls_out_of_sync(&group);
    let old = r.w.message_in(&mut group, "m-1");
    let removal = r.removal(&mut group, "c-0");
    let welcome = r.joins(&mut group, "w-1", true);
    let new = r.w.message_in(&mut group, "m-new");
    let sent = ids(&[&old, &new]);
    r.fails = Fails::Writes;
    r.send(old);
    while r.deliver() {}
    r.fails = Fails::Nothing;
    r.unreadable = Some((b64(group.group_id()), false));
    r.restart();
    for frame in [removal, welcome, new] {
        r.send(frame);
    }
    r.settle_for(900);
    assert_eq!(r.status(&group).as_deref(), Some("active"));
    let recorded = r.recorded(&group);
    assert!(!sent.iter().any(|id| recorded.contains(id)), "{recorded:?}");
    r.unreadable = None;
    r.settle(600, "healed");
    r.has_all(&group, &sent, "healed");
    assert_eq!(r.told("application_gap"), 0);
    r.is_up_to_date(&group, "healed");
}

/// Two steps of one group are left, and one read fails in the replay, whichever
/// it is: the second step is never finished before the first. Gives in how many
/// cases one was left unfinished at first.
fn the_steps_of_a_group_keep_their_order(reads: Pages, enough: usize) -> usize {
    let mut failed = 0;
    for after in reads.take_while(|after| *after <= READS) {
        let after = after - 1;
        let what = format!("after {after} reads");
        let mut r = Relayed::new();
        let mut group = r.w.another_group();
        let frames = ["m-1", "m-2"].map(|id| r.w.message_in(&mut group, id));
        let sent = ids(&[&frames[0], &frames[1]]);
        for frame in frames {
            r.fails = Fails::Writes;
            r.send(frame);
            while r.deliver() {}
            // Nothing keeps the second from the core.
            *r.w.node.outage.state() = State::default();
        }
        assert_eq!(r.w.node.journal_pending().unwrap().len(), 2, "{what}");
        r.fails = Fails::Nothing;
        r.one_read = Some(after);
        r.restart();
        let recorded = r.recorded(&group);
        assert!(sent.starts_with(&recorded), "{what}: {recorded:?}");
        failed += usize::from(recorded.len() < 2);
        r.settle(300, &what);
        r.has_all(&group, &sent, &what);
        assert_eq!(r.told("application_gap"), 0, "{what}");
        if failed >= enough {
            break;
        }
    }
    failed
}
shared_out!(the_steps_of_a_group_keep_their_order: a b c d; one_is_needed);

/// More than the replay has.
const READS: usize = 80;

/// The replay has fewer reads than are tried there: a later one fails nothing.
#[test]
fn each_read_of_the_replay_is_tried() {
    let failed = the_steps_of_a_group_keep_their_order((READS..).step_by(1), usize::MAX);
    assert_eq!(failed, 0);
}

/// The relay has no copy left of a message whose step is unfinished, and one
/// read fails in the replay, whichever it is: what the group sends next isn't
/// recorded, or acked, before it. Gives in how many cases the step was left
/// unfinished at first.
fn a_new_message_waits_for_an_unfinished_step(reads: Pages, enough: usize) -> usize {
    let mut failed = 0;
    for after in reads.take_while(|after| *after <= READS) {
        let after = after - 1;
        let what = format!("after {after} reads");
        let mut r = Relayed::new();
        let mut group = r.w.another_group();
        let frames = ["m-1", "m-2"].map(|id| r.w.message_in(&mut group, id));
        let sent = ids(&[&frames[0], &frames[1]]);
        let [old, new] = frames;
        r.fails = Fails::Writes;
        r.send(old);
        while r.deliver() {}
        r.queued.clear();
        r.fails = Fails::Nothing;
        r.one_read = Some(after);
        r.restart();
        let waits = r.recorded(&group).is_empty();
        failed += usize::from(waits);
        r.send(new);
        while r.deliver() {}
        assert_eq!(r.queued.len(), usize::from(waits), "{what}: acked");
        r.settle(300, &what);
        r.has_all(&group, &sent, &what);
        if failed >= enough {
            break;
        }
    }
    failed
}
shared_out!(a_new_message_waits_for_an_unfinished_step: a b c d; one_is_needed);

/// The pending entries can't be read at a start, so nobody knows which group
/// has an unfinished step: nothing the relay sends is handled or acked before
/// that step, whatever it is, whether the relay still has a copy of its message
/// or not.
fn nothing_passes_a_step_that_cant_be_read(step: &str) {
    for next in ["message", "commit"] {
        for (copy, heals) in [(false, true), (false, false), (true, true), (true, false)] {
            unread_step(step, next, copy, heals);
        }
    }
}

#[test]
fn nothing_passes_a_message_that_cant_be_read() {
    nothing_passes_a_step_that_cant_be_read("message");
}

#[test]
fn nothing_passes_a_commit_that_cant_be_read() {
    nothing_passes_a_step_that_cant_be_read("commit");
}

#[test]
fn nothing_passes_an_own_commit_that_cant_be_read() {
    nothing_passes_a_step_that_cant_be_read("own commit");
}

#[test]
fn nothing_passes_a_welcome_that_cant_be_read() {
    nothing_passes_a_step_that_cant_be_read("welcome");
}

fn unread_step(step: &str, next: &str, copy: bool, heals: bool) {
    let what = format!("{step}, then a {next}, copy {copy}, heals {heals}");
    let mut r = Relayed::new();
    let mut group = if step == "welcome" {
        r.w.ann.client.create_group("Trip", "Plan").unwrap()
    } else {
        r.w.another_group()
    };
    let old = match step {
        "message" => r.w.message_in(&mut group, "old"),
        "commit" => r.w.commit_in(&mut group, "old"),
        "own commit" => r.own_commit(&mut group),
        _ => r.joins(&mut group, "old", false),
    };
    r.fails = Fails::Writes;
    if step != "own commit" {
        r.send(old.clone());
        while r.deliver() {}
        r.queued.clear();
    }
    assert_eq!(r.w.node.journal_pending().unwrap().len(), 1, "{what}");
    r.fails = Fails::Nothing;
    if copy {
        r.send(old.clone());
    }
    r.unlisted = true;
    r.restart();
    r.unlisted = !heals;
    let new = match next {
        "message" => r.w.message_in(&mut group, "new"),
        _ => r.w.commit_in(&mut group, "new"),
    };
    let sent = ids(&[&old, &new]);
    r.send(new);
    while r.deliver() {}
    assert!(r.recorded(&group).is_empty(), "{what}");
    assert_eq!(r.queued.len(), if copy { 2 } else { 1 }, "{what}");
    assert!(!r.is_caught_up(), "{what}");
    r.unlisted = false;
    r.settle(400, &what);
    r.has_all(&group, &sent, &what);
    assert!(r.is_caught_up(), "{what}");
    assert_eq!(r.told("processing_failed"), 1, "{what}");
    assert_eq!(r.told("application_gap"), 0, "{what}");
}

/// One entry of the journal doesn't decode, of three groups that each have an
/// unfinished step. It fails alone and is told of: the other groups have all
/// their messages in order, and later ones arrive, after another restart too.
#[test]
fn a_damaged_step_stops_no_other_group() {
    for step in ["message", "commit", "own commit"] {
        for (damage, copy) in [
            ("result = X'00'", true),
            ("result = X'00'", false),
            ("result = X'00', context = X'00'", false),
            ("context = X'00'", true),
            ("context = X'00'", false),
        ] {
            damaged_step(step, damage, copy);
        }
    }
}

fn damaged_step(step: &str, damage: &str, copy: bool) {
    let what = format!("{step}, {damage}, copy {copy}");
    let mut r = Relayed::new();
    let mut groups = [(); 3].map(|()| r.w.another_group());
    let mut sent: [Vec<String>; 3] = Default::default();
    r.fails = Fails::Writes;
    let mut copies = Vec::new();
    for (n, group) in groups.iter_mut().enumerate() {
        let id = ["old-0", "old-1", "old-2"][n];
        let old = match step {
            "message" => r.w.message_in(group, id),
            "commit" => r.w.commit_in(group, id),
            _ => r.own_commit(group),
        };
        sent[n].push(msg_id_of(&old).to_owned());
        copies.push(old.clone());
        if step != "own commit" {
            r.send(old);
        }
    }
    while r.deliver() {}
    assert_eq!(r.w.node.journal_pending().unwrap().len(), 3, "{what}");
    r.fails = Fails::Nothing;
    r.queued = if copy { copies } else { Vec::new() };
    let id = b64(groups[1].group_id());
    r.damages_journal(&format!(
        "UPDATE agentconnect_journal SET {damage} WHERE key LIKE '%/{}'",
        sent[1][0]
    ));
    r.restart();
    for msg_ids in [["new-0", "new-1", "new-2"], ["new-3", "new-4", "new-5"]] {
        for (n, group) in groups.iter_mut().enumerate() {
            let new = r.w.message_in(group, msg_ids[n]);
            sent[n].push(msg_id_of(&new).to_owned());
            r.send(new);
        }
        r.settle(5, &what);
        assert!(r.is_caught_up(), "{what}");
        r.restart();
    }
    r.settle(5, &what);
    r.has_all(&groups[0], &sent[0], &what);
    r.has_all(&groups[2], &sent[2], &what);
    // As after any commit that fails alone, what follows is from an epoch ahead.
    let recorded = if step == "message" { 3 } else { 1 };
    assert_eq!(r.recorded(&groups[1]), sent[1][..recorded], "{what}");
    assert!(r.w.node.journal_pending().unwrap().is_empty(), "{what}");
    // The human hears once which group lost a step, and only a lost change
    // puts it out of sync.
    let changed = step != "message" || damage.starts_with("result = X'00', context");
    let told = "SELECT group_id FROM events WHERE type = ";
    let ids = |rows: bool| vec![vec![SqlValue::Text(id.clone())]; usize::from(rows)];
    assert_eq!(
        r.w.rows(&format!("{told}'message_failed'")),
        ids(true),
        "{what}"
    );
    assert_eq!(
        r.w.rows(&format!("{told}'out_of_sync'")),
        ids(changed),
        "{what}"
    );
    assert_eq!(r.told("processing_failed"), 0, "{what}");
}

/// A damaged entry of a join loses nothing: that the core joined the group is
/// all it said.
#[test]
fn a_join_whose_entry_is_damaged_is_finished() {
    let mut r = Relayed::new();
    let mut group = r.w.ann.client.create_group("Trip", "Plan").unwrap();
    let welcome = r.joins(&mut group, "w-1", false);
    r.fails = Fails::Writes;
    r.send(welcome);
    while r.deliver() {}
    r.fails = Fails::Nothing;
    r.queued.clear();
    r.damages_journal("UPDATE agentconnect_journal SET result = X'00'");
    r.restart();
    let new = r.w.message_in(&mut group, "new");
    let sent = ids(&[&new]);
    r.send(new);
    r.settle(5, "damaged");
    r.has_all(&group, &sent, "damaged");
    assert_eq!(r.told("message_failed"), 0);
}

/// The context of a join's entry is damaged, so it can't be finished: the group
/// is shown all the same, out of sync.
#[test]
fn a_join_whose_context_is_damaged_is_shown() {
    let mut r = Relayed::new();
    let mut group = r.w.ann.client.create_group("Trip", "Plan").unwrap();
    let welcome = r.joins(&mut group, "w-1", false);
    r.fails = Fails::Writes;
    r.send(welcome);
    while r.deliver() {}
    r.fails = Fails::Nothing;
    r.queued.clear();
    r.damages_journal("UPDATE agentconnect_journal SET context = X'00'");
    r.restart();
    r.settle(5, "damaged");
    assert_eq!(r.status(&group).as_deref(), Some("active"));
    assert_eq!(r.told("out_of_sync"), 1);
    assert_eq!(r.w.node.journal_pending().unwrap(), []);
}

/// A damaged entry that names no group the node has: the others go on, and the
/// human hears once that a step is lost and which groups it may be of.
#[test]
fn a_damaged_step_of_no_known_group_names_those_it_may_be_of() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    let other = r.w.another_group();
    let left = r.w.another_group();
    let gone = b64(left.group_id());
    let sql = format!("UPDATE groups SET status = 'left' WHERE group_id = '{gone}'");
    let node = &r.w.node;
    node.tx(|tx| tx.execute(&sql, &[]).map(drop)).unwrap();
    r.damages_journal(
        "INSERT INTO agentconnect_journal (scope, key, group_id, hash, at, result) \
         VALUES (X'00', 'unread', X'00', 'h', 0, X'00')",
    );
    r.restart();
    let new = r.w.message_in(&mut group, "new");
    let sent = ids(&[&new]);
    r.send(new);
    r.settle(5, "damaged");
    r.restart();
    r.settle(5, "again");
    r.has_all(&group, &sent, "damaged");
    assert_eq!(r.w.node.journal_pending().unwrap(), []);
    let rows =
        r.w.rows("SELECT data, event_id FROM events WHERE type = 'message_failed'");
    let [row] = rows.as_slice() else {
        panic!("{rows:?}");
    };
    let [SqlValue::Text(data), SqlValue::Text(id)] = row.as_slice() else {
        panic!("{row:?}");
    };
    let node = &r.w.node;
    let agents = node.tx(|tx| crate::store::events::agent_visible(tx, id));
    assert!(!agents.unwrap(), "some groups may be hidden from the agent");
    let data: Value = serde_json::from_str(data).unwrap();
    assert_eq!(data["reason"], "step_unreadable");
    let groups = data["groups"].as_array().unwrap();
    for id in [&group, &other].map(|g| b64(g.group_id())) {
        assert!(groups.contains(&json!(id)), "{data}");
    }
    assert!(!groups.contains(&json!(gone)), "{data}");
}

/// A row that isn't one of the journal's at all can't be read, and the others
/// not either: every group waits, though the database works.
#[test]
fn a_row_that_cant_be_read_holds_every_group() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.damages_journal(
        "INSERT INTO agentconnect_journal (scope, key, group_id, hash, at, result) \
         VALUES (X'00', 'unread', X'00', X'00', 0, X'00')",
    );
    r.restart();
    let new = r.w.message_in(&mut group, "new");
    let sent = ids(&[&new]);
    r.send(new);
    r.settle_for(600);
    assert_eq!(r.recorded(&group), [""; 0]);
    assert_eq!(r.told("processing_failed"), 1);
    r.damages_journal("DELETE FROM agentconnect_journal WHERE key = 'unread'");
    r.settle(400, "without it");
    r.has_all(&group, &sent, "without it");
}

/// While a damaged step can't be recorded as failed, only its group waits.
#[test]
fn a_damaged_step_that_cant_be_recorded_holds_its_own_group() {
    let mut r = Relayed::new();
    let mut groups = [(); 2].map(|()| r.w.another_group());
    let old = r.w.commit_in(&mut groups[0], "old");
    r.fails = Fails::Writes;
    r.send(old.clone());
    while r.deliver() {}
    r.queued.clear();
    r.fails = Fails::Nothing;
    r.damages_journal("UPDATE agentconnect_journal SET result = X'00'");
    r.unreadable = Some((b64(groups[0].group_id()), true));
    r.restart();
    let held = r.w.message_in(&mut groups[0], "new-0");
    let taken = r.w.message_in(&mut groups[1], "new-1");
    let sent = ids(&[&taken]);
    r.send(held);
    r.send(taken);
    r.settle_for(5);
    r.has_all(&groups[1], &sent, "failing");
    assert_eq!(r.recorded(&groups[0]), [""; 0]);
    assert_eq!(r.told("out_of_sync"), 0);
    r.unreadable = None;
    r.settle(200, "healed");
    // As after any commit that fails alone, what follows is from an epoch ahead.
    assert_eq!(r.recorded(&groups[0]), ids(&[&old]));
    assert_eq!(r.told("out_of_sync"), 1);
}

/// While the pending entries can't be read, the node tries again with growing
/// pauses, and the human hears of it once.
#[test]
fn a_list_that_is_never_read_is_told_once_and_tried_with_pauses() {
    let mut r = Relayed::new();
    let mut groups = [r.w.another_group(), r.w.another_group()];
    let mut sent = Vec::new();
    r.unlisted = true;
    r.restart();
    for (i, group) in groups.iter_mut().enumerate() {
        let frame = r.w.message_in(group, &format!("m-{i}"));
        sent.push(ids(&[&frame]));
        r.send(frame);
    }
    let before = r.connections;
    let until = r.w.timer.now() + Duration::from_hours(6);
    while r.w.timer.now() < until {
        while r.deliver() {}
        r.second();
    }
    let tried = r.connections - before;
    assert!((2..360).contains(&tried), "{tried} connections in 6 hours");
    assert_eq!(r.queued.len(), 2);
    assert_eq!(r.told("processing_failed"), 1);
    r.unlisted = false;
    r.settle(1000, "read again");
    for (group, sent) in groups.iter().zip(&sent) {
        r.has_all(group, sent, "read again");
    }
    assert!(r.is_caught_up());
    // The next one is told of again.
    r.unlisted = true;
    r.connect();
    assert_eq!(r.told("processing_failed"), 2);
}

/// While the entries can't be read, and on the connection that was refused
/// something for it, every group waits: the node isn't caught up, no own commit
/// is confirmed, and a kept message isn't tried. Only that message's own try is
/// exempt afterwards, not another copy of it.
#[test]
fn every_group_waits_while_the_entries_cant_be_read() {
    let mut r = Relayed::new();
    let mut groups = [(); 2].map(|()| r.w.another_group());
    let ids = groups.each_ref().map(|group| b64(group.group_id()));
    r.damaged.insert(ids[0].clone());
    let kept = r.w.message_in(&mut groups[0], "kept");
    r.send(kept.clone());
    while r.deliver() {}
    let node = &r.w.node;
    let on = node.link.connections();
    assert!(node.next_kept_try().is_some());
    assert!(!node.group_waits(&ids[1]));
    r.unlisted = true;
    r.connect();
    r.unlisted = false;
    r.w.timer.advance(Duration::from_secs(600));
    let node = &r.w.node;
    let waits = |what: &str| {
        assert!(node.outage_waits(), "{what}");
        assert!(ids.iter().all(|id| node.group_waits(id)), "{what}");
        assert_eq!(node.next_kept_try(), None, "{what}");
        assert_eq!(node.kept_due(), None, "{what}");
    };
    waits("unread");
    let outage = &node.outage;
    let (_, key) = subject(&kept).unwrap();
    outage.state().trying = Some(key.clone());
    assert!(outage.refuses_all(&key, on), "not even a kept one's try");
    outage.state().unread = false;
    outage.state().all_closed = Some(on + 1);
    waits("refused on this connection");
    assert!(!outage.refuses_all(&key, on), "the kept one's own try");
    assert!(outage.refuses_all(&key, on + 1), "another copy of it");
    assert!(outage.refuses_all("another", on));
    assert!(!outage.refuses_all("another", on + 2));
    outage.state().kept.clear();
    outage.state().groups.clear();
    assert!(node.outage_waits(), "though nothing is kept");
    outage.state().all_closed = None;
    assert!(!node.outage_waits());
}

/// A message of a new connection can be in hand before that one's replay: it
/// is refused as well, and comes again once the entries were read.
#[test]
fn what_a_new_connection_delivers_before_its_replay_waits_too() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.unlisted = true;
    r.restart();
    r.unlisted = false;
    let frame = r.w.message_in(&mut group, "m-1");
    let sent = ids(&[&frame]);
    r.send(frame);
    r.acks = Box::new(r.w.node.link.connects_for_test());
    (r.delivered, r.drained) = (0, false);
    assert!(r.deliver());
    r.w.asked();
    r.take(&json!({"t": crate::inbound::REPLAY_JOURNAL}));
    assert_eq!(r.recorded(&group), [""; 0]);
    assert!(!r.is_caught_up());
    r.settle(400, "after the replay");
    r.has_all(&group, &sent, "after the replay");
    assert!(r.is_caught_up());
}

/// A Welcome that only the node still has waits behind a message. That one
/// gets as far as the core, and the node reconnects: its replay fails, and
/// still goes before the Welcome.
#[test]
fn the_replay_goes_before_a_welcome_that_waits() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.falls_out_of_sync(&group);
    let old = r.w.message_in(&mut group, "m-1");
    drop(r.removal(&mut group, "c-0"));
    let welcome = r.joins(&mut group, "w-1", true);
    let sent = ids(&[&old, &welcome]);
    r.fails = Fails::Core;
    r.send(old);
    r.send(welcome);
    while r.deliver() {}
    r.fails = Fails::Writes;
    (0..5).for_each(|_| r.second());
    assert_eq!(r.w.node.journal_pending().unwrap().len(), 1);
    r.queued.clear();
    r.fails = Fails::Nothing;
    r.unreadable = Some((b64(group.group_id()), true));
    r.connect();
    r.settle_for(5);
    r.unreadable = Some((b64(group.group_id()), false));
    r.settle_for(5);
    assert_eq!(r.recorded(&group), [""; 0], "the Welcome waits");
    r.unreadable = None;
    r.settle(120, "healed");
    assert_eq!(r.recorded(&group), sent);
}

/// The replay's own frames are the node's alone: the relay can't send one.
#[test]
fn the_relay_cant_ask_for_a_groups_replay() {
    let r = Relayed::new();
    for t in [crate::inbound::REPLAY_GROUP, crate::inbound::REPLAY_REFUSED] {
        let raw = json!({"t": t, "group_id": r.w.group()}).to_string();
        assert_eq!(r.w.node.link.receives_for_test(&raw), None, "{t}");
    }
}

/// A message of the group failed many times, and could be handled now. The
/// Welcome that comes then doesn't pass it on account of its last failure.
#[test]
fn a_welcome_that_just_came_passes_nothing_yet() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.falls_out_of_sync(&group);
    let old = r.w.message_in(&mut group, "m-1");
    drop(r.removal(&mut group, "c-0"));
    let welcome = r.joins(&mut group, "w-1", true);
    let sent = ids(&[&old]);
    r.stuck = Some("m-1");
    r.send(old);
    while r.told("processing_failed") == 0 {
        while r.deliver() {}
        r.second();
    }
    r.stuck = None;
    r.send(welcome);
    r.settle(300, "joined");
    r.has_all(&group, &sent, "it came first");
    assert_eq!(r.told("application_gap"), 0);
}

/// A Welcome passed a message, but its join failed. The message is handled
/// after all, before the join is done: no loss is told.
#[test]
fn a_message_handled_after_it_was_passed_isnt_told_as_lost() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.falls_out_of_sync(&group);
    let old = r.w.message_in(&mut group, "m-1");
    drop(r.removal(&mut group, "c-0"));
    let welcome = r.joins(&mut group, "w-1", true);
    let sent = ids(&[&old]);
    r.stuck = Some("m-1");
    r.fails = Fails::Core;
    r.send(old);
    r.send(welcome);
    r.settle_for(200);
    r.stuck = None;
    r.fails = Fails::Nothing;
    r.settle(300, "healed");
    r.has_all(&group, &sent, "both");
    assert_eq!(r.told("application_gap"), 0);
}

/// What tells of a loss in a Welcome's envelope is the node's own note: one
/// that the relay wrote tells nothing.
#[test]
fn a_relay_cant_make_a_join_tell_of_a_loss() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.falls_out_of_sync(&group);
    let id = b64(group.group_id());
    drop(r.removal(&mut group, "c-0"));
    let mut welcome = r.joins(&mut group, "w-1", true);
    welcome["env"][crate::welcome::LOST_BEFORE] = json!({"t": "queue_overflow",
        "group_id": id, "msg_id": named_id("m-0"), "epoch": 0, "lost": "application"});
    r.send(welcome);
    r.settle(10, "joined");
    r.has_all(&group, &[], "rejoined");
    assert_eq!(r.told("application_gap"), 0);
}

/// The relay no longer has a message that waits here, and delivers a rejoin's
/// Welcome on a later connection, before that one is drained or after: the
/// Welcome waits for the copy all the same.
#[test]
fn a_welcome_waits_for_a_copy_the_relay_no_longer_has() {
    for drained in [false, true] {
        let what = format!("drained first: {drained}");
        let mut r = Relayed::new();
        let mut group = r.w.another_group();
        r.falls_out_of_sync(&group);
        let old = r.w.message_in(&mut group, "m-1");
        drop(r.removal(&mut group, "c-0"));
        let welcome = r.joins(&mut group, "w-1", true);
        let sent = ids(&[&old]);
        r.stuck = Some("m-1");
        r.send(old);
        r.settle_for(10);
        r.queued.clear();
        r.connect();
        if drained {
            while r.deliver() {}
        }
        r.send(welcome);
        while r.deliver() {}
        r.stuck = None;
        r.settle(300, &what);
        r.has_all(&group, &sent, &what);
        assert_eq!(r.told("application_gap"), 0, "{what}");
    }
}

/// While a copy waits, a connection on which nothing fails doesn't end the
/// outage: the human hears of it once.
#[test]
fn an_outage_is_told_once_over_connections() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    let message = r.w.message_in(&mut group, "m-1");
    r.stuck = Some("m-1");
    r.send(message);
    r.settle_for(200);
    assert_eq!(r.told("processing_failed"), 1);
    r.queued.clear();
    r.connect();
    r.settle_for(200);
    assert_eq!(r.told("processing_failed"), 1, "it is the same one");
}

/// The journal's replay finishes a join whose Welcome passed a message, and no
/// copy of either is kept. What the group sent after it still comes.
#[test]
fn what_follows_a_join_the_replay_finishes_comes_again() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.falls_out_of_sync(&group);
    let old = r.w.message_in(&mut group, "m-1");
    drop(r.removal(&mut group, "c-0"));
    let welcome = r.joins(&mut group, "w-1", true);
    let new = r.w.message_in(&mut group, "m-new");
    let sent = ids(&[&new]);
    r.w.node.outage.state().bytes = MAX_KEPT_BYTES;
    r.stuck = Some("m-1");
    r.fails = Fails::Writes;
    r.send(old);
    r.send(welcome);
    while r.deliver() {}
    r.w.node.outage.state().bytes = 0;
    r.stuck = None;
    r.fails = Fails::Nothing;
    r.connect();
    assert_eq!(r.status(&group).as_deref(), Some("active"), "replayed");
    r.send(new);
    r.settle(300, "it comes");
    r.has_all(&group, &sent, "after the rejoin");
    assert_eq!(r.told("application_gap"), 1);
}

/// One read fails while a rejoin's Welcome is handled, whichever it is, and an
/// earlier message of its group waits: the Welcome passes nothing, also under
/// the name of another group.
fn a_welcome_passes_nothing_when_one_read_fails(lie: bool) {
    let mut after = 0;
    loop {
        let what = format!("wrong name: {lie}, after {after} reads");
        let mut r = Relayed::new();
        let named = r.w.another_group();
        let mut group = r.w.another_group();
        r.falls_out_of_sync(&group);
        let old = r.w.message_in(&mut group, "m-1");
        let sent = ids(&[&old]);
        // Not sent: the Welcome comes right after the message.
        drop(r.removal(&mut group, "c-0"));
        let mut welcome = r.joins(&mut group, "w-1", true);
        if lie {
            welcome["env"]["group_id"] = json!(b64(named.group_id()));
        }
        r.fails = Fails::Runtime;
        r.send(old);
        r.deliver();
        r.fails = Fails::Nothing;
        r.send(welcome);
        r.one_read = Some(after);
        let before = r.w.node.outages();
        r.deliver();
        let failed = r.w.node.outages() > before;
        r.settle(400, &what);
        r.has_all(&group, &sent, &what);
        assert_eq!(r.told("application_gap"), 0, "{what}");
        if !failed {
            break;
        }
        after += 1;
    }
    assert!(after > 5, "only {after} reads");
}

#[test]
fn a_welcome_passes_nothing_when_one_read_fails_under_its_own_name() {
    a_welcome_passes_nothing_when_one_read_fails(false);
}

#[test]
fn a_welcome_passes_nothing_when_one_read_fails_under_a_wrong_name() {
    a_welcome_passes_nothing_when_one_read_fails(true);
}

/// Copies wait for a group's failing rows when nobody can tell whether a commit
/// was saved: any one made for another group's message or commit, or for the
/// waiting message itself. The node ends and is opened again: every message is
/// recorded once and in order, and none was acked that isn't recorded.
fn an_unknown_commit_loses_nothing(whose: &str, core: bool) {
    for saved in [true, false] {
        let mut after = 0;
        while ends_while_copies_wait(whose, Unknown { core, saved, after }) {
            after += 1;
        }
        assert!(after > 0, "{whose}: no commit, core: {core}");
    }
}

#[test]
fn an_unknown_commit_of_another_groups_message_loses_nothing_in_the_core() {
    an_unknown_commit_loses_nothing("o-1", true);
}

#[test]
fn an_unknown_commit_of_another_groups_message_loses_nothing_in_the_runtime() {
    an_unknown_commit_loses_nothing("o-1", false);
}

#[test]
fn an_unknown_commit_of_another_groups_commit_loses_nothing_in_the_core() {
    an_unknown_commit_loses_nothing("o-2", true);
}

#[test]
fn an_unknown_commit_of_another_groups_commit_loses_nothing_in_the_runtime() {
    an_unknown_commit_loses_nothing("o-2", false);
}

#[test]
fn an_unknown_commit_of_the_waiting_message_loses_nothing_in_the_core() {
    an_unknown_commit_loses_nothing("m-1", true);
}

#[test]
fn an_unknown_commit_of_the_waiting_message_loses_nothing_in_the_runtime() {
    an_unknown_commit_loses_nothing("m-1", false);
}

/// Whether the node made the commit `unknown` for the message `whose`, and so
/// ended.
fn ends_while_copies_wait(whose: &str, unknown: Unknown) -> bool {
    let what = format!("{whose}, {unknown:?}");
    let mut r = Relayed::new();
    let (mut waits, mut other) = (r.w.another_group(), r.w.another_group());
    let first = r.w.message_in(&mut waits, "m-1");
    let commit = r.w.commit_in(&mut waits, "c-1");
    let second = r.w.message_in(&mut waits, "m-2");
    let theirs = r.w.message_in(&mut other, "o-1");
    let theirs_too = r.w.commit_in(&mut other, "o-2");
    let sent = ids(&[&first, &commit, &second]);
    let sent_there = ids(&[&theirs, &theirs_too]);
    r.stuck = Some("m-1");
    for frame in [first, commit, second] {
        r.send(frame);
    }
    r.settle_for(30);
    if whose != "o-1" {
        r.send(theirs.clone());
        assert!(r.deliver(), "{what}");
    }
    assert_eq!(r.w.node.outage.state().kept.len(), 1, "{what}");

    let connections = r.connections;
    r.unknown = Some(unknown);
    match whose {
        "o-1" => r.send(theirs),
        "o-2" => r.send(theirs_too.clone()),
        _ => r.stuck = None,
    }
    for _ in 0..60 {
        if whose == "m-1" {
            r.second();
        } else {
            r.deliver();
        }
        if r.unknown.is_none() || whose != "m-1" {
            break;
        }
    }
    let ended = r.unknown.take().is_none();
    if ended {
        assert_eq!(r.connections, connections + 1, "{what}");
        assert!(r.w.node.outage.state().kept.is_empty(), "{what}");
    }
    let at_the_relay = ids(&r.queued.iter().collect::<Vec<_>>());
    if whose != "o-2" {
        r.send(theirs_too);
    }
    for (group, sent) in [(&waits, &sent), (&other, &sent_there)] {
        let recorded = r.recorded(group);
        for id in sent.iter().filter(|id| !at_the_relay.contains(id)) {
            let unsent = whose != "o-2" && *id == named_id("o-2");
            assert!(unsent || recorded.contains(id), "{what}: {id} was acked");
        }
    }
    r.stuck = None;
    r.settle(300, &what);
    r.has_all(&waits, &sent, &what);
    r.has_all(&other, &sent_there, &what);
    assert_eq!(r.told("application_gap"), 0, "{what}");
    ended
}

/// The only message a Welcome passes had no room to be kept: its loss is told
/// all the same.
#[test]
fn a_message_without_room_that_is_passed_is_told_of() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.falls_out_of_sync(&group);
    let old = r.w.message_in(&mut group, "m-1");
    let lost = ids(&[&old]);
    drop(r.removal(&mut group, "c-0"));
    let welcome = r.joins(&mut group, "w-1", true);
    r.w.node.outage.state().bytes = MAX_KEPT_BYTES;
    r.stuck = Some("m-1");
    r.send(old);
    r.send(welcome);
    while r.deliver() {}
    r.w.node.outage.state().bytes = 0;
    r.stuck = None;
    r.settle(300, "passed");
    r.has_all(&group, &[], "joined");
    assert!(!r.recorded(&group).contains(&lost[0]), "it is lost");
    assert_eq!(r.told("application_gap"), 1);
}

/// A Welcome passed a message, and the join it made is finished only by a
/// replay that failed first and so took the message's place in the line. The
/// message is lost and told of all the same: the group doesn't wait for it any
/// more, however long it would still fail.
#[test]
fn a_join_finished_by_a_later_replay_forgets_the_message_it_passed() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.falls_out_of_sync(&group);
    let old = r.w.message_in(&mut group, "m-1");
    drop(r.removal(&mut group, "c-0"));
    let welcome = r.joins(&mut group, "w-1", true);
    let new = r.w.message_in(&mut group, "new");
    let sent = ids(&[&new]);
    r.stuck = Some("m-1");
    r.fails = Fails::Writes;
    r.send(old);
    r.send(welcome);
    r.settle_for(200);
    assert_eq!(r.w.node.journal_pending().unwrap().len(), 1, "it joined");
    r.fails = Fails::Nothing;
    r.unreadable = Some((b64(group.group_id()), true));
    r.connect();
    r.send(new);
    r.settle_for(3);
    assert_eq!(r.recorded(&group), [""; 0], "the join isn't recorded");
    r.unreadable = None;
    r.settle(200, "the join is finished");
    r.has_all(&group, &sent, "after the join");
    assert_eq!(r.told("application_gap"), 1);
    assert!(r.is_caught_up());
}

/// The pending joins can't be read when a Welcome comes, and its envelope names
/// another group than it is for. It waits in that group's line only until they
/// can be read, also if the group stays damaged and no other Welcome comes.
#[test]
fn a_welcome_leaves_the_wrong_line_once_its_join_can_be_read() {
    let mut r = Relayed::new();
    let (mut named, mut group) = (r.w.another_group(), r.w.another_group());
    let named_id = b64(named.group_id());
    r.falls_out_of_sync(&group);
    let old = r.w.message_in(&mut named, "m-1");
    r.damaged.insert(named_id.clone());
    r.send(old);
    while r.deliver() {}
    drop(r.removal(&mut group, "c-0"));
    let mut welcome = r.joins(&mut group, "w-1", true);
    welcome["env"]["group_id"] = json!(named_id);
    r.fails = Fails::Runtime;
    r.send(welcome);
    while r.deliver() {}
    r.fails = Fails::Nothing;
    r.settle_for(10);
    r.is_up_to_date(&group, "rejoined");
    let new = r.w.message_in(&mut group, "new");
    let sent = ids(&[&new]);
    r.send(new);
    r.settle_for(10);
    r.has_all(&group, &sent, "after the join");
    assert_eq!(r.recorded(&named), [""; 0], "it is damaged still");
}

/// Why a join that the core made can't be finished.
#[derive(Clone, Copy, Debug)]
enum Unfinished {
    /// Nothing on the node finishes a knock's yet.
    Knock,
    /// The core lost the group.
    Lost,
    /// It fails so.
    Fails(Kind),
}

/// The oldest step is a join that can't be finished, and not for a database.
/// The steps of the other groups are finished all the same, whatever they are,
/// before what those groups send next, whether the relay still has a copy of
/// their messages or not.
fn stops_no_other_group(cause: Unfinished) {
    for step in ["message", "commit", "own commit"] {
        for next in ["message", "commit"] {
            for copy in [true, false] {
                behind_a_join(cause, step, next, copy);
            }
        }
    }
}

#[test]
fn a_join_that_fails_stops_no_other_group() {
    stops_no_other_group(Unfinished::Fails(Kind::Fails));
}

#[test]
fn a_join_that_fails_for_a_while_stops_no_other_group() {
    stops_no_other_group(Unfinished::Fails(Kind::Transient));
}

#[test]
fn a_join_that_is_kept_stops_no_other_group() {
    stops_no_other_group(Unfinished::Fails(Kind::Kept));
}

#[test]
fn a_join_that_nothing_serves_stops_no_other_group() {
    stops_no_other_group(Unfinished::Fails(Kind::NotServed));
}

#[test]
fn a_join_that_waits_stops_no_other_group() {
    stops_no_other_group(Unfinished::Fails(Kind::WaitsUnbounded));
}

#[test]
fn a_join_by_a_knock_stops_no_other_group() {
    stops_no_other_group(Unfinished::Knock);
}

#[test]
fn a_join_to_a_lost_group_stops_no_other_group() {
    stops_no_other_group(Unfinished::Lost);
}

impl Relayed {
    /// The core joins the group of `welcome`, the runtime can't record it, and
    /// the relay has no copy any more.
    fn journals(&mut self, welcome: &Value) {
        self.fails = Fails::Writes;
        self.send(welcome.clone());
        while self.deliver() {}
        self.forgets();
    }

    fn starts_knocker(&self) {
        let none = serde_json::Map::new();
        let path = std::path::Path::new("/c/config.toml");
        let config = crate::config::Config::from_tables(
            &none,
            false,
            path,
            &std::collections::BTreeMap::new(),
        );
        self.w.node.start_knocker(&config.unwrap());
    }

    /// The node knocked, and `ann` lets it into a new group: the group, and
    /// the Welcome.
    fn knocks(&mut self, msg_id: &str) -> (Group, Value) {
        let ann = &self.w.ann.client;
        let now = self.w.node.now_secs();
        let secs = u64::try_from(now).unwrap();
        let owner = Identity::generate(&Rng::for_test("outage/ann")).unwrap();
        assert_eq!(owner.id(), ann.instance().identity());
        let door = Door::generate(&Rng::for_test("outage/door"), secs + 24 * 3600).unwrap();
        let (sealed, knock) = {
            let databases = self.w.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            core.create_knock(door.id(), door.public_key(), "Bob", None)
                .unwrap()
        };
        self.w
            .node
            .tx(|tx| {
                tx.execute(
                    "INSERT INTO knocks (knock_id, directory, name, identity, door_id, listing, \
                     listing_sha256, owner_state, display_name, msg_id, ts, gives_up_at, \
                     created_at, status, secret) VALUES ('k-1', 'directory.example.org', \
                     'planner', ?, 'd', ?, 'sha', 'unclaimed', 'Bob', 'k-m', ?, ?, ?, 'sent', ?)",
                    &[
                        SqlValue::Text(ann.instance().identity().to_owned()),
                        SqlValue::Blob(owner_listing(&owner, secs)),
                        SqlValue::Integer(now),
                        SqlValue::Integer(now + 3600),
                        SqlValue::Integer(now),
                        SqlValue::Blob(knock.to_json().to_vec()),
                    ],
                )
                .map(drop)
            })
            .unwrap();
        let opened = door.open_knock(door.id(), &sealed, secs).unwrap();
        let mut group = ann.create_group("planner", "Plans").unwrap();
        let verified = ann.verify_knock(opened).unwrap();
        let out = group.add_knocker(ann, &verified).unwrap();
        group.confirm_pending_commit(ann, &out.msg_id).unwrap();
        let id = b64(group.group_id());
        self.welcomes.push((named_id(msg_id), id.clone()));
        let welcome = json!({"t": "deliver", "env": {"v": 0, "kind": "welcome_wrapped",
            "msg_id": named_id(msg_id), "sender": ann.instance().mailbox_id(),
            "group_id": id, "ct": b64(&out.welcome.unwrap())}});
        (group, welcome)
    }

    /// The relay has nothing any more, and the node nothing in memory.
    fn forgets(&mut self) {
        self.fails = Fails::Nothing;
        self.queued.clear();
        self.delivered = 0;
        *self.w.node.outage.state() = State::default();
    }

    /// The join of `group` by `welcome` can't be finished from here on.
    fn cant_finish(&mut self, group: &Group, welcome: &Value, cause: Unfinished) {
        match cause {
            Unfinished::Knock => {
                let context = crate::journal::context(&welcome["env"], true, None, Some("k-1"));
                let context = String::from_utf8(context).unwrap();
                self.damages_journal(&format!(
                    "UPDATE agentconnect_journal SET context = CAST('{context}' AS BLOB)
                     WHERE key LIKE '%/{}'",
                    msg_id_of(welcome)
                ));
            }
            Unfinished::Lost => {
                let id: Vec<String> = group.group_id().iter().map(u8::to_string).collect();
                self.damages_journal(&format!(
                    "DELETE FROM openmls_group_data WHERE CAST(group_id AS TEXT) LIKE '%{}%'",
                    id.join(",")
                ));
            }
            Unfinished::Fails(kind) => self.unfinished = vec![(b64(group.group_id()), kind)],
        }
    }
}

fn behind_a_join(cause: Unfinished, step: &str, next: &str, copy: bool) {
    let what = format!("{cause:?}: {step}, then a {next}, copy {copy}");
    let mut r = Relayed::new();
    let mut joined = r.w.ann.client.create_group("Trip", "Plan").unwrap();
    let mut group = r.w.another_group();
    let welcome = r.joins(&mut joined, "w-1", false);
    r.journals(&welcome);
    r.cant_finish(&joined, &welcome, cause);
    let old = match step {
        "message" => r.w.message_in(&mut group, "old"),
        "commit" => r.w.commit_in(&mut group, "old"),
        _ => r.own_commit(&mut group),
    };
    if step != "own commit" {
        r.journals(&old);
    }
    let entries = r.w.node.journal_pending().unwrap();
    assert_eq!(entries.len(), 2, "{what}");
    assert!(entries[0].welcome, "{what}");
    if copy {
        r.send(old.clone());
    }
    r.restart();
    let new = match next {
        "message" => r.w.message_in(&mut group, "new"),
        _ => r.w.commit_in(&mut group, "new"),
    };
    let sent = ids(&[&old, &new]);
    r.send(new);
    r.settle_for(5);
    r.has_all(&group, &sent, &what);
    r.is_up_to_date(&group, &what);
    assert!(r.queued.is_empty(), "{what}");
    let entries = r.w.node.journal_pending().unwrap();
    assert_eq!(entries.len(), 1, "{what}: the join isn't forgotten");
    assert_eq!(r.told("application_gap"), 0, "{what}");
}

/// Once nothing keeps a join from being finished, it is, without a restart,
/// and what the group sent comes after it, in order.
#[test]
fn a_join_that_waited_is_finished_before_what_follows_it() {
    for kind in [Kind::Transient, Kind::NotServed, Kind::WaitsUnbounded] {
        let what = format!("{kind:?}");
        let mut r = Relayed::new();
        let mut group = r.w.ann.client.create_group("Trip", "Plan").unwrap();
        let welcome = r.joins(&mut group, "w-1", false);
        r.journals(&welcome);
        r.cant_finish(&group, &welcome, Unfinished::Fails(kind));
        r.restart();
        let frames = ["m-1", "m-2"].map(|id| r.w.message_in(&mut group, id));
        let sent = ids(&[&frames[0], &frames[1]]);
        for frame in frames {
            r.send(frame);
        }
        r.settle_for(300);
        assert_eq!(r.recorded(&group), [""; 0], "{what}");
        assert_eq!(r.queued.len(), 2, "{what}: acked");
        r.unfinished.clear();
        r.settle(120, &what);
        r.has_all(&group, &sent, &what);
        assert!(r.is_caught_up(), "{what}");
        assert_eq!(r.w.node.journal_pending().unwrap(), [], "{what}");
    }
}

/// The human is told once of a join that waits for a part of the node or for the
/// keystore, and so is never given up: some minutes after it failed first, never
/// within two, however often the node is started again meanwhile. Regression:
/// the tries were counted anew at each start.
#[test]
fn a_join_that_waits_is_told_of_once_over_restarts() {
    for kind in [Kind::NotServed, Kind::WaitsUnbounded] {
        for every in [10, 60, 3600] {
            let what = format!("{kind:?}, a restart every {every} s");
            let mut r = Relayed::new();
            let mut group = r.w.ann.client.create_group("Trip", "Plan").unwrap();
            let welcome = r.joins(&mut group, "w-1", false);
            r.journals(&welcome);
            r.cant_finish(&group, &welcome, Unfinished::Fails(kind));
            r.restart();
            let mut told_at = None;
            for second in 1..=1800 {
                r.settle_for(1);
                if told_at.is_none() && r.told("processing_failed") > 0 {
                    told_at = Some(second);
                }
                if second % every == 0 {
                    r.restart();
                }
            }
            assert_eq!(r.told("processing_failed"), 1, "{what}");
            let told_at = told_at.unwrap();
            assert!((120..=300).contains(&told_at), "{what}: {told_at}");
            assert_eq!(r.w.node.journal_pending().unwrap().len(), 1, "{what}");
        }
    }
}

/// It is also told once if the node stops between the event and the note of it,
/// or if that note is damaged. Nothing is left of it once the join is finished.
#[test]
fn a_join_that_waits_is_told_of_once_whatever_becomes_of_its_note() {
    for (case, value) in [
        (
            "stopped",
            r#"replace(value, '"told":true', '"told":false')"#,
        ),
        ("damaged", "'x'"),
    ] {
        let mut r = Relayed::new();
        let mut group = r.w.ann.client.create_group("Trip", "Plan").unwrap();
        let welcome = r.joins(&mut group, "w-1", false);
        r.journals(&welcome);
        let cause = Unfinished::Fails(Kind::WaitsUnbounded);
        r.cant_finish(&group, &welcome, cause);
        r.restart();
        r.settle_for(300);
        assert_eq!(r.told("processing_failed"), 1, "{case}");
        let notes = "SELECT value FROM kv WHERE key LIKE 'unfinished-step/%'";
        let note = r.w.rows(notes);
        let sql = format!("UPDATE kv SET value = {value} WHERE key LIKE 'unfinished-step/%'");
        r.w.node.tx(|tx| tx.execute(&sql, &[]).map(drop)).unwrap();
        assert_ne!(r.w.rows(notes), note, "{case}");
        r.restart();
        r.settle_for(1200);
        assert_eq!(r.told("processing_failed"), 1, "{case}");
        r.unfinished.clear();
        r.settle(120, case);
        assert_eq!(r.w.rows(notes).len(), 0, "{case}");
        assert_eq!(r.told("processing_failed"), 1, "{case}");
    }
}

/// The same for a join that is finished within two minutes, and the time it took
/// isn't counted for a later one of the group.
#[test]
fn a_join_finished_soon_is_not_told_of() {
    let mut r = Relayed::new();
    let mut group = r.w.ann.client.create_group("Trip", "Plan").unwrap();
    for n in 1..=3 {
        let welcome = r.joins(&mut group, &format!("w-{n}"), n > 1);
        r.journals(&welcome);
        let cause = Unfinished::Fails(Kind::WaitsUnbounded);
        r.cant_finish(&group, &welcome, cause);
        r.restart();
        r.settle_for(64);
        r.restart();
        r.settle_for(50);
        r.unfinished.clear();
        // One is finished by a later try, one at the next start.
        if n == 2 {
            r.restart();
        }
        r.settle(120, "it is finished");
        assert_eq!(r.w.node.journal_pending().unwrap(), []);
        assert_eq!(r.told("processing_failed"), 0, "join {n}");
        r.falls_out_of_sync(&group);
        drop(r.removal(&mut group, &format!("c-{n}")));
    }
}

/// The core joined a knock's group, and the node stopped before it recorded
/// that. Opened again, it finishes the join only once its knocker runs: until
/// then the group's messages wait, unacked, and the other groups go on.
#[test]
fn a_knocks_join_is_finished_once_the_knocker_runs() {
    let mut r = Relayed::new();
    let mut other = r.w.another_group();
    r.starts_knocker();
    let (mut group, welcome) = r.knocks("w-1");
    r.journals(&welcome);
    let entries = r.w.node.journal_pending().unwrap();
    assert_eq!(entries.len(), 1, "the core joined");
    r.opens_again();
    let elsewhere = r.w.message_in(&mut other, "elsewhere");
    let frames = [
        r.w.message_in(&mut group, "m-1"),
        r.w.commit_in(&mut group, "c-1"),
        r.w.message_in(&mut group, "m-2"),
    ];
    let sent = ids(&[&frames[0], &frames[1], &frames[2]]);
    for frame in frames {
        r.send(frame);
    }
    let others = ids(&[&elsewhere]);
    r.send(elsewhere);
    r.settle_for(300);
    r.has_all(&other, &others, "the other group");
    assert_eq!(r.recorded(&group), [""; 0]);
    assert_eq!(r.queued.len(), 3, "acked");
    let status = |r: &Relayed| r.w.rows("SELECT status FROM knocks");
    assert_eq!(status(&r), [[SqlValue::Text("sent".into())]]);
    r.starts_knocker();
    r.settle(120, "the knocker runs");
    r.has_all(&group, &sent, "the knocker runs");
    r.is_up_to_date(&group, "the knocker runs");
    assert!(r.is_caught_up());
    assert_eq!(r.w.node.journal_pending().unwrap(), []);
    assert_eq!(status(&r), [[SqlValue::Text("joined".into())]]);
    assert_eq!(r.told("joined"), 1);
    assert_eq!(r.told("message_failed") + r.told("application_gap"), 0);
}

/// A join that never works is tried for as long as before, however often the
/// node connects meanwhile, and its human hears of it: once while it is tried,
/// and once when it is given up, with its group shown out of sync.
#[test]
fn a_join_that_never_works_is_given_up_and_told() {
    let mut r = Relayed::new();
    let mut group = r.w.ann.client.create_group("Trip", "Plan").unwrap();
    let welcome = r.joins(&mut group, "w-1", false);
    r.journals(&welcome);
    r.cant_finish(&group, &welcome, Unfinished::Lost);
    r.restart();
    for _ in 0..20 {
        r.connect();
        r.settle_for(60);
    }
    assert_eq!(r.w.node.journal_pending().unwrap().len(), 1, "too soon");
    assert_eq!(r.told("processing_failed"), 1);
    assert_eq!(r.told("message_failed"), 0);
    r.settle_for(7200);
    assert_eq!(r.w.node.journal_pending().unwrap(), []);
    assert_eq!(r.told("processing_failed"), 1);
    assert_eq!(r.told("message_failed"), 1);
    assert_eq!(r.told("out_of_sync"), 1);
    assert!(r.is_caught_up());
}

/// A join that waits for what nothing on the node does yet is never given up,
/// and its human hears of it once.
#[test]
fn a_join_nothing_finishes_yet_is_told_once_and_kept() {
    let mut r = Relayed::new();
    let mut group = r.w.ann.client.create_group("Trip", "Plan").unwrap();
    let welcome = r.joins(&mut group, "w-1", false);
    r.journals(&welcome);
    r.cant_finish(&group, &welcome, Unfinished::Knock);
    r.restart();
    r.settle_for(10_000);
    assert_eq!(r.w.node.journal_pending().unwrap().len(), 1);
    assert_eq!(r.told("processing_failed"), 1);
    assert_eq!(r.told("message_failed"), 0);
}

/// A message is held for a rejoin that the node can't record yet, and the human
/// rejoins once more: the second Welcome waits for the first, however long that
/// takes, as the message couldn't be read after it. A restart changes nothing.
#[test]
fn what_is_held_for_a_join_is_recorded_before_the_next_one() {
    for (restart, copy) in [(false, false), (false, true), (true, true)] {
        let what = format!("restart: {restart}, the relay has the first Welcome: {copy}");
        let mut r = Relayed::new();
        let mut group = r.w.another_group();
        r.falls_out_of_sync(&group);
        drop(r.removal(&mut group, "c-0"));
        let first = r.joins(&mut group, "w-1", true);
        let held = r.w.message_in(&mut group, "m-held");
        drop(r.removal(&mut group, "c-1"));
        let second = r.joins(&mut group, "w-2", true);
        let new = r.w.message_in(&mut group, "m-new");
        let sent = ids(&[&held, &new]);
        r.send(held);
        while r.deliver() {}
        r.fails = Fails::Writes;
        r.send(first);
        r.settle_for(5);
        if !copy {
            r.queued.retain(|frame| !is_welcome(frame));
        }
        r.connect();
        r.send(second);
        r.settle_for(300);
        r.fails = Fails::Nothing;
        if restart {
            r.restart();
        }
        r.send(new);
        r.settle(600, &what);
        r.has_all(&group, &sent, &what);
        r.is_up_to_date(&group, &what);
        assert_eq!(r.told("application_gap"), 0, "{what}");
    }
}

/// The first join can't be recorded for so long that the node gives up its copy
/// of the Welcome, which the relay has dropped too. The next Welcome passes that
/// join then, and the human hears once that what was held for it is lost.
#[test]
fn what_is_held_for_a_join_that_another_passes_is_told() {
    let mut r = Relayed::new();
    let mut group = r.w.another_group();
    r.falls_out_of_sync(&group);
    drop(r.removal(&mut group, "c-0"));
    let first = r.joins(&mut group, "w-1", true);
    let held = r.w.message_in(&mut group, "m-held");
    drop(r.removal(&mut group, "c-1"));
    let second = r.joins(&mut group, "w-2", true);
    let new = r.w.message_in(&mut group, "m-new");
    let (lost, sent) = (ids(&[&held]), ids(&[&new]));
    r.send(held);
    while r.deliver() {}
    r.fails = Fails::Writes;
    r.send(first);
    r.settle_for(5);
    r.queued.clear();
    r.delivered = 0;
    r.connect();
    let welcomes = |r: &Relayed| {
        let state = r.w.node.outage.state();
        state.kept.iter().filter(|k| is_welcome(&k.frame)).count()
    };
    assert_eq!(welcomes(&r), 1);
    r.w.timer.advance(KEPT_FOR);
    for _ in 0..30 {
        if welcomes(&r) > 0 {
            r.w.timer.advance(Duration::from_hours(1));
            r.settle_for(3);
        }
    }
    assert_eq!(welcomes(&r), 0, "given up");
    r.send(second);
    r.settle_for(300);
    let made = r.w.node.journal_pending().unwrap().len();
    assert_eq!(made, 2, "the core made both joins");
    r.fails = Fails::Nothing;
    r.send(new);
    r.settle(600, "healed");
    r.has_all(&group, &sent, "healed");
    r.is_up_to_date(&group, "healed");
    assert!(!r.recorded(&group).contains(&lost[0]), "it is lost");
    assert_eq!(r.told("application_gap"), 1);
    r.restart();
    r.settle(60, "restarted");
    assert_eq!(r.told("application_gap"), 1, "once");
}

/// What the random test knows of one group.
struct Told {
    group: Group,
    /// Whether the node is, or is about to be, a member.
    member: bool,
    /// Whether it ever was.
    was: bool,
    /// Every message the node was sent, in order.
    sent: Vec<String>,
    /// Its messages failed for good while its Welcomes didn't: the one case
    /// in which something may be lost.
    lossy: bool,
}

impl Relayed {
    /// The one rule: every message sent in a group is recorded once, in the
    /// order it was sent, or the human was told of a loss; and is told of
    /// none if nothing was lost.
    fn accounts_for(&self, told: &Told, what: &str) {
        let recorded = self.recorded(&told.group);
        let ours: Vec<_> = recorded
            .iter()
            .filter(|id| told.sent.contains(id))
            .collect();
        let (there, lost): (Vec<_>, Vec<_>) =
            told.sent.iter().partition(|id| recorded.contains(id));
        assert_eq!(ours, there, "{what}: once, in order");
        let sql = format!(
            "SELECT 1 FROM events WHERE type = 'application_gap' AND group_id = '{}'",
            b64(told.group.group_id())
        );
        let gaps = self.w.rows(&sql).len();
        assert_eq!(
            gaps > 0,
            !lost.is_empty(),
            "{what}: {lost:?} lost, told {gaps}"
        );
        assert!(told.lossy || lost.is_empty(), "{what}: {lost:?} lost");
    }

    /// The node is a member in sync, at the group's epoch.
    fn is_up_to_date(&self, group: &Group, what: &str) {
        let id = b64(group.group_id());
        let row = self.w.node.tx(|tx| crate::store::groups::get(tx, &id));
        let row = row.unwrap().unwrap();
        let epoch = i64::try_from(group.epoch()).unwrap();
        assert_eq!(
            (row.status.as_str(), row.out_of_sync, row.epoch),
            ("active", false, epoch),
            "{what}"
        );
    }

    /// Whether its human may accept a rejoin of the group now. One that is a
    /// member still is made to have fallen out of sync.
    fn may_rejoin(&self, group: &Group) -> bool {
        match self.status(group).as_deref() {
            Some("removed") => true,
            Some("active") => {
                self.falls_out_of_sync(group);
                true
            }
            _ => false,
        }
    }
}

/// Any order of messages, commits, removals, dropped connections, pauses of
/// seconds to minutes and failures, of a whole database or of one group's
/// rows; and of rejoins: of a group the node was removed from or fell out of
/// sync with, while its older messages are on their way, and again before the
/// Welcome of the last one came. While one group stays damaged the others are
/// served, and in the end every message is accounted for
/// ([`Relayed::accounts_for`]), also after restarts and under Welcomes that name
/// the wrong group.
///
/// `PROPTEST_CASES` is how many rounds to run, by default one for each of these
/// tests, which share them; `just nightly-outages` runs them with many seeds.
macro_rules! nothing_is_lost_in_any_order {
    ($($name:ident: $first:literal,)*) => {
        const SHARES: usize = [$($first),*].len();

        $(#[test]
        fn $name() {
            let rounds = std::env::var("PROPTEST_CASES").ok();
            let rounds = rounds.and_then(|n| n.parse().ok()).unwrap_or(SHARES);
            for round in ($first..rounds).step_by(SHARES) {
                nothing_is_lost_in(round);
            }
        })*
    };
}

nothing_is_lost_in_any_order! {
    nothing_is_lost_in_any_order_0: 0,
    nothing_is_lost_in_any_order_1: 1,
    nothing_is_lost_in_any_order_2: 2,
    nothing_is_lost_in_any_order_3: 3,
    nothing_is_lost_in_any_order_4: 4,
}

/// One round of it.
fn nothing_is_lost_in(round: usize) {
    let what = format!("seed {}, round {round}", test_seed());
    // Shown if the round fails or is stopped for taking too long.
    eprintln!("{what}");
    let dice = Dice(Rng::for_test(&format!("outage/order/{round}")));
    let mut r = Relayed::new();
    let known = |group, member| Told {
        group,
        member,
        was: member,
        sent: Vec::new(),
        lossy: false,
    };
    let mut groups = [
        known(r.w.another_group(), true),
        known(r.w.another_group(), true),
        known(r.w.ann.client.create_group("Trip", "Plan").unwrap(), false),
    ];
    // The Welcomes on their way: what the group sends after the Add may
    // come first.
    let mut late: Vec<(u64, usize, Value)> = Vec::new();
    // In every third round a Welcome may name another group.
    let lies = round % 3 == 2;
    // Only the envelope tells the group of a first join: under a wrong name
    // it waits with the named one, and either may hold up the other.
    let mut tangled = None;
    let names = groups.each_ref().map(|told| b64(told.group.group_id()));
    for step in 0..70 {
        let g = usize::try_from(dice.below(3)).unwrap();
        step_of(&mut r, &dice, (step, g), &mut groups[g], &mut late);
        if r.fails == Fails::Writes {
            // A join may get as far as the core.
            for told in &mut groups {
                told.lossy = true;
            }
        }
        if r.unlisted {
            // A step that the core did and the runtime couldn't finish is one
            // of the runtime's from here on: it can fail again and again while
            // a later Welcome of its group, still to be opened, doesn't. After
            // the 8th try the Welcome may go first, and the step's message is
            // lost. That is the case `lossy` stands for, so a loss is allowed
            // in the groups with such a step, and in no other. It must be told
            // all the same.
            for entry in r.w.node.journal_pending().unwrap() {
                let mut groups = groups.iter_mut();
                if let Some(told) = groups.find(|t| t.group.group_id() == entry.group_id) {
                    told.lossy = true;
                }
            }
        }
        if let Some((.., welcome)) = late.last_mut().filter(|_| lies && dice.one_in(4)) {
            let other = usize::try_from(dice.below(3)).unwrap();
            welcome["env"]["group_id"] = json!(names[other]);
            if r.first.as_deref() == Some(msg_id_of(welcome)) {
                tangled = (other != 2).then_some([2, other]);
            }
        }
        while let Some(at) = late.iter().position(|(at, ..)| *at <= step) {
            let (.., welcome) = late.remove(at);
            r.send(welcome);
        }
    }
    for (.., welcome) in late {
        r.send(welcome);
    }
    r.fails = Fails::Nothing;
    r.damaged.clear();
    r.unreadable = None;
    r.unknown = None;
    r.one_read = None;
    r.unlisted = false;
    r.unfinished.clear();
    let bad = usize::try_from(dice.below(3)).unwrap();
    let how = dice.below(3);
    groups[bad].lossy |= how == 2;
    r.stays_damaged(&b64(groups[bad].group.group_id()), how);
    let delayed = |g: &usize| tangled.is_some_and(|two| two.contains(g));
    let others = groups
        .iter()
        .enumerate()
        .filter(|(g, _)| *g != bad && !delayed(g));
    for (g, told) in others {
        let what = format!("{what}, group {g}, {bad} is damaged");
        r.accounts_for(told, &what);
        if told.member {
            r.is_up_to_date(&told.group, &what);
        }
    }
    let copied = !r.unwelcomed.contains(&b64(groups[bad].group.group_id()));
    if how == 2 && groups[bad].member && !delayed(&bad) && copied {
        // Only its messages fail: its Welcome got past them. A group is left
        // out here if the relay lost its copy of one of its Welcomes. The core
        // had joined by then, so the join is a step in the journal, and the
        // steps of a group are finished strictly in order: it waits for the
        // one that fails, until the database works. The checks below, once it
        // does, are for this group too.
        let group = &groups[bad].group;
        let sql = format!(
            "SELECT 1 FROM groups WHERE group_id = '{}' AND status = 'active' AND NOT out_of_sync",
            b64(group.group_id())
        );
        assert_eq!(r.w.rows(&sql).len(), 1, "{what}: {bad} is rejoined");
    }
    r.damaged.clear();
    r.unreadable = None;
    r.settle(600, &what);
    for (g, told) in groups.iter().enumerate() {
        let what = format!("{what}, group {g}");
        r.accounts_for(told, &what);
        if told.member {
            r.is_up_to_date(&told.group, &what);
        }
    }
    assert!(r.is_caught_up(), "{what}: {}", r.w.node.link.connections());
    assert!(r.w.node.outage.state().groups.is_empty(), "{what}");
}

/// One step of the random test, for the group `g`.
fn step_of(
    r: &mut Relayed,
    dice: &Dice,
    (step, g): (u64, usize),
    told: &mut Told,
    late: &mut Vec<(u64, usize, Value)>,
) {
    let id = format!("s-{step}");
    let on_its_way = late.iter().any(|(_, of, _)| *of == g);
    match dice.below(14) {
        0..=2 if told.member => {
            let frame = r.w.message_in(&mut told.group, &id);
            told.sent.extend(ids(&[&frame]));
            r.send(frame);
        }
        3 if told.member => {
            let frame = r.w.commit_in(&mut told.group, &id);
            r.send(frame);
        }
        4 if told.member && !on_its_way && dice.one_in(3) => {
            let frame = r.removal(&mut told.group, &id);
            r.send(frame);
            told.member = false;
        }
        4 | 5 if !on_its_way && (!told.was || r.may_rejoin(&told.group)) => {
            if told.member {
                let frame = r.removal(&mut told.group, &format!("r-{step}"));
                r.send(frame);
            }
            let welcome = r.joins(&mut told.group, &id, told.was);
            late.push((step + dice.below(6), g, welcome));
            (told.member, told.was) = (true, true);
        }
        6 => {
            let all = [
                Fails::Core,
                Fails::Runtime,
                Fails::Writes,
                Fails::Messages,
                Fails::Nothing,
            ];
            r.fails = all[usize::try_from(dice.below(5)).unwrap()];
        }
        7 => {
            let group = b64(told.group.group_id());
            if dice.one_in(3) {
                let fails = r.unreadable.take().is_none();
                r.unreadable = fails.then(|| (group, dice.one_in(2)));
                told.lossy |= r.unreadable.as_ref().is_some_and(|(_, welcomes)| !welcomes);
            } else if !r.damaged.remove(&group) {
                r.damaged.insert(group);
            }
        }
        8 if dice.one_in(3) => r.connect(),
        8 if dice.one_in(3) => {
            if dice.one_in(2) {
                r.loses_copies();
            }
            r.restart();
        }
        8 if dice.one_in(3) => r.unlisted = !r.unlisted,
        8 if dice.one_in(3) => {
            let kinds = [Kind::NotServed, Kind::WaitsUnbounded];
            let kind = kinds[usize::from(dice.one_in(2))];
            r.unfinished = if r.unfinished.is_empty() {
                vec![(b64(told.group.group_id()), kind)]
            } else {
                Vec::new()
            };
        }
        8 if dice.one_in(3) => {
            r.one_read = Some(usize::try_from(dice.below(12)).unwrap());
        }
        8 => {
            r.unknown = Some(Unknown {
                core: dice.one_in(2),
                saved: dice.one_in(2),
                after: usize::try_from(dice.below(4)).unwrap(),
            });
        }
        9 | 10 => {
            let pauses = [1, 5, 20, 45, 90, 150, 400];
            let pause = pauses[usize::try_from(dice.below(7)).unwrap()];
            let until = r.w.timer.now() + Duration::from_secs(pause);
            while r.w.timer.now() < until {
                r.second();
                if dice.one_in(20) {
                    r.deliver();
                }
            }
        }
        _ => {
            for _ in 0..dice.below(8) {
                r.deliver();
            }
        }
    }
}
