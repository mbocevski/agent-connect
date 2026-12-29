//! A member answers, and the node is back in the group, once, whatever fails
//! meanwhile.

use agentconnect_core::policy::Succession;
use agentconnect_core::{
    Identity, Instance, Invite, InviteLink, InviteMeta, JoinRequest, MemoryStore, Store,
};

use super::*;
use crate::journal::step;
use crate::node::test_support::node_over;
use crate::platform::Action;
use crate::platform::{KeyStore, MemoryKeyStore};

mod confirming;
mod decided;
mod doubt;
mod heard;
mod leaving;
mod removing;
mod steps;
mod telling;
mod unconfirmed;

/// When the fixture's instance was certified: a KeyPackage of an earlier time
/// would be refused.
const NOW: u64 = 1_796_216_536;

struct Member {
    client: Client<MemoryStore>,
    group: Group,
}

struct Trip {
    dir: tempfile::TempDir,
    node: Memory,
    keys: Arc<MemoryKeyStore>,
    clock: Arc<FakeClock>,
    incoming: Incoming,
    group: String,
    ann: Member,
    cat: Member,
}

fn keeping<S: Store>(client: &mut Client<S>) {
    client.list_resync_for_testing();
    client.keep_epoch_keys_for_testing(true);
    client.keep_leaf_keys_for_testing(true);
}

fn member(clock: &Arc<FakeClock>, label: &str) -> Client<MemoryStore> {
    let rng = Rng::for_test(&format!("way-back/{label}"));
    let identity = Identity::generate(&rng).unwrap();
    let instance = identity.create_instance(&rng, clock.as_ref()).unwrap();
    let mut client = Client::new(MemoryStore::new(), rng, instance, clock.clone()).unwrap();
    keeping(&mut client);
    client
}

/// `joiner` joins `ann`'s group.
fn let_in<S: Store>(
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

/// The node, Ann, who made the group, and Cat. All keep what a way back needs.
fn trip() -> Trip {
    let clock = Arc::new(FakeClock::new(Duration::from_secs(NOW)));
    let (transport, incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let keys = Arc::new(MemoryKeyStore::new());
    let (dir, node, fixture) = node_over(
        Arc::clone(&clock),
        timer,
        Arc::clone(&keys) as Arc<dyn KeyStore>,
        Arc::new(transport),
    );
    let (ann, cat) = (member(&clock, "ann"), member(&clock, "cat"));
    let mut group = ann.create_group("Trip", "Plan").unwrap();
    let (mut cats, _) = let_in(&ann, &mut group, &cat);
    let id = b64(group.group_id());
    {
        let databases = node.databases().unwrap();
        let mut core = databases.client().lock().unwrap();
        keeping(&mut core);
        let (_, commit) = let_in(&ann, &mut group, &core);
        cats.process(&cat, &commit).unwrap();
    }
    write(
        &node,
        &format!(
            "UPDATE groups SET group_id = '{id}', epoch = {} WHERE group_id = '{fixture}'",
            group.epoch()
        ),
    );
    node.transact(None, |t| crate::node::groups::refresh_view_in(t, &id))
        .unwrap();
    Trip {
        dir,
        node,
        keys,
        clock,
        incoming,
        group: id,
        ann: Member { client: ann, group },
        cat: Member {
            client: cat,
            group: cats,
        },
    }
}

/// A message of `from`, as it is sealed.
fn saying(from: &Instance) -> Vec<u8> {
    let inner = json!({"v": 0, "seq": 1, "sender": from.identity(),
        "instance_id": from.cert().instance_id_hex(), "to": ["*"], "hop": 0,
        "origin": "agent", "kind": "a2a.message", "body": {"parts": [{"text": "hello"}]}});
    inner.to_string().into_bytes()
}

impl Trip {
    /// The group moves on, and the node learns that it missed something. The
    /// commit.
    fn missed(&mut self) -> Vec<u8> {
        let ann = &mut self.ann;
        let out = ann.group.update(&ann.client).unwrap();
        ann.group
            .confirm_pending_commit(&ann.client, &out.msg_id)
            .unwrap();
        self.cat_reads(&out.commit);
        self.node
            .out_of_sync(&self.group, "queue_overflow", None, Vec::new())
            .unwrap();
        out.commit
    }

    /// Cat follows the group while she is in it.
    fn cat_reads(&mut self, commit: &[u8]) {
        let cat = &mut self.cat;
        if cat.group.is_active() {
            cat.group.process(&cat.client, commit).unwrap();
        }
    }

    /// The request that is due.
    fn asks(&self) -> Live {
        match self.node.look(&self.group, true).unwrap() {
            Found::Send(live) => live,
            Found::Wait(at) => panic!("nothing is due before {at}"),
        }
    }

    /// Ann answers `asked`: the Welcome, as the relay delivers it.
    fn answer(&mut self, asked: &Live) -> Value {
        self.answers(asked).1
    }

    /// Ann answers `asked`: her commit and the Welcome, as the relay delivers
    /// them to the node.
    fn answers(&mut self, asked: &Live) -> (Value, Value) {
        let before = self.ann.group.epoch();
        let ann = &mut self.ann;
        let epoch = u64::try_from(asked.epoch).unwrap();
        let mailbox = self.node.mailbox();
        let opened = ann
            .group
            .open_resync(&ann.client, &mailbox, epoch, &asked.ct)
            .unwrap()
            .unwrap();
        let out = ann.group.answer_resync(&ann.client, &opened).unwrap();
        ann.group
            .confirm_pending_commit(&ann.client, &out.msg_id)
            .unwrap();
        self.cat_reads(&out.commit);
        let ann = &self.ann;
        let id: [u8; 16] = ann.client.rng().array().unwrap();
        let sender = ann.client.instance().mailbox_id();
        let commit = json!({"v": 0, "kind": "commit", "msg_id": out.msg_id,
            "group_id": self.group, "epoch": before, "sender": sender,
            "routing": {"add": out.routing.add, "remove": out.routing.remove},
            "ct": b64(&out.commit)});
        let welcome = json!({"v": 0, "kind": "welcome_wrapped", "msg_id": b64(&id),
            "group_id": self.group, "epoch": ann.group.epoch(), "sender": sender,
            "ct": b64(&out.welcome.unwrap())});
        (commit, welcome)
    }

    /// Rows that wait to be sent: the agent's message, sealed before the node
    /// fell out, one of a short-code run, and a change of the group.
    fn queue_some(&self) {
        let inner = json!({"kind": "a2a.message", "body": {}});
        let sealed = json!({"inner": inner, "msg_id": "m-1", "env": {"epoch": 1}});
        let run = json!({"inner": inner, "msg_id": "m-2", "sas": {"run": "r"}});
        let change = json!({"intent": {"type": "update"}});
        for (kind, payload) in [("app", sealed), ("app", run), ("commit", change)] {
            write(
                &self.node,
                &format!(
                    "INSERT INTO outbox (kind, group_id, payload, state, created_at) \
                     VALUES ('{kind}', '{}', '{payload}', 'queued', 0)",
                    self.group
                ),
            );
        }
    }

    fn texts(&self, sql: &str) -> Vec<String> {
        query(&self.node, sql)
            .into_iter()
            .flatten()
            .map(|v| match v {
                SqlValue::Text(s) => s,
                SqlValue::Integer(n) => n.to_string(),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    /// The group that the node came back to is confirmed.
    fn confirmed(&self) {
        self.confirmed_by(false);
    }

    /// The same, by the person's word alone or by the members.
    fn confirmed_by(&self, word: bool) {
        let gid = b64_decode(&self.group, "group_id").unwrap();
        let request = {
            let databases = self.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            let group = core.load_group(&gid).unwrap().unwrap();
            group.unconfirmed(&core).unwrap().unwrap().request
        };
        let confirm = |t: &InTx<'_, _, _>| {
            let host = crate::node::groups::GroupsHost::new(t);
            host.confirm(&self.group, Some(&request), word).unwrap();
            Ok(())
        };
        self.node.transact(None, confirm).unwrap();
    }

    fn core_holds_it(&self) -> bool {
        let databases = self.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        let gid = b64_decode(&self.group, "group_id").unwrap();
        core.load_group(&gid).unwrap().is_some()
    }

    /// The node reads what the group sends now, and the others read it.
    fn talks(&mut self) {
        let databases = self.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        let gid = b64_decode(&self.group, "group_id").unwrap();
        let mut own = core.load_group(&gid).unwrap().unwrap();
        let hello = saying(self.ann.client.instance());
        let sealed = self.ann.group.seal(&self.ann.client, &hello).unwrap();
        own.process(&core, &sealed).unwrap();
        let sealed = own.seal(&core, &saying(core.instance())).unwrap();
        self.cat.group.process(&self.cat.client, &sealed).unwrap();
    }

    /// The node is back, and all that goes with it was done once.
    fn is_back(&mut self) {
        let epoch = self.ann.group.epoch().to_string();
        let group = self.texts("SELECT status, out_of_sync, epoch FROM groups");
        assert_eq!(group, ["active", "0", &epoch]);
        assert_eq!(self.texts("SELECT COUNT(*) FROM resyncs"), ["0"]);
        let members = self.texts("SELECT COUNT(*) FROM members m JOIN groups g USING (group_id)");
        assert_eq!(members, ["3"], "read anew from the core");
        let gaps = "SELECT COUNT(*) FROM events WHERE type = 'application_gap'";
        assert_eq!(self.texts(gaps), ["1"]);
        let handled = "SELECT state FROM inbox WHERE group_id IS NOT NULL";
        assert_eq!(self.texts(handled), ["done"]);
        assert_eq!(self.node.journal_pending().unwrap().len(), 0);
        assert_eq!(self.texts(RENEWS), [r#"{"intent": {"type": "update"}}"#]);
        self.talks();
    }
}

/// The node's own commits since the fixture's.
const RENEWS: &str = "SELECT payload FROM outbox WHERE kind = 'commit' AND created_at != 0";
const STATES: &str = "SELECT kind || ' ' || state FROM outbox WHERE created_at = 0 ORDER BY seq";

#[tokio::test]
async fn an_answered_request_brings_the_node_back() {
    let mut w = trip();
    w.missed();
    w.queue_some();
    let asked = w.asks();
    let welcome = w.answer(&asked);
    let of = |table: &str, w: &Trip| {
        let group = &w.group;
        w.texts(&format!(
            "SELECT identity FROM {table} WHERE group_id = '{group}' ORDER BY id"
        ))
    };
    let known = of("admissions", &w);
    let me = w.node.me();
    write(
        &w.node,
        &format!("UPDATE members SET display_name = 'Ida' WHERE identity = '{me}'"),
    );
    w.node.on_welcome_env(&welcome).unwrap();
    w.is_back();
    // The agent's message goes out sealed anew, and says that it may have
    // been sent. The rest is over.
    let rows = w.texts(STATES);
    assert_eq!(rows, ["app queued", "app failed", "commit failed"]);
    let kept = w
        .texts("SELECT payload FROM outbox WHERE created_at = 0 ORDER BY seq")
        .remove(0);
    let kept: Value = serde_json::from_str(&kept).unwrap();
    assert_eq!(kept["msg_id"], "m-1");
    assert_eq!(kept.get("env"), None);
    assert_eq!(kept[crate::store::outbox::SENT_BEFORE], true);
    let named = format!(
        "SELECT display_name FROM members JOIN groups USING (group_id) WHERE identity = '{me}'"
    );
    assert_eq!(w.texts(&named), ["Ida"]);
    // Who let whom in before says whose word confirms the group.
    assert_eq!(known.len(), 3);
    assert_eq!(of("admissions_confirmed", &w), known);
}

/// The Welcome comes again, as the relay may deliver it.
#[tokio::test]
async fn a_repeated_welcome_changes_nothing() {
    let mut w = trip();
    w.missed();
    let asked = w.asks();
    let welcome = w.answer(&asked);
    for _ in 0..2 {
        w.node.route_env(&welcome).await.unwrap();
    }
    assert_eq!(w.node.acks_sent(), 2);
    w.is_back();
}

/// The node stops at any point after the core joined: the return is finished
/// from the journal, and the Welcome, delivered again, changes nothing.
#[tokio::test]
async fn a_return_cut_off_is_finished_from_the_journal() {
    for (point, recorded, pending) in [
        ("welcome.before_core", false, 0),
        ("welcome.after_core", false, 1),
        ("welcome.in_tx", false, 1),
        ("welcome.after_tx", true, 1),
        ("welcome.after_consume", true, 0),
    ] {
        let mut w = trip();
        w.missed();
        w.queue_some();
        let asked = w.asks();
        let welcome = w.answer(&asked);
        let points = w.node.failpoints_for_tests();
        points.arm(point, Action::Error, 1).unwrap();
        w.node.route_env(&welcome).await.unwrap_err();
        assert_eq!(w.node.acks_sent(), 0, "{point}");
        let still = if recorded { "0" } else { "1" };
        assert_eq!(
            w.texts("SELECT out_of_sync FROM groups"),
            [still],
            "{point}"
        );
        assert_eq!(w.texts("SELECT COUNT(*) FROM resyncs"), [still], "{point}");
        let entries = w.node.journal_pending().unwrap();
        assert_eq!(entries.len(), pending, "{point}");
        for entry in entries {
            let step = step(&entry.key, &entry.context, entry.welcome);
            w.node.finish_entry(&entry, step).await.unwrap();
        }
        w.node.route_env(&welcome).await.unwrap();
        w.is_back();
        let rows = w.texts(STATES);
        let expected = ["app queued", "app failed", "commit failed"];
        assert_eq!(rows, expected, "{point}");
    }
}

/// A Welcome that doesn't open, or names another group, is no answer. The
/// request can still be answered.
#[tokio::test]
async fn a_welcome_that_is_no_answer_leaves_the_request() {
    let mut w = trip();
    w.missed();
    let asked = w.asks();
    let welcome = w.answer(&asked);
    let right = b64_decode(welcome["ct"].as_str().unwrap(), "ct").unwrap();
    let mut spoilt = right.clone();
    *spoilt.last_mut().unwrap() ^= 1;
    let mut other = welcome.clone();
    other["group_id"] = b64(&[7; 16]).into();
    for (what, env, ct) in [
        ("another group's", &other, &right),
        ("spoilt", &welcome, &spoilt),
    ] {
        assert_eq!(w.node.welcome_back(env, ct).unwrap(), None, "{what}");
        assert_eq!(w.texts("SELECT out_of_sync FROM groups"), ["1"], "{what}");
        assert_eq!(w.asks(), asked, "{what}");
    }
    // The core's store fails: the Welcome isn't refused, and comes again.
    let fail = agentconnect_core::failpoint::Action::Error;
    w.node
        .arm_core_for_tests("join.before_commit", fail)
        .unwrap();
    assert!(w.node.welcome_back(&welcome, &right).is_err());
    assert_eq!(w.asks(), asked);
    w.node.on_welcome_env(&welcome).unwrap();
    w.is_back();
}

/// What the group sends after the answer may come before the Welcome, so it is
/// held from the request on.
#[tokio::test]
async fn a_request_holds_what_comes_for_the_return() {
    let mut w = trip();
    w.missed();
    assert_eq!(w.node.rejoined_groups().unwrap(), Vec::<String>::new());
    let asked = w.asks();
    assert_eq!(w.node.rejoined_groups().unwrap(), [w.group.clone()]);
    let welcome = w.answer(&asked);
    w.node.on_welcome_env(&welcome).unwrap();
    assert_eq!(w.node.rejoined_groups().unwrap(), Vec::<String>::new());
}

impl Trip {
    fn replaced_at(&self) -> Option<i64> {
        let kept = self.node.tx(|tx| resyncs::get(tx, &self.group)).unwrap();
        kept.unwrap().asked.replaced_at
    }
}

/// The commit that answers comes, and no Welcome does. The node makes another
/// request ten minutes later, that names its new leaf, and is let in by it.
#[tokio::test]
async fn a_commit_without_its_welcome_brings_another_request() {
    let mut w = trip();
    w.missed();
    let asked = w.asks();
    let (commit, _) = w.answers(&asked);
    let mut others = commit.clone();
    others["routing"]["remove"] = json!([]);
    w.node.route_env(&others).await.unwrap();
    assert_eq!(w.replaced_at(), None, "another member's");
    w.node.route_env(&commit).await.unwrap();
    let at = w.node.now_secs();
    assert_eq!(w.replaced_at(), Some(at));
    w.clock.advance(Duration::from_secs(599));
    // Delivered again, it doesn't start the wait anew.
    w.node.route_env(&commit).await.unwrap();
    assert_eq!(w.replaced_at(), Some(at));
    assert_eq!(w.asks(), asked, "the same one is sent meanwhile");
    w.clock.advance(Duration::from_secs(1));
    let again = w.asks();
    assert_ne!(again.digest, asked.digest);
    let welcome = w.answer(&again);
    w.node.on_welcome_env(&welcome).unwrap();
    w.is_back();
}

/// The core can read the commit that answers, as the node has missed none
/// after all: it isn't taken for a removal. The group stays, and the Welcome
/// brings the node back.
#[tokio::test]
async fn an_answer_the_node_can_read_is_no_removal() {
    for (known_out, cut_off) in [(true, false), (false, false), (true, true)] {
        reads_its_answer(known_out, cut_off).await;
    }
}

/// `known_out`: the group's row says that it is out of sync. `cut_off`: the
/// node stops while it records the commit, so that the Welcome comes first.
async fn reads_its_answer(known_out: bool, cut_off: bool) {
    let mut w = trip();
    // Nobody else saw this commit of the node's: the request names the epoch
    // before it.
    w.node
        .out_of_sync(&w.group, "queue_overflow", None, Vec::new())
        .unwrap();
    let asked = {
        let databases = w.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        let gid = b64_decode(&w.group, "group_id").unwrap();
        let mut own = core.load_group(&gid).unwrap().unwrap();
        let out = own.update(&core).unwrap();
        own.confirm_pending_commit(&core, &out.msg_id).unwrap();
        for m in [&mut w.ann, &mut w.cat] {
            m.group.process(&m.client, &out.commit).unwrap();
        }
        own.epoch()
    };
    let epoch = i64::try_from(asked).unwrap();
    write(&w.node, &format!("UPDATE groups SET epoch = {epoch}"));
    let asked = w.asks();
    assert_eq!(asked.epoch, epoch - 1);
    let (commit, welcome) = w.answers(&asked);
    if !known_out {
        write(&w.node, "UPDATE groups SET out_of_sync = 0");
    }
    if cut_off {
        let points = w.node.failpoints_for_tests();
        points.arm("receive.in_tx", Action::Error, 1).unwrap();
        w.node.route_env(&commit).await.unwrap_err();
    } else {
        w.node.route_env(&commit).await.unwrap();
        assert_eq!(w.replaced_at(), Some(w.node.now_secs()));
    }
    assert_eq!(
        w.texts("SELECT status, out_of_sync FROM groups"),
        ["active", "1"]
    );
    let removals = "SELECT COUNT(*) FROM events WHERE type = 'removed'";
    assert_eq!(w.texts(removals), ["0"]);
    w.node.on_welcome_env(&welcome).unwrap();
    // What is left of the old membership ends nothing of the new one.
    for entry in w.node.journal_pending().unwrap() {
        let step = step(&entry.key, &entry.context, entry.welcome);
        w.node.finish_entry(&entry, step).await.unwrap();
    }
    assert_eq!(w.texts(removals), ["0"]);
    let group = w.texts("SELECT status, out_of_sync FROM groups");
    assert_eq!(group, ["active", "0"]);
    w.talks();
}

/// The relay's own notice of what was lost comes late, when the group has moved
/// on since the return: the human was told of that already.
#[tokio::test]
async fn a_late_notice_of_the_loss_isnt_told_again() {
    let mut w = trip();
    let before = w.ann.group.epoch();
    w.missed();
    let asked = w.asks();
    let welcome = w.answer(&asked);
    w.node.on_welcome_env(&welcome).unwrap();
    let ann = &mut w.ann;
    let epoch = ann.group.epoch();
    let out = ann.group.update(&ann.client).unwrap();
    ann.group
        .confirm_pending_commit(&ann.client, &out.msg_id)
        .unwrap();
    let commit = json!({"v": 0, "kind": "commit", "msg_id": out.msg_id, "group_id": w.group,
        "epoch": epoch, "sender": ann.client.instance().mailbox_id(), "ct": b64(&out.commit)});
    w.node.route_env(&commit).await.unwrap();
    let now = (epoch + 1).to_string();
    assert_eq!(w.texts("SELECT epoch FROM groups"), [now]);
    let id: [u8; 16] = w.ann.client.rng().array().unwrap();
    let notice = json!({"t": "queue_overflow", "group_id": w.group, "msg_id": b64(&id),
        "epoch": before, "lost": "application"});
    crate::receive::dispatch_frame(&w.node, &notice)
        .await
        .unwrap();
    let gaps = "SELECT COUNT(*) FROM events WHERE type = 'application_gap'";
    assert_eq!(w.texts(gaps), ["1"]);
}

/// An owner's commit would void the votes that stand for another owner: its
/// instance makes none by itself on coming back.
#[tokio::test]
async fn an_owner_that_can_be_replaced_makes_no_commit_on_coming_back() {
    for (replaceable, commits) in [(true, 0), (false, 1)] {
        let mut w = trip();
        let ann = &mut w.ann;
        let mut policy = ann.group.policy().unwrap();
        policy.admins = vec![policy.owner.clone()];
        policy.owner = w.node.me();
        policy.succession = replaceable.then_some(Succession { quorum: 1 });
        let out = ann.group.set_policy(&ann.client, &policy).unwrap();
        ann.group
            .confirm_pending_commit(&ann.client, &out.msg_id)
            .unwrap();
        w.cat.group.process(&w.cat.client, &out.commit).unwrap();
        {
            let databases = w.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            let gid = b64_decode(&w.group, "group_id").unwrap();
            let mut own = core.load_group(&gid).unwrap().unwrap();
            own.process(&core, &out.commit).unwrap();
        }
        w.missed();
        let asked = w.asks();
        let welcome = w.answer(&asked);
        w.node.on_welcome_env(&welcome).unwrap();
        assert_eq!(w.texts("SELECT out_of_sync FROM groups"), ["0"]);
        assert_eq!(w.texts(RENEWS).len(), commits, "{replaceable}");
    }
}

/// No join is pending, so held messages go. Those of a group that can still
/// answer stay, for the return, but not those of another.
#[tokio::test]
async fn what_the_group_sent_is_held_while_it_can_answer() {
    let mut w = trip();
    w.missed();
    let asked = w.asks();
    let welcome = w.answer(&asked);
    let ann = &mut w.ann;
    let hello = saying(ann.client.instance());
    let ct = ann.group.seal(&ann.client, &hello).unwrap();
    let id: [u8; 16] = ann.client.rng().array().unwrap();
    let message = json!({"v": 0, "kind": "application", "msg_id": b64(&id),
        "group_id": w.group, "epoch": ann.group.epoch(),
        "sender": ann.client.instance().mailbox_id(), "ct": b64(&ct)});
    w.node.route_env(&message).await.unwrap();
    w.node.hold("other", &message, false);
    let held = |w: &Trip| w.node.held_groups();
    assert_eq!(held(&w), [w.group.clone(), "other".into()]);
    w.node.clear_parked();
    assert_eq!(held(&w), [w.group.clone()]);
    w.node.on_welcome_env(&welcome).unwrap();
    assert_eq!(held(&w), Vec::<String>::new(), "followed after the return");
    // Nobody waits for the group any more.
    w.node.hold(&w.group, &message, false);
    w.node.clear_parked();
    assert_eq!(held(&w), Vec::<String>::new());
}

/// A group that this instance left isn't joined again, whether it ended before
/// the Welcome came or after the core joined by it, and not either if that
/// can't be recorded.
#[tokio::test]
async fn a_group_that_ended_isnt_brought_back() {
    for (cut_off, fails) in [(false, false), (true, false), (true, true)] {
        let mut w = trip();
        w.missed();
        let asked = w.asks();
        let welcome = w.answer(&asked);
        if cut_off {
            let points = w.node.failpoints_for_tests();
            points.arm("welcome.in_tx", Action::Error, 1).unwrap();
            w.node.on_welcome_env(&welcome).unwrap_err();
        }
        write(&w.node, "UPDATE groups SET status = 'left'");
        let group = w.group.clone();
        let noted = |tx: &mut dyn crate::platform::Tx| crate::node::erase::note(tx, &group, true);
        w.node.tx(noted).unwrap();
        if cut_off {
            // While the Welcome waits, it may be a new membership's.
            w.node.erase_step();
            assert!(w.core_holds_it());
            for entry in w.node.journal_pending().unwrap() {
                if fails {
                    assert!(crate::journal::fail_entry_bare(&w.node, &entry).await);
                    continue;
                }
                let step = step(&entry.key, &entry.context, entry.welcome);
                w.node.finish_entry(&entry, step).await.unwrap();
            }
        } else {
            let ct = b64_decode(welcome["ct"].as_str().unwrap(), "ct").unwrap();
            assert_eq!(w.node.welcome_back(&welcome, &ct).unwrap(), None);
        }
        assert_eq!(
            w.texts("SELECT status FROM groups"),
            ["left"],
            "{cut_off}, {fails}"
        );
        assert_eq!(w.node.journal_pending().unwrap().len(), 0, "{cut_off}");
        let gaps = "SELECT COUNT(*) FROM events WHERE type = 'application_gap'";
        assert_eq!(w.texts(gaps), ["0"], "{cut_off}");
        w.node.erase_step();
        assert!(!w.core_holds_it(), "{cut_off}");
    }
}

/// While a return waits to be finished, another Welcome under the name of its
/// own is refused. The return is finished all the same.
#[tokio::test]
async fn another_welcome_under_the_same_name_is_refused() {
    let mut w = trip();
    w.missed();
    let asked = w.asks();
    let welcome = w.answer(&asked);
    let points = w.node.failpoints_for_tests();
    points.arm("welcome.in_tx", Action::Error, 1).unwrap();
    w.node.on_welcome_env(&welcome).unwrap_err();
    let mut other = b64_decode(welcome["ct"].as_str().unwrap(), "ct").unwrap();
    *other.last_mut().unwrap() ^= 1;
    let (guard, events) = logged();
    assert_eq!(w.node.welcome_back(&welcome, &other).unwrap(), None);
    drop(guard);
    assert_eq!(*events.lock().unwrap(), ["resync_welcome_refused"]);
    w.node.on_welcome_env(&welcome).unwrap();
    w.is_back();
}
