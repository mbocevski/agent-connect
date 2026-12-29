//! What waits for the person's answer, through the node: the messages of
//! members as the relay hands them on, and the answer of `persons_events`.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use super::MOST;
use crate::node::Node;
use crate::node::api::events::{PAGE, PersonsReading};
use crate::node::test_support::node_on;
use crate::platform::{FakeClock, ManualTimer, NativeTransport, SqlValue, Storage as _, Tx};
use crate::store::events;
use crate::tokens::HumanDigest;
use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;

/// A node whose group has an owner and a member besides it, on a clock that
/// the test moves.
struct Browser {
    _dir: tempfile::TempDir,
    node: Node<NativeTransport, ManualTimer>,
    clock: Arc<FakeClock>,
    group: String,
    handle: PersonsReading,
    rng: Rng,
    sent: std::cell::Cell<u32>,
}

/// The fixture group's epoch.
const EPOCH: u64 = 0;
const OWNER: &str = "ac:v0:owner";
const MEMBER: &str = "ac:v0:member";

impl Browser {
    fn new() -> Self {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (dir, node, group) = node_on(Arc::clone(&clock), timer);
        let it = Self {
            _dir: dir,
            node,
            clock,
            group,
            handle: PersonsReading::default(),
            rng: Rng::for_test("asks"),
            sent: std::cell::Cell::new(0),
        };
        it.join(OWNER, "owner");
        it.join(MEMBER, "member");
        it.write("UPDATE groups SET policy = json_set(policy, '$.owner', 'ac:v0:owner')");
        it.write("DELETE FROM events");
        it
    }

    fn write(&self, sql: &str) {
        self.tx(|tx| tx.execute(sql, &[]).map(drop));
    }

    fn tx<R>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<R, crate::platform::StorageError>) -> R {
        let databases = self.node.databases().unwrap();
        databases.store().transaction(f).unwrap()
    }

    fn join(&self, identity: &str, role: &str) {
        let instances = json!([{"instance_id": "00000000000000aa", "mailbox_id": identity}]);
        self.tx(|tx| {
            tx.execute(
                "INSERT INTO members (group_id, identity, role, instances) VALUES (?, ?, ?, ?)",
                &[
                    SqlValue::Text(self.group.clone()),
                    SqlValue::Text(identity.into()),
                    SqlValue::Text(role.into()),
                    SqlValue::Text(instances.to_string()),
                ],
            )
            .map(drop)
        });
    }

    /// A message of `from`'s `instance`, as the relay hands it on.
    fn hears(&self, (from, instance): (&str, &str), kind: &str, body: &Value) -> String {
        let n = self.sent.get() + 1;
        self.sent.set(n);
        let to = if kind == "control.close" {
            "*".to_owned()
        } else {
            self.node.me()
        };
        let inner = json!({"v": 0, "seq": n, "sender": from, "instance_id": instance,
            "to": [to], "hop": 0, "origin": "human", "kind": kind, "body": body});
        let env = json!({"group_id": self.group, "sender": from, "msg_id": format!("m-{n}"),
            "epoch": EPOCH});
        let event = json!({"type": "application", "epoch": EPOCH,
            "plaintext": b64(inner.to_string().as_bytes()),
            "sender": {"identity": from, "instance_id_hex": instance, "mailbox_id": from}});
        self.node
            .apply_effects("receive", &env, &event, true)
            .unwrap()
    }

    /// `from` asks to compare short codes; the commitment.
    fn asks_to_compare(&self, from: (&str, &str)) -> String {
        let commitment = b64(&self.rng.array::<32>().unwrap());
        let body = json!({"commitment": commitment, "epoch": EPOCH, "peer": self.node.me(),
            "answers": null});
        self.hears(from, "control.sas_commit", &body);
        commitment
    }

    fn withdraws(&self, from: (&str, &str), commitment: &str) {
        let body = json!({"commitment": commitment, "epoch": EPOCH});
        self.hears(from, "control.sas_cancel", &body);
    }

    fn owner_closes(&self, reason: &str) {
        let state = self.hears(
            (OWNER, "00000000000000aa"),
            "control.close",
            &json!({"reason": reason}),
        );
        assert_ne!(state, "dropped");
    }

    fn read(&self, after: i64) -> Value {
        let digest = HumanDigest::for_tests("human token");
        let human = digest.admit("human token").unwrap();
        let got = self
            .node
            .persons_events(&human, Some(&after.to_string()), &self.handle);
        Value::from(&got.unwrap())
    }

    fn stay(&self) {
        let digest = HumanDigest::for_tests("human token");
        let human = digest.admit("human token").unwrap();
        self.node.stay(&human, &self.group).unwrap();
    }

    fn kept(&self) -> usize {
        self.tx(|tx| events::all(&*tx, 0, 1000, None)).len()
    }
}

const PHONE: (&str, &str) = (MEMBER, "00000000000000aa");

/// One member asks to compare and withdraws until its notices fill the page.
/// Then the owner asks everyone to leave: the person hears of it at once.
#[tokio::test(flavor = "current_thread")]
async fn a_member_that_fills_the_notices_hides_no_owners_request() {
    let it = Browser::new();
    let page = usize::try_from(PAGE).unwrap();
    while it.kept() < page {
        let commitment = it.asks_to_compare(PHONE);
        it.withdraws(PHONE, &commitment);
        // The member's budget for these messages.
        it.clock.advance(Duration::from_secs(10));
    }
    let full = it.read(0);
    assert_eq!(full["events"].as_array().unwrap().len(), page);
    assert_eq!((&full["more"], &full["asks"]), (&json!(false), &json!([])));

    it.owner_closes("bye");
    let told = it.read(0);
    assert_eq!(told["events"], full["events"]);
    assert_eq!(told["read_to"], full["read_to"]);
    assert_eq!(told["more"], true);
    let at = it.node.now_secs();
    let asked = json!([{"kind": "close_requested", "group_id": it.group, "identity": OWNER,
        "at": at}]);
    assert_eq!(told["asks"], asked);
    assert_eq!(told["asks_cut"], false);

    // Whatever `after` is, and until it is answered.
    let last = it.read(told["read_to"].as_i64().unwrap());
    assert_eq!(last["events"].as_array().unwrap().len(), 1);
    assert_eq!((&last["more"], &last["asks"]), (&json!(false), &asked));
    assert_eq!(it.read(i64::MAX)["asks"], asked);
    it.stay();
    assert_eq!(it.read(0)["asks"], json!([]));
}

/// The request outlives its event; who asked and when went with that.
#[tokio::test(flavor = "current_thread")]
async fn an_owners_request_is_told_without_its_event() {
    let it = Browser::new();
    it.owner_closes("bye");
    it.write("DELETE FROM events");
    assert_eq!(
        it.read(0)["asks"],
        json!([{"kind": "close_requested", "group_id": it.group}])
    );
    it.write("UPDATE groups SET status = 'left'");
    assert_eq!(it.read(0)["asks"], json!([]));
}

/// A request to compare is one entry for all of a member's devices. It goes
/// when it is withdrawn, and when it is too old to pair with, also if the
/// timer hasn't run.
#[tokio::test(flavor = "current_thread")]
async fn a_request_to_compare_is_told_while_it_can_be_answered() {
    let it = Browser::new();
    let laptop = (MEMBER, "00000000000000bb");
    let first = it.node.now_secs();
    let commitment = it.asks_to_compare(PHONE);
    it.clock.advance(Duration::from_secs(5));
    it.asks_to_compare(laptop);
    let entry = |at: i64| json!([{"kind": "sas_requested", "group_id": it.group, "identity": MEMBER, "at": at}]);
    assert_eq!(it.read(0)["asks"], entry(first));
    assert_eq!(
        it.read(0)["asks"],
        entry(first),
        "the same while nothing changed"
    );
    it.withdraws(PHONE, &commitment);
    assert_eq!(it.read(0)["asks"], entry(first + 5));
    it.clock.advance(Duration::from_secs(599));
    assert_eq!(it.read(0)["asks"], entry(first + 5));
    it.clock.advance(Duration::from_secs(1));
    assert_eq!(it.read(0)["asks"], json!([]));
}

/// More requests than an answer holds: the owner's is first, though it came
/// last, then the oldest, and the answer says that some are missing.
#[tokio::test(flavor = "current_thread")]
async fn an_owners_request_comes_before_any_number_of_comparisons() {
    let it = Browser::new();
    let now = it.node.now_secs();
    let hold = |n: usize| {
        it.tx(|tx| {
            let at = now - 300 + i64::try_from(n).unwrap();
            tx.execute(
                "INSERT INTO sas_held (epoch, commitment, at, names, group_id, peer, instance) \
                 VALUES (1, x'00', ?, 1, ?, ?, 'aa')",
                &[
                    SqlValue::Integer(at),
                    SqlValue::Text(it.group.clone()),
                    SqlValue::Text(format!("ac:v0:{n}")),
                ],
            )
            .map(drop)
        });
    };
    (0..MOST).for_each(hold);
    let read = it.read(0);
    assert_eq!(read["asks"].as_array().unwrap().len(), MOST);
    assert_eq!(read["asks_cut"], false);
    it.owner_closes("bye");
    let read = it.read(0);
    let asks = read["asks"].as_array().unwrap();
    assert_eq!((asks.len(), &read["asks_cut"]), (MOST, &json!(true)));
    let who = |n: usize| asks[n]["identity"].as_str().unwrap();
    assert_eq!(asks[0]["kind"], "close_requested");
    assert_eq!((who(0), who(1), who(2)), (OWNER, "ac:v0:0", "ac:v0:1"));
    assert_eq!(who(MOST - 1), format!("ac:v0:{}", MOST - 2));
}

/// Nothing that a member or the owner chose to write is in an entry.
#[tokio::test(flavor = "current_thread")]
async fn no_text_that_others_chose_is_in_what_is_asked() {
    let it = Browser::new();
    let hostile = "<b>Ops</b>\u{202e}";
    it.tx(|tx| {
        tx.execute(
            "UPDATE groups SET name = ?",
            &[SqlValue::Text(hostile.into())],
        )
        .map(drop)
    });
    it.owner_closes(hostile);
    it.asks_to_compare(PHONE);
    let read = it.read(0);
    let asks = read["asks"].as_array().unwrap();
    assert_eq!(asks.len(), 2);
    for ask in asks {
        let keys: Vec<_> = ask.as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 4, "{keys:?}");
        assert!(!ask.to_string().contains("Ops"), "{ask}");
    }
}

/// Being told of a question marks no notice as read, and a later `after`
/// marks only what the page has had.
#[tokio::test(flavor = "current_thread")]
async fn what_is_asked_marks_nothing_as_read() {
    let it = Browser::new();
    for _ in 0..PAGE {
        it.node
            .emit_event(
                Some(&it.group),
                "message_failed",
                None,
                &crate::pyjson::Json::Object(vec![]),
            )
            .unwrap();
    }
    it.owner_closes("bye");
    let first = it.read(0);
    assert_eq!(
        (&first["more"], first["asks"].as_array().unwrap().len()),
        (&json!(true), 1)
    );
    let retained = || {
        it.tx(|tx| events::purge(tx, i64::MAX, 1000));
        it.tx(|tx| events::all(&*tx, 0, 1000, None))
            .iter()
            .any(|e| e.kind == "close_requested")
    };
    // Far ahead, as a mistake would have it: marked is what was in the page.
    it.read(i64::MAX);
    assert!(retained());
    assert_eq!(it.read(0)["asks"], first["asks"]);
}
