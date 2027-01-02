//! The joiner's side on the node, with real Welcomes: an inviter's own
//! core adds the node's, from a join request the node's core made for one
//! of its pending joins.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::encoding::b64;
use agentconnect_core::{Client, Group, Identity, Invite, JoinRequest, MemoryStore};
use serde_json::json;

use super::*;
use crate::config::Config;
use crate::envelope::{self, named_id};
use crate::inbound::Kind;
use crate::node::test_support::{Native, node_on_keys, query};
use crate::platform::{KeyStore, KeyStoreError, MemoryKeyStore, SqlValue, TokioTimer};
use crate::receive::Dispatching as _;
use crate::store::invites;
use agentconnect_core::rng::Rng;

/// A keystore that can be locked, as a locked keyring is.
#[derive(Default)]
struct Lockable {
    keys: MemoryKeyStore,
    locked: AtomicBool,
    /// It reads, and can't delete.
    undeletable: AtomicBool,
}

impl KeyStore for Lockable {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
        if self.locked.load(Ordering::SeqCst) {
            return Err(KeyStoreError::Backend("locked".into()));
        }
        self.keys.get(name)
    }
    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        self.keys.put(name, secret)
    }
    fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool, KeyStoreError> {
        self.keys.put_new(name, secret)
    }
    fn delete(&self, name: &str) -> Result<bool, KeyStoreError> {
        if self.undeletable.load(Ordering::SeqCst) {
            return Err(KeyStoreError::Backend("locked".into()));
        }
        self.keys.delete(name)
    }
}

struct World {
    dir: tempfile::TempDir,
    node: Arc<Native>,
    keys: Arc<Lockable>,
    clock: Arc<FakeClock>,
}

/// A node with its knocker started (a Welcome no join opens goes to its
/// knocks, which have none waiting).
fn world() -> World {
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let keys = Arc::new(Lockable::default());
    let (dir, node, _group) = node_on_keys(
        Arc::clone(&clock),
        Arc::new(TokioTimer),
        Arc::clone(&keys) as Arc<dyn KeyStore>,
    );
    let node = Arc::new(node);
    let mut config = Config::from_tables(
        &serde_json::Map::new(),
        false,
        Path::new("/c/config.toml"),
        &std::collections::BTreeMap::new(),
    )
    .unwrap();
    config.data_dir = dir.path().to_owned();
    node.start_knocker(&config);
    World {
        dir,
        node,
        keys,
        clock,
    }
}

/// Another daemon's instance, with a group of its own.
struct Inviter {
    client: Client<MemoryStore>,
    group: Group,
}

fn inviter(w: &World, label: &str) -> Inviter {
    let rng = Rng::for_test(&format!("joiner/{label}"));
    let identity = Identity::generate(&rng).unwrap();
    let instance = identity.create_instance(&rng, w.clock.as_ref()).unwrap();
    let client = Client::new(
        MemoryStore::new(),
        Rng::for_test(&format!("joiner/{label}/client")),
        instance,
        Arc::clone(&w.clock) as Arc<dyn agentconnect_core::clock::Clock>,
    )
    .unwrap();
    let group = client.create_group("Trip", "Plan").unwrap();
    Inviter { client, group }
}

impl Inviter {
    fn invite(&self) -> Invite {
        Invite::create(
            self.client.rng(),
            self.client.clock(),
            "relay.example.org",
            Duration::from_secs(3600),
        )
        .unwrap()
    }

    /// The node's core asks to join through `invite`, and this inviter
    /// adds it: the wrapped Welcome.
    fn welcome(&mut self, w: &World, invite: &Invite) -> Vec<u8> {
        let request = {
            let databases = w.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            core.create_join_request(invite.secret(), "Bob").unwrap()
        };
        let request = JoinRequest::from_json(&request.to_json().unwrap()).unwrap();
        let verified = self
            .client
            .verify_join_request(&request, invite, &request.mailbox_id)
            .unwrap();
        let out = self
            .group
            .add_member(&self.client, &verified, invite, true)
            .unwrap();
        self.group
            .confirm_pending_commit(&self.client, &out.msg_id)
            .unwrap();
        out.welcome.unwrap()
    }

    fn env(&self, msg_id: &str, wrapped: &[u8]) -> Value {
        json!({"v": 0, "kind": "welcome_wrapped", "msg_id": named_id(msg_id),
            "sender": self.client.instance().mailbox_id(),
            "group_id": b64(self.group.group_id()), "ct": b64(wrapped)})
    }

    fn group_id(&self) -> String {
        b64(self.group.group_id())
    }
}

/// A pending join through `invite`, as accepting it leaves one: the
/// invite's metadata as shown (naming `group_name`), and its URL kept.
fn pending(w: &World, invite: &Invite, group_name: &str) {
    let id = invite.secret().id_b64();
    let meta = crate::pyjson::loads(
        json!({"invite_id": id, "group_name": group_name, "purpose": "Plan",
            "inviter_name": "Ann", "protocol": 0})
        .to_string()
        .as_bytes(),
        8,
    )
    .unwrap();
    let now = w.node.now_secs();
    w.node
        .tx(|tx| invites::add_join(tx, &id, &meta, "Bob", now))
        .unwrap();
    w.keys
        .put(&format!("join/{id}"), invite.url().as_bytes())
        .unwrap();
}

fn one(node: &Native, sql: &str) -> Vec<Vec<SqlValue>> {
    query(node, sql)
}

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.into())
}

fn join_of(w: &World, invite: &Invite) -> Vec<Vec<SqlValue>> {
    one(
        &w.node,
        &format!(
            "SELECT status, group_id FROM joins WHERE invite_id = '{}'",
            invite.secret().id_b64()
        ),
    )
}

fn events(node: &Native, kind: &str) -> Vec<Value> {
    one(
        node,
        &format!("SELECT data FROM events WHERE type = '{kind}' ORDER BY seq"),
    )
    .into_iter()
    .map(|r| match &r[0] {
        SqlValue::Text(t) => serde_json::from_str(t).unwrap(),
        other => panic!("{other:?}"),
    })
    .collect()
}

fn journal_pending(node: &Native) -> usize {
    let databases = node.databases().unwrap();
    let pending = databases
        .client()
        .lock()
        .unwrap()
        .journal_pending()
        .unwrap();
    pending.len()
}

/// A Welcome for a pending join joins its group: the group recorded from
/// the core (its members, its creator), the join over and its secret
/// gone, `joined` told, the Welcome recorded and acked and its journal
/// entry consumed. The same Welcome again is only acked: joined once.
#[tokio::test]
async fn a_welcome_for_a_pending_join_joins_its_group() {
    let w = world();
    let mut inviter = inviter(&w, "ann");
    let invite = inviter.invite();
    pending(&w, &invite, "Trip");
    let wrapped = inviter.welcome(&w, &invite);
    let env = inviter.env("w-1", &wrapped);
    let acks = w.node.acks_sent();
    w.node.route_env(&env).await.unwrap();
    let group_id = inviter.group_id();
    assert_eq!(
        one(
            &w.node,
            &format!(
                "SELECT name, purpose, status, out_of_sync FROM groups WHERE group_id = '{group_id}'"
            )
        ),
        [[
            text("Trip"),
            text("Plan"),
            text("active"),
            SqlValue::Integer(0)
        ]]
    );
    assert_eq!(join_of(&w, &invite), [[text("joined"), text(&group_id)]]);
    let secret = format!("join/{}", invite.secret().id_b64());
    assert_eq!(w.keys.get(&secret).unwrap(), None, "the secret is gone");
    assert_eq!(
        events(&w.node, "joined"),
        [json!({"invite_id": invite.secret().id_b64()})]
    );
    assert_eq!(
        one(
            &w.node,
            &format!("SELECT value FROM kv WHERE key = 'group_creator/{group_id}'")
        ),
        [[text(inviter.client.instance().identity())]]
    );
    let members = one(
        &w.node,
        &format!("SELECT identity FROM members WHERE group_id = '{group_id}' ORDER BY identity"),
    );
    assert_eq!(members.len(), 2, "the refresh read both from the core");
    assert_eq!(
        one(
            &w.node,
            &format!(
                "SELECT state FROM inbox WHERE msg_id = '{}'",
                named_id("w-1")
            )
        ),
        [[text("done")]]
    );
    assert_eq!(w.node.acks_sent(), acks + 1);
    assert_eq!(journal_pending(&w.node), 0, "consumed");

    w.node.route_env(&env).await.unwrap();
    assert_eq!(w.node.acks_sent(), acks + 2, "acked again");
    assert_eq!(events(&w.node, "joined").len(), 1, "joined once");
}

/// An adapter that accepts `text` and gives an Agent Card, never
/// delivered to.
struct Carded(String);

impl crate::delivery::Adapter for Carded {
    fn name(&self) -> &str {
        &self.0
    }
    fn deliver(
        &self,
        _: &crate::pyjson::Json,
        _: &crate::pyjson::Json,
    ) -> crate::delivery::Handover {
        quiet()
    }
    fn on_event(
        &self,
        _: Option<&crate::pyjson::Json>,
        _: &crate::emit::Event,
    ) -> crate::delivery::Handover {
        quiet()
    }
    fn withdraw(
        &self,
        _: &str,
        _: &str,
        _: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<crate::delivery::Withdrawal, crate::delivery::WithdrawRefused> {
        Ok(crate::delivery::Withdrawal::none())
    }
    fn idle(&self) -> crate::delivery::BoxFuture<()> {
        Box::pin(async {})
    }
    fn capabilities(&self) -> crate::delivery::Capabilities {
        crate::delivery::Capabilities {
            accepts: vec!["text".to_owned()],
            agent_card: Some(crate::pyjson::Json::from(&json!({
                "name": "Planner",
                "description": "Plans releases.",
                "version": "1.0.0",
                "supportedInterfaces": [{"url": "http://localhost/", "protocolBinding": "JSONRPC"}],
                "capabilities": {},
                "defaultInputModes": ["text/plain"],
                "defaultOutputModes": ["text/plain"],
                "skills": [{"id": "plan", "name": "Plan", "description": "Plans.", "tags": ["plan"]}],
            }))),
            card_expected: false,
            card_unavailable: None,
            answers: true,
        }
    }
}

fn quiet() -> crate::delivery::Handover {
    crate::delivery::Handover {
        outcome: Box::pin(async { crate::delivery::Outcome::Ack }),
        stopped: Box::pin(async {}),
    }
}

/// A join tells its group what this daemon accepts and sends its Agent
/// Card to everyone, in the join's own transaction, as `_finish_welcome`
/// does in `_apply`: both queued for the outbox with the join.
#[tokio::test]
async fn a_join_sends_its_capabilities_and_card() {
    let w = world();
    let spawn: Arc<dyn crate::platform::Spawn> = Arc::new(crate::platform::TokioSpawn::new(
        tokio::runtime::Handle::current(),
    ));
    let settings = crate::delivery::Settings {
        timeout: Duration::from_secs(10),
        retry_base: Duration::from_secs(1),
        retry_cap: Duration::from_secs(4),
        cancel_grace: Duration::from_secs(5),
    };
    let adapter = Carded(w.node.default_adapter.clone());
    w.node
        .start_adapters(vec![Arc::new(adapter)], settings, Vec::new(), &spawn)
        .unwrap();
    let mut inviter = inviter(&w, "ann");
    let invite = inviter.invite();
    pending(&w, &invite, "Trip");
    let wrapped = inviter.welcome(&w, &invite);
    w.node
        .route_env(&inviter.env("w-1", &wrapped))
        .await
        .unwrap();
    let group_id = inviter.group_id();
    let sent: Vec<(String, serde_json::Value)> = one(
        &w.node,
        &format!("SELECT kind, payload FROM outbox WHERE group_id = '{group_id}' ORDER BY seq"),
    )
    .into_iter()
    .map(|r| {
        let (SqlValue::Text(kind), SqlValue::Text(payload)) = (&r[0], &r[1]) else {
            panic!("{r:?}")
        };
        (kind.clone(), serde_json::from_str(payload).unwrap())
    })
    .collect();
    let inner: Vec<(&str, &serde_json::Value, &serde_json::Value)> = sent
        .iter()
        .map(|(kind, p)| {
            assert_eq!(kind, "app");
            (
                p["inner"]["kind"].as_str().unwrap(),
                &p["inner"]["to"],
                &p["inner"]["body"],
            )
        })
        .collect();
    assert_eq!(inner.len(), 2, "{sent:?}");
    assert_eq!(inner[0].0, crate::capabilities::CAPABILITIES);
    assert_eq!(inner[0].2["accepts"], json!(["text"]));
    assert_eq!(inner[1].0, crate::capabilities::AGENT_CARD);
    assert_eq!(inner[1].1, &json!(["*"]));
    assert_eq!(inner[1].2["name"], json!("Planner"));
}

/// A join whose capabilities can't be queued rolls back whole, as
/// `_apply` does: no group, the join still pending, `joined` untold and
/// the Welcome unacked, the core's journalled join kept. Once queueing
/// works again the journal's replay finishes it, once.
#[tokio::test]
async fn a_join_that_cant_queue_its_capabilities_rolls_back() {
    let w = world();
    let mut inviter = inviter(&w, "ann");
    let invite = inviter.invite();
    pending(&w, &invite, "Trip");
    let wrapped = inviter.welcome(&w, &invite);
    let env = inviter.env("w-1", &wrapped);
    let sql = |sql: &str| {
        w.node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
    };
    sql("ALTER TABLE outbox RENAME TO outbox_away");
    let acks = w.node.acks_sent();
    assert!(w.node.route_env(&env).await.is_err());
    let group_id = inviter.group_id();
    assert_eq!(
        one(
            &w.node,
            &format!("SELECT COUNT(*) FROM groups WHERE group_id = '{group_id}'")
        ),
        [[SqlValue::Integer(0)]],
        "no group"
    );
    assert_eq!(join_of(&w, &invite), [[text("pending"), SqlValue::Null]]);
    assert!(events(&w.node, "joined").is_empty(), "joined untold");
    assert_eq!(w.node.acks_sent(), acks, "unacked");
    assert_eq!(journal_pending(&w.node), 1, "the core's join is kept");
    sql("ALTER TABLE outbox_away RENAME TO outbox");
    w.node.replay_journal().await.unwrap();
    assert_eq!(join_of(&w, &invite), [[text("joined"), text(&group_id)]]);
    assert_eq!(events(&w.node, "joined").len(), 1);
    assert_eq!(journal_pending(&w.node), 0);
    assert_eq!(
        one(
            &w.node,
            &format!(
                "SELECT COUNT(*) FROM outbox WHERE group_id = '{group_id}' \
                 AND payload LIKE '%control.capabilities%'"
            )
        ),
        [[SqlValue::Integer(1)]],
        "the capabilities go with the join"
    );
}

/// What no pending join opens joins nothing and changes no pending join:
/// a Welcome under an invite with no pending join (unknown, or one whose
/// join is over), one under a pending join's id that its kept secret
/// doesn't open, and one tampered with. Each is recorded and acked.
#[tokio::test]
async fn a_welcome_nothing_opens_joins_nothing() {
    let w = world();
    let mut ann = inviter(&w, "ann");
    let kept = ann.invite();
    pending(&w, &kept, "Trip");
    let groups = || one(&w.node, "SELECT COUNT(*) FROM groups");
    let before = groups();
    // An invite this node has no pending join for.
    let mut bea = inviter(&w, "bea");
    let unknown = bea.invite();
    let unknown_welcome = bea.welcome(&w, &unknown);
    // An invite whose join is over.
    let mut cal = inviter(&w, "cal");
    let over = cal.invite();
    pending(&w, &over, "Trip");
    let over_welcome = cal.welcome(&w, &over);
    w.node
        .tx(|tx| invites::finish_join(tx, &over.secret().id_b64(), "failed", None))
        .unwrap();
    // A pending join whose kept URL is another invite's: its secret opens
    // nothing this invite's inviter wraps.
    let mut dee = inviter(&w, "dee");
    let wrong = dee.invite();
    pending(&w, &wrong, "Trip");
    let other = dee.invite();
    w.keys
        .put(
            &format!("join/{}", wrong.secret().id_b64()),
            other.url().as_bytes(),
        )
        .unwrap();
    let wrong_welcome = dee.welcome(&w, &wrong);
    // A Welcome for the pending join, tampered with.
    let mut tampered = ann.welcome(&w, &kept);
    tampered[20] ^= 1;
    let inviter = ann;
    let acks = w.node.acks_sent();
    for (n, wrapped) in [unknown_welcome, over_welcome, wrong_welcome, tampered]
        .iter()
        .enumerate()
    {
        let msg_id = format!("w-{n}");
        w.node
            .route_env(&inviter.env(&msg_id, wrapped))
            .await
            .unwrap();
        assert_eq!(
            one(
                &w.node,
                &format!(
                    "SELECT state FROM inbox WHERE msg_id = '{}'",
                    named_id(&msg_id)
                )
            ),
            [[text("done")]],
            "{n}"
        );
    }
    assert_eq!(w.node.acks_sent(), acks + 4);
    assert_eq!(groups(), before, "nothing joined");
    assert_eq!(join_of(&w, &kept), [[text("pending"), SqlValue::Null]]);
    assert_eq!(join_of(&w, &wrong), [[text("pending"), SqlValue::Null]]);
    assert!(
        w.keys
            .get(&format!("join/{}", kept.secret().id_b64()))
            .unwrap()
            .is_some()
    );
    assert_eq!(events(&w.node, "joined"), Vec::<Value>::new());
    assert_eq!(journal_pending(&w.node), 0, "nothing journalled");
}

/// A Welcome that opens under a pending join's secret but that the core
/// refuses (the group isn't the one shown to the human) has used the
/// KeyPackage up: the join fails, its secret goes, and `join_failed` tells
/// the error's kind, never its text. Nothing is joined.
#[tokio::test]
async fn a_welcome_the_core_refuses_fails_its_join() {
    let w = world();
    let mut inviter = inviter(&w, "ann");
    let invite = inviter.invite();
    pending(&w, &invite, "Not the group shown");
    let wrapped = inviter.welcome(&w, &invite);
    let env = inviter.env("w-1", &wrapped);
    let before = one(&w.node, "SELECT COUNT(*) FROM groups");
    w.node.route_env(&env).await.unwrap();
    assert_eq!(join_of(&w, &invite), [[text("failed"), SqlValue::Null]]);
    assert_eq!(
        w.keys
            .get(&format!("join/{}", invite.secret().id_b64()))
            .unwrap(),
        None
    );
    assert_eq!(
        events(&w.node, "join_failed"),
        [json!({"invite_id": invite.secret().id_b64(), "reason": "other"})]
    );
    assert_eq!(one(&w.node, "SELECT COUNT(*) FROM groups"), before);
    assert_eq!(
        one(
            &w.node,
            &format!(
                "SELECT state FROM inbox WHERE msg_id = '{}'",
                named_id("w-1")
            )
        ),
        [[text("done")]]
    );
}

/// A Welcome for a group id the node knows, here another group given that
/// id, fails a join that isn't a rejoin, with the reason `docs/groups.md` gives the human.
#[tokio::test]
async fn a_welcome_for_a_known_groups_id_says_so() {
    let w = world();
    let mut inviter = inviter(&w, "ann");
    let first = inviter.invite();
    pending(&w, &first, "Trip");
    let wrapped = inviter.welcome(&w, &first);
    w.node
        .route_env(&inviter.env("w-1", &wrapped))
        .await
        .unwrap();
    assert_eq!(join_of(&w, &first)[0][0], text("joined"));
    let mut other = self::inviter(&w, "bea");
    other.group = other
        .client
        .create_group_with_id_for_testing("Trip", "Plan", inviter.group.group_id())
        .unwrap();
    let again = other.invite();
    pending(&w, &again, "Trip");
    let wrapped = other.welcome(&w, &again);
    w.node.route_env(&other.env("w-2", &wrapped)).await.unwrap();
    assert_eq!(
        events(&w.node, "join_failed"),
        [json!({"invite_id": again.secret().id_b64(),
            "reason": "a Welcome for a group id already in use"})]
    );
}

/// A rejoin whose Welcome isn't the group the human named says what
/// differs: another group, the same id by another creator, or an inviter
/// the group didn't have.
#[tokio::test]
async fn a_rejoin_of_another_group_says_what_differs() {
    let mut told = Vec::new();
    for differs in ["group_id", "created_by", "inviter"] {
        let w = world();
        let mut inviter = inviter(&w, "ann");
        let invite = inviter.invite();
        pending(&w, &invite, "Trip");
        let ann = inviter.client.instance().identity().to_owned();
        let other = Identity::generate(&Rng::for_test("joiner/other"))
            .unwrap()
            .id();
        let pick = |field: &str, right: String, wrong: String| {
            if differs == field { wrong } else { right }
        };
        let target = json!({
            "group_id": pick("group_id", inviter.group_id(), b64(b"another group id")),
            "created_by": pick("created_by", ann.clone(), other.clone()),
            "roster": [pick("inviter", ann, other)],
        });
        let key = format!(
            "{}/{}",
            crate::invites::REJOIN_KEY,
            invite.secret().id_b64()
        );
        w.node
            .tx(|tx| crate::store::kv::set(tx, &key, &target.to_string()))
            .unwrap();
        let wrapped = inviter.welcome(&w, &invite);
        w.node
            .route_env(&inviter.env("w-1", &wrapped))
            .await
            .unwrap();
        assert_eq!(join_of(&w, &invite)[0][0], text("failed"), "{differs}");
        told.extend(
            events(&w.node, "join_failed")
                .into_iter()
                .map(|e| e["reason"].clone()),
        );
    }
    assert_eq!(
        told,
        [
            "rejoin mismatch: group_id",
            "rejoin mismatch: created_by",
            "rejoin mismatch: inviter"
        ]
    );
}

/// While the keystore is locked a Welcome waits, unacked, as long as that
/// lasts (never failed), and no pending join lapses meanwhile
/// (`welcome_waiting`); once it unlocks the same Welcome joins.
#[tokio::test]
async fn a_welcome_waits_while_the_keystore_is_locked() {
    let w = world();
    let mut inviter = inviter(&w, "ann");
    let invite = inviter.invite();
    pending(&w, &invite, "Trip");
    let wrapped = inviter.welcome(&w, &invite);
    let env = inviter.env("w-1", &wrapped);
    w.keys.locked.store(true, Ordering::SeqCst);
    let acks = w.node.acks_sent();
    let waits = w.node.route_env(&env).await.unwrap_err();
    assert_eq!(waits.kind, Kind::WaitsUnbounded);
    assert_eq!(w.node.acks_sent(), acks, "unacked");
    let now = w.node.now_secs().to_string();
    assert_eq!(
        one(
            &w.node,
            "SELECT value FROM kv WHERE key = 'welcome_waiting'"
        ),
        [[text(&now)]]
    );
    assert_eq!(join_of(&w, &invite), [[text("pending"), SqlValue::Null]]);
    w.keys.locked.store(false, Ordering::SeqCst);
    w.node.route_env(&env).await.unwrap();
    assert_eq!(join_of(&w, &invite)[0][0], text("joined"));
    assert_eq!(
        one(
            &w.node,
            "SELECT value FROM kv WHERE key = 'welcome_waiting'"
        ),
        [[text("")]],
        "it waits no more"
    );
    // From here on it is known who was last heard.
    let heard = one(
        &w.node,
        "SELECT value FROM kv WHERE key LIKE 'last-heard/%'",
    );
    let epoch = inviter.group.epoch();
    let begun = format!(r#"{{"since":{epoch},"missed_to":0,"heard":{{}}}}"#);
    assert_eq!(heard, [[text(&begun)]]);
}

/// While the core's store fails a Welcome waits as long as that lasts,
/// unacked, its KeyPackage unspent and its join still pending, and no
/// pending join lapses meanwhile; once the store works the same Welcome
/// joins.
#[tokio::test]
async fn a_welcome_waits_while_the_cores_store_fails() {
    use crate::inbound::Frames as _;

    let w = world();
    let mut inviter = inviter(&w, "ann");
    let invite = inviter.invite();
    pending(&w, &invite, "Trip");
    let wrapped = inviter.welcome(&w, &invite);
    let frame = serde_json::json!({"t": "deliver", "env": inviter.env("w-1", &wrapped)});
    let databases = w.node.databases().unwrap();
    let mark = "SELECT value FROM kv WHERE key = 'welcome_waiting'";
    let acks = w.node.acks_sent();
    // SQLite's codes for a disk I/O error, a damaged page and a full disk.
    for code in [10, 11, 13] {
        databases.core_faults().fail("", code);
        let waits = w.node.dispatch(&frame).await.unwrap_err();
        databases.core_faults().heal();
        assert!(waits.store_fails(), "{waits:?}");
        assert_eq!(w.node.acks_sent(), acks, "unacked");
        assert_eq!(join_of(&w, &invite), [[text("pending"), SqlValue::Null]]);
        let now = w.node.now_secs().to_string();
        assert_eq!(one(&w.node, mark), [[text(&now)]]);
    }
    assert_eq!(events(&w.node, "join_failed").len(), 0);
    w.node.dispatch(&frame).await.unwrap();
    assert_eq!(join_of(&w, &invite)[0][0], text("joined"));
    assert_eq!(one(&w.node, mark), [[text("")]], "it waits no more");
}

/// A join the core journalled but whose bookkeeping never ran (a crash
/// between the two) is finished once by the journal's replay, and the
/// Welcome redelivered after it is only acked.
#[tokio::test]
async fn a_join_the_core_journalled_is_finished_by_the_replay() {
    let w = world();
    let mut inviter = inviter(&w, "ann");
    let invite = inviter.invite();
    pending(&w, &invite, "Trip");
    let wrapped = inviter.welcome(&w, &invite);
    let env = inviter.env("w-1", &wrapped);
    {
        // What `on_welcome` does before the crash: the core's journalled
        // join, nothing recorded.
        let joiner = NodeJoiner::new(&w.node).unwrap();
        let link = InviteLink::parse(&invite.url()).unwrap();
        let pending = w.node.tx(|tx| invites::pending_joins(tx)).unwrap();
        let meta = crate::send::canonical(&pending[0].meta);
        let key =
            crate::envelope::journal_key(&crate::envelope::inbox_sender(&env), &named_id("w-1"));
        let context = crate::journal::context(&env, true, Some(&invite.secret().id_b64()), None);
        let ct = b64_decode_ct(&env);
        joiner
            .join(&link, &meta, &ct, (&key, &context), &[], None, &[])
            .unwrap();
    }
    assert_eq!(journal_pending(&w.node), 1);
    w.node.replay_journal().await.unwrap();
    assert_eq!(
        join_of(&w, &invite),
        [[text("joined"), text(&inviter.group_id())]]
    );
    assert_eq!(events(&w.node, "joined").len(), 1);
    assert_eq!(journal_pending(&w.node), 0);
    let acks = w.node.acks_sent();
    w.node.route_env(&env).await.unwrap();
    assert_eq!(w.node.acks_sent(), acks + 1);
    assert_eq!(events(&w.node, "joined").len(), 1, "finished once");
}

fn b64_decode_ct(env: &Value) -> Vec<u8> {
    agentconnect_core::encoding::b64_decode(env["ct"].as_str().unwrap(), "ct").unwrap()
}

/// Frames for a group a Welcome may be about to join are parked, unacked,
/// and follow the Welcome once it joins, in the order parked; another
/// group's stay parked.
#[tokio::test]
async fn parked_frames_follow_the_welcome_that_joins_their_group() {
    let w = world();
    let mut inviter = inviter(&w, "ann");
    let invite = inviter.invite();
    pending(&w, &invite, "Trip");
    let wrapped = inviter.welcome(&w, &invite);
    let group_id = inviter.group_id();
    let sender = inviter.client.instance().mailbox_id();
    let message = |msg_id: &str, group: &str| {
        json!({"v": 0, "kind": "application", "msg_id": named_id(msg_id), "sender": sender,
            "group_id": group, "epoch": 1, "ct": "Y3Q"})
    };
    let other = b64(&[7; 16]);
    let acks = w.node.acks_sent();
    for env in [
        message("m-1", &group_id),
        message("m-2", &other),
        message("m-3", &group_id),
    ] {
        w.node.route_env(&env).await.unwrap();
    }
    assert_eq!(w.node.acks_sent(), acks, "parked, unacked");
    w.node
        .route_env(&inviter.env("w-1", &wrapped))
        .await
        .unwrap();
    let mut followed = Vec::new();
    while let Some(frame) = crate::inbound::Frames::followup(&*w.node) {
        followed.push(frame["env"]["msg_id"].clone());
    }
    assert_eq!(followed, [json!(named_id("m-1")), json!(named_id("m-3"))]);
    w.node.release_parked(&other);
    let mut rest = Vec::new();
    while let Some(frame) = crate::inbound::Frames::followup(&*w.node) {
        rest.push(frame["env"]["msg_id"].clone());
    }
    assert_eq!(
        rest,
        [json!(named_id("m-2"))],
        "the other group's stayed parked"
    );
}

/// Frames parked while a join was pending are dropped by housekeeping once
/// no join can come any more (`expire`'s parked step), so they don't hold
/// the parking's places: a later join's own early frames are kept and
/// follow its Welcome.
#[tokio::test]
async fn parked_frames_go_once_no_join_can_come() {
    let w = world();
    let ann = inviter(&w, "ann");
    let first = ann.invite();
    pending(&w, &first, "Trip");
    let sender = ann.client.instance().mailbox_id();
    let message = |msg_id: &str, group: &str| {
        json!({"v": 0, "kind": "application", "msg_id": named_id(msg_id), "sender": sender,
            "group_id": group, "epoch": 1, "ct": "Y3Q"})
    };
    for n in 0..crate::welcome::MAX_PARKED_GROUPS {
        let group = b64(&[u8::try_from(n).unwrap() + 1; 16]);
        w.node
            .route_env(&message(&format!("m-{n}"), &group))
            .await
            .unwrap();
    }
    assert!(w.node.any_parked());
    // Housekeeping keeps them while a join may come.
    w.node.housekeep().await;
    assert!(w.node.any_parked(), "a join may still come");
    w.node
        .tx(|tx| invites::finish_join(tx, &first.secret().id_b64(), "failed", None))
        .unwrap();
    w.node.housekeep().await;
    assert!(!w.node.any_parked(), "no join can come: dropped");

    let mut bea = inviter(&w, "bea");
    let second = bea.invite();
    pending(&w, &second, "Trip");
    let wrapped = bea.welcome(&w, &second);
    w.node
        .route_env(&message("early", &bea.group_id()))
        .await
        .unwrap();
    w.node.route_env(&bea.env("w-2", &wrapped)).await.unwrap();
    let mut followed = Vec::new();
    while let Some(frame) = crate::inbound::Frames::followup(&*w.node) {
        followed.push(frame["env"]["msg_id"].clone());
    }
    assert_eq!(followed, [json!(named_id("early"))]);
}

/// A Welcome that opens under a pending join, on a store whose group ids
/// don't read (a row no daemon wrote): the groups the core is guarded by
/// can't be listed, so it fails alone before the core joins anything, and
/// the join stays pending.
#[tokio::test]
async fn a_welcome_over_a_group_id_that_doesnt_read_fails_alone() {
    let w = world();
    let mut ann = inviter(&w, "ann");
    let invite = ann.invite();
    pending(&w, &invite, "Trip");
    let wrapped = ann.welcome(&w, &invite);
    w.node
        .tx(|tx| {
            tx.execute(
                "INSERT INTO groups (group_id, name, purpose, policy, adapter, created_at, \
                 last_own_commit_at) VALUES ('not base64!', 'X', 'X', '{}', 'a2a', 0, 0)",
                &[],
            )
            .map(drop)
        })
        .unwrap();
    let failed = w
        .node
        .route_env(&ann.env("w-1", &wrapped))
        .await
        .unwrap_err();
    assert_eq!(failed.kind, Kind::Fails);
    assert_eq!(join_of(&w, &invite), [[text("pending"), SqlValue::Null]]);
    assert_eq!(journal_pending(&w.node), 0, "the core joined nothing");
}

/// A journalled join whose pending join's stored metadata isn't an object
/// (no inviter's name to read) is finished all the same by the replay.
#[tokio::test]
async fn a_join_whose_metadata_isnt_an_object_still_finishes() {
    let w = world();
    let mut ann = inviter(&w, "ann");
    let invite = ann.invite();
    pending(&w, &invite, "Trip");
    let wrapped = ann.welcome(&w, &invite);
    let env = ann.env("w-1", &wrapped);
    {
        let joiner = NodeJoiner::new(&w.node).unwrap();
        let link = InviteLink::parse(&invite.url()).unwrap();
        let pending = w.node.tx(|tx| invites::pending_joins(tx)).unwrap();
        let meta = crate::send::canonical(&pending[0].meta);
        let key =
            crate::envelope::journal_key(&crate::envelope::inbox_sender(&env), &named_id("w-1"));
        let context = crate::journal::context(&env, true, Some(&invite.secret().id_b64()), None);
        joiner
            .join(
                &link,
                &meta,
                &b64_decode_ct(&env),
                (&key, &context),
                &[],
                None,
                &[],
            )
            .unwrap();
    }
    w.node
        .tx(|tx| {
            tx.execute(
                "UPDATE joins SET meta = '[]' WHERE invite_id = ?",
                &[text(&invite.secret().id_b64())],
            )
            .map(drop)
        })
        .unwrap();
    w.node.replay_journal().await.unwrap();
    assert_eq!(join_of(&w, &invite)[0][0], text("joined"));
    assert_eq!(events(&w.node, "joined").len(), 1);
}

/// A journalled join whose group the core no longer holds can't be
/// recorded: it waits, retried, with nothing written, rather than record a
/// group the core can't serve.
#[tokio::test]
async fn a_join_whose_group_the_core_lost_waits() {
    let w = world();
    let ann = inviter(&w, "ann");
    let invite = ann.invite();
    pending(&w, &invite, "Trip");
    let env = ann.env("w-1", b"unread");
    let gone = Rng::for_test("joiner/gone").array::<16>().unwrap();
    let waits = w
        .node
        .finish_welcome(&env, &invite.secret().id_b64(), &gone, "welcome:ann")
        .unwrap_err();
    assert_eq!(waits.kind, Kind::Transient);
    assert_eq!(join_of(&w, &invite), [[text("pending"), SqlValue::Null]]);
    assert_eq!(
        one(
            &w.node,
            &format!(
                "SELECT COUNT(*) FROM inbox WHERE msg_id = '{}'",
                named_id("w-1")
            )
        ),
        [[SqlValue::Integer(0)]]
    );
}

/// A Welcome reaching a node that has stopped waits, unacked: nothing of
/// the joiner's side runs without the node's databases.
#[tokio::test]
async fn a_welcome_on_a_stopped_node_waits() {
    let w = world();
    let mut ann = inviter(&w, "ann");
    let invite = ann.invite();
    pending(&w, &invite, "Trip");
    let wrapped = ann.welcome(&w, &invite);
    let env = ann.env("w-1", &wrapped);
    let acks = w.node.acks_sent();
    w.node.stop().await;
    let waits = w.node.on_welcome_env(&env).unwrap_err();
    assert_eq!(waits.kind, Kind::Transient);
    assert_eq!(w.node.acks_sent(), acks);
}

/// At the agent's bound of pending joins, a Welcome none of them opens
/// changes none of them and raises nothing: only its own inbox row is
/// written, and it is acked.
#[tokio::test]
async fn a_welcome_matching_none_at_the_bound_writes_only_its_row() {
    let w = world();
    let ann = inviter(&w, "ann");
    for _ in 0..crate::invites::MAX_AGENT_PENDING_JOINS {
        pending(&w, &ann.invite(), "Trip");
    }
    let mut bea = inviter(&w, "bea");
    let unknown = bea.invite();
    let wrapped = bea.welcome(&w, &unknown);
    let snapshot = |w: &World| {
        (
            one(
                &w.node,
                "SELECT invite_id, status, group_id FROM joins ORDER BY invite_id",
            ),
            one(&w.node, "SELECT COUNT(*) FROM events"),
            one(&w.node, "SELECT key, value FROM kv ORDER BY key"),
            one(&w.node, "SELECT COUNT(*) FROM groups"),
        )
    };
    let before = snapshot(&w);
    let inbox = one(&w.node, "SELECT COUNT(*) FROM inbox");
    let acks = w.node.acks_sent();
    w.node.route_env(&ann.env("w-1", &wrapped)).await.unwrap();
    assert_eq!(snapshot(&w), before);
    let SqlValue::Integer(n) = inbox[0][0] else {
        panic!()
    };
    assert_eq!(
        one(&w.node, "SELECT COUNT(*) FROM inbox"),
        [[SqlValue::Integer(n + 1)]]
    );
    assert_eq!(w.node.acks_sent(), acks + 1);
}

/// An invite accepted again while its old join reads as ended keeps its
/// fresh secret, though a sweep of the ended joins' secrets runs right
/// between the secret being kept and the join being started (from another
/// thread, as the inbound worker settles a Welcome while an API request
/// accepts): the sweep waits for the join, then reads it as pending. Its
/// Welcome then joins the group. Regression: the sweep deleted the fresh
/// secret, and the Welcome matched no pending join.
#[tokio::test(flavor = "current_thread")]
async fn a_sweep_never_deletes_the_secret_of_a_join_being_started() {
    sweep_while_a_join_starts(|node| node.forget_join_secrets().is_ok()).await;
}

/// The same for the sweep of the accepts that ended in no join: this one is
/// noted, and its join isn't added yet.
#[tokio::test(flavor = "current_thread")]
async fn a_sweep_of_the_unstarted_waits_for_a_join_being_started() {
    sweep_while_a_join_starts(Native::forget_unstarted).await;
}

/// The same for a housekeeping pass over the names kept for a later
/// deletion, the earlier join's among them.
#[tokio::test(flavor = "current_thread")]
async fn a_pass_over_the_kept_secrets_waits_for_a_join_being_started() {
    sweep_while_a_join_starts(|node| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(node.housekeep());
        true
    })
    .await;
}

/// The same for the deletion right after a join ended, which another worker
/// does once the end is stored.
#[tokio::test(flavor = "current_thread")]
async fn an_ended_joins_deletion_waits_for_a_join_being_started() {
    sweep_while_a_join_starts(|node| {
        let id = query(node, "SELECT invite_id FROM joins");
        let SqlValue::Text(id) = &id[0][0] else {
            panic!("{id:?}")
        };
        node.forget_secret(&format!("join/{id}")).is_ok()
    })
    .await;
}

fn kept_names(w: &World) -> Vec<Vec<SqlValue>> {
    one(&w.node, "SELECT value FROM kv WHERE key = 'secrets/kept'")
}

/// A join ended while the keystore couldn't delete its secret, and the same
/// invite is accepted again: the inviter, the invite and the secret's name,
/// which is on the list for a later deletion.
fn accepted_again(w: &World) -> (Inviter, Invite, String) {
    use crate::invites::InviteApiHost as _;

    let inviter = inviter(w, "ann");
    let invite = inviter.invite();
    let id = invite.secret().id_b64();
    let name = format!("join/{id}");
    pending(w, &invite, "Trip");
    w.node
        .tx(|tx| invites::finish_join(tx, &id, "failed", None))
        .unwrap();
    w.keys.undeletable.store(true, Ordering::SeqCst);
    w.node.forget_secret(&name).unwrap();
    w.keys.undeletable.store(false, Ordering::SeqCst);
    assert_eq!(kept_names(w), [[text(&json!([name]).to_string())]]);
    let meta = crate::pyjson::loads(
        json!({"invite_id": id, "group_name": "Trip", "purpose": "Plan",
            "inviter_name": "Ann", "protocol": 0})
        .to_string()
        .as_bytes(),
        8,
    )
    .unwrap();
    w.node
        .invites_host()
        .start_join(&id, &invite.url(), &meta, "Bob")
        .unwrap();
    (inviter, invite, name)
}

/// An invite accepted again before its earlier join's secret could be deleted
/// keeps the secret, which has the same name, and its Welcome joins; then the
/// secret goes and nothing is left on the list. Regression: housekeeping
/// deleted it, and the Welcome matched no pending join.
#[tokio::test(flavor = "current_thread")]
async fn an_invite_accepted_again_keeps_its_secret_until_it_joins() {
    let w = world();
    let (mut inviter, invite, name) = accepted_again(&w);
    w.node.housekeep().await;
    assert!(w.keys.get(&name).unwrap().is_some(), "the join needs it");
    assert_eq!(kept_names(&w), [[text(&json!([name]).to_string())]]);

    let wrapped = inviter.welcome(&w, &invite);
    w.node
        .route_env(&inviter.env("w-1", &wrapped))
        .await
        .unwrap();
    assert_eq!(
        join_of(&w, &invite),
        [[text("joined"), text(&inviter.group_id())]]
    );
    assert!(w.keys.get(&name).unwrap().is_none());
    w.node.housekeep().await;
    assert_eq!(kept_names(&w), [[text("[]")]]);
}

/// The second join ends without a Welcome, however it does, and the keystore
/// can't delete then either: the next pass deletes the secret.
#[tokio::test(flavor = "current_thread")]
async fn the_secret_of_an_invite_accepted_again_goes_once_that_join_ended() {
    for status in ["failed", "expired", "joined"] {
        let w = world();
        let (_inviter, invite, name) = accepted_again(&w);
        w.node.housekeep().await;
        let id = invite.secret().id_b64();
        w.node
            .tx(|tx| invites::finish_join(tx, &id, status, None))
            .unwrap();
        w.keys.undeletable.store(true, Ordering::SeqCst);
        w.node.forget_secret(&name).unwrap();
        w.node.housekeep().await;
        assert!(w.keys.get(&name).unwrap().is_some(), "{status}");
        w.keys.undeletable.store(false, Ordering::SeqCst);
        w.node.housekeep().await;
        assert!(w.keys.get(&name).unwrap().is_none(), "{status}");
        assert_eq!(kept_names(&w), [[text("[]")]], "{status}");
    }
}

async fn sweep_while_a_join_starts(sweep: fn(&Native) -> bool) {
    use crate::invites::InviteApiHost as _;

    let w = world();
    let mut inviter = inviter(&w, "ann");
    let invite = inviter.invite();
    let id = invite.secret().id_b64();
    // Listed for a later deletion, for the pass that reads the list.
    w.node
        .tx(|tx| {
            let names = json!([format!("join/{id}")]).to_string();
            crate::store::kv::set(tx, "secrets/kept", &names)
        })
        .unwrap();
    // The same link's earlier join ended, and its secret went with it.
    pending(&w, &invite, "Trip");
    w.node
        .tx(|tx| invites::finish_join(tx, &id, "failed", None))
        .unwrap();
    w.keys.delete(&format!("join/{id}")).unwrap();
    let meta = crate::pyjson::loads(
        json!({"invite_id": id, "group_name": "Trip", "purpose": "Plan",
            "inviter_name": "Ann", "protocol": 0})
        .to_string()
        .as_bytes(),
        8,
    )
    .unwrap();
    let (heard, hear) = std::sync::mpsc::channel::<&'static str>();
    *crate::node::lock(&w.node.invites.hooks.blocked) = Some(heard.clone());
    let (go, start) = std::sync::mpsc::channel::<()>();
    let (told, tell) = std::sync::mpsc::channel::<&'static str>();
    *crate::node::lock(&w.node.invites.hooks.between) = Some(Box::new(move || {
        // The sweep starts now, and this waits until it either finished
        // or waits for the join being started.
        go.send(()).unwrap();
        told.send(hear.recv().unwrap()).unwrap();
    }));
    std::thread::scope(|s| {
        let node = &w.node;
        let sweeping = s.spawn(move || {
            start.recv().unwrap();
            let swept = sweep(node);
            // Heard by the hook only when the sweep didn't wait.
            let _ = heard.send("swept");
            swept
        });
        w.node
            .invites_host()
            .start_join(&id, &invite.url(), &meta, "Bob")
            .unwrap();
        assert_eq!(tell.recv().unwrap(), "blocked", "the sweep waited");
        assert!(sweeping.join().unwrap());
    });
    assert_eq!(join_of(&w, &invite), [[text("pending"), SqlValue::Null]]);
    assert!(
        w.keys.get(&format!("join/{id}")).unwrap().is_some(),
        "the fresh secret is kept"
    );
    let wrapped = inviter.welcome(&w, &invite);
    w.node
        .route_env(&inviter.env("w-1", &wrapped))
        .await
        .unwrap();
    assert_eq!(
        join_of(&w, &invite),
        [[text("joined"), text(&inviter.group_id())]]
    );
}

/// A join pending at a restart still joins: the start deletes only secrets no
/// join holds.
#[tokio::test(flavor = "current_thread")]
async fn a_join_pending_at_a_restart_still_joins() {
    use crate::invites::InviteApiHost as _;
    use crate::node::test_support::open_at_keys;
    use crate::platform::NativeTransport;

    let mut w = world();
    let mut inviter = inviter(&w, "ann");
    let invite = inviter.invite();
    let id = invite.secret().id_b64();
    let meta = crate::pyjson::loads(
        json!({"invite_id": id, "group_name": "Trip", "purpose": "Plan",
            "inviter_name": "Ann", "protocol": 0})
        .to_string()
        .as_bytes(),
        8,
    )
    .unwrap();
    w.node
        .invites_host()
        .start_join(&id, &invite.url(), &meta, "Bob")
        .unwrap();
    drop(Arc::into_inner(w.node).expect("nothing else holds the node"));
    let node = open_at_keys(
        w.dir.path(),
        Arc::clone(&w.clock),
        Arc::new(TokioTimer),
        Arc::clone(&w.keys) as Arc<dyn KeyStore>,
        Arc::new(NativeTransport::new().unwrap()),
        |_| {},
    );
    w.node = Arc::new(node.unwrap());
    w.node.recover();
    assert!(w.node.forget_unstarted());
    let wrapped = inviter.welcome(&w, &invite);
    w.node
        .route_env(&inviter.env("w-1", &wrapped))
        .await
        .unwrap();
    assert_eq!(
        join_of(&w, &invite),
        [[text("joined"), text(&inviter.group_id())]]
    );
}

/// Each (re)connect replays the journal, as `Engine._on_connected` queues
/// `REPLAY_JOURNAL`: a join the core journalled mid-run, whose Welcome the
/// relay won't deliver again (its copy expired meanwhile), is finished
/// after a reconnect, with no restart. Regression: the node replayed only
/// at its start, so such an entry waited for the next one.
#[tokio::test(flavor = "current_thread")]
async fn a_reconnect_replays_what_the_journal_holds() {
    use crate::node::outbox::tests::{next, say};
    use crate::platform::{ManualTimer, MemoryTransport, Peer, TransportError};

    async fn handshake(
        incoming: &mut tokio::sync::mpsc::UnboundedReceiver<(String, Peer)>,
        mailbox: &str,
    ) -> Peer {
        let (_, mut peer) = incoming.recv().await.unwrap();
        let nonce = Rng::for_test("joiner-reconnect")
            .array::<{ crate::relay::NONCE_LEN }>()
            .unwrap();
        say(&peer, &json!({"t": "challenge", "nonce": b64(&nonce)}));
        assert_eq!(next(&mut peer).await["t"], "auth");
        say(&peer, &json!({"t": "ready", "mailbox_id": mailbox}));
        peer
    }

    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let keys = Arc::new(Lockable::default());
    let (transport, mut incoming) =
        MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let (_dir, node, _) = crate::node::test_support::node_over(
        Arc::clone(&clock),
        Arc::clone(&timer),
        Arc::clone(&keys) as Arc<dyn KeyStore>,
        Arc::new(transport),
    );
    let node = Arc::new(node);
    let link = Arc::clone(&node.link);
    tokio::spawn(async move { link.run().await });
    let frames = tokio::sync::Mutex::new(node.take_frames().unwrap());
    let inbound = {
        let node = Arc::clone(&node);
        tokio::spawn(async move { node.inbound(&frames).await })
    };
    let peer = handshake(&mut incoming, &node.mailbox()).await;
    node.link.wait_connected().await;
    // The start's replay and the connect's are done before the entry is.
    for _ in 0..1_000 {
        tokio::task::yield_now().await;
    }

    let (id, group_id) = journalled_join(&node, &keys, &clock);
    let in_journal = || {
        let databases = node.databases().unwrap();
        let pending = databases
            .client()
            .lock()
            .unwrap()
            .journal_pending()
            .unwrap();
        pending.len()
    };
    assert_eq!(in_journal(), 1);

    // The relay goes, and comes back after the backoff.
    drop(peer);
    while timer.waiting() == 0 {
        tokio::task::yield_now().await;
    }
    timer.advance(Duration::from_secs(1));
    let _peer = handshake(&mut incoming, &node.mailbox()).await;
    for _ in 0..10_000 {
        if in_journal() == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(in_journal(), 0, "replayed on the reconnect");
    let joined = crate::node::outbox::tests::query(
        &node,
        &format!("SELECT status, group_id FROM joins WHERE invite_id = '{id}'"),
    );
    assert_eq!(joined, [[text("joined"), text(&group_id)]]);
    inbound.abort();
    node.link.stop();
}

/// What `on_welcome` does before a failure in this run, on `node`: the
/// core's journalled join through an inviter's invite, nothing recorded.
/// The invite's id and the group's.
fn journalled_join<T: crate::platform::Transport + 'static, M: crate::platform::Timer + 'static>(
    node: &Node<T, M>,
    keys: &Lockable,
    clock: &Arc<FakeClock>,
) -> (String, String) {
    let mut ann = {
        let rng = Rng::for_test("joiner/reconnect");
        let identity = Identity::generate(&rng).unwrap();
        let instance = identity.create_instance(&rng, clock.as_ref()).unwrap();
        let client = Client::new(
            MemoryStore::new(),
            Rng::for_test("joiner/reconnect/client"),
            instance,
            Arc::clone(clock) as Arc<dyn agentconnect_core::clock::Clock>,
        )
        .unwrap();
        let group = client.create_group("Trip", "Plan").unwrap();
        Inviter { client, group }
    };
    let invite = ann.invite();
    let id = invite.secret().id_b64();
    let meta = crate::pyjson::loads(
        json!({"invite_id": id, "group_name": "Trip", "purpose": "Plan",
            "inviter_name": "Ann", "protocol": 0})
        .to_string()
        .as_bytes(),
        8,
    )
    .unwrap();
    let now = node.now_secs();
    node.tx(|tx| invites::add_join(tx, &id, &meta, "Bob", now))
        .unwrap();
    keys.put(&format!("join/{id}"), invite.url().as_bytes())
        .unwrap();
    let request = {
        let databases = node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        core.create_join_request(invite.secret(), "Bob").unwrap()
    };
    let request = JoinRequest::from_json(&request.to_json().unwrap()).unwrap();
    let verified = ann
        .client
        .verify_join_request(&request, &invite, &request.mailbox_id)
        .unwrap();
    let out = ann
        .group
        .add_member(&ann.client, &verified, &invite, true)
        .unwrap();
    ann.group
        .confirm_pending_commit(&ann.client, &out.msg_id)
        .unwrap();
    let env = ann.env("w-1", &out.welcome.unwrap());
    {
        let joiner = NodeJoiner::new(node).unwrap();
        let link = InviteLink::parse(&invite.url()).unwrap();
        let pending = node.tx(|tx| invites::pending_joins(tx)).unwrap();
        let meta = crate::send::canonical(&pending[0].meta);
        let key =
            crate::envelope::journal_key(&crate::envelope::inbox_sender(&env), &named_id("w-1"));
        let context = crate::journal::context(&env, true, Some(&id), None);
        let ct = b64_decode_ct(&env);
        joiner
            .join(&link, &meta, &ct, (&key, &context), &[], None, &[])
            .unwrap();
    }
    (id, ann.group_id())
}

/// A Welcome is acked only once its journal entry is consumed (ADR-004): a
/// consume that fails, on the Welcome's first handling and again on the
/// next, which finds it recorded, leaves it for another try. Regression:
/// both dropped the failure and acked, so the entry stayed in the journal
/// until the next reconnect.
#[tokio::test(flavor = "current_thread")]
async fn a_welcome_whose_entry_isnt_consumed_isnt_acked() {
    use agentconnect_core::failpoint::Action;

    let w = world();
    let mut inviter = inviter(&w, "ann");
    let invite = inviter.invite();
    pending(&w, &invite, "Trip");
    let wrapped = inviter.welcome(&w, &invite);
    let env = inviter.env("w-1", &wrapped);
    let in_journal = || {
        let databases = w.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        core.journal_pending().unwrap().len()
    };
    for handling in ["first", "recorded"] {
        w.node
            .arm_core_for_tests("consume.before_commit", Action::Error)
            .unwrap();
        let failed = w.node.route_env(&env).await.unwrap_err();
        assert_eq!(failed.kind, Kind::Transient, "{handling}");
        assert_eq!((in_journal(), w.node.acks_sent()), (1, 0), "{handling}");
        assert_eq!(
            join_of(&w, &invite),
            [[text("joined"), text(&inviter.group_id())]]
        );
    }
    w.node.route_env(&env).await.unwrap();
    assert_eq!((in_journal(), w.node.acks_sent()), (0, 1));
}

/// While a recorded Welcome's entry can't be consumed, for however long, the
/// replay's last resort leaves its group as it is, in use or left since, and
/// nothing is acked; each failure leaves a log line that names neither the
/// message nor its sender. The entry goes with the first replay that can
/// consume it. Regression: the last resort recorded the group out of sync,
/// and active again if it had been left.
#[tokio::test(flavor = "current_thread")]
async fn an_entry_that_stays_changes_nothing_of_its_group() {
    use agentconnect_core::failpoint::Action;

    for status in ["active", "left"] {
        let records = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&records);
        let _logging = tracing::subscriber::set_default(crate::log::Collector::new(
            tracing::Level::INFO,
            move |r| sink.lock().unwrap().push(r),
        ));
        let w = world();
        let mut inviter = inviter(&w, "ann");
        let invite = inviter.invite();
        pending(&w, &invite, "Trip");
        let wrapped = inviter.welcome(&w, &invite);
        let env = inviter.env("w-1", &wrapped);
        let failpoints = |times: Option<u32>| {
            let databases = w.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            match times {
                Some(n) => core
                    .failpoints()
                    .arm("consume.before_commit", Action::Error, n)
                    .unwrap(),
                None => core.failpoints().clear(),
            }
        };
        failpoints(Some(1_000));
        w.node.route_env(&env).await.unwrap_err();
        let group = text(&inviter.group_id());
        w.node
            .tx(|tx| {
                tx.execute(
                    "UPDATE groups SET status = ? WHERE group_id = ?",
                    &[text(status), group.clone()],
                )
                .map(drop)
            })
            .unwrap();
        // Its handlings have run out: the next replay fails it alone.
        let key = envelope::journal_key(&envelope::inbox_sender(&env), &envelope::msg_id(&env));
        for _ in 0..crate::inbound::MAX_ENTRY_ATTEMPTS {
            w.node
                .tx(|tx| crate::store::attempts::attempt(tx, &key, 0))
                .unwrap();
        }
        let held = || {
            one(
                &w.node,
                "SELECT status, out_of_sync, out_of_sync_reason FROM groups \
                 WHERE group_id IN (SELECT group_id FROM joins)",
            )
        };
        let before = held();
        assert_eq!(before[0][0], text(status));
        for _ in 0..3 {
            w.node.replay_journal().await.unwrap();
            assert_eq!(held(), before, "{status}");
            assert_eq!((journal_pending(&w.node), w.node.acks_sent()), (1, 0));
        }
        failpoints(None);
        w.node.replay_journal().await.unwrap();
        assert_eq!(held(), before, "{status}");
        assert_eq!(journal_pending(&w.node), 0);
        assert_eq!(events(&w.node, "out_of_sync"), Vec::<Value>::new());
        assert_eq!(events(&w.node, "message_failed"), Vec::<Value>::new());

        let records = std::mem::take(&mut *records.lock().unwrap());
        let logged: Vec<String> = records
            .iter()
            .filter(|r| r.event == "journal_entry_unconsumed")
            .map(|r| format!("{r:?}"))
            .collect();
        assert!(logged.len() >= 4, "{logged:?}");
        for said in [envelope::msg_id(&env), envelope::inbox_sender(&env)] {
            assert!(!logged.iter().any(|l| l.contains(&said)), "{logged:?}");
        }
    }
}

/// `w`'s core has joined the inviter's group, by an invite or a knock, over
/// the row of an earlier membership with the status `old`, if any; none of
/// it is recorded here, and the join's entry waits in the journal. The
/// Welcome's envelope.
fn journalled(
    w: &World,
    inviter: &mut Inviter,
    invite: &Invite,
    by_invite: bool,
    old: Option<&str>,
) -> Value {
    let id = invite.secret().id_b64();
    pending(w, invite, "Trip");
    let wrapped = inviter.welcome(w, invite);
    let env = inviter.env("w-1", &wrapped);
    let key = envelope::journal_key(&envelope::inbox_sender(&env), &envelope::msg_id(&env));
    let context = if by_invite {
        crate::journal::context(&env, true, Some(&id), None)
    } else {
        crate::journal::context(&env, true, None, Some("a-knock"))
    };
    let meta = w.node.tx(|tx| invites::pending_joins(tx)).unwrap();
    let meta = crate::send::canonical(&meta[0].meta);
    let link = InviteLink::parse(&invite.url()).unwrap();
    NodeJoiner::new(&w.node)
        .unwrap()
        .join(&link, &meta, &wrapped, (&key, &context), &[], None, &[])
        .unwrap();
    let Some(old) = old else { return env };
    let group_id = inviter.group_id();
    let now = w.node.now_secs();
    w.node
        .tx(|tx| {
            let joined = crate::welcome::Joined {
                group_id: &group_id,
                name: "Trip",
                purpose: "Plan",
                epoch: 0,
            };
            crate::welcome::add_joined_group(tx, &joined, "", now, None)?;
            tx.execute(
                "UPDATE groups SET status = ? WHERE group_id = ?",
                &[text(old), text(&group_id)],
            )
            .map(drop)
        })
        .unwrap();
    env
}

/// Record the Welcome only as failed, as the last resort does while the
/// journal can't be read.
fn record_only_failed(w: &World, env: &Value) {
    let now = w.node.now_secs();
    let (row, msg_id) = (envelope::unchecked_sender(env), envelope::msg_id(env));
    w.node
        .tx(|tx| crate::store::inbox::record(tx, &row, &msg_id, None, "failed", now, None, None))
        .unwrap();
}

/// The group's status here, and whether it is out of sync.
fn shown(w: &World, group_id: &str) -> Vec<Vec<SqlValue>> {
    one(
        &w.node,
        &format!("SELECT status, out_of_sync FROM groups WHERE group_id = '{group_id}'"),
    )
}

/// A Welcome recorded only as failed has its join still to record: whichever
/// comes next, the last resort, a replay or a redelivery, shows the group it
/// joined out of sync, new here or, by an invite, over the row of an earlier
/// membership (a knock never joins a group with a row here). The core has
/// joined, so the human must see the group to leave it. Regression: the replay,
/// also with its tries used up, and the redelivery took the failed row for the
/// join's, and consumed the entry with the group hidden.
#[tokio::test(flavor = "current_thread")]
async fn a_join_recorded_only_as_failed_shows_its_group() {
    let mut hidden = Vec::new();
    let last_replay = "a replay with no tries left";
    for via in ["the last resort", "a replay", last_replay, "a redelivery"] {
        for by_invite in [true, false] {
            for old in [None, Some("left"), Some("removed")] {
                if !by_invite && old.is_some() {
                    continue;
                }
                let w = world();
                let mut inviter = inviter(&w, "ann");
                let invite = inviter.invite();
                let env = journalled(&w, &mut inviter, &invite, by_invite, old);
                record_only_failed(&w, &env);
                if via == last_replay {
                    let key = envelope::journal_key(
                        &envelope::inbox_sender(&env),
                        &envelope::msg_id(&env),
                    );
                    let now = w.node.now_secs();
                    for _ in 0..crate::inbound::MAX_ENTRY_ATTEMPTS {
                        w.node
                            .tx(|tx| crate::store::attempts::attempt(tx, &key, now).map(drop))
                            .unwrap();
                    }
                }
                match via {
                    "the last resort" => {
                        assert!(crate::settle::fail_bare(&*w.node, &env).await);
                    }
                    "a redelivery" => w.node.route_env(&env).await.unwrap(),
                    _ => w.node.replay_journal().await.unwrap(),
                }
                let case = format!("{via}, by an invite: {by_invite}, {old:?}");
                assert_eq!(journal_pending(&w.node), 0, "{case}");
                let held = shown(&w, &inviter.group_id());
                let over = join_of(&w, &invite)[0][0] == text("joined");
                if held != [[text("active"), SqlValue::Integer(1)]] || over != by_invite {
                    hidden.push(case);
                }
            }
        }
    }
    assert!(hidden.is_empty(), "{hidden:#?}");
}

/// A Welcome recorded as failed together with its group was shown and told
/// then. Its entry, consumed later, changes nothing: the group isn't told out
/// of sync again, nor active again once the human left it.
#[tokio::test(flavor = "current_thread")]
async fn a_failed_join_shown_already_isnt_shown_again() {
    for (via, by_invite) in [
        ("a replay", true),
        ("a replay", false),
        ("a redelivery", true),
        ("a redelivery", false),
    ] {
        for status in ["active", "left"] {
            let w = world();
            let mut inviter = inviter(&w, "ann");
            let invite = inviter.invite();
            let env = journalled(&w, &mut inviter, &invite, by_invite, None);
            let group_id = inviter.group_id();
            let joined = (
                group_id.clone(),
                by_invite.then(|| invite.secret().id_b64()),
            );
            let failure = Failure {
                kind: Kind::Fails,
                group_id: None,
                reason: "ValueError".into(),
            };
            w.node
                .fail_message(&env, &failure, None, Some(&joined), true)
                .unwrap();
            w.node
                .tx(|tx| {
                    tx.execute(
                        "UPDATE groups SET status = ? WHERE group_id = ?",
                        &[text(status), text(&group_id)],
                    )
                    .map(drop)
                })
                .unwrap();
            let told = || {
                let kinds = ["out_of_sync", "message_failed", "joined"];
                (shown(&w, &group_id), kinds.map(|k| events(&w.node, k)))
            };
            let before = told();
            assert_eq!(before.1[0].len(), 1);
            match via {
                "a replay" => w.node.replay_journal().await.unwrap(),
                _ => w.node.route_env(&env).await.unwrap(),
            }
            assert_eq!(told(), before, "{via}, by an invite: {by_invite}, {status}");
            assert_eq!(
                journal_pending(&w.node),
                0,
                "{via}, by an invite: {by_invite}, {status}"
            );
        }
    }
}

/// An invite's join that lapsed before the replay came is still one that
/// nothing recorded: the group is shown all the same.
#[tokio::test(flavor = "current_thread")]
async fn a_lapsed_join_recorded_only_as_failed_shows_its_group() {
    let w = world();
    let mut inviter = inviter(&w, "ann");
    let invite = inviter.invite();
    let env = journalled(&w, &mut inviter, &invite, true, Some("left"));
    record_only_failed(&w, &env);
    let id = invite.secret().id_b64();
    assert!(
        w.node
            .tx(|tx| invites::end_pending_join(tx, &id, "failed"))
            .unwrap()
    );
    w.node.replay_journal().await.unwrap();
    assert_eq!(
        shown(&w, &inviter.group_id()),
        [[text("active"), SqlValue::Integer(1)]]
    );
    assert_eq!(join_of(&w, &invite)[0][0], text("joined"));
    assert_eq!(journal_pending(&w.node), 0);
}

/// How the node has a group on record when its human rejoins it.
const ON_RECORD: [&str; 4] = ["none", "left", "removed", "out_of_sync"];

/// The node was in the inviter's group and isn't a working member any more:
/// `had` is how it has the group on record.
fn in_the_group_once(w: &World, inviter: &mut Inviter, had: &str) {
    let me = {
        let databases = w.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        core.instance().identity().to_owned()
    };
    let first = inviter.invite();
    pending(w, &first, "Trip");
    let wrapped = inviter.welcome(w, &first);
    take(w, &deliver(&inviter.env("w-0", &wrapped)));
    if had == "out_of_sync" {
        let sql = "UPDATE groups SET out_of_sync = 1";
        w.node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
        return;
    }
    let epoch = inviter.group.epoch();
    let out = inviter.group.remove(&inviter.client, &me).unwrap();
    inviter
        .group
        .confirm_pending_commit(&inviter.client, &out.msg_id)
        .unwrap();
    take(
        w,
        &deliver(&inviter.sent("commit", "c-0", epoch, &out.commit)),
    );
    assert_eq!(status_of(w, &inviter.group_id()).0, "removed");
    let sql = format!("UPDATE groups SET status = '{had}'");
    w.node.tx(|tx| tx.execute(&sql, &[]).map(drop)).unwrap();
}

/// A pending join that rejoins the inviter's group, as accepting its new
/// invite leaves one.
fn rejoins(w: &World, inviter: &Inviter) -> Invite {
    let invite = inviter.invite();
    pending(w, &invite, "Trip");
    let ann = inviter.client.instance().identity();
    let target = json!({"group_id": inviter.group_id(), "created_by": ann, "roster": [ann]});
    let key = format!(
        "{}/{}",
        crate::invites::REJOIN_KEY,
        invite.secret().id_b64()
    );
    w.node
        .tx(|tx| crate::store::kv::set(tx, &key, &target.to_string()))
        .unwrap();
    invite
}

/// The inviter adds the node, removing the instance it still lists first: the
/// Welcome, and what the group sent right after the Add (a message, a commit,
/// a message).
fn the_add(w: &World, inviter: &mut Inviter, invite: &Invite) -> Vec<Value> {
    let me = {
        let databases = w.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        core.instance().identity().to_owned()
    };
    if inviter
        .group
        .members()
        .unwrap()
        .iter()
        .any(|m| m.identity == me)
    {
        let out = inviter.group.remove(&inviter.client, &me).unwrap();
        inviter
            .group
            .confirm_pending_commit(&inviter.client, &out.msg_id)
            .unwrap();
    }
    let wrapped = inviter.welcome(w, invite);
    vec![
        deliver(&inviter.env("w-1", &wrapped)),
        deliver(&inviter.message("m-1")),
        deliver(&inviter.commit("c-1")),
        deliver(&inviter.message("m-2")),
    ]
}

/// The node on its way into the inviter's group, back into it unless `had`
/// is `none`, and [`the_add`].
fn on_the_way_back(w: &World, inviter: &mut Inviter, had: &str) -> (Invite, Vec<Value>) {
    let invite = if had == "none" {
        let invite = inviter.invite();
        pending(w, &invite, "Trip");
        invite
    } else {
        in_the_group_once(w, inviter, had);
        rejoins(w, inviter)
    };
    let frames = the_add(w, inviter, &invite);
    (invite, frames)
}

impl Inviter {
    fn sent(&self, kind: &str, msg_id: &str, epoch: u64, ct: &[u8]) -> Value {
        json!({"v": 0, "kind": kind, "msg_id": named_id(msg_id),
            "sender": self.client.instance().mailbox_id(), "group_id": self.group_id(),
            "epoch": epoch, "ct": b64(ct)})
    }

    fn message(&mut self, msg_id: &str) -> Value {
        let instance = self.client.instance();
        let inner = json!({"v": 0, "seq": 1, "sender": instance.identity(),
            "instance_id": instance.cert().instance_id_hex(), "to": ["*"], "hop": 0,
            "origin": "agent", "kind": "a2a.message", "body": {"parts": [{"text": msg_id}]}});
        let ct = self
            .group
            .seal(&self.client, inner.to_string().as_bytes())
            .unwrap();
        self.sent("application", msg_id, self.group.epoch(), &ct)
    }

    fn commit(&mut self, msg_id: &str) -> Value {
        let epoch = self.group.epoch();
        let out = self.group.update(&self.client).unwrap();
        self.group
            .confirm_pending_commit(&self.client, &out.msg_id)
            .unwrap();
        self.sent("commit", msg_id, epoch, &out.commit)
    }
}

fn deliver(env: &Value) -> Value {
    json!({"t": "deliver", "env": env})
}

/// The node's inbound worker handles `frame`, its pauses passing at once:
/// how many acks it sent.
fn take(w: &World, frame: &Value) -> u64 {
    use crate::backoff::Backoff;
    use crate::inbound::{Counter, Inbound};
    use crate::platform::ManualTimer;
    use std::task::{Context, Waker};

    let acks = w.node.acks_sent();
    let timer = ManualTimer::new(Arc::clone(&w.clock));
    let counter = Counter::new(&*w.node, w.clock.as_ref());
    let backoff = Backoff::new(1.0, 300.0, 2.0, Rng::for_test("joiner/take")).unwrap();
    let mut worker = Inbound::new(&*w.node, &counter, w.clock.as_ref(), &timer, backoff);
    let mut taken = std::pin::pin!(worker.take(frame.clone()));
    let mut waited = Duration::ZERO;
    while taken
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending()
    {
        assert!(waited < Duration::from_hours(1), "it never ends");
        timer.advance(Duration::from_secs(1));
        waited += Duration::from_secs(1);
    }
    w.node.acks_sent() - acks
}

fn status_of(w: &World, group_id: &str) -> (String, i64, i64) {
    let group = w
        .node
        .tx(|tx| crate::store::groups::get(tx, group_id))
        .unwrap()
        .unwrap();
    (group.status, group.out_of_sync.into(), group.epoch)
}

/// The node is in the group, in sync, and has every message sent since the
/// Add.
fn all_arrived(w: &World, inviter: &Inviter, what: &str) {
    let epoch = i64::try_from(inviter.group.epoch()).unwrap();
    assert_eq!(
        status_of(w, &inviter.group_id()),
        ("active".to_owned(), 0, epoch),
        "{what}"
    );
    for msg_id in ["m-1", "c-1", "m-2"] {
        let state = one(
            &w.node,
            &format!(
                "SELECT state FROM inbox WHERE msg_id = '{}'",
                named_id(msg_id)
            ),
        );
        assert_eq!(state.len(), 1, "{what}: {msg_id} is lost");
    }
}

/// Group traffic can reach the node before the Welcome it follows (SPEC
/// §6.3). It waits, unacked, and none of it is lost, however the node has the
/// group on record.
#[tokio::test]
async fn what_overtakes_a_welcome_isnt_lost() {
    for had in ON_RECORD {
        let w = world();
        let mut ann = inviter(&w, "ann");
        let (_, frames) = on_the_way_back(&w, &mut ann, had);
        for frame in &frames[1..] {
            assert_eq!(take(&w, frame), 0, "{had}: acked before the Welcome");
        }
        assert_eq!(take(&w, &frames[0]), 4, "{had}");
        all_arrived(&w, &ann, had);
    }
}

/// The same for what follows a Welcome given up while a database fails or
/// the keystore is locked.
#[tokio::test]
async fn what_follows_a_welcome_given_up_isnt_lost() {
    for fails in ["database", "keystore"] {
        for had in ON_RECORD {
            let what = format!("{fails}, {had}");
            let w = world();
            let mut ann = inviter(&w, "ann");
            let (_, frames) = on_the_way_back(&w, &mut ann, had);
            let databases = w.node.databases().unwrap();
            if fails == "database" {
                databases.core_faults().fail("", 10);
            } else {
                w.keys.locked.store(true, Ordering::SeqCst);
            }
            // As the link marks what it delivers on a connection.
            let on = |frame: &Value, connection: u64| {
                let mut frame = frame.clone();
                frame[crate::relay::CONNECTION_KEY] = json!(connection);
                frame
            };
            let asked = || std::mem::take(&mut super::super::lock(&w.node.inbound.reconnect).asked);
            assert_eq!(take(&w, &on(&frames[0], 0)), 0, "{what}: given up");
            // Without the Welcome kept here, only a reconnect brings it back.
            assert_eq!(asked(), fails == "keystore", "{what}");
            databases.core_faults().heal();
            for frame in &frames[1..] {
                let acks = take(&w, &on(frame, 0));
                assert_eq!(acks, 0, "{what}: acked without the Welcome");
            }
            w.keys.locked.store(false, Ordering::SeqCst);
            if fails == "database" {
                // The copy kept here; what was refused is asked for again.
                assert_eq!(take(&w, &on(&frames[0], 0)), 1, "{what}");
                assert!(asked(), "{what}: the messages have to come again");
            } else {
                let _reconnected = w.node.link.connects_for_test();
                assert_eq!(take(&w, &on(&frames[0], 1)), 1, "{what}");
            }
            for frame in &frames[1..] {
                assert_eq!(take(&w, &on(frame, 1)), 1, "{what}");
            }
            all_arrived(&w, &ann, &what);
        }
    }
}

/// A node that is out of sync still gets the group's traffic while its
/// rejoin waits for the inviter: more of it than is held costs only the
/// oldest, and nothing of the old membership is told as wrong once the node
/// is in the new one.
#[tokio::test]
async fn an_old_memberships_traffic_doesnt_get_in_a_rejoins_way() {
    let w = world();
    let mut ann = inviter(&w, "ann");
    in_the_group_once(&w, &mut ann, "out_of_sync");
    let invite = rejoins(&w, &ann);
    // The node missed a commit, so what follows is from an epoch ahead.
    let _missed = ann.commit("missed");
    let cat = inviter(&w, "cat");
    let theirs = ann.invite();
    let request = cat
        .client
        .create_join_request(theirs.secret(), "Cat")
        .unwrap();
    let request = JoinRequest::from_json(&request.to_json().unwrap()).unwrap();
    let verified = ann
        .client
        .verify_join_request(&request, &theirs, &request.mailbox_id)
        .unwrap();
    let out = ann
        .group
        .add_member(&ann.client, &verified, &theirs, true)
        .unwrap();
    ann.group
        .confirm_pending_commit(&ann.client, &out.msg_id)
        .unwrap();
    let meta = agentconnect_core::InviteMeta::expected(theirs.secret().id(), "Trip", "Plan");
    let mut cats = cat
        .client
        .join_from_wrapped_welcome(theirs.secret(), &meta, &out.welcome.unwrap())
        .unwrap();
    let leaves = cats.propose_leave(&cat.client).unwrap();
    let mut proposal = ann.sent("proposal", "old-p", ann.group.epoch(), &leaves);
    proposal["sender"] = json!(cat.client.instance().mailbox_id());

    let old = ann.message("old");
    let held = crate::welcome::MAX_PARKED_PER_GROUP;
    let mut acked = 0;
    for n in 0..held {
        let mut copy = old.clone();
        copy["msg_id"] = json!(named_id(&format!("old-{n}")));
        acked += take(&w, &deliver(&copy));
    }
    assert_eq!(acked, 0);
    assert_eq!(take(&w, &deliver(&proposal)), 1, "the oldest makes room");
    let old_commit = ann.commit("old-c");
    assert_eq!(take(&w, &deliver(&old_commit)), 1);

    let frames = the_add(&w, &mut ann, &invite);
    for frame in &frames[1..] {
        assert_eq!(take(&w, frame), 1, "the oldest makes room");
    }
    let held = u64::try_from(held).unwrap();
    assert_eq!(take(&w, &frames[0]), held + 1, "nothing is left unacked");
    all_arrived(&w, &ann, "out_of_sync");
    assert_eq!(events(&w.node, "relay_misbehaviour").len(), 0);
}

/// A rejoin ends the comparisons in the group: "same" is refused for a code
/// from before, and the member isn't verified until codes are compared again.
#[tokio::test]
async fn a_code_from_before_a_rejoin_is_refused() {
    let w = world();
    let mut ann = inviter(&w, "ann");
    let client = inviter(&w, "dan").client;
    let theirs = ann.invite();
    let request = client.create_join_request(theirs.secret(), "Dan").unwrap();
    let request = JoinRequest::from_json(&request.to_json().unwrap()).unwrap();
    let verified = ann
        .client
        .verify_join_request(&request, &theirs, &request.mailbox_id)
        .unwrap();
    let out = ann
        .group
        .add_member(&ann.client, &verified, &theirs, true)
        .unwrap();
    ann.group
        .confirm_pending_commit(&ann.client, &out.msg_id)
        .unwrap();
    let meta = agentconnect_core::InviteMeta::expected(theirs.secret().id(), "Trip", "Plan");
    let group = client
        .join_from_wrapped_welcome(theirs.secret(), &meta, &out.welcome.unwrap())
        .unwrap();
    let mut dan = Inviter { client, group };
    let mut policy = ann.group.policy().unwrap();
    policy.invite = agentconnect_core::policy::InvitePermission::Members;
    let out = ann.group.set_policy(&ann.client, &policy).unwrap();
    ann.group
        .confirm_pending_commit(&ann.client, &out.msg_id)
        .unwrap();
    dan.group.process(&dan.client, &out.commit).unwrap();
    for _ in 0..3 {
        ann.commit("missed");
    }
    in_the_group_once(&w, &mut ann, "out_of_sync");

    let proof = crate::tokens::HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    let (id, who) = (ann.group_id(), ann.client.instance());
    let shows =
        |which: &str| crate::node::sas::tests::shows_a_code(&w.node, &id, &human, who, which);
    let run = shows("before");
    let heard = format!("last-heard/{id}");
    let before = r#"{"since": 0, "missed_to": 1, "heard": {"mb": {"at": 99}}}"#;
    w.node
        .tx(|tx| crate::store::kv::set(tx, &heard, before))
        .unwrap();
    let invite = rejoins(&w, &dan);
    let known = [&dan, &ann].map(|i| i.client.instance().identity());
    let target = json!({"group_id": id, "created_by": known[1], "roster": known});
    let key = format!(
        "{}/{}",
        crate::invites::REJOIN_KEY,
        invite.secret().id_b64()
    );
    w.node
        .tx(|tx| crate::store::kv::set(tx, &key, &target.to_string()))
        .unwrap();
    let wrapped = dan.welcome(&w, &invite);
    take(&w, &deliver(&dan.env("w-1", &wrapped)));
    let epoch = i64::try_from(dan.group.epoch()).unwrap();
    assert_eq!(status_of(&w, &id), ("active".to_owned(), 0, epoch));
    // Who was heard before says nothing in the new membership.
    let heard = w.node.tx(|tx| crate::store::kv::get(tx, &heard)).unwrap();
    let heard: Value = serde_json::from_str(&heard.unwrap()).unwrap();
    assert_eq!(heard, json!({"since": epoch, "missed_to": 0, "heard": {}}));

    let ann = who.identity();
    let same = |run: &str| {
        w.node
            .verify_member(&human, &id, ann, true, (Some(run), None))
    };
    assert_eq!(same(&run).unwrap_err().code, "stale_epoch");
    let verified = format!("SELECT verified FROM members WHERE identity = '{ann}'");
    assert_eq!(one(&w.node, &verified), [[SqlValue::Integer(0)]]);
    same(&shows("after")).unwrap();
    assert_eq!(one(&w.node, &verified), [[SqlValue::Integer(1)]]);
}

/// A join of a group that the node has already, whose bookkeeping failed for
/// good: nobody counts as verified in it, and no comparison from before does,
/// neither one that is shown nor one under way. Another comparison works once
/// the group is in sync.
#[tokio::test]
async fn nobody_is_verified_after_an_unfinished_join() {
    for status in ["active", "removed"] {
        for under_way in [false, true] {
            let w = world();
            let mut ann = inviter(&w, "ann");
            in_the_group_once(&w, &mut ann, "out_of_sync");
            let sync = "UPDATE groups SET out_of_sync = 0";
            w.node.tx(|tx| tx.execute(sync, &[]).map(drop)).unwrap();
            let proof = crate::tokens::HumanDigest::for_tests("human token");
            let human = proof.admit("human token").unwrap();
            let (id, who) = (ann.group_id(), ann.client.instance());
            let ann = who.identity();
            let shows = |which: &str| {
                crate::node::sas::tests::shows_a_code(&w.node, &id, &human, who, which)
            };
            let same = |run: &str| {
                w.node
                    .verify_member(&human, &id, ann, true, (Some(run), None))
            };
            let trusted = || {
                let sql = format!(
                    "SELECT (SELECT verified FROM members WHERE identity = '{ann}'), \
                     (SELECT COUNT(*) FROM admissions WHERE identity = '{ann}' AND confirmed)"
                );
                one(&w.node, &sql).remove(0)
            };
            let answered = shows("answered");
            same(&answered).unwrap();
            assert_eq!(trusted(), [SqlValue::Integer(1), SqlValue::Integer(1)]);
            let run = if under_way {
                let view = w.node.sas_start(&human, &id, ann, None, false).unwrap();
                Value::from(&view)["run"].as_str().unwrap().to_owned()
            } else {
                shows("shown")
            };

            let ended = "UPDATE groups SET status = ?";
            w.node
                .tx(|tx| tx.execute(ended, &[text(status)]).map(drop))
                .unwrap();
            w.node
                .transact(None, |t| w.node.joined_out_of_sync(t, &id, None))
                .unwrap();
            let at = format!("{status}, under way: {under_way}");
            assert_eq!(status_of(&w, &id).0, "active", "{at}");
            assert_eq!(
                trusted(),
                [SqlValue::Integer(0), SqlValue::Integer(0)],
                "{at}"
            );
            if under_way {
                let view = Value::from(&w.node.sas_run(&human, &id, &run).unwrap());
                assert_eq!(view["state"], "aborted", "{at}");
            }
            // Without a code, there was nothing to answer.
            let code = if under_way { "not_done" } else { "stale_epoch" };
            assert_eq!(same(&run).unwrap_err().code, code, "{at}");
            assert!(same(&answered).is_err(), "{at}");
            for table in ["sas_held", "sas_sent", "sas_answered"] {
                let left = one(&w.node, &format!("SELECT COUNT(*) FROM {table}"));
                assert_eq!(left, [[SqlValue::Integer(0)]], "{at}: {table}");
            }
            assert_eq!(
                trusted(),
                [SqlValue::Integer(0), SqlValue::Integer(0)],
                "{at}"
            );

            w.node.tx(|tx| tx.execute(sync, &[]).map(drop)).unwrap();
            same(&shows("after")).unwrap();
            assert_eq!(
                trusted(),
                [SqlValue::Integer(1), SqlValue::Integer(1)],
                "{at}"
            );
        }
    }
}

/// Anybody can send for a group this node has no record of, and while a join
/// is pending that is held as well. It takes no place and no room from the
/// group that is rejoined.
#[tokio::test]
async fn others_messages_take_no_place_from_a_rejoin() {
    for (had, flood) in [
        ("removed", "groups"),
        ("out_of_sync", "groups"),
        ("out_of_sync", "bytes"),
    ] {
        let what = format!("{had}, {flood}");
        let w = world();
        let mut ann = inviter(&w, "ann");
        let (_, frames) = on_the_way_back(&w, &mut ann, had);
        let stranger = inviter(&w, "stranger");
        let unknown = |n: usize, group: usize, ct: usize| {
            let mut env = stranger.sent("application", &format!("x-{n}"), 1, b"");
            env["group_id"] = json!(b64(&[u8::try_from(group).unwrap(); 16]));
            env["ct"] = json!("A".repeat(ct));
            deliver(&env)
        };
        if flood == "groups" {
            for n in 0..crate::welcome::MAX_PARKED_GROUPS {
                assert_eq!(take(&w, &unknown(n, n, 4)), 0, "{what}");
            }
        } else {
            // Full but for less than the big message below. Handled like the
            // first, the others would take seconds: they go where it went.
            let half = crate::relay::MAX_FRAME / 8 * 4 - 1024;
            let first = unknown(0, 1, half);
            assert_eq!(take(&w, &first), 0, "{what}");
            let group = first["env"]["group_id"].as_str().unwrap();
            assert!(w.node.is_held(group, &first), "{what}");
            for n in 1..32 {
                let next = unknown(n, 1, half);
                w.node.park(group, &next["env"]);
                assert!(w.node.is_held(group, &next), "{what}: {n}");
            }
            let more = unknown(32, 1, 400_000);
            assert_eq!(take(&w, &more), 0, "{what}");
            assert!(!w.node.is_held(group, &more), "{what}: it is full");
        }
        for frame in &frames[1..] {
            assert_eq!(take(&w, frame), 0, "{what}");
        }
        let mut big = ann.message("big");
        big["ct"] = json!("A".repeat(400_000));
        assert_eq!(take(&w, &deliver(&big)), 0, "{what}: nothing goes for it");
        assert_eq!(take(&w, &frames[0]), 5, "{what}: all were held");
        all_arrived(&w, &ann, &what);
    }
}

/// More than is held, sent since the Add, costs the oldest: that is told as
/// what a relay's full queue dropped is. The conversation has a gap, or, with
/// a commit gone, the group is out of sync.
#[tokio::test]
async fn what_the_new_membership_misses_is_told() {
    for lost in ["message", "commit"] {
        let w = world();
        let mut ann = inviter(&w, "ann");
        let (_, frames) = on_the_way_back(&w, &mut ann, "out_of_sync");
        let since = if lost == "message" { 1 } else { 2 };
        for frame in &frames[1..] {
            assert_eq!(take(&w, frame), 0);
        }
        let fill = crate::welcome::MAX_PARKED_PER_GROUP - 3 + since;
        for n in 0..fill {
            take(&w, &deliver(&ann.message(&format!("more-{n}"))));
        }
        take(&w, &frames[0]);
        let gaps = events(&w.node, "application_gap");
        assert_eq!(gaps.len(), 1, "{lost}");
        assert_eq!(gaps[0]["msg_id"], json!(named_id("m-1")), "{lost}");
        let (status, out_of_sync, _) = status_of(&w, &ann.group_id());
        assert_eq!(
            (status.as_str(), out_of_sync),
            ("active", i64::from(lost == "commit"))
        );
        let marks = events(&w.node, "out_of_sync");
        let reasons: Vec<_> = marks.iter().map(|e| e["reason"].clone()).collect();
        let expected: &[Value] = if lost == "commit" {
            &[json!("queue_overflow")]
        } else {
            &[]
        };
        assert_eq!(reasons, expected);
    }
}

/// The relay's notice that `env` was dropped, the first of `lost`.
fn notice(env: &Value, lost: &str) -> Value {
    json!({"t": "queue_overflow", "group_id": env["group_id"], "msg_id": env["msg_id"],
        "epoch": env["epoch"], "lost": lost})
}

/// The node started again on the same data, as after a crash: what it held is
/// gone.
fn restarted(w: World) -> World {
    use crate::node::test_support::open_at_keys;
    use crate::platform::NativeTransport;

    let World {
        dir,
        node,
        keys,
        clock,
    } = w;
    drop(Arc::into_inner(node).expect("nothing else holds the node"));
    let node = open_at_keys(
        dir.path(),
        Arc::clone(&clock),
        Arc::new(TokioTimer),
        Arc::clone(&keys) as Arc<dyn KeyStore>,
        Arc::new(NativeTransport::new().unwrap()),
        |_| {},
    );
    let node = Arc::new(node.unwrap());
    node.recover();
    World {
        dir,
        node,
        keys,
        clock,
    }
}

/// How often the human was told of a gap, and whether the group is out of sync.
fn told(w: &World, group_id: &str) -> (usize, i64) {
    let gaps = events(&w.node, "application_gap").len();
    (gaps, status_of(w, group_id).1)
}

/// A message or a commit sent after the Add is lost at the relay, whose notice
/// of it comes before the Welcome. It waits, unacked, however the node has the
/// group on record, also over a restart and behind more messages than are held,
/// and counts once the node is in the group. Regression: it was acked at once, and
/// the group seemed in sync without the commit.
#[tokio::test]
async fn a_notice_that_overtakes_a_welcome_counts_after_it() {
    for had in ON_RECORD {
        for lost in ["handshake", "application"] {
            for again in [false, true] {
                let what = format!("{had}, {lost}, restarted: {again}");
                let mut w = world();
                let mut ann = inviter(&w, "ann");
                let (_, frames) = on_the_way_back(&w, &mut ann, had);
                let dropped = &frames[if lost == "handshake" { 2 } else { 1 }];
                let notice = notice(&dropped["env"], lost);
                assert_eq!(take(&w, &notice), 0, "{what}: acked");
                if had == "out_of_sync" && lost == "handshake" {
                    for n in 0..=crate::welcome::MAX_PARKED_PER_GROUP {
                        take(&w, &deliver(&ann.message(&format!("more-{n}"))));
                    }
                }
                if again {
                    w = restarted(w);
                    assert_eq!(take(&w, &notice), 0, "{what}: acked");
                }
                assert_eq!(take(&w, &notice), 0, "{what}: held once");
                let gaps = events(&w.node, "application_gap").len();
                assert_eq!(gaps, 0, "{what}: told too early");
                assert!(take(&w, &frames[0]) >= 2, "{what}");
                // The oldest messages went for the newer ones, before a restart.
                let gone = had == "out_of_sync" && !again;
                let expected = if lost == "handshake" {
                    (usize::from(gone), 1)
                } else {
                    (1, 0)
                };
                assert_eq!(told(&w, &ann.group_id()), expected, "{what}");
            }
        }
    }
}

/// A notice from before the epoch that the Welcome gives changes nothing in the
/// new membership, nor does one of an application message sent just before the
/// Add stay untold: the relay may have dropped others since. One whose epoch
/// isn't known counts as new. It is the same if the Welcome fails once the join
/// is recorded, and housekeeping, which finds no join pending any more, comes
/// before its next try.
#[tokio::test]
async fn a_held_notice_is_judged_by_its_epoch() {
    let cases = ON_RECORD.map(|had| [(had, false), (had, true)]);
    for (had, fails) in cases.into_iter().flatten() {
        for (lost, back, expected) in [
            ("handshake", Some(1), (0, 0)),
            ("handshake", Some(0), (0, 1)),
            ("handshake", None, (0, 1)),
            ("application", Some(1), (1, 0)),
            ("application", None, (1, 0)),
        ] {
            let what = format!("{had}, {lost}, {back:?}, fails: {fails}");
            let w = world();
            let mut ann = inviter(&w, "ann");
            let (_, frames) = on_the_way_back(&w, &mut ann, had);
            let mut notice = notice(&frames[1]["env"], lost);
            let joined = notice["epoch"].as_u64().unwrap();
            notice["epoch"] = back.map_or(json!("no epoch"), |back| json!(joined - back));
            take(&w, &notice);
            if fails {
                w.node
                    .failpoints_for_tests()
                    .arm("welcome.after_tx", crate::platform::Action::Error, 1)
                    .unwrap();
                w.node.route_env(&frames[0]["env"]).await.unwrap_err();
                w.node.housekeep().await;
            }
            take(&w, &frames[0]);
            let (gaps, out_of_sync) = told(&w, &ann.group_id());
            assert_eq!((gaps, out_of_sync), expected, "{what}");
        }
    }
}

/// A message that the old membership missed, sent after the epoch the node holds
/// and well before the Add, is told once after the rejoin, however many notices
/// there are. A lost commit of then changes nothing.
#[tokio::test]
async fn a_loss_of_the_old_membership_is_told_after_the_rejoin() {
    for had in &ON_RECORD[1..] {
        let w = world();
        let mut ann = inviter(&w, "ann");
        in_the_group_once(&w, &mut ann, had);
        let invite = rejoins(&w, &ann);
        let _ = ann.commit("missed-1");
        let lost = [ann.message("lost-1"), ann.message("lost-2")];
        let commit = ann.commit("missed-2");
        let _ = ann.commit("missed-3");
        let frames = the_add(&w, &mut ann, &invite);
        for env in &lost {
            assert_eq!(take(&w, &notice(env, "application")), 0, "{had}");
        }
        assert_eq!(take(&w, &notice(&commit, "handshake")), 0, "{had}");
        assert_eq!(events(&w.node, "application_gap").len(), 0, "{had}");
        assert_eq!(take(&w, &frames[0]), 4, "{had}: it and the notices");
        assert_eq!(told(&w, &ann.group_id()), (1, 0), "{had}");
    }
}

/// A notice of a loss from before the rejoin that comes after it, because it
/// waited behind a message that failed, changes nothing: the new membership
/// misses nothing. A lost message is told once, also over a restart.
/// Regression: the group was out of sync again, and the loss told again.
#[tokio::test]
async fn a_notice_from_before_a_rejoin_changes_nothing_after_it() {
    for had in &ON_RECORD[1..] {
        let mut w = world();
        let mut ann = inviter(&w, "ann");
        let (_, frames) = on_the_way_back(&w, &mut ann, had);
        let of = |back: u64, lost: Option<&str>, msg_id: &str| {
            let mut old = notice(&frames[1]["env"], "handshake");
            let joined = old["epoch"].as_u64().unwrap();
            old["epoch"] = json!(joined - back);
            old["msg_id"] = json!(named_id(msg_id));
            old["lost"] = json!(lost);
            old
        };
        take(&w, &frames[0]);
        for again in [false, true] {
            let what = format!("{had}, restarted: {again}");
            assert_eq!(take(&w, &of(1, Some("handshake"), "h")), 1, "{what}");
            assert_eq!(take(&w, &of(1, None, "n")), 1, "{what}");
            assert_eq!(told(&w, &ann.group_id()), (usize::from(again), 0), "{what}");
            for id in ["a-1", "a-2"] {
                let old = of(2, Some("application"), id);
                assert_eq!(take(&w, &old), 1, "{what}");
                assert_eq!(told(&w, &ann.group_id()), (1, 0), "{what}");
            }
            if !again {
                w = restarted(w);
            }
        }
        // The relay takes a message in the epoch before the group's: this one
        // may be from after the rejoin.
        take(&w, &of(1, Some("application"), "late"));
        assert_eq!(told(&w, &ann.group_id()), (2, 0), "{had}");
    }
}

/// A notice that names the epoch of the rejoin, or none that is known, counts
/// as new. So does one of an old epoch for a group that was joined only once.
#[tokio::test]
async fn a_notice_that_may_be_new_counts_after_a_rejoin() {
    for (had, epoch) in [
        ("removed", Some(0)),
        ("removed", None),
        ("out_of_sync", Some(0)),
        ("out_of_sync", None),
        ("none", Some(1)),
    ] {
        for lost in ["handshake", "application"] {
            let what = format!("{had}, {epoch:?} before, {lost}");
            let w = world();
            let mut ann = inviter(&w, "ann");
            let (_, frames) = on_the_way_back(&w, &mut ann, had);
            let mut notice = notice(&frames[1]["env"], lost);
            let joined = notice["epoch"].as_u64().unwrap();
            notice["epoch"] = epoch.map_or(json!("no epoch"), |back| json!(joined - back));
            take(&w, &frames[0]);
            assert_eq!(take(&w, &notice), 1, "{what}");
            let expected = if lost == "handshake" { (0, 1) } else { (1, 0) };
            assert_eq!(told(&w, &ann.group_id()), expected, "{what}");
        }
    }
}

/// While it can't be read whether the group was rejoined, a notice isn't acked,
/// nor taken for a new one.
#[tokio::test]
async fn a_notice_waits_while_the_rejoin_cant_be_read() {
    let w = world();
    let mut ann = inviter(&w, "ann");
    let (_, frames) = on_the_way_back(&w, &mut ann, "removed");
    take(&w, &frames[0]);
    let mut old = notice(&frames[1]["env"], "handshake");
    old["epoch"] = json!(old["epoch"].as_u64().unwrap() - 1);
    let sql = |sql: &str| w.node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
    sql("ALTER TABLE kv RENAME TO kv_away");
    let failed = crate::receive::dispatch_frame(&*w.node, &old).await;
    assert!(failed.is_err());
    sql("ALTER TABLE kv_away RENAME TO kv");
    assert_eq!(told(&w, &ann.group_id()), (0, 0));
    assert_eq!(take(&w, &old), 1);
    assert_eq!(told(&w, &ann.group_id()), (0, 0));
}

/// While a rejoin is pending, a lost commit still puts the group out of sync at
/// once. When no join can come any more, the notices are handled as those that
/// come without one.
#[tokio::test]
async fn a_notice_is_handled_when_no_welcome_comes() {
    for had in ON_RECORD {
        for lost in ["handshake", "application"] {
            let what = format!("{had}, {lost}");
            let w = world();
            let mut ann = inviter(&w, "ann");
            let (invite, frames) = on_the_way_back(&w, &mut ann, had);
            let sql = "UPDATE groups SET out_of_sync_reason = NULL";
            w.node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
            assert_eq!(take(&w, &notice(&frames[2]["env"], lost)), 0, "{what}");
            w.node.housekeep().await;
            let acks = w.node.acks_sent();
            let gaps = || events(&w.node, "application_gap").len();
            assert_eq!(gaps(), 0, "{what}: it still waits");
            let id = invite.secret().id_b64();
            w.node
                .tx(|tx| invites::finish_join(tx, &id, "failed", None))
                .unwrap();
            let tells = lost == "application" && had != "none";
            if tells {
                let sql = "CREATE TRIGGER no_gap BEFORE INSERT ON events \
                           WHEN NEW.type = 'application_gap' \
                           BEGIN SELECT RAISE(ABORT, 'no'); END";
                w.node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
                w.node.housekeep().await;
                assert_eq!(w.node.acks_sent(), acks, "{what}: untold, it waits");
                let sql = "DROP TRIGGER no_gap";
                w.node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
            }
            w.node.housekeep().await;
            assert_eq!(w.node.acks_sent(), acks + 1, "{what}");
            assert_eq!(gaps(), usize::from(tells), "{what}");
            w.node.housekeep().await;
            assert_eq!(w.node.acks_sent(), acks + 1, "{what}: once");
        }
    }
}

/// Groups of strangers and a group's own notices fill the places. A notice
/// without one isn't acked and comes again after the join, and isn't taken for a
/// loss: a first join that lost nothing starts in sync.
#[tokio::test]
async fn a_notice_without_a_place_comes_again() {
    use crate::welcome::{MAX_NOTICES, MAX_PARKED_GROUPS};
    for lost in [false, true] {
        let w = world();
        let mut ann = inviter(&w, "ann");
        let (_, frames) = on_the_way_back(&w, &mut ann, "none");
        let group = ann.group_id();
        for n in 0..MAX_PARKED_GROUPS {
            let mut other = notice(&frames[2]["env"], "handshake");
            other["group_id"] = json!(b64(&[u8::try_from(n).unwrap(); 16]));
            assert_eq!(take(&w, &other), 0);
        }
        let notice = notice(&frames[2]["env"], "handshake");
        if lost {
            assert_eq!(take(&w, &notice), 0, "no place, no ack");
        }
        take(&w, &frames[0]);
        assert_eq!(told(&w, &group), (0, 0));
        let asked = std::mem::take(&mut super::super::lock(&w.node.inbound.reconnect).asked);
        assert_eq!(asked, lost, "it has to come again");
        if lost {
            let mut again = notice.clone();
            again[crate::relay::CONNECTION_KEY] = json!(1);
            let _reconnected = w.node.link.connects_for_test();
            // The others' too: no join can come for them any more.
            assert_eq!(take(&w, &again), 1 + MAX_PARKED_GROUPS as u64);
            assert_eq!(told(&w, &group), (0, 1));
        }
    }
    let mut held = crate::welcome::Notices::default();
    for n in 0..=MAX_NOTICES {
        let kept = held.hold("g", true, json!({"msg_id": n}));
        assert_eq!(kept, n < MAX_NOTICES);
    }
    assert!(held.hold("g", true, json!({"msg_id": 0})), "held already");
}

/// A join that the journal's replay finishes, since the node couldn't record it
/// the first time, is followed by what was held and tells what is missed.
#[tokio::test]
async fn a_join_the_replay_finishes_is_followed_by_what_was_held() {
    for missing in [false, true] {
        let w = world();
        let mut ann = inviter(&w, "ann");
        let (_, frames) = on_the_way_back(&w, &mut ann, "out_of_sync");
        for frame in &frames[1..] {
            assert_eq!(take(&w, frame), 0);
        }
        if missing {
            for n in 0..crate::welcome::MAX_PARKED_PER_GROUP {
                take(&w, &deliver(&ann.message(&format!("more-{n}"))));
            }
        }
        w.node
            .failpoints_for_tests()
            .arm("welcome.after_core", crate::platform::Action::Error, 1)
            .unwrap();
        w.node.route_env(&frames[0]["env"]).await.unwrap_err();
        take(&w, &json!({"t": crate::inbound::REPLAY_JOURNAL}));
        if missing {
            assert_eq!(events(&w.node, "application_gap").len(), 1);
            assert_eq!(status_of(&w, &ann.group_id()).1, 1, "out of sync");
        } else {
            all_arrived(&w, &ann, "replayed");
        }
        assert!(!w.node.any_parked());
        assert_eq!(take(&w, &frames[0]), 1, "delivered again, it is only acked");
    }
}

/// The core processed the node's removal, but the node couldn't record it before
/// it recorded its rejoin. The replay, or the removal delivered again, doesn't
/// end the new membership. A message from before the removal, held up the same
/// way, still arrives.
#[tokio::test]
async fn a_removal_recorded_late_doesnt_undo_the_rejoin() {
    for again in [false, true] {
        let w = world();
        let mut ann = inviter(&w, "ann");
        in_the_group_once(&w, &mut ann, "out_of_sync");
        let invite = rejoins(&w, &ann);
        let me = {
            let databases = w.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            core.instance().identity().to_owned()
        };
        let old = deliver(&ann.message("m-0"));
        let epoch = ann.group.epoch();
        let out = ann.group.remove(&ann.client, &me).unwrap();
        ann.group
            .confirm_pending_commit(&ann.client, &out.msg_id)
            .unwrap();
        let removal = deliver(&ann.sent("commit", "c-0", epoch, &out.commit));
        w.node
            .failpoints_for_tests()
            .arm(
                "receive.after_core",
                crate::platform::Action::Error,
                2 * crate::inbound::MAX_TRANSIENT_RETRIES,
            )
            .unwrap();
        assert_eq!(take(&w, &old), 0, "not recorded");
        assert_eq!(take(&w, &removal), 0, "not recorded");
        assert_eq!(journal_pending(&w.node), 2);
        assert_eq!(status_of(&w, &ann.group_id()).0, "active");

        let frames = the_add(&w, &mut ann, &invite);
        for frame in &frames {
            take(&w, frame);
        }
        all_arrived(&w, &ann, "rejoined");
        if again {
            take(&w, &removal);
        }
        take(&w, &json!({"t": crate::inbound::REPLAY_JOURNAL}));
        all_arrived(&w, &ann, "still");
        assert_eq!(journal_pending(&w.node), 0);
        let state = |msg_id| {
            let id = named_id(msg_id);
            one(
                &w.node,
                &format!("SELECT state FROM inbox WHERE msg_id = '{id}'"),
            )
        };
        assert_eq!(state("c-0"), [[text("dropped")]]);
        assert_eq!(state("m-0"), state("m-1"), "delivered");
    }
}

/// The core confirmed the node's own commit, but the node couldn't record it
/// before it was removed and recorded its rejoin. It belongs to the old
/// membership: the replay tells nothing of it.
#[tokio::test]
async fn an_own_commit_recorded_late_changes_nothing_after_the_rejoin() {
    let w = world();
    let mut ann = inviter(&w, "ann");
    in_the_group_once(&w, &mut ann, "out_of_sync");
    let invite = rejoins(&w, &ann);
    {
        let databases = w.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        let gid = ann.group.group_id().to_vec();
        let mut group = core.load_group(&gid).unwrap().unwrap();
        let epoch = group.epoch();
        let out = group.update(&core).unwrap();
        let mailbox = core.instance().mailbox_id().clone();
        let env = json!({"v": 0, "kind": "commit", "msg_id": named_id("own"),
            "sender": mailbox, "group_id": ann.group_id(), "epoch": epoch,
            "ct": b64(&out.commit)});
        let key = crate::envelope::journal_key(&mailbox, &named_id("own"));
        let context = crate::journal::context(&env, false, None, None);
        group
            .confirm_pending_commit_journaled(&core, &out.msg_id, &key, &context)
            .unwrap();
        ann.group.process(&ann.client, &out.commit).unwrap();
    }
    assert_eq!(journal_pending(&w.node), 1);

    for frame in &the_add(&w, &mut ann, &invite) {
        take(&w, frame);
    }
    all_arrived(&w, &ann, "rejoined");
    let told = events(&w.node, "epoch_changed");
    take(&w, &json!({"t": crate::inbound::REPLAY_JOURNAL}));
    assert_eq!(events(&w.node, "epoch_changed"), told);
    assert_eq!(journal_pending(&w.node), 0);
    all_arrived(&w, &ann, "still");
}

/// The core made the join, and then processed a commit and a new removal, but
/// the node recorded none of them. The join it records first drops only what
/// came before it: the new removal counts, and is told.
#[tokio::test]
async fn a_removal_after_the_join_counts_though_recorded_with_it() {
    let w = world();
    let mut ann = inviter(&w, "ann");
    in_the_group_once(&w, &mut ann, "out_of_sync");
    let invite = rejoins(&w, &ann);
    // In sync as far as the node knows: what follows the Welcome isn't held.
    let sql = "UPDATE groups SET out_of_sync = 0";
    w.node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
    let me = {
        let databases = w.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        core.instance().identity().to_owned()
    };
    let tries = crate::inbound::MAX_TRANSIENT_RETRIES;
    let fails = |point, times| {
        let points = w.node.failpoints_for_tests();
        points
            .arm(point, crate::platform::Action::Error, times)
            .unwrap();
    };
    let out = ann.group.remove(&ann.client, &me).unwrap();
    ann.group
        .confirm_pending_commit(&ann.client, &out.msg_id)
        .unwrap();
    let wrapped = ann.welcome(&w, &invite);
    let welcome = deliver(&ann.env("w-1", &wrapped));
    fails("welcome.after_core", tries);
    assert_eq!(take(&w, &welcome), 0, "not recorded");
    let commit = deliver(&ann.commit("c-2"));
    let epoch = ann.group.epoch();
    let out = ann.group.remove(&ann.client, &me).unwrap();
    ann.group
        .confirm_pending_commit(&ann.client, &out.msg_id)
        .unwrap();
    let removal = deliver(&ann.sent("commit", "c-3", epoch, &out.commit));
    fails("receive.after_core", 2 * tries);
    for frame in [&commit, &removal] {
        assert_eq!(take(&w, frame), 0, "not recorded");
    }
    assert_eq!(journal_pending(&w.node), 3);

    take(&w, &json!({"t": crate::inbound::REPLAY_JOURNAL}));
    assert_eq!(journal_pending(&w.node), 0);
    assert_eq!(status_of(&w, &ann.group_id()).0, "removed");
    assert_eq!(events(&w.node, "joined").len(), 2);
    assert_eq!(events(&w.node, "removed").len(), 1);
}

/// For a group on record as left or removed nothing is acked to make room:
/// past the bound the relay keeps it, as for a first join.
#[tokio::test]
async fn past_the_bound_the_relay_keeps_what_a_removed_instance_is_sent() {
    let w = world();
    let mut ann = inviter(&w, "ann");
    let (_, frames) = on_the_way_back(&w, &mut ann, "removed");
    for frame in &frames[1..] {
        take(&w, frame);
    }
    let acks = w.node.acks_sent();
    for n in 0..crate::welcome::MAX_PARKED_PER_GROUP {
        take(&w, &deliver(&ann.message(&format!("more-{n}"))));
    }
    assert_eq!(w.node.acks_sent(), acks);
}

/// A rejoin that lapses leaves nothing held: what waited was never acked, so
/// the relay delivers it again, and it is judged by the record as before.
#[tokio::test]
async fn a_lapsed_rejoin_holds_nothing_any_more() {
    let w = world();
    let mut ann = inviter(&w, "ann");
    let (invite, frames) = on_the_way_back(&w, &mut ann, "left");
    assert_eq!(take(&w, &frames[1]), 0);
    assert!(w.node.any_parked());
    w.node
        .tx(|tx| invites::finish_join(tx, &invite.secret().id_b64(), "expired", None))
        .unwrap();
    w.node.housekeep().await;
    assert!(!w.node.any_parked());
    assert_eq!(take(&w, &frames[1]), 1, "the group is left");
}

/// Only a join that names the group to rejoin holds its messages, only those
/// from after the epoch on record, and never those of a working membership.
#[tokio::test]
async fn nothing_else_is_held_for_a_rejoin() {
    use crate::receive::{Route, route};

    let w = world();
    let mut ann = inviter(&w, "ann");
    in_the_group_once(&w, &mut ann, "left");
    let group_id = ann.group_id();
    let held = u64::try_from(status_of(&w, &group_id).2).unwrap();
    let at = |epoch: u64| route(&ann.sent("application", "m", epoch, b"ct"), &*w.node).unwrap();
    let held_as = |make_room| Route::Hold {
        group_id: group_id.clone(),
        make_room,
    };
    let plain = ann.invite();
    pending(&w, &plain, "Trip");
    assert_eq!(at(held + 1), Route::Dropped, "it names no group");
    let invite = ann.invite();
    pending(&w, &invite, "Trip");
    let key = |invite: &Invite| {
        let id = invite.secret().id_b64();
        format!("{}/{id}", crate::invites::REJOIN_KEY)
    };
    let set = |key: &str, value: &str| {
        w.node
            .tx(|tx| crate::store::kv::set(tx, key, value))
            .unwrap();
    };
    let names = |id: &str| json!({"group_id": id, "created_by": "x", "roster": []}).to_string();
    set(&key(&plain), "not a target");
    set(&key(&invite), &names(&b64(&[7; 16])));
    assert_eq!(at(held + 1), Route::Dropped, "another group");
    set(&key(&invite), &names(&group_id));
    assert_eq!(at(held + 1), held_as(false));
    assert_eq!(at(held), Route::Dropped, "the old membership's");
    let status = |sql: &str| w.node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
    status("UPDATE groups SET status = 'active', out_of_sync = 1");
    assert_eq!(at(held + 1), held_as(true));
    assert_eq!(at(held), Route::Group(group_id.clone()));
    status("UPDATE groups SET out_of_sync = 0");
    assert_eq!(at(held + 1), Route::Group(group_id.clone()));
    status("UPDATE groups SET status = 'left'");
    w.node
        .tx(|tx| invites::finish_join(tx, &invite.secret().id_b64(), "failed", None))
        .unwrap();
    assert_eq!(at(held + 1), Route::Dropped, "the join is over");
}

/// Two joins of `w`'s that rejoin one group, both accepted while the node was
/// out of sync with it: the inviter removed the node before each, and those
/// removals never reached it. The Welcomes, the older one first.
async fn two_rejoins(w: &World) -> (Inviter, [(Invite, Value); 2]) {
    let mut ann = inviter(w, "ann");
    let first = ann.invite();
    pending(w, &first, "Trip");
    let wrapped = ann.welcome(w, &first);
    w.node.route_env(&ann.env("w-1", &wrapped)).await.unwrap();
    w.node
        .tx(|tx| {
            tx.execute("UPDATE groups SET out_of_sync = 1", &[])
                .map(drop)
        })
        .unwrap();
    let rejoins = ["w-2", "w-3"].map(|msg_id| {
        ann.remove(&w.node.me());
        let again = ann.invite();
        pending(w, &again, "Trip");
        rejoining(w, &ann, &again);
        let wrapped = ann.welcome(w, &again);
        let env = ann.env(msg_id, &wrapped);
        (again, env)
    });
    (ann, rejoins)
}

/// The join through `invite` rejoins the inviter's group, as accepting it with
/// `rejoin` keeps that.
fn rejoining(w: &World, ann: &Inviter, invite: &Invite) {
    let creator = ann.client.instance().identity();
    let target =
        json!({"group_id": ann.group_id(), "created_by": creator, "roster": [creator]}).to_string();
    let key = format!(
        "{}/{}",
        crate::invites::REJOIN_KEY,
        invite.secret().id_b64()
    );
    w.node
        .tx(|tx| crate::store::kv::set(tx, &key, &target))
        .unwrap();
}

impl Inviter {
    /// Removes `identity`; the commit's envelope.
    fn remove(&mut self, identity: &str) -> Value {
        let epoch = self.group.epoch();
        let out = self.group.remove(&self.client, identity).unwrap();
        self.group
            .confirm_pending_commit(&self.client, &out.msg_id)
            .unwrap();
        json!({"v": 0, "kind": "commit", "msg_id": out.msg_id, "epoch": epoch,
            "sender": self.client.instance().mailbox_id(),
            "group_id": self.group_id(), "ct": b64(&out.commit)})
    }

    /// Whether the node's core is in the group as it is now: it opens a
    /// message of the inviter's.
    fn in_step(&mut self, w: &World) -> bool {
        let instance = self.client.instance();
        let inner = json!({"v": 0, "seq": 1, "sender": instance.identity(),
            "instance_id": instance.cert().instance_id_hex(), "to": ["*"], "hop": 0,
            "origin": "agent", "kind": "a2a.message", "body": {"parts": [{"text": "hi"}]}});
        let ct = self
            .group
            .seal(&self.client, inner.to_string().as_bytes())
            .unwrap();
        let databases = w.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        let mut held = core.load_group(self.group.group_id()).unwrap().unwrap();
        held.epoch() == self.group.epoch() && held.process(&core, &ct).is_ok()
    }
}

/// The group's row here: active and in sync, or not.
fn working(w: &World, ann: &Inviter) -> bool {
    shown(w, &ann.group_id()) == [[text("active"), SqlValue::Integer(0)]]
}

/// Two rejoins of one group, and the older one's Welcome comes last: it is
/// refused, its join over and the human told, and the node stays in step with
/// the group. Regression: it went back to the older epoch, shown in sync.
#[tokio::test]
async fn an_older_rejoins_welcome_never_replaces_the_newer_ones_group() {
    let w = world();
    let (mut ann, [(older, late), (newer, first)]) = two_rejoins(&w).await;
    w.node.route_env(&first).await.unwrap();
    assert!(working(&w, &ann) && ann.in_step(&w));
    let acks = w.node.acks_sent();
    w.node.route_env(&late).await.unwrap();
    assert!(working(&w, &ann) && ann.in_step(&w));
    assert_eq!(w.node.acks_sent(), acks + 1);
    assert_eq!(join_of(&w, &older)[0][0], text("failed"));
    assert_eq!(join_of(&w, &newer)[0][0], text("joined"));
    assert_eq!(
        events(&w.node, "join_failed"),
        [json!({"invite_id": older.secret().id_b64(), "reason": "rejoin mismatch: epoch"})]
    );
    // Again, as a relay may: nothing more comes of it.
    w.node.route_env(&late).await.unwrap();
    assert!(working(&w, &ann) && ann.in_step(&w));
    assert_eq!(events(&w.node, "join_failed").len(), 1);
}

/// The older Welcome first, and the removal between the two never comes: the
/// node is a working member as far as it knows when the newer Welcome does,
/// and still joins by it. The older one delivered again changes nothing.
#[tokio::test]
async fn a_newer_rejoins_welcome_joins_before_the_removal_is_heard_of() {
    let w = world();
    let (mut ann, [(_, late), (newer, first)]) = two_rejoins(&w).await;
    w.node.route_env(&late).await.unwrap();
    assert!(working(&w, &ann) && !ann.in_step(&w));
    for env in [&first, &late] {
        w.node.route_env(env).await.unwrap();
        assert!(working(&w, &ann) && ann.in_step(&w));
    }
    assert_eq!(join_of(&w, &newer)[0][0], text("joined"));
    assert_eq!(events(&w.node, "join_failed").len(), 0);
}

/// The node heard of its own removal between the two Welcomes: the second
/// rejoin is a real one.
#[tokio::test]
async fn a_rejoin_after_a_removal_the_node_heard_of_joins() {
    let w = world();
    let mut ann = inviter(&w, "ann");
    let mut removal = None;
    for (n, msg_id) in ["w-1", "w-2", "w-3"].into_iter().enumerate() {
        if let Some(removal) = removal {
            w.node.route_env(&removal).await.unwrap();
            assert_eq!(shown(&w, &ann.group_id())[0][0], text("removed"));
        }
        let invite = ann.invite();
        pending(&w, &invite, "Trip");
        if n > 0 {
            rejoining(&w, &ann, &invite);
        }
        let wrapped = ann.welcome(&w, &invite);
        w.node.route_env(&ann.env(msg_id, &wrapped)).await.unwrap();
        assert_eq!(join_of(&w, &invite)[0][0], text("joined"), "{msg_id}");
        assert!(working(&w, &ann) && ann.in_step(&w), "{msg_id}");
        removal = Some(ann.remove(&w.node.me()));
    }
    assert_eq!(events(&w.node, "join_failed").len(), 0);
}

/// The core joined by one Welcome, and the node couldn't record it before the
/// other one came, so its own row still says that the group may be rejoined.
/// The core decides then: the node ends in the newest group either way.
#[tokio::test]
async fn a_join_not_recorded_yet_counts_for_the_other_welcome() {
    for older_first in [false, true] {
        let w = world();
        let (mut ann, [(older, late), (newer, first)]) = two_rejoins(&w).await;
        let mut envs = [first, late];
        if older_first {
            envs.reverse();
        }
        let points = w.node.failpoints_for_tests();
        points
            .arm("welcome.after_core", crate::platform::Action::Error, 1)
            .unwrap();
        w.node.route_env(&envs[0]).await.unwrap_err();
        assert!(!working(&w, &ann), "not recorded");
        w.node.route_env(&envs[1]).await.unwrap();
        w.node.replay_journal().await.unwrap();
        assert_eq!(leaves_queued(&w), 0, "{older_first}");
        assert!(working(&w, &ann) && ann.in_step(&w), "{older_first}");
        assert_eq!(journal_pending(&w.node), 0);
        // The older one is refused only if it came last. A rejoin forgets the
        // group's earlier joins, so the one recorded last is listed.
        let failed = events(&w.node, "join_failed").len();
        assert_eq!(failed, usize::from(!older_first));
        let listed = if older_first { &older } else { &newer };
        assert_eq!(join_of(&w, listed)[0][0], text("joined"));
    }
}

/// Once the newer rejoin is recorded, what becomes of the group since makes no
/// difference: the older Welcome is refused also while the group is out of
/// sync again (a relay can bring that about), or the node was removed from it
/// or left it, or the join was recorded only as failed. It sends no leave,
/// which could take the node out of the newer membership, also if its inviter
/// is one the node didn't know. A rejoin accepted after that joins. Regression: the group went back to the older epoch, shown
/// active and in sync.
#[tokio::test]
async fn an_older_rejoins_welcome_is_refused_whatever_became_of_the_group() {
    use crate::inbound::Frames as _;

    let set = |w: &World, what: &str| {
        let sql = format!("UPDATE groups SET {what}");
        w.node.tx(|tx| tx.execute(&sql, &[]).map(drop)).unwrap();
    };
    let cases = ["out of sync", "removed", "left", "recorded as failed"];
    let cases = cases.into_iter().flat_map(|c| [(c, true), (c, false)]);
    for (case, known) in cases {
        let w = world();
        let (mut ann, [(older, late), (_, first)]) = two_rejoins(&w).await;
        if !known {
            // Another refusal would send a leave: too old comes first.
            let (key, id) = (crate::invites::REJOIN_KEY, older.secret().id_b64());
            let sql = format!(
                "UPDATE kv SET value = json_set(value, '$.roster', json_array('ac:v0:else')) \
                 WHERE key = '{key}/{id}'"
            );
            let set = w.node.tx(|tx| tx.execute(&sql, &[])).unwrap();
            assert_eq!(set.changes, 1);
        }
        if case == "recorded as failed" {
            let points = w.node.failpoints_for_tests();
            points
                .arm("welcome.after_core", crate::platform::Action::Error, 1)
                .unwrap();
            w.node.route_env(&first).await.unwrap_err();
            record_only_failed(&w, &first);
            w.node.replay_journal().await.unwrap();
            assert_eq!(journal_pending(&w.node), 0);
        } else {
            w.node.route_env(&first).await.unwrap();
            assert!(working(&w, &ann) && ann.in_step(&w));
        }
        match case {
            "out of sync" => {
                let lost = json!({"t": "queue_overflow", "group_id": ann.group_id(),
                    "msg_id": named_id("o-1"), "epoch": ann.group.epoch(), "lost": "handshake"});
                w.node.dispatch(&lost).await.unwrap();
            }
            "removed" => {
                let removal = ann.remove(&w.node.me());
                w.node.route_env(&removal).await.unwrap();
            }
            "left" => set(&w, "status = 'left'"),
            _ => {}
        }
        let before = shown(&w, &ann.group_id());
        assert_ne!(
            before,
            [[text("active"), SqlValue::Integer(0)]],
            "{case}: may be rejoined"
        );
        w.node.route_env(&late).await.unwrap();
        assert_eq!(leaves_queued(&w), 0, "{case}");
        assert_eq!(shown(&w, &ann.group_id()), before, "{case}");
        assert_eq!(join_of(&w, &older)[0][0], text("failed"), "{case}");
        assert_eq!(
            events(&w.node, "join_failed"),
            [json!({"invite_id": older.secret().id_b64(), "reason": "rejoin mismatch: epoch"})],
            "{case}"
        );

        if case != "removed" {
            ann.remove(&w.node.me());
        }
        let again = ann.invite();
        pending(&w, &again, "Trip");
        rejoining(&w, &ann, &again);
        let wrapped = ann.welcome(&w, &again);
        w.node.route_env(&ann.env("w-4", &wrapped)).await.unwrap();
        assert!(working(&w, &ann) && ann.in_step(&w), "{case}: a real one");
    }
}

/// The join is recorded only as failed, and the core can't say at which epoch
/// it was: no other pending rejoin of the group is known to be newer, so each
/// is refused. One accepted after that joins. Regression: the older one joined.
#[tokio::test]
async fn a_join_at_an_unknown_epoch_ends_the_other_rejoins() {
    let w = world();
    let (mut ann, rejoins) = two_rejoins(&w).await;
    let row = shown(&w, &ann.group_id());
    let databases = w.node.databases().unwrap();
    // Not an outage (`SQLITE_ERROR`): then the failure isn't recorded, but
    // tried again, and the other rejoins stand until the epoch is known.
    databases.core_faults().fail("", 1);
    let failure = crate::inbound::Failure {
        kind: crate::inbound::Kind::Fails,
        group_id: None,
        reason: "ValueError".into(),
    };
    let joined = (ann.group_id(), None);
    w.node
        .fail_message(&ann.env("w-0", b""), &failure, None, Some(&joined), true)
        .unwrap();
    databases.core_faults().heal();
    for (invite, env) in &rejoins {
        w.node.route_env(env).await.unwrap();
        assert_eq!(join_of(&w, invite)[0][0], text("failed"));
        assert_eq!(shown(&w, &ann.group_id()), row);
    }
    let failed = events(&w.node, "join_failed");
    assert_eq!(failed.len(), 2);
    for event in failed {
        assert_eq!(event["reason"], json!("rejoin mismatch: epoch"));
    }

    ann.remove(&w.node.me());
    let again = ann.invite();
    pending(&w, &again, "Trip");
    rejoining(&w, &ann, &again);
    let wrapped = ann.welcome(&w, &again);
    w.node.route_env(&ann.env("w-4", &wrapped)).await.unwrap();
    assert!(working(&w, &ann) && ann.in_step(&w));
}

/// Two rejoins of one group wait, and what the group sent after each Add (and
/// the removal between them) came before both Welcomes. Whichever Welcome is
/// first, and also if the journal's replay finishes its join, the node ends in
/// the newer membership, in sync, with everything sent in it handled once.
#[tokio::test]
async fn what_two_rejoins_hold_follows_the_newer_one() {
    for had in ["out_of_sync", "removed"] {
        for (older_first, replayed) in [(false, false), (true, false), (true, true)] {
            let what = format!("{had}, older first: {older_first}, replayed: {replayed}");
            let w = world();
            let mut ann = inviter(&w, "ann");
            in_the_group_once(&w, &mut ann, had);
            if had == "out_of_sync" {
                ann.remove(&w.node.me());
            }
            let older = rejoins(&w, &ann);
            let wrapped = ann.welcome(&w, &older);
            let older_welcome = deliver(&ann.env("w-older", &wrapped));
            let old_message = deliver(&ann.message("old-m"));
            let removal = deliver(&ann.remove(&w.node.me()));
            let newer = rejoins(&w, &ann);
            let frames = the_add(&w, &mut ann, &newer);
            for frame in [&old_message, &removal].into_iter().chain(&frames[1..]) {
                assert_eq!(take(&w, frame), 0, "{what}: acked before the Welcome");
            }

            let (first, second) = if older_first {
                (&older_welcome, &frames[0])
            } else {
                (&frames[0], &older_welcome)
            };
            if replayed {
                let points = w.node.failpoints_for_tests();
                points
                    .arm("welcome.after_core", crate::platform::Action::Error, 1)
                    .unwrap();
                w.node.route_env(&first["env"]).await.unwrap_err();
                w.node.replay_journal().await.unwrap();
                assert!(working(&w, &ann), "{what}: joined by the older one");
            } else {
                take(&w, first);
            }
            take(&w, second);
            all_arrived(&w, &ann, &what);
            assert!(ann.in_step(&w), "{what}");
            assert!(!w.node.any_parked(), "{what}");
            assert_eq!(join_of(&w, &newer)[0][0], text("joined"), "{what}");
            let failed = usize::from(!older_first);
            assert_eq!(events(&w.node, "join_failed").len(), failed, "{what}");
            assert_eq!(events(&w.node, "out_of_sync").len(), 0, "{what}");
            // Delivered again, all of it is only acked.
            for frame in frames
                .iter()
                .chain([&older_welcome, &old_message, &removal])
            {
                assert_eq!(take(&w, frame), 1, "{what}");
            }
            all_arrived(&w, &ann, &what);
        }
    }
}

/// The leaves the node's core keeps for joins it refused.
fn kept_leaves(node: &Native) -> Vec<Vec<u8>> {
    let databases = node.databases().unwrap();
    let refused = databases.client().lock().unwrap().refused_joins().unwrap();
    refused.into_iter().map(|r| r.leave).collect()
}

/// Every queued frame, with its group.
fn frames(node: &Native) -> Vec<(SqlValue, Value)> {
    one(
        node,
        "SELECT group_id, payload FROM outbox WHERE kind = 'frame' ORDER BY seq",
    )
    .into_iter()
    .map(|r| match &r[1] {
        SqlValue::Text(t) => (r[0].clone(), serde_json::from_str(t).unwrap()),
        other => panic!("{other:?}"),
    })
    .collect()
}

/// How many leaves of refused joins the node keeps or has queued.
fn leaves_queued(w: &World) -> usize {
    let queued = frames(&w.node);
    let leaves = queued.iter().filter(|(_, f)| f["refused_join"] == true);
    leaves.count() + kept_leaves(&w.node).len()
}

/// A node that joined ann's group and was removed from it without hearing of
/// it, and ann's second invite, accepted without naming the group: the
/// invite, and its Welcome's envelope.
async fn refused(w: &World) -> (Inviter, Invite, Value) {
    let mut ann = inviter(w, "ann");
    let first = ann.invite();
    pending(w, &first, "Trip");
    let wrapped = ann.welcome(w, &first);
    w.node.route_env(&ann.env("w-1", &wrapped)).await.unwrap();
    let me = w.node.me();
    let out = ann.group.remove(&ann.client, &me).unwrap();
    ann.group
        .confirm_pending_commit(&ann.client, &out.msg_id)
        .unwrap();
    out_of_sync(w);
    w.node
        .tx(|tx| tx.execute("DELETE FROM outbox", &[]).map(drop))
        .unwrap();
    let again = ann.invite();
    pending(w, &again, "Trip");
    let wrapped = ann.welcome(w, &again);
    let env = ann.env("w-2", &wrapped);
    (ann, again, env)
}

fn out_of_sync(w: &World) {
    w.node
        .tx(|tx| {
            tx.execute("UPDATE groups SET out_of_sync = 1", &[])
                .map(drop)
        })
        .unwrap();
}

/// The one row that leaves the refused join, taken by ann as a leave.
fn leaves_once(w: &World, ann: &mut Inviter) {
    let [(group, row)] = <[_; 1]>::try_from(frames(&w.node)).unwrap();
    // Not the group's row: the one on record has the same id.
    assert_eq!(group, SqlValue::Null);
    let env = &row["frame"]["env"];
    assert_eq!(row["frame"]["t"], "send");
    assert_eq!(row["refused_join"], true);
    assert_eq!(row["msg_id"], env["msg_id"]);
    assert_eq!(env["kind"], "proposal");
    assert_eq!(env["group_id"], json!(ann.group_id()));
    assert_eq!(env["epoch"], json!(ann.group.epoch()));
    assert_eq!(env["sender"], json!(w.node.mailbox()));
    let leave = agentconnect_core::encoding::b64_decode(env["ct"].as_str().unwrap(), "ct").unwrap();
    let event = ann.group.process(&ann.client, &leave).unwrap();
    let agentconnect_core::group::Event::LeaveProposed(who) = event else {
        panic!("{event:?}");
    };
    assert_eq!(who.identity, w.node.me());
}

/// A join refused for a group the node has on record is left again: the
/// leave is queued with the failed join, the core's entry consumed, and
/// neither the group on record nor its members change.
#[tokio::test]
async fn a_refused_join_is_left_again() {
    let w = world();
    let (mut ann, again, env) = refused(&w).await;
    let on_record = "SELECT * FROM groups";
    let members = "SELECT * FROM members ORDER BY 1, 2, 3";
    let before = (one(&w.node, on_record), one(&w.node, members));
    let acks = w.node.acks_sent();
    w.node.route_env(&env).await.unwrap();
    leaves_once(&w, &mut ann);
    assert_eq!(kept_leaves(&w.node).len(), 0, "consumed");
    assert_eq!(join_of(&w, &again), [[text("failed"), SqlValue::Null]]);
    let secret = format!("join/{}", again.secret().id_b64());
    assert_eq!(w.keys.get(&secret).unwrap(), None, "the secret is gone");
    let told = [json!({"invite_id": again.secret().id_b64(),
        "reason": "a Welcome for a group id already in use"})];
    assert_eq!(events(&w.node, "join_failed"), told);
    assert_eq!(
        (one(&w.node, on_record), one(&w.node, members)),
        before,
        "the group on record"
    );
    assert_eq!(w.node.acks_sent(), acks + 1);
    // Once: neither a redelivery nor a start sends another.
    w.node.route_env(&env).await.unwrap();
    w.node.replay().await.unwrap();
    assert_eq!(frames(&w.node).len(), 1);
    assert_eq!(events(&w.node, "join_failed"), told);
}

/// A crash anywhere between the core's commit and the entry's end: the next
/// start sends the leave the core kept, once, and tells the human once.
#[tokio::test]
async fn a_crash_after_the_core_refused_a_join_still_sends_one_leave() {
    for (point, queued) in [
        ("welcome.after_core", 0),
        ("welcome.in_tx", 0),
        ("welcome.after_tx", 1),
        ("welcome.after_consume", 1),
    ] {
        let w = world();
        let (mut ann, again, env) = refused(&w).await;
        let points = w.node.failpoints_for_tests();
        points
            .arm(point, crate::platform::Action::Error, 1)
            .unwrap();
        w.node.route_env(&env).await.unwrap_err();
        assert_eq!(points.fired(), [point]);
        assert_eq!(frames(&w.node).len(), queued, "{point}");
        let kept = kept_leaves(&w.node);
        assert_eq!(kept.len(), usize::from(point != "welcome.after_consume"));
        // The start, before the Welcome comes again.
        w.node.replay().await.unwrap();
        if let Some(kept) = kept.first() {
            let sent = &frames(&w.node)[0].1["frame"]["env"]["ct"];
            assert_eq!(sent, &json!(b64(kept)), "{point}: the same bytes");
        }
        w.node.route_env(&env).await.unwrap();
        leaves_once(&w, &mut ann);
        assert_eq!(kept_leaves(&w.node).len(), 0, "{point}");
        assert_eq!(events(&w.node, "join_failed").len(), 1, "{point}");
        assert_eq!(join_of(&w, &again)[0][0], text("failed"), "{point}");
    }
}

/// The join lapsed while the node was down: the leave still goes, and the
/// human, who heard of the lapse, isn't told a second end.
#[tokio::test]
async fn the_leave_goes_though_the_join_lapsed_meanwhile() {
    let w = world();
    let (mut ann, again, env) = refused(&w).await;
    w.node
        .failpoints_for_tests()
        .arm("welcome.after_core", crate::platform::Action::Error, 1)
        .unwrap();
    w.node.route_env(&env).await.unwrap_err();
    let id = again.secret().id_b64();
    w.node
        .tx(|tx| invites::finish_join(tx, &id, "expired", None))
        .unwrap();
    w.node.replay().await.unwrap();
    leaves_once(&w, &mut ann);
    assert_eq!(join_of(&w, &again)[0][0], text("expired"));
    assert_eq!(events(&w.node, "join_failed"), [] as [Value; 0]);
}

/// A kept leave that can't be recorded, here for a row that doesn't read,
/// waits for another start and doesn't stop this one.
#[tokio::test]
async fn a_kept_leave_that_cant_be_recorded_doesnt_stop_the_start() {
    let w = world();
    let (_ann, _again, env) = refused(&w).await;
    w.node
        .failpoints_for_tests()
        .arm("welcome.after_core", crate::platform::Action::Error, 1)
        .unwrap();
    w.node.route_env(&env).await.unwrap_err();
    let sender = crate::envelope::inbox_sender(&env);
    let row = [text(&sender), text(env["msg_id"].as_str().unwrap())];
    w.node
        .tx(|tx| {
            tx.execute(
                "INSERT INTO inbox (sender, msg_id, state, received_at) VALUES (?, ?, X'00', 0)",
                &row,
            )
            .map(drop)
        })
        .unwrap();
    w.node.replay().await.unwrap();
    assert_eq!(kept_leaves(&w.node).len(), 1);
    assert_eq!(frames(&w.node), []);
    w.node
        .tx(|tx| {
            tx.execute("DELETE FROM inbox WHERE sender = ? AND msg_id = ?", &row)
                .map(drop)
        })
        .unwrap();
    w.node.replay().await.unwrap();
    assert_eq!(frames(&w.node).len(), 1);
}

/// The database fails while a start records a refused join: that is of no
/// group, so the replay goes on, and the join is recorded at a later try.
#[tokio::test]
async fn a_refused_join_that_waits_for_the_database_doesnt_stop_the_start() {
    let w = world();
    let (mut ann, _again, env) = refused(&w).await;
    w.node
        .failpoints_for_tests()
        .arm("welcome.after_core", crate::platform::Action::Error, 1)
        .unwrap();
    w.node.route_env(&env).await.unwrap_err();
    let databases = w.node.databases().unwrap();
    databases.store().faults().fail_some("query", 10, 0, 1);
    drop(databases);
    w.node.replay().await.unwrap();
    assert_eq!(kept_leaves(&w.node).len(), 1);
    assert!(w.node.outage_waits(), "to be tried again");
    take(&w, &json!({"t": crate::inbound::REPLAY_REFUSED}));
    assert_eq!(kept_leaves(&w.node).len(), 0);
    leaves_once(&w, &mut ann);
    assert!(!w.node.outage_waits());
}

/// Recording a refused join fails, and not for the database: the entries are
/// read all the same, or every message would wait for them.
#[tokio::test]
async fn a_refused_join_that_fails_doesnt_keep_the_entries_from_being_read() {
    let w = world();
    let (_ann, _again, env) = refused(&w).await;
    let points = w.node.failpoints_for_tests();
    let fails = crate::platform::Action::Error;
    points.arm("welcome.after_core", fails, 1).unwrap();
    w.node.route_env(&env).await.unwrap_err();
    w.node
        .entries_unread(super::super::inbound::storage("unread"));
    assert!(w.node.outage_waits());
    let fails = crate::platform::Action::Error;
    points.arm("welcome.after_consume", fails, 1).unwrap();
    w.node.replay().await.unwrap_err();
    assert!(!w.node.outage_waits());
}

/// The entry of a refused join doesn't decode, so its leave is lost: the human
/// hears of it once, and the start goes on.
#[tokio::test]
async fn a_refused_join_whose_entry_is_damaged_is_told() {
    let w = world();
    let (_ann, _again, env) = refused(&w).await;
    w.node
        .failpoints_for_tests()
        .arm("welcome.after_core", crate::platform::Action::Error, 1)
        .unwrap();
    w.node.route_env(&env).await.unwrap_err();
    let key = w.node.keys().get(crate::data_dir::DB_KEY).unwrap();
    let core = agentconnect_core::provider::open_keyed(
        &w.dir.path().join(crate::data_dir::MLS_DB),
        &agentconnect_core::DbKey::from_bytes(&key.unwrap()).unwrap(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
    )
    .unwrap();
    let damage = "UPDATE agentconnect_journal SET result = X'00' WHERE result IS NOT NULL";
    assert_eq!(core.execute(damage, ()).unwrap(), 1);
    let groups = || w.node.tx(|tx| crate::store::groups::all(tx)).unwrap();
    let before = groups();
    for _ in 0..2 {
        w.node.replay().await.unwrap();
        assert_eq!(w.node.journal_pending().unwrap(), []);
    }
    assert_eq!(groups(), before);
    let sql = "SELECT 1 FROM events WHERE type = 'message_failed'";
    let told = w.node.tx(|tx| tx.query(sql, &[])).unwrap();
    assert_eq!(told.len(), 1);
}

/// A kept leave whose context this runtime didn't write is dropped, and
/// doesn't stop the start. The human hears of it once.
#[tokio::test]
async fn a_kept_leave_without_its_context_is_dropped() {
    let w = world();
    let (_ann, again, env) = refused(&w).await;
    {
        let databases = w.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        let meta = InviteMeta::expected(again.secret().id(), "Trip", "Plan");
        let gid =
            agentconnect_core::encoding::b64_decode(env["group_id"].as_str().unwrap(), "group_id")
                .unwrap();
        let wrapped =
            agentconnect_core::encoding::b64_decode(env["ct"].as_str().unwrap(), "ct").unwrap();
        core.join_journaled_or_leave(
            again.secret(),
            &meta,
            &wrapped,
            "k",
            b"not json",
            &[gid],
            None,
            &[],
        )
        .unwrap_err();
    }
    assert_eq!(kept_leaves(&w.node).len(), 1);
    w.node.replay().await.unwrap();
    assert_eq!(kept_leaves(&w.node).len(), 0);
    assert_eq!(frames(&w.node), []);
    w.node.replay().await.unwrap();
    let sql = "SELECT 1 FROM events WHERE type = 'message_failed'";
    let told = w.node.tx(|tx| tx.query(sql, &[])).unwrap();
    assert_eq!(told.len(), 1);
}

/// No leave for a group the node is a working member of, whichever group the
/// human asked to rejoin: what counts is the one inside the Welcome.
#[tokio::test]
async fn a_group_the_node_works_in_is_never_left() {
    for rejoins_another in [false, true] {
        let w = world();
        let (_ann, again, env) = refused(&w).await;
        w.node
            .tx(|tx| {
                tx.execute("UPDATE groups SET out_of_sync = 0", &[])
                    .map(drop)
            })
            .unwrap();
        if rejoins_another {
            let target = json!({"group_id": b64(b"another group id"),
                "created_by": "ac:v0:someone", "roster": []});
            let key = format!("{}/{}", crate::invites::REJOIN_KEY, again.secret().id_b64());
            w.node
                .tx(|tx| crate::store::kv::set(tx, &key, &target.to_string()))
                .unwrap();
        }
        w.node.route_env(&env).await.unwrap();
        assert_eq!(events(&w.node, "join_failed").len(), 1);
        assert_eq!(frames(&w.node), []);
        assert_eq!(kept_leaves(&w.node).len(), 0);
    }
}

/// Whichever call of the core's store fails while a join is refused, the
/// Welcome waits, unacked, with nothing told and nothing to send, and the
/// whole refusal runs again: it fails the join once and sends one leave.
#[tokio::test]
async fn a_refused_join_waits_while_the_cores_store_fails() {
    use crate::inbound::Frames as _;

    const IOERR: i32 = 10;
    let w = world();
    let (mut ann, again, env) = refused(&w).await;
    let frame = json!({"t": "deliver", "env": env});
    let databases = w.node.databases().unwrap();
    let faults = databases.core_faults();
    let acks = w.node.acks_sent();
    let mut failed = 0;
    for skip in 0.. {
        let before = faults.outages();
        faults.fail_some("", IOERR, skip, 1);
        let handled = w.node.dispatch(&frame).await;
        faults.heal();
        if faults.outages() == before {
            handled.unwrap();
            break;
        }
        failed += 1;
        let waits = handled.unwrap_err();
        assert!(waits.store_fails(), "call {skip}: {waits:?}");
        assert_eq!(w.node.acks_sent(), acks, "call {skip}: unacked");
        assert_eq!(kept_leaves(&w.node).len(), 0, "call {skip}");
        assert_eq!(frames(&w.node).len(), 0, "call {skip}");
        assert_eq!(join_of(&w, &again)[0][0], text("pending"), "call {skip}");
        assert_eq!(events(&w.node, "join_failed").len(), 0, "call {skip}");
    }
    // The join and its repeat, and the opening.
    assert!(failed > 30, "{failed}");
    assert_eq!(w.node.acks_sent(), acks + 1);
    leaves_once(&w, &mut ann);
    assert_eq!(join_of(&w, &again)[0][0], text("failed"));
    assert_eq!(events(&w.node, "join_failed").len(), 1);
}
