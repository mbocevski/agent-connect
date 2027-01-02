//! The door owner's knocks from end to end: real knocks sealed to the
//! node's doors and delivered to it, the knock timer's passes, and owner
//! files fetched over the node's pinned transport.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::encoding::b64;
use agentconnect_core::knock::Door;
use agentconnect_core::{Client, Identity, MemoryStore, Rng};
use serde_json::{Value, json};

use super::NodeKnockHost;
use crate::config::Config;
use crate::knocks::owner::{KnockOwnerHost, OwnerKnocks};
use crate::node::api::Isolation;
use crate::node::listing::tests::{Both, Listed, answer, node_at};
use crate::platform::{
    HttpRequest, MemoryPinnedTransport, SqlValue, Storage as _, TokioSpawn, TransportError,
};
use crate::pyjson::Json;

mod leaked_key;

const DIRECTORY: &str = "directory.example.org";
const DOMAIN: &str = "example.com";
/// A domain whose name resolves to a private address.
const PRIVATE: &str = "private.example";
const START: u64 = 1_735_689_600;
/// What [`World::file`] holds while the owner files can't be fetched.
const UNREACHABLE: &str = "unreachable";
const PUBLIC: Ipv4Addr = Ipv4Addr::new(93, 184, 215, 14);

struct World {
    _dir: tempfile::TempDir,
    node: Arc<Listed>,
    group: String,
    clock: Arc<FakeClock>,
    both: Arc<Both>,
    /// What every owner file answers.
    file: Arc<Mutex<String>>,
    /// The doors asked for, their keys kept: id and keys.
    doors: Vec<(String, Door)>,
}

/// A knocker: an identity of its own, on the node's time.
struct Knocker {
    identity: String,
    client: Client<MemoryStore>,
}

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.into())
}

/// A node with the rules on and a door for each of `listings`, its knock
/// service and knocker started.
fn world(listings: &[&str]) -> World {
    world_configured(listings, |_| {})
}

/// [`world`] with the node's config changed by `configure`.
fn world_configured(listings: &[&str], configure: impl FnOnce(&mut Config)) -> World {
    let file = Arc::new(Mutex::new(r#"{"v": 0, "identities": []}"#.to_owned()));
    let served = Arc::clone(&file);
    let names = HashMap::from([
        (format!("{DIRECTORY}."), vec![IpAddr::V4(PUBLIC)]),
        (format!("{DOMAIN}."), vec![IpAddr::V4(PUBLIC)]),
        (format!("{PRIVATE}."), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    ]);
    let pinned = MemoryPinnedTransport::new(names, move |r: &HttpRequest, _| {
        Ok(if r.url.ends_with("/.well-known/agentconnect.json") {
            let file = served.lock().unwrap_or_else(PoisonError::into_inner);
            if *file == UNREACHABLE {
                return Err(TransportError::TimedOut);
            }
            answer(200, &file)
        } else {
            answer(503, "{}")
        })
    });
    let clock = Arc::new(FakeClock::new(Duration::from_secs(START)));
    let (dir, node, group, cfg, both) = node_at(pinned, Arc::clone(&clock), configure);
    node.set_isolation(Isolation {
        rules_active: true,
        serves_restricted: false,
    })
    .unwrap();
    let mut w = World {
        _dir: dir,
        node,
        group,
        clock,
        both,
        file,
        doors: Vec::new(),
    };
    w.doors = listings.iter().map(|name| w.door(name)).collect();
    w.start(&cfg);
    // The fixture group's id is the core's first draw: spent here, so a
    // group made for a knock gets one of its own.
    let host = NodeKnockHost::new(&w.node).unwrap();
    assert!(KnockOwnerHost::create_group(&host, "alice", "").is_err());
    w
}

impl World {
    fn start(&self, cfg: &Config) {
        let spawn = TokioSpawn::new(tokio::runtime::Handle::current());
        self.node.start_listings(cfg, &spawn).unwrap();
        self.node.start_knocks();
        self.node.start_knocker(cfg);
    }

    fn run(&self, sql: &str, params: &[SqlValue]) {
        self.node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(sql, params).map(drop))
            .unwrap();
    }

    fn rows(&self, sql: &str) -> Vec<Vec<SqlValue>> {
        self.node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query(sql, &[]))
            .unwrap()
    }

    /// The first column of `sql`'s rows, as text.
    fn texts(&self, sql: &str) -> Vec<String> {
        self.rows(sql)
            .into_iter()
            .map(|r| match &r[0] {
                SqlValue::Text(s) => s.clone(),
                SqlValue::Null => String::new(),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn rule(&self, name: &str, kind: &str, per_hour: u32, fields: &Value) {
        let caps = json!({"new_per_hour": per_hour, "new_per_day": 20, "open_at_once": 50,
            "lifetime_secs": null});
        self.run(
            "INSERT OR REPLACE INTO trust_rules (name, kind, enabled, created_at, changed_at, \
             caps, profile, purpose, fields) VALUES (?, ?, 1, 0, 0, ?, 'standard', NULL, ?)",
            &[
                text(name),
                text(kind),
                text(&caps.to_string()),
                text(&fields.to_string()),
            ],
        );
    }

    fn pinned(&self, name: &str, per_hour: u32, identities: &[&str]) {
        let entries: Vec<Value> = identities
            .iter()
            .map(|i| json!({"identity": i, "label": null}))
            .collect();
        self.rule(name, "pinned", per_hour, &json!({ "entries": entries }));
    }

    fn domain_rule(&self, domains: &[&str]) {
        let fields = json!({"domains": domains, "on_revoke": "remove"});
        self.rule("partners", "owner_domain", 10, &fields);
    }

    /// The owner files vouch for `identity`, on `listings` only if given.
    fn vouches(&self, identity: &str, listings: Option<&[&str]>) {
        let mut entry = json!({ "identity": identity });
        if let Some(names) = listings {
            let listings: Vec<String> =
                names.iter().map(|n| format!("{DIRECTORY}/a/{n}")).collect();
            entry["listings"] = json!(listings);
        }
        *self.file.lock().unwrap_or_else(PoisonError::into_inner) =
            json!({"v": 0, "identities": [entry]}).to_string();
    }

    /// A door of the listing `name`, its key kept; its id and keys.
    fn door(&self, name: &str) -> (String, Door) {
        let door = Door::generate(self.node.event_rng(), START + 7 * 86_400).unwrap();
        let id = b64(door.id());
        self.run(
            "INSERT INTO doors (door_id, directory, name, secret, expires_at, created_at, \
             state) VALUES (?, ?, ?, ?, ?, ?, 'registered')",
            &[
                text(&id),
                text(DIRECTORY),
                text(name),
                SqlValue::Blob(door.to_secret_bytes().to_vec()),
                SqlValue::Integer(i64::try_from(START).unwrap() + 7 * 86_400),
                SqlValue::Integer(0),
            ],
        );
        (id, door)
    }

    fn knocker(&self, label: &str) -> Knocker {
        let rng = Rng::for_test(label);
        let clock = Arc::clone(&self.clock);
        let identity = Identity::generate(&rng).unwrap();
        let instance = identity.create_instance(&rng, &*clock).unwrap();
        let id = identity.id();
        Knocker {
            identity: id,
            client: Client::new(MemoryStore::new(), rng, instance, clock).unwrap(),
        }
    }

    /// `from` knocks on `door`, claiming `domain`, and the node takes it.
    async fn knock(&self, door: &(String, Door), from: &Knocker, domain: Option<&str>) {
        self.knock_as("agent", door, from, domain).await;
    }

    /// [`World::knock`] under the display name `name`.
    async fn knock_as(
        &self,
        name: &str,
        door: &(String, Door),
        from: &Knocker,
        domain: Option<&str>,
    ) {
        let env = self.envelope(name, door, from, domain);
        crate::receive::Handling::knock(&*self.node, &env)
            .await
            .unwrap();
    }

    /// The envelope of a knock.
    fn envelope(
        &self,
        name: &str,
        door: &(String, Door),
        from: &Knocker,
        domain: Option<&str>,
    ) -> Value {
        let (sealed, _) = from
            .client
            .create_knock_claiming(door.1.id(), door.1.public_key(), name, None, domain)
            .unwrap();
        json!({
            "t": "knock",
            "sender": "mb-knocker",
            "door_id": door.0,
            "msg_id": format!("m-{}", b64(&self.node.event_rng().array::<9>().unwrap())),
            "ct": b64(&sealed),
        })
    }

    /// One pass of the knock timer.
    async fn pass(&self) {
        let host = NodeKnockHost::new(&self.node).unwrap();
        OwnerKnocks::new(host).unwrap().step().await.unwrap();
    }

    /// Each knock's `column`, oldest first.
    fn knocks(&self, column: &str) -> Vec<String> {
        self.texts(&format!(
            "SELECT {column} FROM knock_requests ORDER BY rowid"
        ))
    }

    fn events(&self, kind: &str) -> Vec<String> {
        self.texts(&format!("SELECT data FROM events WHERE type = '{kind}'"))
    }

    /// The addresses the owner files were asked at.
    fn fetched_at(&self) -> Vec<IpAddr> {
        self.both
            .pinned
            .requests()
            .iter()
            .filter(|r| r.request.url.ends_with("/.well-known/agentconnect.json"))
            .map(|r| r.address)
            .collect()
    }
}

/// A knock claiming a domain waits for the timer to fetch its owner file,
/// which vouches: the owner-domain rule approves it, and only the human is
/// told the domain.
#[tokio::test]
async fn a_claimed_knock_waits_for_its_fetch_then_a_vouch_approves_it() {
    let w = world(&["alice"]);
    w.domain_rule(&[DOMAIN]);
    let bob = w.knocker("bob");
    w.vouches(&bob.identity, None);
    w.knock(&w.doors[0], &bob, Some(DOMAIN)).await;
    assert_eq!(w.knocks("status"), ["checking"]);
    assert_eq!(w.fetched_at(), [] as [IpAddr; 0], "not on receipt");
    assert_eq!(w.events("knock_received"), [] as [&str; 0]);

    w.pass().await;
    assert_eq!(w.fetched_at(), [IpAddr::V4(PUBLIC)]);
    assert_eq!(w.knocks("status"), ["approving"]);
    assert_eq!(w.knocks("rule"), ["partners"]);
    assert_eq!(w.knocks("anchor"), ["owner_domain"]);
    assert_eq!(w.knocks("owner_check"), ["vouches"]);
    let group = w.knocks("group_id").remove(0);
    let trust = w
        .node
        .tx(|tx| crate::node::decide::trust_of(tx, &group, &bob.identity, false))
        .unwrap();
    assert_eq!(trust, ("auto".to_owned(), Some("owner_domain".to_owned())));
    let told: Value = serde_json::from_str(&w.events("auto_approved")[0]).unwrap();
    assert_eq!(told["detail"], format!("owner domain {DOMAIN}"));
}

/// A connection the owner file vouched for on one listing ends when the file
/// vouches for that identity only on another, also when a knock on the other
/// listing is what made the fetch.
#[tokio::test]
async fn a_knock_on_another_listing_doesnt_mask_a_revocation() {
    for masking_knock in [true, false] {
        let w = world(&["alice", "carol"]);
        w.domain_rule(&[DOMAIN]);
        let bob = w.knocker("bob");
        w.vouches(&bob.identity, None);
        w.knock(&w.doors[0], &bob, Some(DOMAIN)).await;
        w.pass().await;
        assert_eq!(w.knocks("status"), ["approving"]);
        // The knocker is in: a member of the group made for it.
        w.run("UPDATE knock_requests SET status = 'approved'", &[]);
        w.run(
            "INSERT INTO members (group_id, identity) SELECT group_id, identity FROM \
             auto_connections",
            &[],
        );

        w.clock.advance(Duration::from_hours(6));
        w.vouches(&bob.identity, Some(&["carol"]));
        if masking_knock {
            w.knock(&w.doors[1], &bob, Some(DOMAIN)).await;
        }
        w.pass().await;
        assert_eq!(
            w.texts(
                "SELECT ending FROM auto_connections WHERE request_id IN \
                 (SELECT request_id FROM knock_requests WHERE name = 'alice')"
            ),
            ["owner_domain_revoked"],
            "masking knock: {masking_knock}"
        );
        assert_eq!(w.events("owner_domain_revoked").len(), 1);
        assert_eq!(w.fetched_at().len(), 2);
    }
}

/// A rule's approval counts against its cap even when the approval then
/// fails: the next knock under a cap of one waits for the human.
#[tokio::test]
async fn a_rules_uses_count_even_when_its_approval_fails() {
    let w = world(&["alice"]);
    let (bob, carol) = (w.knocker("bob"), w.knocker("carol"));
    w.pinned("pinned", 1, &[&bob.identity, &carol.identity]);
    w.knock(&w.doors[0], &bob, None).await;
    assert_eq!(w.knocks("status"), ["approving"]);
    let request = w.knocks("request_id").remove(0);
    super::add_failed(&w.node, &request, "not_built").unwrap();
    w.knock(&w.doors[0], &carol, None).await;
    assert_eq!(w.knocks("status")[1..], ["pending"]);
}

/// An approved knock whose KeyPackage ends too soon for every member to follow
/// the Add isn't added, and the human hears why: the knocker has to ask again.
#[tokio::test]
async fn a_knock_whose_key_package_ends_too_soon_is_told_by_name() {
    let w = world(&["alice"]);
    let bob = w.knocker("bob");
    w.pinned("pinned", 1, &[&bob.identity]);
    w.knock(&w.doors[0], &bob, None).await;
    assert_eq!(w.knocks("status"), ["approving"]);
    // Long after the end of a KeyPackage made now, by the system's time; the
    // knock itself hasn't lapsed.
    w.run("UPDATE knock_requests SET lapses_at = lapses_at * 2", &[]);
    w.clock.advance(Duration::from_hours(482_136));
    let (row, group) = w
        .node
        .tx(|tx| {
            let found = tx.query(
                "SELECT seq, group_id FROM outbox WHERE payload LIKE '%knock_add%'",
                &[],
            )?;
            let [SqlValue::Integer(seq), SqlValue::Text(group)] = &found[0][..] else {
                panic!("no Add is queued");
            };
            Ok((
                crate::store::outbox::get(tx, *seq)?.unwrap(),
                crate::store::groups::get(tx, group)?.unwrap(),
            ))
        })
        .unwrap();
    let ran = crate::node::commits::Committer::new(&w.node)
        .run(&row, &group)
        .await;
    let failed = crate::send::Ran::Failed("key_package_expiring".into());
    assert_eq!(ran, Ok(failed));
    assert_eq!(w.knocks("status"), ["failed"]);
    let told = w.events("knock_approval_failed").remove(0);
    assert!(told.contains("key_package_expiring"), "{told}");
}

/// Nothing in the agent's status moves as a knock is approved into its hidden
/// group while the relay can't be reached, nor as the approval is given up
/// and that group goes, its queued rows left.
#[tokio::test]
async fn an_approval_and_its_end_dont_move_the_agents_counts() {
    use crate::node::api::Caller;

    let w = world(&["alice"]);
    let bob = w.knocker("bob");
    let proof = crate::tokens::HumanDigest::for_tests("human token");
    let queued = || {
        let human = Caller::Human(proof.admit("human token").unwrap());
        [Caller::Agent, human].map(|caller| {
            let status = Value::from(&w.node.status(&caller).unwrap());
            status["outbox_queued"].as_i64().unwrap()
        })
    };
    let [agent, human] = queued();
    w.pinned("pinned", 5, &[&bob.identity]);
    w.knock(&w.doors[0], &bob, None).await;
    assert_eq!(w.knocks("status"), ["approving"]);
    assert_eq!(queued(), [agent, human + 2], "its group and its Add");

    w.clock.advance(Duration::from_hours(8 * 24));
    w.pass().await;
    assert_eq!(w.knocks("status"), ["failed"]);
    let left = "SELECT kind FROM outbox WHERE state = 'queued' AND group_id NOT IN \
                (SELECT group_id FROM groups)";
    assert_eq!(w.texts(left), ["commit"], "it outlives its group");
    assert_eq!(queued(), [agent, human + 2]);
}

/// Makes `introducer` the only other member of the fixture group: one
/// instance signs with `sig_key`, and another is there beside it. The first
/// is confirmed, or (`signer` false) the other one is. The first's id.
fn peer_instances(w: &World, introducer: &str, sig_key: &[u8], signer: bool) -> String {
    w.run(
        "INSERT OR IGNORE INTO members (group_id, identity) VALUES (?, ?)",
        &[text(&w.group), text(&w.node.me())],
    );
    let of = |id: &str, mailbox: String| crate::admissions::Instance {
        identity: introducer.to_owned(),
        instance_id: id.to_owned(),
        mailbox_id: mailbox,
    };
    let signs = of(
        "00000000000000aa",
        agentconnect_core::identity::mailbox_id(sig_key),
    );
    let beside = of("00000000000000bb", "mb-beside".into());
    let stored = json!([
        {"instance_id": signs.instance_id, "mailbox_id": signs.mailbox_id, "joined_epoch": 0},
        {"instance_id": beside.instance_id, "mailbox_id": beside.mailbox_id, "joined_epoch": 0},
    ]);
    w.run(
        "INSERT INTO members (group_id, identity, instances) VALUES (?, ?, ?)",
        &[text(&w.group), text(introducer), text(&stored.to_string())],
    );
    for (instance, confirmed) in [(&signs, signer), (&beside, !signer)] {
        crate::node::test_support::let_in(&w.node, &w.group, instance, confirmed);
    }
    signs.instance_id
}

/// An introduction of `introduced` that `instance` of `from` signed
/// with `sig_key`, kept unused.
fn introduced(w: &World, from: &str, instance: &str, introduced: &str, sig_key: &[u8]) {
    let now = w.node.now_secs();
    let row = crate::store::introductions::IntroductionRow {
        intro_id: "intro-1".into(),
        group_id: w.group.clone(),
        introducer: from.to_owned(),
        instance_id: instance.to_owned(),
        introduced: introduced.to_owned(),
        issued_at: now,
        expires_at: now + 3_600,
        origin: "human".into(),
        object: sig_key.to_vec(),
        sig_key: sig_key.to_vec(),
        received_at: now,
        status: "unused".into(),
        request_id: None,
    };
    w.node
        .tx(|tx| crate::store::introductions::add(tx, &row))
        .unwrap();
}

/// A rule that asks for a verified introducer goes by the instance that
/// signed: another confirmed one of its identity doesn't vouch for it.
#[tokio::test]
async fn an_introduction_by_an_unconfirmed_instance_decides_nothing() {
    let w = world(&["alice"]);
    let carol = w.knocker("carol");
    let introducer = w.knocker("peer").identity;
    let blob = w.node.event_rng().array::<32>().unwrap().to_vec();
    let instance = peer_instances(&w, &introducer, &blob, false);
    let fields = json!({"from": [introducer], "require_verified": true, "accept_agent": false});
    w.rule("intros", "introductions", 10, &fields);
    introduced(&w, &introducer, &instance, &carol.identity, &blob);
    w.knock(&w.doors[0], &carol, None).await;
    w.pass().await;
    assert_eq!(w.knocks("status"), ["pending"]);
    // The same introduction, once codes were compared with that instance.
    w.node
        .tx(|tx| {
            crate::store::admissions::confirm(tx, &w.group, &introducer, (&instance, 9), None)
                .map(drop)
        })
        .unwrap();
    let dave = w.knocker("dave");
    w.run(
        "UPDATE introductions SET introduced = ?",
        &[text(&dave.identity)],
    );
    w.knock(&w.doors[0], &dave, None).await;
    assert_eq!(w.knocks("rule")[1..], ["intros"]);
}

/// A verified peer of a rule that lists introducers, and who it introduced and
/// who hasn't knocked yet: the peer's identity, the rule's fields, the knocker.
fn an_unused_introduction(w: &World) -> (String, Value, Knocker) {
    let carol = w.knocker("carol");
    let introducer = w.knocker("peer").identity;
    let blob = w.node.event_rng().array::<32>().unwrap().to_vec();
    let instance = peer_instances(w, &introducer, &blob, true);
    let fields = json!({"from": [introducer], "require_verified": true, "accept_agent": false});
    w.rule("intros", "introductions", 10, &fields);
    introduced(w, &introducer, &instance, &carol.identity, &blob);
    (introducer, fields, carol)
}

/// A revoke of an introducer also voids what it introduced and wasn't used.
#[tokio::test]
async fn a_revoked_introducers_unused_introduction_approves_nobody() {
    for (revoked, status) in [(false, "approving"), (true, "pending")] {
        let w = world(&["alice"]);
        let (introducer, _, carol) = an_unused_introduction(&w);
        if revoked {
            let proof = human();
            let by = proof.admit("human token").unwrap();
            w.node
                .trust_revoke_introduced(&by, &introducer, &[])
                .unwrap();
        }
        w.knock(&w.doors[0], &carol, None).await;
        assert_eq!(w.knocks("status"), [status]);
    }
}

/// SPEC §6.6: an introduction is void once no enabled rule lists the introducer.
#[tokio::test]
async fn an_unlisted_introducers_unused_introduction_stays_void() {
    for (change, status) in [
        ("none", "approving"),
        ("disable", "pending"),
        ("remove", "pending"),
        ("unlist", "pending"),
        ("disable, listed by another", "approving"),
    ] {
        let w = world(&["alice"]);
        let (_, fields, carol) = an_unused_introduction(&w);
        let proof = human();
        let by = proof.admit("human token").unwrap();
        if change.ends_with("another") {
            w.rule("others", "introductions", 10, &fields);
        }
        if change.starts_with("disable") {
            let options = crate::rules::DisableOptions::default();
            w.node
                .trust_rule_disable(&by, "intros", options)
                .await
                .unwrap();
        } else if change == "remove" {
            w.node.trust_rule_remove(&by, "intros").unwrap();
        } else if change == "unlist" {
            let mut other = fields.clone();
            other["from"] = json!([w.knocker("dave").identity]);
            // As stored before, with the introducer: a change that only narrows.
            let mut both = fields.clone();
            both["from"] = json!([fields["from"][0], other["from"][0]]);
            w.rule("intros", "introductions", 10, &both);
            let mut body = json!({"action": "change", "name": "intros", "fields": other});
            let shown = w.node.trust_rule_preview(&by, &Json::from(&body)).unwrap();
            body["hash"] = Value::from(&shown)["hash"].clone();
            w.node.trust_rule_commit(&by, &Json::from(&body)).unwrap();
        }
        // The rule as it was.
        w.rule("intros", "introductions", 10, &fields);
        w.knock(&w.doors[0], &carol, None).await;
        assert_eq!(w.knocks("status"), [status], "{change}");
    }
}

/// A knock waiting for its owner domain's fetch is decided by an
/// introduction that arrived meanwhile, ahead of the domain rule.
#[tokio::test]
async fn an_introduction_decides_a_knock_that_waited_for_its_domain() {
    let w = world(&["alice"]);
    w.domain_rule(&[DOMAIN]);
    let carol = w.knocker("carol");
    w.vouches(&carol.identity, None);
    // A peer, the only other member of the fixture group, which introduces
    // with a confirmed instance.
    let introducer = w.knocker("peer").identity;
    let blob = w.node.event_rng().array::<32>().unwrap().to_vec();
    let instance = peer_instances(&w, &introducer, &blob, true);
    let fields = json!({"from": [introducer], "require_verified": true, "accept_agent": false});
    w.rule("intros", "introductions", 10, &fields);

    w.knock(&w.doors[0], &carol, Some(DOMAIN)).await;
    assert_eq!(w.knocks("status"), ["checking"]);
    introduced(&w, &introducer, &instance, &carol.identity, &blob);
    w.pass().await;
    assert_eq!(w.knocks("status"), ["approving"]);
    assert_eq!(w.knocks("rule"), ["intros"]);
    assert_eq!(w.knocks("anchor"), ["introduction"]);
    assert_eq!(w.knocks("intro_id"), ["intro-1"]);
}

/// A knock a rule decided, or one being approved, is its identity's one open
/// knock on the listing: a second is dropped. A decided knock whose rule was
/// disabled goes to the human at the next pass.
#[tokio::test]
async fn one_open_knock_per_identity_whoever_decides_it() {
    for status in ["auto", "approving"] {
        let w = world(&["alice"]);
        let bob = w.knocker("bob");
        w.knock(&w.doors[0], &bob, None).await;
        assert_eq!(w.knocks("status"), ["pending"]);
        w.run(
            "UPDATE knock_requests SET status = ?, rule = 'pinned', anchor = 'pinned', \
             rule_hash = 'h'",
            &[text(status)],
        );
        w.knock(&w.doors[0], &bob, None).await;
        assert_eq!(w.knocks("status"), [status], "no second knock");
        assert_eq!(
            w.texts("SELECT decision FROM audit WHERE kind = 'knock' ORDER BY rowid")
                .last()
                .unwrap(),
            "drop",
        );
        assert_eq!(
            w.texts("SELECT reason FROM audit WHERE kind = 'knock' ORDER BY rowid")
                .last()
                .unwrap(),
            "knock_identity_pending",
        );
        if status == "auto" {
            // No rule of the name: as disabled.
            w.pass().await;
            assert_eq!(w.knocks("status"), ["pending"]);
        }
    }
}

/// The knock timer fetches owner files through the guarded fetcher: a
/// domain resolving to a private address is never dialled, and its check
/// fails as blocked.
#[tokio::test]
async fn the_owner_domain_check_never_dials_a_private_address() {
    let w = world(&["alice"]);
    w.domain_rule(&[DOMAIN, PRIVATE]);
    let (bob, carol) = (w.knocker("bob"), w.knocker("carol"));
    w.vouches(&bob.identity, None);
    w.knock(&w.doors[0], &bob, Some(DOMAIN)).await;
    w.pass().await;
    assert_eq!(w.knocks("owner_check"), ["vouches"]);
    w.knock(&w.doors[0], &carol, Some(PRIVATE)).await;
    w.pass().await;
    assert_eq!(w.knocks("status")[1..], ["pending"]);
    assert_eq!(w.knocks("owner_check")[1..], ["failed"]);
    assert_eq!(w.fetched_at(), [IpAddr::V4(PUBLIC)]);
    let failed: Value = serde_json::from_str(&w.events("owner_domain_check_failed")[0]).unwrap();
    assert_eq!(failed["reason"], "blocked");
}

/// Two knocks taken at once under a cap of one get one approval, and each
/// rule at its cap is told.
#[tokio::test]
async fn two_knocks_at_once_under_a_cap_of_one_get_one_approval() {
    let w = world(&["alice", "alice"]);
    let (bob, carol) = (w.knocker("bob"), w.knocker("carol"));
    let ids = [bob.identity.as_str(), carol.identity.as_str()];
    w.pinned("a-full", 1, &ids);
    w.run(
        "INSERT INTO rule_uses (rule, at) VALUES ('a-full', ?)",
        &[SqlValue::Integer(w.node.now_secs())],
    );
    w.pinned("b-one", 1, &ids);
    tokio::join!(
        w.knock(&w.doors[0], &bob, None),
        w.knock(&w.doors[1], &carol, None)
    );
    let mut statuses = w.knocks("status");
    statuses.sort();
    assert_eq!(statuses, ["approving", "pending"]);
    let mut told: Vec<(String, String)> = w
        .events("rule_cap_reached")
        .iter()
        .map(|data| {
            let data: Value = serde_json::from_str(data).unwrap();
            let field = |k: &str| data[k].as_str().unwrap().to_owned();
            (field("rule"), field("cap"))
        })
        .collect();
    told.sort();
    let at_cap = |rule: &str| (rule.to_owned(), "new_per_hour".to_owned());
    assert_eq!(told, [at_cap("a-full"), at_cap("b-one")]);
}

/// With `policy.auto_approve` on, a knock still waits for the human: only
/// the human is told of it, nothing is sent, no group becomes active, and
/// it expires at its lapse.
#[tokio::test]
async fn auto_approve_leaves_a_knock_for_the_human() {
    let w = world_configured(&["alice"], |c| c.auto_approve = true);
    let bob = w.knocker("bob");
    let active = "SELECT COUNT(*) FROM groups WHERE status = 'active'";
    let sent = "SELECT * FROM outbox";
    let before = (w.rows(active), w.rows(sent));
    w.knock(&w.doors[0], &bob, None).await;
    w.pass().await;
    assert_eq!(w.knocks("status"), ["pending"]);
    assert_eq!(
        w.texts("SELECT type FROM events ORDER BY rowid"),
        ["knock_received"]
    );
    assert_eq!((w.rows(active), w.rows(sent)), before);
    let told = w
        .node
        .events(&crate::node::api::Caller::Agent, None, None)
        .unwrap();
    assert_eq!(Value::from(&told)["events"], json!([]));

    w.clock.advance(Duration::from_hours(8 * 24));
    w.pass().await;
    assert_eq!(w.knocks("status"), ["expired"]);
}

/// The name a knocker claims is the human's to read in the approval, and
/// goes from the request with the decision: once the knocker is in, the
/// owner's agent sees a member without a name.
#[tokio::test]
async fn a_knockers_claimed_name_never_reaches_the_owners_agent() {
    const CLAIMED: &str = "Claimed Name";
    let w = world(&["alice"]);
    let bob = w.knocker("bob");
    w.knock_as(CLAIMED, &w.doors[0], &bob, None).await;
    let digest = crate::tokens::HumanDigest::for_tests("human token");
    let human = digest.admit("human token").unwrap();
    let waiting = Value::from(&w.node.knock_approvals(&human).unwrap());
    assert_eq!(waiting[0]["display_name"], CLAIMED, "the human reads it");

    let request = w.knocks("request_id").remove(0);
    w.node.approve(&human, &request, None).unwrap();
    assert_eq!(w.knocks("status"), ["approving"]);
    assert_eq!(
        w.rows("SELECT display_name FROM knock_requests"),
        [[SqlValue::Null]]
    );

    // As the Add's commit leaves it, and the follow-ups once it merged.
    let group = w.knocks("group_id").remove(0);
    w.run(
        "INSERT INTO members (group_id, identity, role, verified, instances) \
         VALUES (?, ?, 'member', 0, '[]')",
        &[text(&group), text(&bob.identity)],
    );
    let row = w
        .node
        .databases()
        .unwrap()
        .store()
        .transaction(|tx| crate::store::groups::get(tx, &group))
        .unwrap()
        .unwrap();
    let intent = json!({"type": "knock_add", "request_id": request});
    let mut payload = Json::from(&json!({"intent": intent}));
    super::after_add(&w.node, 1, &row, &Json::from(&intent), &mut payload)
        .await
        .unwrap();
    assert_eq!(w.knocks("status"), ["approved"]);

    let spawn = TokioSpawn::new(tokio::runtime::Handle::current());
    let spawn: Arc<dyn crate::platform::Spawn> = Arc::new(spawn);
    w.node
        .start_adapters(
            Vec::new(),
            crate::delivery::Settings::default(),
            Vec::new(),
            &spawn,
        )
        .unwrap();
    let agent = crate::node::api::Caller::Agent;
    let info = Value::from(&w.node.group_info(&agent, &group).await.unwrap());
    let member = info["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["identity"] == bob.identity.as_str())
        .unwrap();
    assert_eq!(member["display_name"], Value::Null);
    let told = Value::from(&w.node.events(&agent, None, None).unwrap());
    for seen in [&info, &told] {
        assert!(!seen.to_string().contains(CLAIMED), "{seen}");
    }
}

/// A rule's approval and the human's make the same group and queue the same
/// frames for it, so what the knocker gets doesn't say who approved it; only
/// how long it took does (ADR-007 Decision 2).
#[tokio::test]
async fn a_rules_approval_sends_the_knocker_what_the_humans_does() {
    let approved = async |by_rule: bool| {
        let w = world(&["alice"]);
        let bob = w.knocker("bob");
        if by_rule {
            w.pinned("pinned", 10, &[&bob.identity]);
        }
        let last = "SELECT CAST(COALESCE(MAX(seq), 0) AS TEXT) FROM outbox";
        let before = w.texts(last).remove(0);
        w.knock(&w.doors[0], &bob, None).await;
        let request = w.knocks("request_id").remove(0);
        if !by_rule {
            assert_eq!(w.knocks("status"), ["pending"]);
            let digest = crate::tokens::HumanDigest::for_tests("human token");
            let human = digest.admit("human token").unwrap();
            w.node.approve(&human, &request, None).unwrap();
        }
        assert_eq!(w.knocks("status"), ["approving"]);
        let group = w.knocks("group_id").remove(0);
        assert_eq!(
            w.rows("SELECT rule FROM auto_connections").len(),
            usize::from(by_rule)
        );
        let queued = w.texts(&format!(
            "SELECT kind || ' ' || payload FROM outbox WHERE seq > {before} ORDER BY seq"
        ));
        assert_eq!(queued.len(), 2, "its group's frame and the Add");
        // The ids are random; nothing else may differ.
        let queued: Vec<String> = queued
            .iter()
            .map(|row| {
                let (kind, payload) = row.split_once(' ').unwrap();
                let mut payload: Value = serde_json::from_str(payload).unwrap();
                if kind == "frame" {
                    for id in ["/msg_id", "/frame/msg_id"] {
                        *payload.pointer_mut(id).unwrap() = json!("id");
                    }
                }
                format!("{kind} {payload}")
                    .replace(&group, "group")
                    .replace(&request, "request")
            })
            .collect();
        let made = w.rows(&format!(
            "SELECT name, purpose, policy, origin, hidden, epoch FROM groups \
             WHERE group_id = '{group}'"
        ));
        (queued, made)
    };
    assert_eq!(approved(true).await, approved(false).await);
}

/// A knock under the node's own identity is dropped before any rule is asked,
/// also one that would let another in.
#[tokio::test]
async fn a_knock_under_the_nodes_own_identity_is_dropped_whatever_a_rule_says() {
    let w = world(&["alice"]);
    let secret = w.node.keys().get(crate::identity::IDENTITY).unwrap();
    let identity = Identity::from_secret_bytes(&secret.unwrap()[..].try_into().unwrap());
    let rng = Rng::for_test("own-knock");
    let clock = Arc::clone(&w.clock);
    let instance = identity.create_instance(&rng, &*clock).unwrap();
    let copy = Knocker {
        identity: identity.id(),
        client: Client::new(MemoryStore::new(), rng, instance, clock).unwrap(),
    };
    assert_eq!(copy.identity, w.node.me());
    w.pinned("pinned", 10, &[&copy.identity]);
    w.knock(&w.doors[0], &copy, None).await;
    assert_eq!(w.knocks("status"), [""; 0]);
    let dropped = w.texts("SELECT reason FROM audit WHERE decision = 'drop'");
    assert_eq!(dropped, ["knock_self"]);
}

/// The human's proof, for the routes that take it.
fn human() -> crate::tokens::HumanDigest {
    crate::tokens::HumanDigest::for_tests("human token")
}

impl World {
    /// `from` knocks on the listing `door`; what became of it.
    async fn tries(&self, door: usize, from: &Knocker) -> String {
        self.knock(&self.doors[door], from, None).await;
        let last = "SELECT reason FROM audit WHERE kind = 'knock' ORDER BY rowid DESC LIMIT 1";
        self.texts(last).remove(0)
    }

    /// The human rejects the knock that waits.
    fn reject(&self) {
        let id = self.texts("SELECT request_id FROM knock_requests WHERE status = 'pending'");
        let proof = human();
        let by = proof.admit("human token").unwrap();
        self.node.reject(&by, &id[0]).unwrap();
    }

    fn block(&self, identity: &str) -> Value {
        let proof = human();
        let by = proof.admit("human token").unwrap();
        Value::from(&self.node.block(&by, identity).unwrap())
    }

    fn blocks(&self) -> Value {
        let proof = human();
        let by = proof.admit("human token").unwrap();
        Value::from(&self.node.blocks(&by).unwrap())["blocks"].take()
    }

    fn unblock(&self, identity: &str) {
        let proof = human();
        let by = proof.admit("human token").unwrap();
        self.node.unblock(&by, identity).unwrap();
    }

    /// Whether the rule behind the one knock still approves it.
    fn stands(&self) -> bool {
        let owner = OwnerKnocks::new(NodeKnockHost::new(&self.node).unwrap()).unwrap();
        let id = self.knocks("request_id").remove(0);
        let databases = self.node.databases().unwrap();
        databases
            .store()
            .transaction(|tx| {
                let row = crate::store::knocks::get(tx, &id)?.unwrap();
                owner.rule_stands(tx, &row)
            })
            .unwrap()
    }

    /// The one knock that waits, as the human's list shows it.
    fn waiting(&self) -> Value {
        let proof = human();
        let by = proof.admit("human token").unwrap();
        let list = Value::from(&self.node.knock_approvals(&by).unwrap());
        assert_eq!(list.as_array().unwrap().len(), 1, "{list}");
        list[0].clone()
    }
}

const HOUR: u64 = 3_600;

/// A rejection keeps the knocker quiet for a day, on every listing, and each
/// further one for twice as long, up to 30 days. Somebody else isn't touched.
/// The next approval says how many there were.
#[tokio::test]
async fn each_rejection_keeps_the_knocker_quiet_for_longer() {
    let w = world(&["alice", "other"]);
    let (bob, carol) = (w.knocker("bob"), w.knocker("carol"));
    for (n, days) in (0_u64..).zip([1, 2, 4, 8, 16, 30, 30]) {
        assert_eq!(w.tries(0, &bob).await, "knock", "after {n}");
        let earlier = w.waiting()["earlier_knocks"].clone();
        if n == 0 {
            assert_eq!(earlier, Value::Null);
        } else {
            assert_eq!(earlier, json!({"rejected": n, "lapsed": 0}));
        }
        w.reject();
        let until = i64::try_from(START + n * 60 + days * 24 * HOUR).unwrap();
        assert_eq!(w.blocks()[0]["paused_until"], until);
        for door in [0, 1] {
            assert_eq!(w.tries(door, &bob).await, "knock_paused", "{days}");
        }
        if n == 0 {
            assert_eq!(w.tries(1, &carol).await, "knock");
            w.run("DELETE FROM knock_requests WHERE status = 'pending'", &[]);
        }
        // The days go by for the pause alone: a door doesn't live that long.
        w.run(
            "UPDATE knockers SET paused_until = ?",
            &[SqlValue::Integer(w.node.now_secs() + 60)],
        );
        w.clock.advance(Duration::from_secs(59));
        assert_eq!(w.tries(0, &bob).await, "knock_paused", "{days}");
        w.clock.advance(Duration::from_secs(1));
    }
}

/// A pause is in the database: a service started during it drops the knock.
#[tokio::test]
async fn a_restart_doesnt_end_a_pause() {
    let w = world(&["alice"]);
    let bob = w.knocker("bob");
    w.tries(0, &bob).await;
    w.reject();
    let restarted = OwnerKnocks::new(NodeKnockHost::new(&w.node).unwrap()).unwrap();
    let door = &w.doors[0];
    for (hours, waiting) in [(23, 0), (1, 1)] {
        w.clock.advance(Duration::from_hours(hours));
        let env = w.envelope("agent", door, &bob, None);
        restarted.on_knock(&env).await.unwrap();
        let states = w.knocks("status");
        let pending = states.iter().filter(|s| *s == "pending").count();
        assert_eq!(pending, waiting, "{hours}");
    }
}

/// A knock that nobody answered pauses for an hour, each time, and shortens no
/// longer pause. One that the human approved too late pauses nobody, nor does
/// one that never waited for them.
#[tokio::test]
async fn a_lapse_pauses_for_an_hour_and_no_longer() {
    let w = world(&["alice"]);
    let bob = w.knocker("bob");
    for n in 0..3 {
        assert_eq!(w.tries(0, &bob).await, "knock", "{n}");
        w.clock.advance(Duration::from_hours(1));
        w.pass().await;
        assert_eq!(w.knocks("status").last().unwrap(), "expired");
        w.clock.advance(Duration::from_secs(HOUR - 1));
        assert_eq!(w.tries(0, &bob).await, "knock_paused", "{n}");
        w.clock.advance(Duration::from_secs(1));
    }
    assert_eq!(w.tries(0, &bob).await, "knock");
    let earlier = json!({"rejected": 0, "lapsed": 3});
    assert_eq!(w.waiting()["earlier_knocks"], earlier);

    // Approved a minute before the lapse: too late, and not the knocker's fault.
    w.clock.advance(Duration::from_secs(HOUR - 30));
    let id = w.waiting()["request_id"].as_str().unwrap().to_owned();
    let proof = human();
    let by = proof.admit("human token").unwrap();
    let late = w.node.approve(&by, &id, None).unwrap_err();
    assert_eq!(late.code, "expired");
    assert_eq!(w.tries(0, &bob).await, "knock");
    // Nor is one that a rule was still deciding.
    w.run(
        "UPDATE knock_requests SET status = 'checking' WHERE status = 'pending'",
        &[],
    );
    w.clock.advance(Duration::from_hours(1));
    w.pass().await;
    assert_eq!(w.tries(0, &bob).await, "knock");

    // A lapse during a longer pause leaves it as it is.
    let now = w.node.now_secs();
    let later = SqlValue::Integer(now + 100_000);
    w.run(
        "UPDATE knockers SET paused_until = ?",
        std::slice::from_ref(&later),
    );
    w.clock.advance(Duration::from_hours(1));
    w.pass().await;
    assert_eq!(w.rows("SELECT paused_until FROM knockers"), [[later]]);
}

/// A block drops every knock, without end. It rejects those that wait as the
/// human does by hand: the same row, event and audit row, and nothing that
/// goes out. A rule approves the identity no more.
#[tokio::test]
async fn a_block_has_no_end_and_no_rule_gets_past_it() {
    let sent = "SELECT * FROM outbox";
    let mut ended = Vec::new();
    for by_hand in [true, false] {
        let w = world(&["alice", "other"]);
        let bob = w.knocker("bob");
        w.tries(0, &bob).await;
        let before = (w.rows(sent), w.node.acks_sent());
        if by_hand {
            w.reject();
        } else {
            let done = w.block(&bob.identity);
            assert_eq!(done["rejected"], 1);
            assert_eq!(done["groups"], json!([]));
        }
        assert_eq!((w.rows(sent), w.node.acks_sent()), before);
        ended.push((
            w.rows("SELECT status, decided_at, knock, note, display_name FROM knock_requests"),
            w.texts("SELECT type FROM events ORDER BY rowid"),
            w.rows("SELECT decision, reason, kind, sender FROM audit WHERE kind = 'knock'"),
        ));
        if by_hand {
            continue;
        }
        w.pinned("friends", 5, &[&bob.identity]);
        assert_eq!(w.tries(1, &bob).await, "knock_blocked");
        w.clock.advance(Duration::from_hours(24 * 6));
        w.pass().await;
        assert_eq!(w.tries(0, &bob).await, "knock_blocked");
        assert_eq!(w.blocks()[0]["blocked_at"], START);
        assert_eq!(w.blocks()[0]["paused_until"], Value::Null);
        w.unblock(&bob.identity);
        assert_eq!(w.blocks(), json!([]));
        w.knock(&w.doors[0], &bob, None).await;
        assert_eq!(
            w.knocks("status").last().unwrap(),
            "approving",
            "the rule's"
        );
    }
    assert_eq!(ended[0], ended[1]);
}

/// What a knocker, the relay and the agent see of a knock that is dropped for a
/// pause or a block is what they see of any other dropped one.
#[tokio::test]
async fn a_paused_or_blocked_knock_looks_like_any_other_dropped_one() {
    let seen = |w: &World| {
        let agent = &crate::node::api::Caller::Agent;
        (
            w.node.acks_sent(),
            w.rows("SELECT * FROM outbox"),
            Value::from(&w.node.events(agent, None, None).unwrap()),
            Value::from(&w.node.status(agent).unwrap()),
            Value::from(&w.node.approvals_list(agent).unwrap()),
            w.texts("SELECT state FROM inbox ORDER BY rowid DESC LIMIT 1"),
        )
    };
    let mut after = Vec::new();
    for reason in ["knock_door_full", "knock_paused", "knock_blocked"] {
        let w = world_configured(&["alice"], |c| {
            let limits = c.knock_limits.iter_mut();
            for (_, most) in limits.filter(|(key, _)| *key == "max_pending_per_door") {
                *most = 1;
            }
        });
        let (bob, carol) = (w.knocker("bob"), w.knocker("carol"));
        w.tries(0, &bob).await;
        let from = match reason {
            "knock_door_full" => &carol,
            "knock_paused" => {
                w.reject();
                &bob
            }
            _ => {
                w.block(&bob.identity);
                &bob
            }
        };
        assert_eq!(w.tries(0, from).await, reason);
        after.push(seen(&w));
    }
    assert_eq!(after[0], after[1]);
    assert_eq!(after[0], after[2]);
}

/// Only an identity as `status` shows it can be blocked, and not one's own. The
/// key alone would be taken for one that never knocks.
#[tokio::test]
async fn what_isnt_a_strangers_identity_cant_be_blocked() {
    let w = world(&["alice"]);
    let bob = w.knocker("bob").identity;
    let proof = human();
    let by = proof.admit("human token").unwrap();
    let me = w.node.me();
    let key = |id: &str| id.strip_prefix("ac:v0:").unwrap().to_owned();
    let fingerprint = crate::trust::identity_fingerprint(&bob).unwrap();
    for who in ["", "bob", &me, &key(&me), &key(&bob), &fingerprint] {
        let refused = w.node.block(&by, who).unwrap_err();
        assert_eq!(
            (refused.status, &*refused.code),
            (400, "bad_request"),
            "{who}"
        );
    }
    assert_eq!(w.blocks(), json!([]));
    let nobody = w.node.unblock(&by, &bob);
    assert_eq!(nobody.unwrap_err().code, "not_found");
    w.block(&bob);
    let refused = w.node.unblock(&by, &key(&bob)).unwrap_err();
    assert_eq!(refused.code, "bad_request");
    assert_eq!(w.blocks()[0]["identity"], *bob);
}

/// An introduction by somebody the human blocks approves nobody, nor does it
/// keep up an approval on its way.
#[tokio::test]
async fn a_blocked_introducers_word_counts_for_nothing() {
    for (blocked, late) in [(false, false), (true, false), (true, true)] {
        let w = world(&["alice"]);
        let carol = w.knocker("carol");
        let introducer = w.knocker("peer").identity;
        let blob = w.node.event_rng().array::<32>().unwrap().to_vec();
        let instance = peer_instances(&w, &introducer, &blob, true);
        let fields = json!({"from": [introducer], "require_verified": true, "accept_agent": false});
        w.rule("intros", "introductions", 10, &fields);
        introduced(&w, &introducer, &instance, &carol.identity, &blob);
        if blocked && !late {
            w.block(&introducer);
        }
        w.knock(&w.doors[0], &carol, None).await;
        let status = if blocked && !late {
            "pending"
        } else {
            "approving"
        };
        assert_eq!(w.knocks("status"), [status], "{blocked} {late}");
        if status == "approving" {
            assert!(w.stands());
        }
        if late {
            w.block(&introducer);
            assert!(!w.stands());
        }
    }
}

/// A block also ends an approval whose Add is still on its way, the human's own
/// as a rule's: the group is gone, and the answer says that there was one.
#[tokio::test]
async fn a_block_withdraws_an_approval_on_its_way() {
    for by_rule in [false, true] {
        let w = world(&["alice"]);
        let (bob, carol) = (w.knocker("bob"), w.knocker("carol"));
        if by_rule {
            w.pinned("friends", 5, &[&bob.identity]);
        }
        w.knock(&w.doors[0], &bob, None).await;
        if !by_rule {
            let id = w.waiting()["request_id"].as_str().unwrap().to_owned();
            let proof = human();
            let by = proof.admit("human token").unwrap();
            w.node.approve(&by, &id, None).unwrap();
        }
        assert_eq!(w.knocks("status"), ["approving"]);
        w.block(&carol.identity);
        assert_eq!(w.knocks("status"), ["approving"], "somebody else's block");
        let done = w.block(&bob.identity);
        let of = |key: &str| done[key].clone();
        assert_eq!((of("rejected"), of("withdrawn")), (json!(0), json!(1)));
        assert_eq!(of("groups"), json!([]), "{by_rule}");
        assert_eq!(w.knocks("status"), ["failed"]);
        let told: Value = serde_json::from_str(&w.events("knock_approval_failed")[0]).unwrap();
        assert_eq!(told["code"], "blocked");
        w.pass().await;
        assert_eq!(w.knocks("status"), ["failed"]);
        let live = "SELECT COUNT(*) FROM auto_connections WHERE ended_at IS NULL";
        assert_eq!(w.rows(live), [[SqlValue::Integer(0)]]);
    }
}
