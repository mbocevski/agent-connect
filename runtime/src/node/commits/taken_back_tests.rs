//! A join that is taken back after its Add, while the person's revocation of
//! another device of the same member still waits for its removal.

use std::sync::Arc;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::encoding::b64;
use agentconnect_core::invite::InviteSecret;
use agentconnect_core::{Client, Identity, MemoryStore, Rng};
use serde_json::{Value, json};

use super::super::outbox::tests::{Memory, connected, next, query, write};
use super::tests::{accepted, own_copy, queue_read, refused, run_once};
use super::*;
use crate::platform::{Peer, SqlValue};

struct World {
    _dir: tempfile::TempDir,
    node: Memory,
    group: String,
    peer: Peer,
    rng: Rng,
    /// The member's devices.
    devices: [Client<MemoryStore>; 2],
}

const CONNECTION: &str = "SELECT request_id, ending, ended_at IS NULL FROM auto_connections";
const TOLD: &str = "SELECT type FROM events WHERE type LIKE 'auto_connection%'";

async fn world() -> World {
    let (dir, node, group, peer) = connected().await;
    let rng = Rng::for_test("taken-back");
    let now = u64::try_from(node.now_secs()).unwrap();
    let clock = Arc::new(FakeClock::new(std::time::Duration::from_secs(now)));
    let identity = Identity::generate(&rng).unwrap();
    let device = |label: &str| {
        let instance = identity.create_instance(&rng, clock.as_ref()).unwrap();
        let rng = Rng::for_test(&format!("taken-back/{label}"));
        Client::new(MemoryStore::new(), rng, instance, clock.clone()).unwrap()
    };
    let devices = ["phone", "laptop"].map(device);
    World {
        _dir: dir,
        node,
        group,
        peer,
        rng,
        devices,
    }
}

const PHONE: usize = 0;
const LAPTOP: usize = 1;

/// `device` asks to join by an invite of its own, and the person approves.
/// The request, and the row of the Add.
async fn approved(w: &mut World, device: usize) -> (String, i64) {
    let secret = InviteSecret::generate(&w.rng).unwrap();
    let id = secret.id_b64();
    let name = format!("invite/{id}");
    w.node.keys().put(&name, secret.secret()).unwrap();
    write(
        &w.node,
        &format!(
            "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, status, created_at) \
             VALUES ('{id}', '{}', {}, 1, 'open', 0)",
            w.group,
            w.node.now_secs() + 3600
        ),
    );
    let asked = w.devices[device]
        .create_join_request(&secret, "Jo")
        .unwrap();
    let request = b64(&w.rng.array::<16>().unwrap());
    let env = json!({"v": 0, "kind": "join_request", "sender": asked.mailbox_id,
        "msg_id": request, "ct": b64(&asked.to_json().unwrap())});
    w.node.route_env(&env).await.unwrap();
    assert_eq!(next(&mut w.peer).await["t"], "ack");
    let proof = crate::tokens::HumanDigest::for_tests("t");
    let human = proof.admit("t").unwrap();
    w.node.approve(&human, &request, None).unwrap();
    (request, last_commit(w))
}

/// The commit queued last.
fn last_commit(w: &World) -> i64 {
    let last = "SELECT MAX(seq) FROM outbox WHERE kind = 'commit' AND state = 'queued'";
    match query(&w.node, last)[0][0] {
        SqlValue::Integer(seq) => seq,
        ref other => panic!("{other:?}"),
    }
}

/// The relay refuses the commit of row `seq`, which is over for this instance:
/// its envelope.
async fn is_refused(w: &mut World, seq: i64) -> Value {
    queue_read(&w.node);
    let no = refused("bad_request");
    let (ran, sent) = run_once(&w.node, &mut w.peer, seq, &w.group, no).await;
    assert_eq!(ran, Ok(Ran::Refused("bad_request".into())));
    let aside = |tx: &mut dyn Tx| outbox::set_refused(tx, seq, None);
    w.node.outbox_stored(aside).unwrap();
    sent[0]["env"].clone()
}

/// A rule let the phone in, and the person revoked that. The removal failed, so
/// the phone is still there and stays held. Then the person approves the laptop
/// and revokes its invite after the relay seemed to refuse the Add, which lands
/// all the same. The laptop goes again, and the phone's connection is as the
/// person left it.
#[tokio::test]
async fn a_join_taken_back_leaves_a_revoked_connection_held() {
    let mut w = world().await;
    let phone = w.devices[PHONE].instance();
    let (member, phones) = (phone.identity().to_owned(), phone.mailbox_id());
    let (by_rule, seq) = approved(&mut w, PHONE).await;
    let (ran, _) = run_once(&w.node, &mut w.peer, seq, &w.group, accepted).await;
    assert_eq!(ran, Ok(Ran::Done));
    write(&w.node, "UPDATE outbox SET state = 'done'");
    write(
        &w.node,
        &format!(
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at, mailbox_id) VALUES ('{}', '{member}', 'od', \
             'owner_domain', 'join', '{by_rule}', 'h', 0, '{phones}')",
            w.group
        ),
    );
    let proof = crate::tokens::HumanDigest::for_tests("t");
    let human = proof.admit("t").unwrap();
    w.node
        .trust_revoke(&human, &w.group, Some(&member), false, false)
        .unwrap();
    let removal = last_commit(&w);
    is_refused(&mut w, removal).await;
    let text = |s: &str| SqlValue::Text(s.to_owned());
    let held = [[text(&by_rule), text("revoked"), SqlValue::Integer(1)]];
    assert_eq!(query(&w.node, CONNECTION), held);

    let (second, add) = approved(&mut w, LAPTOP).await;
    let env = is_refused(&mut w, add).await;
    write(&w.node, "UPDATE invites SET status = 'revoked'");
    own_copy(&w.node, &w.group, &env).await;
    let (ran, _) = run_once(&w.node, &mut w.peer, add, &w.group, accepted).await;
    assert_eq!(ran, Ok(Ran::Failed("not_built".into())), "taken back");

    let laptop = w.devices[LAPTOP].instance().cert().instance_id_hex();
    let queued = "SELECT json_extract(payload, '$.intent.instances[0]') FROM outbox \
                  WHERE state = 'queued' AND payload LIKE '%\"remove_instances\"%'";
    assert_eq!(query(&w.node, queued), [[text(&laptop)]]);
    let status = format!("SELECT status FROM approvals WHERE request_id = '{second}'");
    assert_eq!(query(&w.node, &status), [[text("failed")]]);
    assert_eq!(query(&w.node, CONNECTION), held);
    assert_eq!(query(&w.node, TOLD), Vec::<Vec<SqlValue>>::new());
}

/// The person let the phone in, and a rule the laptop. While the laptop's Add is
/// on its way, the person revokes the member with every device. The Add is taken
/// back, and the phone stays held until the member's removal lands, also if that
/// fails and only the laptop goes. The person hears how it ends.
#[tokio::test]
async fn a_join_taken_back_leaves_every_revoked_device_held() {
    for lands in [true, false] {
        let mut w = world().await;
        let member = w.devices[PHONE].instance().identity().to_owned();
        let (_, seq) = approved(&mut w, PHONE).await;
        let (ran, _) = run_once(&w.node, &mut w.peer, seq, &w.group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done));
        write(&w.node, "UPDATE outbox SET state = 'done'");
        let (by_rule, add) = approved(&mut w, LAPTOP).await;
        let env = is_refused(&mut w, add).await;
        write(
            &w.node,
            &format!(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, \
                 request_id, rule_hash, approved_at, mailbox_id) VALUES ('{}', '{member}', 'od', \
                 'owner_domain', 'join', '{by_rule}', 'h', 0, '{}')",
                w.group,
                w.devices[LAPTOP].instance().mailbox_id()
            ),
        );
        let proof = crate::tokens::HumanDigest::for_tests("t");
        let human = proof.admit("t").unwrap();
        w.node
            .trust_revoke(&human, &w.group, Some(&member), true, false)
            .unwrap();
        let removal = last_commit(&w);
        own_copy(&w.node, &w.group, &env).await;
        let (ran, _) = run_once(&w.node, &mut w.peer, add, &w.group, accepted).await;
        assert_eq!(ran, Ok(Ran::Failed("not_built".into())), "taken back");
        let laptops = last_commit(&w);
        assert!(laptops > removal, "the laptop's own removal is queued");
        let text = |s: &str| SqlValue::Text(s.to_owned());
        let is = |live: i64| [[text(&by_rule), text("revoked"), SqlValue::Integer(live)]];
        assert_eq!(query(&w.node, CONNECTION), is(1), "taken back");

        if lands {
            queue_read(&w.node);
            let (ran, _) = run_once(&w.node, &mut w.peer, removal, &w.group, accepted).await;
            assert_eq!(ran, Ok(Ran::Done));
            assert_eq!(query(&w.node, CONNECTION), is(0));
            assert_eq!(query(&w.node, TOLD), [[text("auto_connection_ended")]]);
            continue;
        }
        is_refused(&mut w, removal).await;
        queue_read(&w.node);
        let (ran, _) = run_once(&w.node, &mut w.peer, laptops, &w.group, accepted).await;
        assert_eq!(ran, Ok(Ran::Done), "the laptop is out");
        assert_eq!(query(&w.node, CONNECTION), is(1), "the phone is still in");
        let told = [[text("auto_connection_end_failed")]];
        assert_eq!(query(&w.node, TOLD), told, "and the person knows");
    }
}

/// The other places that take an admission back look at the request, too: the
/// member's revoked connection, which another request made, stays held. The one
/// that the request itself made ends.
#[tokio::test]
async fn an_admission_taken_back_ends_only_its_own_connection() {
    use crate::node::knocks::{add_failed, after_add, tests::seed};
    use crate::rules::connections::withdraw_join;

    for what in ["a join", "a knock", "a knock that had failed"] {
        // The member's device there isn't the request's: a hold on every device
        // (no list) stays, and one on the request's own ends.
        for (made_by, holds, ended) in [
            ("another", r#"'["theirs"]'"#, false),
            ("kn-1", r#"'["own"]'"#, true),
            ("kn-1", "NULL", false),
        ] {
            let w = crate::node::noted::tests::world();
            let state = match what {
                "a knock that had failed" => "failed",
                _ => "approving",
            };
            seed(&w.node, state, &w.group, Some("od"));
            let sql = |sql: &str| w.node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
            sql(&format!(
                "UPDATE knock_requests SET identity = '{}'",
                w.peer
            ));
            sql(&format!(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
                 rule_hash, approved_at, ending, instances) VALUES ('{}', '{}', 'od', \
                 'owner_domain', 'knock', '{made_by}', 'h', 0, 'revoked', {holds})",
                w.group, w.peer
            ));
            match what {
                "a join" => w
                    .node
                    .transact(None, |t| {
                        let host = crate::node::api::hosts::ApiHost::new(t);
                        t.stored(|tx| withdraw_join(&host, tx, &w.group, &w.peer, "kn-1"))
                    })
                    .unwrap(),
                "a knock" => add_failed(&w.node, "kn-1", "failed").unwrap(),
                _ => {
                    let group = w.node.tx(|tx| store::groups::get(tx, &w.group));
                    let group = group.unwrap().unwrap();
                    let intent = Json::from(&json!({"type": "knock_add", "request_id": "kn-1"}));
                    let mut payload = Json::from(&json!({"intent": {}, "welcome": "x"}));
                    let _ = after_add(&w.node, 1, &group, &intent, &mut payload).await;
                }
            }
            let has_ended = "SELECT ended_at IS NOT NULL FROM auto_connections";
            assert_eq!(
                crate::node::test_support::query(&w.node, has_ended),
                [[SqlValue::Integer(ended.into())]],
                "{what}, the connection made by {made_by}, which holds {holds}"
            );
        }
    }
}

/// A hold on every device ends with its request only if no other device of the
/// member is there. It stays if that can't be told.
#[test]
fn a_hold_on_every_device_stays_while_another_is_there() {
    let w = crate::node::noted::tests::world();
    let own = r#"{"instance_id": "a", "mailbox_id": "mb-own"}"#;
    let other = r#"{"instance_id": "b", "mailbox_id": "mb-other"}"#;
    for (there, mailbox, ended) in [
        ("[]".to_owned(), "'mb-own'", true),
        (format!("[{own}]"), "'mb-own'", true),
        (format!("[{own}, {other}]"), "'mb-own'", false),
        (format!("[{own}]"), "NULL", false),
        ("[".to_owned(), "'mb-own'", false),
        ("5".to_owned(), "'mb-own'", false),
        (r#"["a"]"#.to_owned(), "'mb-own'", false),
        (r#"["a"]"#.to_owned(), "NULL", false),
        (r#"{"a": "b"}"#.to_owned(), "'mb-own'", false),
    ] {
        let run = |sql: String| w.node.tx(|tx| tx.execute(&sql, &[]).map(drop)).unwrap();
        run(format!(
            "UPDATE members SET instances = '{there}' WHERE identity = '{}'",
            w.peer
        ));
        run(format!(
            "INSERT OR REPLACE INTO auto_connections (group_id, identity, rule, anchor, via, \
             request_id, rule_hash, approved_at, ending, mailbox_id) VALUES ('{}', '{}', 'od', \
             'owner_domain', 'join', 'r-1', 'h', 0, 'revoked', {mailbox})",
            w.group, w.peer
        ));
        w.node
            .tx(|tx| store::trust::end_auto_of(tx, &w.group, &w.peer, "r-1", 1))
            .unwrap();
        let has_ended = "SELECT ended_at IS NOT NULL FROM auto_connections";
        assert_eq!(
            crate::node::test_support::query(&w.node, has_ended),
            [[SqlValue::Integer(ended.into())]],
            "{there}, its own is {mailbox}"
        );
    }
}

/// How the person revoked.
const HOW: [&str; 6] = [
    // Not at all.
    "not",
    // Its device was known: only that one is held.
    "known",
    // Its device wasn't known: every device is held, and the person heard so.
    "unknown",
    // The same, and again once the device was there: its removal is queued.
    "again",
    // With every device, whose removal is queued, or has failed.
    "all",
    "all, failed",
];

/// What comes then: its own join is taken back, or another one of the member;
/// its device leaves, or the other one; the removal fails; the member is gone.
const THEN: [&str; 6] = [
    "own back",
    "another back",
    "own left",
    "other left",
    "fails",
    "gone",
];

/// For each of [`HOW`] and [`THEN`]: whether the connection stays or ends, and
/// what the person hears. A join taken back ends its connection without a word:
/// its device never got its Welcome, and goes again.
const WITH_ANOTHER: [[&str; 6]; 6] = [
    [
        "ends",
        "stays",
        "ends: left",
        "stays",
        "stays",
        "ends: member_gone",
    ],
    [
        "ends",
        "stays",
        "ends: revoked",
        "stays",
        "stays: code",
        "ends: revoked",
    ],
    [
        "stays",
        "stays",
        "stays: no_instance",
        "stays",
        "stays: code",
        "ends: revoked",
    ],
    [
        "stays",
        "stays",
        "stays: no_instance",
        "stays",
        "stays: code",
        "ends: revoked",
    ],
    [
        "stays",
        "stays",
        "stays",
        "stays",
        "stays: code",
        "ends: revoked",
    ],
    [
        "stays",
        "stays",
        "stays: no_instance",
        "stays",
        "stays: code",
        "ends: revoked",
    ],
];

/// [`WITH_ANOTHER`], if the member has no other device in the group.
const ALONE: [[&str; 6]; 6] = [
    [
        "ends",
        "stays",
        "ends: left",
        "",
        "stays",
        "ends: member_gone",
    ],
    [
        "ends",
        "stays",
        "ends: revoked",
        "",
        "stays: code",
        "ends: revoked",
    ],
    [
        "ends",
        "stays",
        "ends: revoked",
        "",
        "stays: code",
        "ends: revoked",
    ],
    [
        "ends",
        "stays",
        "ends: revoked",
        "",
        "stays: code",
        "ends: revoked",
    ],
    [
        "ends",
        "stays",
        "ends: revoked",
        "",
        "stays: code",
        "ends: revoked",
    ],
    [
        "ends",
        "stays",
        "ends: revoked",
        "",
        "stays: code",
        "ends: revoked",
    ],
];

struct Revoked<'w> {
    w: &'w crate::node::noted::tests::World,
    own: Value,
    other: Value,
}

impl<'w> Revoked<'w> {
    fn run(&self, sql: &str) {
        self.w.node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
    }

    fn there(&self, devices: &[&Value]) {
        self.run(&format!(
            "UPDATE members SET instances = '{}' WHERE identity = '{}'",
            json!(devices),
            self.w.peer
        ));
    }

    fn revoke(&self, all: bool) {
        let proof = crate::tokens::HumanDigest::for_tests("t");
        let human = proof.admit("t").unwrap();
        self.w
            .node
            .trust_revoke(&human, &self.w.group, Some(&self.w.peer), all, false)
            .unwrap();
    }

    /// A rule's connection, revoked `how`; its device is in the group. Nothing
    /// is left of the case before.
    fn new(w: &'w crate::node::noted::tests::World, how: &str, another: bool) -> Self {
        let own = json!({"instance_id": w.instance, "mailbox_id": w.mailbox});
        let other = json!({"instance_id": "b", "mailbox_id": "mb-other"});
        let r = Self { w, own, other };
        for table in ["auto_connections", "outbox", "events"] {
            r.run(&format!("DELETE FROM {table}"));
        }
        let others = if another { vec![&r.other] } else { vec![] };
        let both = [&others[..], &[&r.own]].concat();
        r.there(&both);
        r.run(&format!(
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at, mailbox_id) VALUES ('{}', '{}', 'od', 'owner_domain', \
             'knock', 'kn-1', 'h', 0, '{}')",
            r.w.group, r.w.peer, r.w.mailbox
        ));
        if ["unknown", "again"].contains(&how) {
            r.there(&others);
            r.revoke(false);
            r.there(&both);
        }
        if ["known", "again"].contains(&how) {
            r.revoke(false);
        }
        if how.starts_with("all") {
            r.revoke(true);
        }
        if how == "all, failed" {
            r.run("UPDATE outbox SET state = 'failed' WHERE state = 'queued'");
        }
        // The clock stands still, and the same is told once a second.
        r.run("DELETE FROM events");
        r
    }

    fn then(&self, then: &str, another: bool) {
        use crate::groups::FollowupHost as _;
        use crate::rules::connections::{connection_ended, removal_failed, withdraw_join};

        let (group, peer) = (self.w.group.as_str(), self.w.peer.as_str());
        let (leaves, stays) = match then {
            "own left" => (Some(&self.own), another.then_some(&self.other)),
            "other left" => (Some(&self.other), Some(&self.own)),
            _ => (None, None),
        };
        if let Some(leaves) = leaves {
            self.there(&stays.into_iter().collect::<Vec<_>>());
            let gone = [Json::from(&json!({"identity": peer,
                "instance_id_hex": leaves["instance_id"], "mailbox_id": leaves["mailbox_id"]}))];
            let gone = |t: &crate::node::tx::InTx<'_, _, _>| {
                let h = crate::node::groups::GroupsHost::new(t);
                h.instances_gone(group, &gone).map(drop).unwrap();
                Ok(())
            };
            return self.w.node.transact(None, gone).unwrap();
        }
        self.w
            .node
            .transact(None, |t| {
                let h = crate::node::api::hosts::ApiHost::new(t);
                t.stored(|tx| match then {
                    "own back" => withdraw_join(&h, tx, group, peer, "kn-1"),
                    "another back" => withdraw_join(&h, tx, group, peer, "kn-2"),
                    "fails" => removal_failed(&h, tx, group, peer, "code"),
                    _ => connection_ended(&h, tx, group, peer, "member_gone").map(drop),
                })
            })
            .unwrap();
    }

    /// Whether the connection stays, and what the person heard.
    fn outcome(&self) -> String {
        let live = "SELECT 1 FROM auto_connections WHERE ended_at IS NULL";
        let live = crate::node::test_support::query(&self.w.node, live).len();
        let told = "SELECT type, json_extract(data, '$.reason'), json_extract(data, '$.code'), \
                    json_extract(data, '$.hint') FROM events";
        let told = crate::node::test_support::query(&self.w.node, told);
        let what = ["ends", "stays"][live];
        let text = |s: &str| SqlValue::Text(s.to_owned());
        match &told[..] {
            [] => what.to_owned(),
            [one] => {
                let [kind, SqlValue::Text(why), _, hint] = &one[..] else {
                    let [kind, _, SqlValue::Text(code), hint] = &one[..] else {
                        panic!("{one:?}")
                    };
                    assert_eq!((kind, live), (&text("auto_connection_end_failed"), 1));
                    assert_eq!(code == "no_instance", *hint != SqlValue::Null);
                    if let SqlValue::Text(hint) = hint {
                        let revoke = format!("trust revoke {} {}", self.w.group, self.w.peer);
                        for way in ["--all-instances", "--abandon"] {
                            assert!(hint.contains(&format!("{revoke} {way}")), "{hint}");
                        }
                    }
                    return format!("{what}: {code}");
                };
                assert_eq!((kind, live), (&text("auto_connection_ended"), 0));
                assert_eq!(*hint, SqlValue::Null);
                format!("{what}: {why}")
            }
            more => panic!("{more:?}"),
        }
    }
}

/// Every case of `table`.
fn check(another: bool, table: &[[&str; 6]; 6]) {
    let w = crate::node::noted::tests::world();
    for (how, wants) in HOW.iter().zip(table) {
        for (then, want) in THEN.iter().zip(wants) {
            if !another && *then == "other left" {
                continue;
            }
            let r = Revoked::new(&w, how, another);
            r.then(then, another);
            assert_eq!(
                r.outcome(),
                *want,
                "revoked: {how}, then: {then}, another device: {another}"
            );
        }
    }
}

#[tokio::test]
async fn a_revoked_connection_lasts_until_what_it_holds_is_out() {
    check(true, &WITH_ANOTHER);
}

#[tokio::test]
async fn a_revoked_connection_ends_with_the_members_only_device() {
    check(false, &ALONE);
}
