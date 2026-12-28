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

/// The other places that take an admission back look at the request, too: the
/// member's revoked connection, which another request made, stays held. The one
/// that the request itself made ends.
#[tokio::test]
async fn an_admission_taken_back_ends_only_its_own_connection() {
    use crate::node::knocks::{add_failed, after_add, tests::seed};
    use crate::rules::connections::withdraw_join;

    for what in ["a join", "a knock", "a knock that had failed"] {
        for (made_by, ended) in [("another", false), ("kn-1", true)] {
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
                 rule_hash, approved_at, ending) VALUES ('{}', '{}', 'od', 'owner_domain', \
                 'knock', '{made_by}', 'h', 0, 'revoked')",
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
                "{what}, the connection made by {made_by}"
            );
        }
    }
}
