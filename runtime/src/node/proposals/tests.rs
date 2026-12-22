use serde_json::{Value, json};

use super::*;
use crate::groups::proposal::run_proposal;
use crate::node::outbox::tests::{Memory, connected, next, query, say, write};
use crate::platform::{Peer, SqlValue, Storage as _};
use crate::pyjson;
use crate::send::Ran;
use crate::store::{self, GroupRow};

/// Queue a proposal row with `payload`; its seq.
fn queue(node: &Memory, group: &str, payload: &Value) -> i64 {
    let payload = pyjson::loads(payload.to_string().as_bytes(), 16).unwrap();
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| outbox::enqueue(tx, "proposal", Some(group), &payload, 0))
        .unwrap()
}

fn group_row(node: &Memory, group: &str) -> GroupRow {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| store::groups::get(tx, group))
        .unwrap()
        .unwrap()
}

fn row(node: &Memory, seq: i64) -> outbox::OutboxRow {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| outbox::get(tx, seq))
        .unwrap()
        .unwrap()
}

fn epoch(node: &Memory, group: &str) -> i64 {
    Proposer::new(node).epoch(group).unwrap()
}

/// Run row `seq` once, the relay answering each send with `answer`; the
/// frames sent.
async fn run_once(
    node: &Memory,
    peer: &mut Peer,
    seq: i64,
    group: &str,
    answer: impl Fn(&Value) -> Value,
) -> (Result<Ran, Stop>, Vec<Value>) {
    let (row, g) = (row(node, seq), group_row(node, group));
    let host = Proposer::new(node);
    let run = run_proposal(&host, &row, &g);
    tokio::pin!(run);
    let mut sent = Vec::new();
    loop {
        tokio::select! {
            ran = &mut run => {
                let after = std::iter::from_fn(|| peer.from_runtime.try_recv().ok());
                sent.extend(after.map(|f| serde_json::from_str::<Value>(&f).unwrap()));
                return (ran, sent);
            }
            frame = next(peer) => {
                say(peer, &answer(&frame));
                sent.push(frame);
            }
        }
    }
}

fn accepted(frame: &Value) -> Value {
    json!({"t": "accepted", "msg_id": frame["env"]["msg_id"]})
}

fn refused(code: &'static str) -> impl Fn(&Value) -> Value {
    move |frame| json!({"t": "error", "msg_id": frame["env"]["msg_id"], "code": code, "detail": ""})
}

/// A proposal built in this epoch goes out as it was stored, under its
/// own id, and the row is done. One the relay refuses goes through the
/// group's refusal: `unknown_group` leaves the group out of sync, and the
/// row fails.
#[tokio::test]
async fn a_proposal_built_in_this_epoch_goes_out_as_stored() {
    let (_dir, node, group, mut peer) = connected().await;
    let env = json!({"v": 0, "kind": "proposal", "group_id": group,
        "epoch": epoch(&node, &group), "msg_id": "m-p", "sender": node.mailbox(), "ct": "Y3Q"});
    let seq = queue(&node, &group, &json!({"env": env}));
    let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
    assert_eq!(ran, Ok(Ran::Done));
    assert_eq!(sent, [json!({"t": "send", "env": env})]);

    let seq = queue(&node, &group, &json!({"env": env}));
    let (ran, sent) = run_once(&node, &mut peer, seq, &group, refused("unknown_group")).await;
    assert_eq!(ran, Ok(Ran::Failed("failed".into())));
    assert_eq!(sent.len(), 1);
    assert_eq!(
        query(&node, "SELECT out_of_sync_reason FROM groups"),
        [vec![SqlValue::Text("unknown_group".into())]]
    );
}

/// A refusal that says "not now" keeps the row, which sends the same bytes
/// again: one for the mailbox's budget pauses the outbox, any other
/// postpones the row, and past the bound the row fails.
#[tokio::test]
async fn a_proposal_refused_for_now_is_sent_again() {
    let (_dir, node, group, mut peer) = connected().await;
    let env = json!({"v": 0, "kind": "proposal", "group_id": group,
        "epoch": epoch(&node, &group), "msg_id": "m-p", "sender": node.mailbox(), "ct": "Y3Q"});
    let seq = queue(&node, &group, &json!({"env": env}));
    let sent = [json!({"t": "send", "env": env})];
    let paused = run_once(&node, &mut peer, seq, &group, refused("rate_limited")).await;
    assert_eq!(paused, (Err(Stop::RateLimited), sent.to_vec()));
    let mut tries = 0;
    loop {
        tries += 1;
        assert!(tries < 100, "bounded");
        let (ran, again) = run_once(&node, &mut peer, seq, &group, refused("internal")).await;
        assert_eq!(again, sent, "the same bytes");
        if ran == Ok(Ran::Failed("failed".into())) {
            break;
        }
        assert_eq!(ran, Err(Stop::Transient));
    }
    assert!(tries > 1, "tried again first");
}

/// A proposal built in an epoch that ended is dropped, and nothing is
/// sent unless a leave is under way: with none, the row fails. The owner's
/// last instance doesn't propose; the human is told once that the leave
/// waits for ownership to be handed over.
#[tokio::test]
async fn a_stale_proposal_is_built_again_only_while_the_leave_may_go_on() {
    let (_dir, node, group, mut peer) = connected().await;
    let stale = json!({"v": 0, "kind": "proposal", "group_id": group,
        "epoch": epoch(&node, &group) + 5, "msg_id": "m-old", "sender": node.mailbox(), "ct": "Y3Q"});
    let seq = queue(&node, &group, &json!({"env": stale}));
    let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
    assert_eq!(ran, Ok(Ran::Failed("failed".into())), "no leave under way");
    assert_eq!(sent, Vec::<Value>::new());

    write(
        &node,
        &format!("INSERT INTO kv (key, value) VALUES ('leaving/{group}', '1')"),
    );
    write(
        &node,
        &format!("INSERT INTO kv (key, value) VALUES ('leaving_since/{group}', '9')"),
    );
    let blocked = || {
        query(
            &node,
            "SELECT COUNT(*) FROM events WHERE type = 'leave_blocked'",
        )
    };
    for _ in 0..2 {
        let seq = queue(&node, &group, &json!({}));
        let (ran, sent) = run_once(&node, &mut peer, seq, &group, accepted).await;
        assert_eq!(
            ran,
            Ok(Ran::Failed("failed".into())),
            "the owner's last instance"
        );
        assert_eq!(sent, Vec::<Value>::new());
        assert_eq!(blocked(), [vec![SqlValue::Integer(1)]], "told once");
    }
}

/// A core call that panics fails the proposal's row for good (`core_panic`,
/// which the outbox worker records as `failed`, never tried again): a
/// panic would repeat on every try. A failure of the core that may pass
/// still postpones it.
#[tokio::test]
async fn a_core_panic_fails_the_row_rather_than_wait_for_ever() {
    let (_dir, node, group, _peer) = connected().await;
    let host = Proposer::new(&node);
    let panicked = host.core(&group, |_, _| -> agentconnect_core::Result<()> {
        panic!("in the core")
    });
    assert_eq!(panicked, Err(Stop::Error("core_panic".into())));
    let transient = host.core(&group, |_, _| -> agentconnect_core::Result<()> {
        Err(agentconnect_core::Error::Rng)
    });
    assert_eq!(transient, Err(Stop::Transient));
    // The core is still there after the panic: its lock wasn't left poisoned.
    assert_eq!(host.epoch(&group), Ok(epoch(&node, &group)));
}

/// The proposal host answers from the core and the store: the group's
/// leaves (this instance's among them) and pending leaves, the core's
/// answer to a proposal, a fresh message id, the row's payload stored, the
/// leave's state and the owner's hand-over; a group the core doesn't hold, or
/// an id that doesn't decode, is no epoch.
#[tokio::test]
async fn the_proposal_host_answers_from_the_core_and_the_store() {
    let (_dir, node, group, _peer) = connected().await;
    let host = Proposer::new(&node);
    let leaves = host.members(&group).unwrap();
    assert!(
        leaves
            .iter()
            .any(|m| m.get("mailbox_id") == Some(&Json::String(node.mailbox()))),
        "{leaves:?}"
    );
    assert_eq!(host.pending_leaves(&group), Ok(Vec::new()));
    // The group's only member: the core answers, whichever way, and never
    // stops the row as a failure that may pass.
    assert!(host.propose_leave(&group).is_ok());
    assert_eq!(host.new_msg_id().unwrap().len(), 22, "16 bytes, base64url");
    let seq = queue(&node, &group, &json!({}));
    let payload = pyjson::loads(br#"{"env": {"msg_id": "m-s"}}"#, 8).unwrap();
    host.update_outbox(seq, &payload).unwrap();
    assert_eq!(row(&node, seq).payload, payload);
    assert_eq!(host.leaving(&group), Ok(false));
    assert_eq!(host.owner_must_transfer(&group), Ok(true), "the sole owner");
    assert!(matches!(
        host.epoch("AAAAAAAAAAAAAAAAAAAAAA"),
        Err(Stop::Error(_))
    ));
    assert_eq!(
        host.epoch("not base64!"),
        Err(Stop::Error("group_id".into()))
    );
    assert_eq!(host.mailbox(), node.mailbox());
}
