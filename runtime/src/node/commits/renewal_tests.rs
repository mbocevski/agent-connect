//! The key updates that the node makes by itself, with a second real member
//! whose commits take epochs from them.

use serde_json::json;

use super::tests::{aad_type, accepted, queue_commit, refused, row_and_group, store_own_vote};
use super::*;
use crate::commit::BENIGN;
use crate::groups::renewal::{OVERDUE_SECS, RENEW_AFTER_SECS, Renewal, SPREAD_SECS, key};
use crate::node::mismatch_leave::tests::World;
use crate::node::outbox::tests::{next, query, queue as queue_message, say, step, write};
use crate::node::renewal;
use crate::platform::SqlValue;
use crate::receive::Dispatching as _;
use crate::store::{kv, running};

/// The node in the other member's group, as an admin, with its key's time
/// stored.
pub(super) async fn admin() -> World {
    let mut w = World::new().await;
    let now = w.node.now_secs();
    write(
        &w.node,
        &format!("UPDATE groups SET last_own_commit_at = {now}"),
    );
    write(&w.node, "DELETE FROM outbox");
    let me = w.node.me();
    let mut policy = w.theirs.policy().unwrap();
    policy.admins = vec![me];
    let out = w.theirs.set_policy(&w.them, &policy).unwrap();
    let commit = w.commit(&out);
    arrives(&mut w, &commit).await;
    check(&w);
    w
}

/// `commit` is handled as the inbound worker handles it.
pub(super) async fn arrives(w: &mut World, commit: &Value) {
    w.node.handle_env(commit).await.unwrap();
    w.node.frame_done();
    assert_eq!(next(&mut w.peer).await["t"], "ack");
}

/// One look of the group timer.
pub(super) fn check(w: &World) -> Option<i64> {
    w.node.transact(None, |t| renewal::check(t, &w.id)).unwrap()
}

pub(super) fn stored(w: &World) -> Renewal {
    let read = w.node.outbox_stored(|tx| renewal::load(tx, &w.id));
    read.unwrap().unwrap()
}

/// What is stored, changed by `change`.
fn change(w: &World, change: impl FnOnce(&mut Renewal)) {
    let mut renewal = stored(w);
    change(&mut renewal);
    store(w, &renewal);
}

pub(super) fn store(w: &World, renewal: &Renewal) {
    let text = serde_json::to_string(renewal).unwrap();
    w.node
        .outbox_stored(|tx| kv::set(tx, &key(&w.id), &text))
        .unwrap();
}

/// The update is due now.
pub(super) fn due(w: &World) {
    let now = w.node.now_secs();
    change(w, |r| (r.from, r.after) = (now, 0));
}

/// The update that is queued, if one is.
pub(super) fn started(w: &World) -> Option<i64> {
    let rows = query(
        &w.node,
        "SELECT seq FROM outbox WHERE state = 'queued' \
         AND json_extract(payload, '$.intent.type') = 'update'",
    );
    assert!(rows.len() <= 1, "{rows:?}");
    rows.first().map(|r| match r[0] {
        SqlValue::Integer(seq) => seq,
        ref other => panic!("{other:?}"),
    })
}

pub(super) fn ended(w: &World, seq: i64) {
    let sql = format!("UPDATE outbox SET state = 'done' WHERE seq = {seq}");
    write(&w.node, &sql);
}

/// Run row `seq` while the first `lost` commits it sends lose their epoch to the
/// other member's; how it ended, and what it sent.
pub(super) async fn run(w: &mut World, seq: i64, lost: usize) -> (Result<Ran, Stop>, Vec<Value>) {
    let mut winners: Vec<_> = (0..lost).map(|_| w.update()).collect();
    winners.reverse();
    let (row, group) = row_and_group(&w.node, seq, &w.id);
    let committer = Committer::new(&w.node);
    let running = committer.run(&row, &group);
    tokio::pin!(running);
    let mut sent = Vec::new();
    loop {
        tokio::select! {
            ran = &mut running => return (ran, sent),
            frame = next(&mut w.peer) => {
                if frame["t"] != "send" {
                    continue; // the winner's ack
                }
                if let Some(winner) = winners.pop() {
                    // A relay delivers the winner before it refuses.
                    w.node.handle_env(&winner).await.unwrap();
                    w.node.frame_done();
                    say(&w.peer, &refused("epoch_conflict")(&frame));
                } else {
                    say(&w.peer, &accepted(&frame));
                }
                sent.push(frame);
            }
        }
    }
}

/// The time is drawn once and kept, also over other members' commits. When it
/// comes one update goes out, the others can merge it, and the next is due 18
/// to 22 hours later.
#[tokio::test]
async fn a_due_update_goes_out_and_renews_the_key() {
    let mut w = admin().await;
    let first = stored(&w);
    let now = w.node.now_secs();
    let range = now + RENEW_AFTER_SECS.0..=now + RENEW_AFTER_SECS.1;
    assert!(range.contains(&first.due()), "{first:?}");
    assert_eq!(check(&w), Some(first.due()));
    let theirs = w.update();
    arrives(&mut w, &theirs).await;
    check(&w);
    assert_eq!(stored(&w), first, "another member's commit changes nothing");
    assert_eq!(started(&w), None);

    due(&w);
    check(&w);
    let seq = started(&w).expect("it is due");
    check(&w);
    assert_eq!(started(&w), Some(seq), "one at a time");
    let (ran, sent) = run(&mut w, seq, 0).await;
    assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
    let commit = b64_decode(sent[0]["env"]["ct"].as_str().unwrap(), "ct").unwrap();
    w.theirs.process(&w.them, &commit).unwrap();
    ended(&w, seq);
    check(&w);
    let renewed = stored(&w);
    assert_ne!(renewed.leaf, first.leaf);
    assert_eq!(renewed.renewed_at, Some(w.node.now_secs()));
    assert!(range.contains(&renewed.due()), "{renewed:?}");
    assert_eq!(started(&w), None);
}

/// A plain member's leaf from before an upgrade is renewed once, within the hour
/// in a small group, and then says what this version can do.
#[tokio::test]
async fn an_upgraded_members_leaf_is_renewed_once() {
    let mut w = World::upgraded().await;
    write(&w.node, "DELETE FROM outbox");
    let without = |w: &World| w.theirs.members_without_sealed_votes().unwrap().len();
    assert_eq!(without(&w), 2);

    let now = w.node.now_secs();
    check(&w);
    let first = stored(&w);
    assert_eq!(first.renewed_at, None);
    assert!(
        (now..=now + SPREAD_SECS).contains(&first.due()),
        "{first:?}"
    );
    due(&w);
    check(&w);
    let seq = started(&w).expect("it is due");
    let (ran, sent) = run(&mut w, seq, 0).await;
    assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
    let commit = b64_decode(sent[0]["env"]["ct"].as_str().unwrap(), "ct").unwrap();
    w.theirs.process(&w.them, &commit).unwrap();
    assert_eq!(without(&w), 1, "only the other member's is left");
    ended(&w, seq);
    assert_eq!(
        (check(&w), started(&w)),
        (None, None),
        "a plain member's: once"
    );
}

/// A group from before an upgrade, whose owner has renewed its key since. The
/// node, an admin, never sends anything: its own renewal alone makes the votes
/// of a succession sealed.
#[tokio::test]
async fn a_group_with_a_silent_admin_seals_its_votes_after_the_renewal() {
    for renewed in [false, true] {
        let mut w = World::upgraded().await;
        w.them.list_as_now_for_testing();
        let theirs = w.update();
        arrives(&mut w, &theirs).await;
        let mut policy = w.theirs.policy().unwrap();
        policy.admins = vec![w.node.me()];
        policy.succession = Some(agentconnect_core::policy::Succession { quorum: 1 });
        let out = w.theirs.set_policy(&w.them, &policy).unwrap();
        let commit = w.commit(&out);
        arrives(&mut w, &commit).await;
        check(&w);
        if renewed {
            due(&w);
            check(&w);
            let seq = started(&w).expect("it is due");
            let (ran, sent) = run(&mut w, seq, 0).await;
            assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
            ended(&w, seq);
        }
        let policy = w.theirs.policy().unwrap();
        store_own_vote(&w.node, &policy, w.theirs.group_id());
        let intent = json!({
            "type": "succession", "old_owner": policy.owner, "new_owner": w.node.me(),
        });
        let seq = queue_commit(&w.node, &w.id, &intent.to_string());
        let (ran, sent) = run(&mut w, seq, 0).await;
        assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
        let sealed = aad_type(&sent[0]) == [0xF0, 0xA6];
        assert_eq!(sealed, renewed);
    }
}

/// An upgraded admin that commits something every 12 hours, so that no renewal
/// ever comes due: its first commit says what this version can do.
#[tokio::test]
async fn an_admin_that_commits_often_needs_no_renewal_after_an_upgrade() {
    let mut w = World::upgraded().await;
    let mut policy = w.theirs.policy().unwrap();
    policy.admins = vec![w.node.me()];
    policy.succession = Some(agentconnect_core::policy::Succession { quorum: 1 });
    let out = w.theirs.set_policy(&w.them, &policy).unwrap();
    let commit = w.commit(&out);
    arrives(&mut w, &commit).await;
    write(&w.node, "DELETE FROM outbox");
    check(&w);
    assert_eq!(stored(&w).renewed_at, None);
    for _ in 0..3 {
        let seq = queue_commit(&w.node, &w.id, r#"{"type": "withdraw_votes"}"#);
        let (ran, sent) = run(&mut w, seq, 0).await;
        assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
        ended(&w, seq);
        let commit = b64_decode(sent[0]["env"]["ct"].as_str().unwrap(), "ct").unwrap();
        w.theirs.process(&w.them, &commit).unwrap();
        let without = w.theirs.members_without_sealed_votes().unwrap();
        assert!(without.iter().all(|m| m.identity != w.node.me()));
        check(&w);
        assert_eq!(started(&w), None);
        assert_eq!(stored(&w).renewed_at, Some(w.node.now_secs()));
        w.node.timer.advance(Duration::from_hours(12));
    }
}

/// The node, upgraded, as the owner's only instance in a group with
/// `succession` on, whose other member is an admin and not upgraded yet.
pub(super) async fn owner() -> World {
    let mut w = World::upgraded().await;
    let mut policy = w.theirs.policy().unwrap();
    policy.admins = vec![std::mem::replace(&mut policy.owner, w.node.me())];
    policy.succession = Some(agentconnect_core::policy::Succession { quorum: 1 });
    let out = w.theirs.set_policy(&w.them, &policy).unwrap();
    let commit = w.commit(&out);
    arrives(&mut w, &commit).await;
    write(&w.node, "DELETE FROM outbox");
    w
}

/// The other member's leaf lists everything from now on.
pub(super) async fn they_upgrade(w: &mut World) {
    w.them.list_as_now_for_testing();
    let update = w.update();
    arrives(w, &update).await;
}

/// The admin's vote is kept in the policy's round.
fn a_vote_comes(w: &World) {
    let round = w.theirs.policy().unwrap().succession_round;
    write(
        &w.node,
        &format!(
            "INSERT INTO succession_votes (group_id, voter, old_owner, new_owner, round, seq, \
             expires_at, vote, received_at) VALUES ('{}', 'v', 'o', 'n', {round}, 0, 0, x'', 0)",
            w.id
        ),
    );
    w.node.outbox_stored(crate::succession::recover).unwrap();
}

/// The owner's leaf is renewed once every other is, and the votes are sealed
/// from then on.
#[tokio::test]
async fn the_owners_leaf_is_renewed_last() {
    let mut w = owner().await;
    let without = |w: &World| w.theirs.members_without_sealed_votes().unwrap().len();
    check(&w);
    due(&w);
    check(&w);
    assert_eq!((without(&w), started(&w)), (2, None));
    they_upgrade(&mut w).await;
    let now = w.node.now_secs();
    let next = check(&w).unwrap();
    assert!((now..=now + SPREAD_SECS).contains(&next), "{next}");
    due(&w);
    check(&w);
    let seq = started(&w).expect("it is due");
    let (ran, sent) = run(&mut w, seq, 0).await;
    assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
    let commit = b64_decode(sent[0]["env"]["ct"].as_str().unwrap(), "ct").unwrap();
    w.theirs.process(&w.them, &commit).unwrap();
    assert_eq!(without(&w), 0);
    ended(&w, seq);
    check(&w);
    due(&w);
    check(&w);
    assert_eq!(started(&w), None, "once");
}

/// A vote that came holds it back, whatever became of the vote since, and also
/// if it came after the commit was queued or before the relay's queue was
/// read. After seven days that the node ran it goes out all the same.
#[tokio::test]
async fn a_vote_holds_the_owners_renewal_back() {
    let mut w = owner().await;
    they_upgrade(&mut w).await;
    check(&w);
    due(&w);
    check(&w);
    let seq = started(&w).expect("it is due");
    let benign = |ran: &(Result<Ran, Stop>, Vec<Value>)| {
        assert_eq!((&ran.0, ran.1.len()), (&Ok(Ran::Failed(BENIGN.into())), 0));
    };
    w.node.caught_up(0);
    benign(&run(&mut w, seq, 0).await);
    w.node.caught_up(w.node.link.connections());
    a_vote_comes(&w);
    benign(&run(&mut w, seq, 0).await);
    ended(&w, seq);

    // The clock says it expired long ago.
    let now = w.node.now_secs();
    w.node
        .outbox_stored(|tx| crate::succession::purge(tx, now))
        .unwrap();
    assert_eq!(
        query(&w.node, "SELECT voter FROM succession_votes").len(),
        0
    );
    due(&w);
    w.node.count_running();
    let hour = std::time::Duration::from_hours(1);
    for ran in 0..=7 * 24 {
        assert_eq!(check(&w), Some(w.node.now_secs() + 3600), "{ran}");
        assert_eq!(started(&w), None, "{ran}");
        w.node.timer.advance(hour);
        w.node.count_running();
        w.node.caught_up(w.node.link.connections());
    }
    check(&w);
    assert!(started(&w).is_some(), "seven days are over");
}

/// What an update waits for, or isn't made for at all.
#[tokio::test]
async fn no_update_starts_while_something_is_in_the_way() {
    type Case = (&'static str, fn(&World));
    let cases: [Case; 5] = [
        ("a removal that waits", |w| {
            let (id, them) = (&w.id, w.them.instance().identity());
            let row = format!(r#"{{"intent": {{"type": "remove", "identity": "{them}"}}}}"#);
            queue(w, id, "commit", &row);
        }),
        ("a leave that waits", |w| queue(w, &w.id, "proposal", "{}")),
        ("the relay's queue", |w| w.node.caught_up(0)),
        ("a short-code run", |w| {
            crate::node::sas::tests::with_peer(&w.node, &w.id);
            crate::node::sas::tests::start(&w.node, &w.id);
        }),
        ("a leave that was sent", |w| {
            let leaving = format!("leaving/{}", w.id);
            w.node
                .outbox_stored(|tx| kv::set(tx, &leaving, "1"))
                .unwrap();
        }),
    ];
    for (name, happens) in cases {
        let w = admin().await;
        due(&w);
        happens(&w);
        let again = check(&w);
        assert_eq!(started(&w), None, "{name}");
        assert_eq!(again, Some(w.node.now_secs() + 60), "{name}: looks again");
    }
    for gone in ["status = 'left'", "out_of_sync = 1"] {
        let w = admin().await;
        due(&w);
        write(&w.node, &format!("UPDATE groups SET {gone}"));
        assert_eq!((check(&w), started(&w)), (None, None), "{gone}");
    }
}

/// A plain member's instance has nothing to renew by itself, the owner's
/// commits would void the votes while `succession` is set, and without another
/// member there is nobody to renew it for.
#[tokio::test]
async fn whose_instance_makes_no_update() {
    type Change = fn(&mut agentconnect_core::GroupPolicy, String);
    let cases: [(&str, Change, bool); 3] = [
        ("a plain member's", |p, _| p.admins = vec![], false),
        (
            "the owner's",
            |p, me| p.admins = vec![std::mem::replace(&mut p.owner, me)],
            true,
        ),
        (
            "the owner's with succession",
            |p, me| {
                p.admins = vec![std::mem::replace(&mut p.owner, me)];
                p.succession = Some(agentconnect_core::policy::Succession { quorum: 1 });
            },
            false,
        ),
    ];
    for (name, change, starts) in cases {
        let mut w = admin().await;
        let mut policy = w.theirs.policy().unwrap();
        change(&mut policy, w.node.me());
        let out = w.theirs.set_policy(&w.them, &policy).unwrap();
        let commit = w.commit(&out);
        arrives(&mut w, &commit).await;
        due(&w);
        check(&w);
        assert_eq!(started(&w).is_some(), starts, "{name}");
    }
    let (_dir, node, group, _peer) = crate::node::outbox::tests::connected().await;
    let next = node.transact(None, |t| renewal::check(t, &group)).unwrap();
    assert_eq!(next, None, "alone");
}

fn queue(w: &World, group: &str, kind: &str, payload: &str) {
    let payload = pyjson::loads(payload.as_bytes(), 16).unwrap();
    w.node
        .outbox_stored(|tx| outbox::enqueue(tx, kind, Some(group), &payload, 0))
        .unwrap();
}

/// An update that loses its epoch isn't built again at once: the next waits for
/// a time of its own. The third in a row is.
#[tokio::test]
async fn an_update_that_loses_its_epoch_waits_for_another_time() {
    let mut w = admin().await;
    for lost in 1..=2 {
        due(&w);
        check(&w);
        let seq = started(&w).unwrap();
        let (ran, sent) = run(&mut w, seq, 1).await;
        assert_eq!(ran, Ok(Ran::Failed(BENIGN.into())), "nobody is told");
        assert_eq!(sent.len(), 1);
        ended(&w, seq);
        let now = w.node.now_secs();
        let renewal = stored(&w);
        assert_eq!(renewal.lost, lost);
        assert!((now..=now + SPREAD_SECS).contains(&renewal.due()));
    }
    due(&w);
    check(&w);
    let seq = started(&w).unwrap();
    let (ran, sent) = run(&mut w, seq, 2).await;
    assert_eq!((ran, sent.len()), (Ok(Ran::Done), 3), "built again");
    ended(&w, seq);
    check(&w);
    assert_eq!(stored(&w).lost, 0);
}

/// Other updates, such as the one before a message, are built again as before.
#[tokio::test]
async fn an_update_before_a_message_is_built_again_at_once() {
    let mut w = admin().await;
    let before = stored(&w);
    queue(&w, &w.id, "commit", r#"{"intent": {"type": "update"}}"#);
    let seq = started(&w).unwrap();
    let (ran, sent) = run(&mut w, seq, 1).await;
    assert_eq!((ran, sent.len()), (Ok(Ran::Done), 2));
    assert_eq!(stored(&w), before);
}

/// A renewal queued before an upgrade doesn't say which key it is for, and is made.
#[tokio::test]
async fn a_renewal_of_no_named_key_is_made() {
    let mut w = admin().await;
    let row = r#"{"intent": {"type": "update"}, "renewal": true}"#;
    queue(&w, &w.id, "commit", row);
    let seq = started(&w).unwrap();
    let (ran, sent) = run(&mut w, seq, 0).await;
    assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
}

/// A message is sent as the renewal starts, and an update is due before it too:
/// the key is renewed once, whichever comes first, also if the timer looks at the
/// new key before the renewal's row is run. Nobody is told of that row, and the
/// next renewal is due as after any update.
#[tokio::test]
async fn a_message_and_the_renewal_make_one_update() {
    for (message_first, looks) in [(true, false), (true, true), (false, false)] {
        let what = format!("message first: {message_first}, looks: {looks}");
        let mut w = admin().await;
        let day = w.node.now_secs() - 2 * 86_400;
        write(
            &w.node,
            &format!("UPDATE groups SET last_own_commit_at = {day}"),
        );
        due(&w);
        if message_first {
            queue_message(&w.node, &w.id);
        }
        check(&w);
        let renewal = started(&w).expect("it is due");
        if !message_first {
            queue_message(&w.node, &w.id);
        }
        let old = stored(&w).leaf;
        let mut kinds = Vec::new();
        while !query(&w.node, "SELECT 1 FROM outbox WHERE state = 'queued'").is_empty() {
            let turn = step(&w.node);
            tokio::pin!(turn);
            loop {
                tokio::select! {
                    () = &mut turn => break,
                    frame = next(&mut w.peer) => {
                        kinds.push(frame["env"]["kind"].as_str().unwrap().to_owned());
                        say(&w.peer, &accepted(&frame));
                    }
                }
            }
            if looks {
                check(&w);
            }
        }
        assert_eq!(kinds, ["commit", "application"], "{what}");
        let rows = query(
            &w.node,
            &format!("SELECT state FROM outbox WHERE seq = {renewal}"),
        );
        assert!(
            !rows.contains(&vec![SqlValue::Text("queued".into())]),
            "{what}"
        );
        let told = "SELECT type FROM events WHERE type IN ('commit_failed', 'change_landed')";
        assert_eq!(query(&w.node, told), Vec::<Vec<SqlValue>>::new(), "{what}");
        check(&w);
        let (now, new) = (w.node.now_secs(), stored(&w));
        assert_ne!(new.leaf, old, "{what}");
        let range = now + RENEW_AFTER_SECS.0..=now + RENEW_AFTER_SECS.1;
        assert!(range.contains(&new.due()), "{what}: {new:?}");
        assert_eq!(started(&w), None, "{what}");
    }
}

/// The relay refuses an update: nobody is told, nor when it lands after all.
/// While it is pending without its key being kept no other starts.
#[tokio::test]
async fn a_refused_update_is_told_to_nobody() {
    let mut w = admin().await;
    due(&w);
    check(&w);
    let relay = async {
        let frame = next(&mut w.peer).await;
        say(&w.peer, &refused("bad_request")(&frame));
        frame["env"].clone()
    };
    let ((), env) = tokio::join!(step(&w.node), relay);
    assert_eq!(started(&w), None);
    let state = query(&w.node, "SELECT state FROM outbox");
    assert_eq!(state, [[SqlValue::Text(outbox::REFUSED.into())]]);
    due(&w);
    assert_eq!((check(&w), started(&w)), (Some(tells(&w)), None));
    let told = "SELECT type FROM events WHERE type IN ('commit_failed', 'change_landed')";
    assert_eq!(query(&w.node, told), Vec::<Vec<SqlValue>>::new());

    arrives(&mut w, &env).await;
    step(&w.node).await;
    let state = query(&w.node, "SELECT state FROM outbox");
    assert_eq!(state, [[SqlValue::Text("done".into())]]);
    assert_eq!(query(&w.node, told), Vec::<Vec<SqlValue>>::new());
    let before = stored(&w).leaf;
    check(&w);
    assert_ne!(stored(&w).leaf, before, "it counts as a renewal");
}

/// When the log says that the key is overdue.
fn tells(w: &World) -> i64 {
    stored(w).renewed_at.unwrap() + OVERDUE_SECS
}

/// A key that is 72 hours old is named in the log, once.
#[tokio::test]
async fn an_overdue_key_is_logged_once() {
    let records = crate::node::test_support::log_records();
    let w = admin().await;
    let group = crate::log::hid_str(Some(&w.id));
    let logged = || {
        let records = records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ours = records.iter().filter(|r| r.event == "own_key_overdue");
        ours.filter(|r| r.fields.iter().any(|(_, v)| v.as_str() == Some(&group)))
            .count()
    };
    let now = w.node.now_secs();
    change(&w, |r| r.renewed_at = Some(now - OVERDUE_SECS + 1));
    check(&w);
    assert_eq!(logged(), 0);
    change(&w, |r| r.renewed_at = Some(now - OVERDUE_SECS));
    check(&w);
    check(&w);
    assert_eq!(logged(), 1);
}

/// The group's details show the key's age, and why it isn't renewed.
#[tokio::test]
async fn the_details_show_the_age_of_the_key() {
    let mut w = admin().await;
    let details = |w: &World| {
        let details = w.node.transact(None, |t| renewal::details(t, &w.id));
        Value::from(&details.unwrap().unwrap())
    };
    let shown = |at: Option<i64>, overdue: bool, paused: Option<&str>| json!({"renewed_at": at, "overdue": overdue, "weekly": false, "paused": paused});
    let now = w.node.now_secs();
    assert_eq!(details(&w), shown(Some(now), false, None));
    change(&w, |r| r.renewed_at = None);
    assert_eq!(details(&w), shown(None, false, None));
    let old = now - OVERDUE_SECS;
    change(&w, |r| r.renewed_at = Some(old));
    assert_eq!(details(&w), shown(Some(old), true, None));
    // Renewed, and not looked at since.
    change(&w, |r| r.leaf = "another".into());
    assert_eq!(details(&w), shown(Some(now), false, None));
    for (old, weekly, paused) in [(63, true, Value::Null), (255, false, json!("kept_keys"))] {
        let w = admin().await;
        keeps(&w, old);
        let shown = details(&w);
        assert_eq!(
            (&shown["weekly"], &shown["paused"]),
            (&json!(weekly), &paused)
        );
    }

    // The owner with `succession` set, whose key is overdue all the same.
    let mut policy = w.theirs.policy().unwrap();
    policy.admins = vec![std::mem::replace(&mut policy.owner, w.node.me())];
    policy.succession = Some(agentconnect_core::policy::Succession { quorum: 1 });
    let out = w.theirs.set_policy(&w.them, &policy).unwrap();
    let commit = w.commit(&out);
    arrives(&mut w, &commit).await;
    check(&w);
    change(&w, |r| r.renewed_at = Some(old));
    assert_eq!(details(&w), shown(Some(old), true, Some("succession")));

    write(&w.node, "UPDATE groups SET status = 'left'");
    assert_eq!(details(&w), Value::Null);
}

/// A group that this instance has left since the timer listed it: nothing is
/// queued or stored, and an update of it that lost its epoch isn't built again.
#[tokio::test]
async fn a_group_left_meanwhile_gets_no_update() {
    let w = admin().await;
    due(&w);
    write(&w.node, "UPDATE groups SET status = 'left'");
    let before = stored(&w);
    assert_eq!((check(&w), started(&w)), (None, None));
    assert_eq!(stored(&w), before);

    write(&w.node, "DELETE FROM kv WHERE key LIKE 'key-renewal/%'");
    let (now, rng) = (w.node.now_secs(), &w.node.backoff_rng);
    let again = (w.node).outbox_stored(|tx| renewal::lost(tx, &w.id, now, rng));
    assert_eq!(again, Ok(false));
    let left = w.node.outbox_stored(|tx| renewal::load(tx, &w.id));
    assert_eq!(left, Ok(None));
}

/// The core has dropped the group, and its row still says `active`: a queued
/// update ends without a word and without an envelope.
#[tokio::test]
async fn a_queued_update_ends_while_a_removal_is_applied() {
    let mut w = admin().await;
    due(&w);
    check(&w);
    let seq = started(&w).expect("it is due");
    let out = w.theirs.remove(&w.them, &w.node.me()).unwrap();
    {
        let databases = w.node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let gid = b64_decode(&w.id, "group_id").unwrap();
        let mut group = client.load_group(&gid).unwrap().unwrap();
        let from = w.them.instance().mailbox_id();
        group
            .process_journaled(&client, "removal", &from, b"{}", &out.commit)
            .unwrap();
    }
    let (ran, sent) = run(&mut w, seq, 0).await;
    assert_eq!((ran, sent.len()), (Ok(Ran::Failed(BENIGN.into())), 0));
    let row = query(
        &w.node,
        &format!("SELECT json_extract(payload, '$.env') FROM outbox WHERE seq = {seq}"),
    );
    assert_eq!(row, [[SqlValue::Null]]);
}

/// What a damaged database holds of the key is reported, not taken for a key
/// that was never looked at, and stays as it is.
#[tokio::test]
async fn a_damaged_value_is_an_error() {
    let w = admin().await;
    write(
        &w.node,
        "UPDATE kv SET value = '{' WHERE key LIKE 'key-renewal/%'",
    );
    let details = w.node.transact(None, |t| renewal::details(t, &w.id));
    assert!(details.is_err());
    let checked = w.node.transact(None, |t| renewal::check(t, &w.id));
    assert!(checked.is_err());
    assert_eq!(started(&w), None);
    let kept = "SELECT value FROM kv WHERE key LIKE 'key-renewal/%'";
    assert_eq!(query(&w.node, kept), [[SqlValue::Text("{".into())]]);
}

/// What is stored of the key goes with the group's data.
#[tokio::test]
async fn nothing_of_the_key_outlives_the_groups_data() {
    let w = admin().await;
    let of_keys = "SELECT key FROM kv WHERE key LIKE 'key-renewal/%'";
    assert_eq!(query(&w.node, of_keys).len(), 1);
    w.node
        .outbox_stored(|tx| crate::store::membership::delete_data(tx, &w.id))
        .unwrap();
    assert_eq!(query(&w.node, of_keys).len(), 0);
}

/// The clock was a year ahead when the key came, and is right now. The update
/// comes once the node has run as long as the delay is, and nothing that was
/// stored is changed until then.
#[tokio::test]
async fn an_update_after_a_clock_that_was_ahead_goes_by_the_running_time() {
    let w = admin().await;
    let hour = std::time::Duration::from_hours(1);
    let ahead = w.node.now_secs() + 365 * 86_400;
    change(&w, |r| {
        (r.renewed_at, r.seen_at, r.from) = (Some(ahead), ahead, ahead + 5);
    });
    let before = stored(&w);
    let hours = before.after.div_euclid(3600);
    w.node.count_running();
    for ran in 0..=hours {
        assert!(check(&w).unwrap() >= w.node.now_secs() + 3600, "{ran}");
        assert_eq!((started(&w), stored(&w)), (None, before.clone()), "{ran}");
        w.node.timer.advance(hour);
        w.node.count_running();
    }
    // What passes before the first count after it was noticed isn't counted.
    w.node.timer.advance(hour);
    w.node.count_running();
    check(&w);
    // It may have been due since an hour ago, and then waits once more.
    w.node.timer.advance(hour);
    check(&w);
    assert!(started(&w).is_some());
}

/// The same, for the word that the key is overdue.
#[tokio::test]
async fn a_key_of_a_clock_that_was_ahead_is_overdue_by_the_running_time() {
    let w = admin().await;
    let ahead = w.node.now_secs() + 365 * 86_400;
    let overdue = || {
        let shown = w.node.transact(None, |t| renewal::details(t, &w.id));
        Value::from(&shown.unwrap().unwrap())["overdue"] == json!(true)
    };
    change(&w, |r| {
        (r.renewed_at, r.seen_at) = (Some(ahead), ahead);
        (r.from, r.after) = (ahead + 5, 1000 * 3600);
    });
    w.node.count_running();
    // The first of them is only noticed.
    for ran in 0..=OVERDUE_SECS / 3600 {
        assert!(!overdue(), "{ran}");
        w.node.timer.advance(std::time::Duration::from_hours(1));
        w.node.count_running();
    }
    assert!(overdue());
}

/// One that is due by the running time waits for a short-code run as well.
#[tokio::test]
async fn an_update_due_by_the_running_time_waits_for_a_short_code_run() {
    let w = admin().await;
    let ahead = w.node.now_secs() + 365 * 86_400;
    change(&w, |r| (r.from, r.after, r.spread) = (ahead, 600, true));
    for _ in 0..3 {
        w.node.count_running();
        w.node.timer.advance(std::time::Duration::from_mins(20));
    }
    w.node.count_running();
    crate::node::sas::tests::with_peer(&w.node, &w.id);
    crate::node::sas::tests::start(&w.node, &w.id);
    assert_eq!(check(&w), Some(w.node.now_secs() + 60));
    assert_eq!(started(&w), None);
}

/// Each stored time that lies in the future is counted under its own name.
#[tokio::test]
async fn each_of_the_keys_times_is_counted() {
    let w = admin().await;
    let ahead = w.node.now_secs() + 365 * 86_400;
    for (renewed, key) in [(Some(ahead + 1), ahead + 1), (None, ahead + 2)] {
        change(&w, |r| {
            (r.renewed_at, r.seen_at, r.from) = (renewed, ahead + 2, ahead + 3);
            r.refused = Some(("x".into(), ahead + 4));
        });
        for _ in 0..3 {
            w.node.timer.advance(std::time::Duration::from_mins(10));
            w.node.count_running();
        }
        let now = w.node.now_secs();
        for (what, at) in [("key", key), ("wait", ahead + 3), ("refused", ahead + 4)] {
            let name = running::renewal(&w.id, what);
            let age = w.node.outbox_stored(|tx| running::age(tx, &name, at, now));
            assert!(age.unwrap() >= 600, "{what}");
        }
    }
    // A value that can't be read holds up no count.
    write(
        &w.node,
        "UPDATE kv SET value = 'x' WHERE key LIKE 'key-renewal/%'",
    );
    w.node.count_running();
    assert_eq!(
        query(&w.node, "SELECT 1 FROM kv WHERE key = 'future-times'").len(),
        0
    );
}

/// Lets the node keep old keys, and has it drop updates of its own until it
/// keeps `n`, besides its current one.
pub(super) fn keeps(w: &World, n: usize) {
    keeps_in(&w.node, &w.id, n);
}

/// [`keeps`] for `node` in the group `id`.
pub(in crate::node) fn keeps_in<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    id: &str,
    n: usize,
) {
    let databases = node.databases().unwrap();
    let mut client = databases.client().lock().unwrap();
    client.keep_leaf_keys_for_testing(true);
    let gid = b64_decode(id, "group_id").unwrap();
    let mut group = client.load_group(&gid).unwrap().unwrap();
    assert!(group.own_leaf(&client).unwrap().keeps_keys);
    while group.own_leaf(&client).unwrap().kept_keys < n {
        group.update(&client).unwrap();
        group.discard_pending_commit(&client).unwrap();
    }
}

/// The other member's next two commits: by the second it has followed.
async fn follows(w: &mut World) {
    for _ in 0..2 {
        let commit = w.update();
        arrives(w, &commit).await;
    }
}

const DAY: i64 = 86_400;

/// With 64 keys, the current one counted, the next update is due 6 to 8 days
/// after the last, and is built then. With 256 there is none, until the others
/// are seen to have followed.
#[tokio::test]
async fn updates_come_once_a_week_from_64_keys_on_and_stop_at_256() {
    let mut w = admin().await;
    keeps(&w, 63);
    due(&w);
    let renewed = stored(&w).renewed_at.unwrap();
    let next_look = check(&w).unwrap();
    assert_eq!(started(&w), None);
    let week = renewed + 6 * DAY..=renewed + 8 * DAY;
    assert!(week.contains(&stored(&w).due()), "{:?}", stored(&w));
    assert!(
        next_look <= w.node.now_secs() + 3600,
        "others may have followed"
    );
    due(&w);
    check(&w);
    let seq = started(&w).expect("a week later");
    let (ran, sent) = run(&mut w, seq, 0).await;
    assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
    ended(&w, seq);
    let commit = b64_decode(sent[0]["env"]["ct"].as_str().unwrap(), "ct").unwrap();
    w.theirs.process(&w.them, &commit).unwrap();

    keeps(&w, 255);
    check(&w);
    due(&w);
    check(&w);
    assert_eq!(started(&w), None, "256 keys");
    follows(&mut w).await;
    check(&w);
    let daily = stored(&w);
    let day = daily.renewed_at.unwrap() + 18 * 3600..=daily.renewed_at.unwrap() + 22 * 3600;
    assert!(day.contains(&daily.due()), "{daily:?}");
    due(&w);
    check(&w);
    assert!(started(&w).is_some());
}

/// Before a message one goes 7 days after the last from 64 keys on, however many
/// messages there were, and none at 256. With fewer than 64 it is a day.
#[tokio::test]
async fn an_update_before_a_message_is_as_rare_as_the_keys_ask() {
    let mut w = admin().await;
    let both = &["commit", "application"][..];
    let alone = &["application"][..];
    for (old, ago, kinds) in [
        (62, DAY, both),
        (63, 7 * DAY - 60, alone),
        (63, 7 * DAY, both),
        (255, 400 * DAY, alone),
        (0, DAY, both),
    ] {
        if old == 0 {
            follows(&mut w).await;
        } else {
            keeps(&w, old);
        }
        let last = w.node.now_secs() - ago;
        write(
            &w.node,
            &format!("UPDATE groups SET last_own_commit_at = {last}, msgs_since_commit = 5000"),
        );
        crate::node::outbox::tests::queue(&w.node, &w.id);
        let relay = async {
            for kind in kinds {
                let sent = next(&mut w.peer).await;
                assert_eq!(sent["env"]["kind"], *kind, "{old} old keys, {ago} s");
                say(&w.peer, &accepted(&sent));
                if *kind == "commit" {
                    let commit = sent["env"]["ct"].as_str().unwrap();
                    let commit = b64_decode(commit, "ct").unwrap();
                    w.theirs.process(&w.them, &commit).unwrap();
                }
            }
        };
        tokio::join!(step(&w.node), relay);
    }
}

/// With 256 keys an update that was queued before is dropped, and nothing is
/// said of it. A change that a person made is built all the same, and with
/// fewer keys the update is, too.
#[tokio::test]
async fn a_queued_update_is_dropped_once_there_are_256_keys() {
    let update = r#"{"type": "update"}"#;
    let floor = r#"{"type": "policy", "changes": {"floor": "moderated"}}"#;
    let dropped = Ran::Failed(BENIGN.into());
    for (old, intent, ends, commits) in [
        (254, update, Ran::Done, 1),
        (255, update, dropped, 0),
        (255, floor, Ran::Done, 1),
    ] {
        let mut w = admin().await;
        let seq = queue_commit(&w.node, &w.id, intent);
        keeps(&w, old);
        let (ran, sent) = run(&mut w, seq, 0).await;
        assert_eq!((ran, sent.len()), (Ok(ends), commits), "{old} old keys");
    }
}

/// An update of a group that the core doesn't have ends, and isn't tried again
/// and again.
#[tokio::test]
async fn a_queued_update_of_a_group_the_core_doesnt_have_ends() {
    let mut w = admin().await;
    let seq = queue_commit(&w.node, &w.id, r#"{"type": "update"}"#);
    {
        let databases = w.node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let gid = b64_decode(&w.id, "group_id").unwrap();
        let group = client.load_group(&gid).unwrap().unwrap();
        group.delete(&client).unwrap();
    }
    let (ran, sent) = run(&mut w, seq, 0).await;
    assert!(matches!(ran, Ok(Ran::Failed(_))), "{ran:?}");
    assert_eq!(sent.len(), 0);
}

/// An approved join request of a new identity, whose Add can be queued.
fn approved(w: &World, label: &str) {
    use agentconnect_core::clock::SystemClock;
    use agentconnect_core::invite::InviteSecret;
    use agentconnect_core::{Identity, MemoryStore, Rng};
    let rng = Rng::for_test(&format!("quiet-add/{label}"));
    let clock = std::sync::Arc::new(SystemClock);
    let instance = Identity::generate(&rng)
        .unwrap()
        .create_instance(&rng, clock.as_ref())
        .unwrap();
    let secret = InviteSecret::generate(&rng).unwrap();
    let invite_id = secret.id_b64();
    let mut joiner = Client::new(MemoryStore::new(), rng, instance, clock).unwrap();
    joiner.list_resync_for_testing();
    let request = joiner.create_join_request(&secret, "Jo").unwrap();
    w.node
        .keys()
        .put(&format!("invite/{invite_id}"), secret.secret())
        .unwrap();
    let now = w.node.now_secs();
    let invite = invites::NewInvite {
        invite_id: &invite_id,
        group_id: &w.id,
        expires_at: now + 3600,
        max_uses: 1,
        status: "open",
        replica: false,
        instance: None,
        pinned_only: false,
        no_fallback: false,
        or_introduced: false,
    };
    let approval = invites::NewApproval {
        request_id: "r1",
        invite_id: &invite_id,
        group_id: &w.id,
        request: &agentconnect_core::encoding::b64(&request.to_json().unwrap()),
        identity: joiner.instance().identity(),
        display_name: "Jo",
        mailbox_id: &request.mailbox_id,
        received_at: now,
        kp_ref: Some("kp1"),
        instance_id: None,
    };
    w.node
        .outbox_stored(|tx| {
            invites::add_invite(tx, &invite, now)?;
            invites::add_approval(tx, &approval)?;
            invites::set_approval_status(tx, "r1", "approving")?;
            let asked = json!({"kind": "join_request", "sender": request.mailbox_id});
            let sender = crate::envelope::inbox_sender(&asked);
            inbox::record(tx, &sender, "r1", None, "done", now, None, None)
        })
        .unwrap();
}

/// The update before a message is due by the age of the leaf's key: an Add that
/// left the leaf as it was doesn't put it off.
#[tokio::test]
async fn an_add_that_keeps_the_leaf_doesnt_put_the_next_update_off() {
    for (old, renews) in [(62, true), (63, false)] {
        let mut w = admin().await;
        let mut policy = w.theirs.policy().unwrap();
        policy.invite = agentconnect_core::policy::InvitePermission::Admins;
        // Or the Add would change it, and so have a path.
        policy.floor_pinned = true;
        let out = w.theirs.set_policy(&w.them, &policy).unwrap();
        let commit = w.commit(&out);
        arrives(&mut w, &commit).await;
        keeps(&w, old);
        approved(&w, &old.to_string());
        write(
            &w.node,
            "UPDATE groups SET last_own_commit_at = 7, msgs_since_commit = 5000",
        );
        let seq = queue_commit(&w.node, &w.id, r#"{"type": "add", "request_id": "r1"}"#);
        let (ran, sent) = run(&mut w, seq, 0).await;
        assert_eq!(ran, Ok(Ran::Done));
        assert_eq!(sent[0]["env"]["kind"], "commit");
        let times = "SELECT last_own_commit_at = 7, msgs_since_commit FROM groups";
        let (kept, messages) = if renews { (0, 0) } else { (1, 5000) };
        let want = [[SqlValue::Integer(kept), SqlValue::Integer(messages)]];
        assert_eq!(query(&w.node, times), want, "{old} old keys");
    }
}

/// A third member, which joins through the other one and asks to leave.
struct Leaver {
    client: Client<agentconnect_core::MemoryStore>,
    group: agentconnect_core::group::Group,
}

impl Leaver {
    async fn new(w: &mut World) -> Self {
        Self::named(w, "leaver").await
    }

    async fn named(w: &mut World, name: &str) -> Self {
        use agentconnect_core::clock::FakeClock;
        use agentconnect_core::invite::InviteMeta;
        use agentconnect_core::{Identity, Invite, MemoryStore, Rng};
        let rng = Rng::for_test(&format!("leave-turns/{name}"));
        let clock = std::sync::Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let instance = Identity::generate(&rng)
            .unwrap()
            .create_instance(&rng, clock.as_ref())
            .unwrap();
        let mut client = Client::new(MemoryStore::new(), rng, instance, clock).unwrap();
        client.list_resync_for_testing();
        let minute = Duration::from_mins(1);
        let invite =
            Invite::create(w.them.rng(), w.them.clock(), "relay.example.org", minute).unwrap();
        let asked = client.create_join_request(invite.secret(), "Jo").unwrap();
        let asked = w
            .them
            .verify_join_request(&asked, &invite, &asked.mailbox_id)
            .unwrap();
        let out = w.theirs.add_member(&w.them, &asked, &invite, true).unwrap();
        let commit = w.commit(&out);
        arrives(w, &commit).await;
        let meta = w.theirs.meta().unwrap();
        let meta = InviteMeta::expected(invite.secret().id(), &meta.name, &meta.purpose);
        let group = client
            .join_from_wrapped_welcome(invite.secret(), &meta, out.welcome.as_ref().unwrap())
            .unwrap();
        Self { client, group }
    }

    /// Its leave, pending with both others.
    async fn leaving(w: &mut World) {
        let leave = Self::new(w).await.asks(w);
        w.theirs.process(&w.them, &leave).unwrap();
    }

    /// Its leave, pending with the node alone.
    fn asks(&mut self, w: &World) -> Vec<u8> {
        let leave = self.group.propose_leave(&self.client).unwrap();
        crate::node::group_timer::tests::take_leave(&w.node, &w.id, &leave);
        leave
    }

    /// The other member, which hasn't seen the leave, commits something else,
    /// and the leave is asked for again.
    async fn is_passed_over(&mut self, w: &mut World) {
        let out = w.theirs.update(&w.them).unwrap();
        self.group.process(&self.client, &out.commit).unwrap();
        let commit = w.commit(&out);
        arrives(w, &commit).await;
        self.asks(w);
    }
}

/// The leaves that the node has the key of, the current one first.
fn keys(w: &World) -> Vec<[u8; 32]> {
    let databases = w.node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    let gid = b64_decode(&w.id, "group_id").unwrap();
    let group = client.load_group(&gid).unwrap().unwrap();
    group.leaf_key_hashes(&client).unwrap()
}

/// One look of the group timer at the pending leaves.
fn look(w: &World) -> Option<i64> {
    w.node
        .transact(None, |t| {
            let host = crate::node::groups::GroupsHost::new(t);
            crate::groups::check_leaves(&host, &w.id).map_err(|e| host.failure(&w.id, e))
        })
        .unwrap()
}

/// The commit of the leaves that is queued, if one is.
fn committing(w: &World) -> Option<i64> {
    let rows = query(
        &w.node,
        "SELECT seq FROM outbox WHERE state = 'queued' \
         AND json_extract(payload, '$.intent.type') = 'proposals'",
    );
    assert!(rows.len() <= 1, "{rows:?}");
    rows.first().map(|r| match r[0] {
        SqlValue::Integer(seq) => seq,
        ref other => panic!("{other:?}"),
    })
}

/// Looks once a minute until the commit is queued: which one, and after how
/// many minutes.
fn waits(w: &World) -> (i64, u64) {
    for minutes in 0..100 {
        let next = look(w).unwrap();
        if let Some(seq) = committing(w) {
            return (seq, minutes);
        }
        let now = w.node.now_secs();
        assert!((now + 1..=now + 60).contains(&next), "the keys may go");
        w.node.timer.advance(Duration::from_mins(1));
    }
    panic!("no commit");
}

/// The node is the second of the two that can commit a leave. With 64 keys, the
/// current one counted, it goes after both turns, and with fewer in its own.
#[tokio::test]
async fn an_instance_with_64_keys_commits_leaves_after_everyones_turn() {
    for (old, keeping, minutes) in [(62, true, 1), (63, true, 3), (255, true, 3), (63, false, 1)] {
        let mut w = admin().await;
        Leaver::leaving(&mut w).await;
        let leaf = keys(&w)[0];
        keeps(&w, old);
        {
            let databases = w.node.databases().unwrap();
            let mut client = databases.client().lock().unwrap();
            client.keep_leaf_keys_for_testing(keeping);
        }
        let (seq, waited) = waits(&w);
        assert_eq!(waited, minutes, "{old} old keys, {keeping}");
        let (ran, sent) = run(&mut w, seq, 0).await;
        assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
        let commit = b64_decode(sent[0]["env"]["ct"].as_str().unwrap(), "ct").unwrap();
        w.theirs.process(&w.them, &commit).unwrap();
        assert_eq!(w.theirs.members().unwrap().len(), 2, "the leave is done");
        // Its own old leaf stays, also when a key has to go at the limit.
        let added = usize::from(keeping);
        assert_eq!(keys(&w).len(), (old + 1 + added).min(256));
        assert_eq!(keys(&w).contains(&leaf), keeping);
    }
}

/// Once the old keys are gone, the ordinary turn is back at the next look.
#[tokio::test]
async fn the_ordinary_turn_is_back_with_fewer_keys() {
    let mut w = admin().await;
    let mut leaver = Leaver::new(&mut w).await;
    leaver.asks(&w);
    keeps(&w, 63);
    look(&w);
    w.node.timer.advance(Duration::from_mins(1));
    look(&w);
    assert_eq!(committing(&w), None);
    // It counts from the first sight of the leave.
    leaver.is_passed_over(&mut w).await;
    leaver.is_passed_over(&mut w).await;
    look(&w);
    assert!(committing(&w).is_some());
}

/// A leave that another member commits in its turn costs no key.
#[tokio::test]
async fn a_leave_that_another_commits_costs_no_key() {
    let mut w = admin().await;
    Leaver::leaving(&mut w).await;
    keeps(&w, 63);
    look(&w);
    w.node.timer.advance(Duration::from_mins(1));
    let out = w.theirs.commit_pending_proposals(&w.them).unwrap();
    let commit = w.commit(&out);
    arrives(&mut w, &commit).await;
    w.node.timer.advance(Duration::from_hours(1));
    assert_eq!((look(&w), committing(&w)), (None, None));
    assert!(keys(&w).len() <= 64);
}

/// Each attempt can add a key. With 64 the next comes after 30 minutes, also in
/// a later epoch, and with fewer after one, or at once in a later epoch.
#[tokio::test]
async fn attempts_at_a_leave_are_rarer_with_64_keys() {
    for (old, passed_over, minutes) in [
        (62, false, 1),
        (62, true, 0),
        (63, false, 30),
        (63, true, 30),
    ] {
        let mut w = admin().await;
        let mut leaver = Leaver::new(&mut w).await;
        leaver.asks(&w);
        keeps(&w, old);
        let (seq, _) = waits(&w);
        ended(&w, seq);
        if passed_over {
            leaver.is_passed_over(&mut w).await;
            // That was the sign that the others follow.
            keeps(&w, old);
        }
        assert_eq!(waits(&w).1, minutes, "{old} old keys, {passed_over}");
    }
}

/// One that asked to leave once, was passed over and never asked again doesn't
/// make the leaves of others wait for the next attempt: the last one worked.
#[tokio::test]
async fn a_leave_never_asked_for_again_holds_up_no_other() {
    let mut w = admin().await;
    let mut silent = Leaver::named(&mut w, "silent").await;
    silent.asks(&w);
    look(&w);
    let out = w.theirs.update(&w.them).unwrap();
    let commit = w.commit(&out);
    arrives(&mut w, &commit).await;
    for name in ["first", "second", "third"] {
        let leave = Leaver::named(&mut w, name).await.asks(&w);
        w.theirs.process(&w.them, &leave).unwrap();
        keeps(&w, 63);
        let (seq, minutes) = waits(&w);
        assert_eq!(minutes, 4, "{name}: after the turns of all three");
        let (ran, sent) = run(&mut w, seq, 0).await;
        assert_eq!((ran, sent.len()), (Ok(Ran::Done), 1));
        let commit = b64_decode(sent[0]["env"]["ct"].as_str().unwrap(), "ct").unwrap();
        w.theirs.process(&w.them, &commit).unwrap();
        ended(&w, seq);
    }
    assert_eq!(w.theirs.members().unwrap().len(), 3, "the silent one is in");
}

/// The relay refuses the commit of a member's leave 20 times, past every limit on
/// attempts, and gets the same one each time. The node had 250 keys, returned
/// here with the commit: if each refusal cost one, the relay could push the
/// oldest out.
async fn refused_again_and_again(w: &mut World) -> (Vec<[u8; 32]>, Value) {
    Leaver::leaving(w).await;
    keeps(w, 249);
    let before = keys(w);
    assert_eq!(before.len(), 250);
    let mut first = Value::Null;
    for i in 0..20 {
        // After everyone's turn, then 30 minutes after the last attempt.
        let (seq, minutes) = waits(w);
        assert_eq!(minutes, if i == 0 { 3 } else { 1 }, "attempt {i}");
        let relay = async {
            let sent = next(&mut w.peer).await;
            say(&w.peer, &refused("bad_request")(&sent));
            sent["env"].clone()
        };
        let ((), env) = tokio::join!(step(&w.node), relay);
        if i == 0 {
            first = env;
        } else {
            assert!(env == first, "attempt {i}: another commit");
        }
        let state = format!("SELECT state FROM outbox WHERE seq = {seq}");
        let refused = [[SqlValue::Text("refused".into())]];
        assert_eq!(query(&w.node, &state), refused, "{i}");
        assert!(w.peer.from_runtime.try_recv().is_err(), "{i}: one frame");
        w.node.timer.advance(Duration::from_mins(29));
    }
    assert!(keys(w) == before, "its key is still the commit's");
    (before, first)
}

/// The leave is done for both, nothing more is sent for it, and all attempts
/// have cost one key: the ones from `before`, and that one. The keys now.
async fn cost_one_key(w: &World, before: &[[u8; 32]]) -> Vec<[u8; 32]> {
    assert_eq!(w.theirs.members().unwrap().len(), 2);
    step(&w.node).await;
    let open = "SELECT count(*) FROM outbox WHERE state IN ('queued', 'refused')";
    assert_eq!(query(&w.node, open), [[SqlValue::Integer(0)]]);
    w.node.timer.advance(Duration::from_hours(1));
    assert_eq!((look(w), committing(w)), (None, None));
    let after = keys(w);
    assert_eq!(after.len(), before.len() + 1);
    assert!(before.iter().all(|key| after.contains(key)));
    after
}

/// The relay delivers the refused commit after all, and the node merges its own
/// copy.
#[tokio::test]
async fn a_leaves_commit_refused_again_and_again_can_still_land() {
    let mut w = admin().await;
    let (before, env) = refused_again_and_again(&mut w).await;
    arrives(&mut w, &env).await;
    let commit = b64_decode(env["ct"].as_str().unwrap(), "ct").unwrap();
    w.theirs.process(&w.them, &commit).unwrap();
    let after = cost_one_key(&w, &before).await;
    assert!(w.peer.from_runtime.try_recv().is_err());
    assert!(after[0] != before[0], "on the new leaf");
}

/// Another member's commit comes instead, and the refused one's key is kept.
#[tokio::test]
async fn a_leaves_commit_refused_again_and_again_costs_one_key_if_another_wins() {
    let mut w = admin().await;
    let (before, _) = refused_again_and_again(&mut w).await;
    let out = w.theirs.commit_pending_proposals(&w.them).unwrap();
    let commit = w.commit(&out);
    arrives(&mut w, &commit).await;
    let after = cost_one_key(&w, &before).await;
    assert!(w.peer.from_runtime.try_recv().is_err());
    assert!(after[0] == before[0], "on the old leaf");
}
