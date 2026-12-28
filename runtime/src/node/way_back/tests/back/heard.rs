//! Who was last heard, by a running node and over its return.

use super::*;
use crate::last_heard::{self, Answer};

impl Trip {
    /// `ct` of `from`, as the relay delivers it.
    async fn delivers(&self, kind: &str, from: &str, epoch: u64, ct: &[u8]) -> bool {
        let id: [u8; 16] = self.ann.client.rng().array().unwrap();
        let env = json!({"v": 0, "kind": kind, "msg_id": b64(&id), "group_id": self.group,
            "epoch": epoch, "sender": from, "ct": b64(ct),
            "routing": {"add": [], "remove": []}});
        self.node.route_env(&env).await.is_ok()
    }

    /// Ann commits, and everybody gets it.
    async fn ann_commits(&mut self) -> bool {
        let epoch = self.ann.group.epoch();
        let ann = &mut self.ann;
        let out = ann.group.update(&ann.client).unwrap();
        ann.group
            .confirm_pending_commit(&ann.client, &out.msg_id)
            .unwrap();
        self.cat_reads(&out.commit);
        let from = self.ann.client.instance().mailbox_id();
        self.delivers("commit", &from, epoch, &out.commit).await
    }

    /// What the node says to the member at `mailbox`, if that last sent
    /// something in `last_sent`, some epochs later.
    fn answer_to(&self, member: &Client<MemoryStore>, last_sent: u64) -> Answer {
        let mailbox = member.instance().mailbox_id();
        let of = (last_sent, last_sent + 100);
        let answer =
            |tx: &mut dyn crate::platform::Tx| last_heard::answer(tx, &self.group, &mailbox, of);
        self.node.tx(answer).unwrap()
    }

    /// The record of the fixture's group begins now.
    fn begins(&self) {
        self.node.tx(last_heard::begin_missing).unwrap();
    }

    async fn finish_journal(&self) {
        for entry in self.node.journal_pending().unwrap() {
            let step = step(&entry.key, &entry.context, entry.welcome);
            self.node.finish_entry(&entry, step).await.unwrap();
        }
    }
}

/// A message counts for its epoch, also one that the policy drops, a leave
/// for the group's, and a commit for the epoch that it ends: once, also if the node
/// stops at any point.
#[tokio::test]
async fn what_a_member_sends_is_noted_once() {
    let points = [
        None,
        Some("receive.after_core"),
        Some("receive.in_tx"),
        Some("receive.after_tx"),
    ];
    for point in points {
        for what in ["message", "refused", "leave", "commit"] {
            let mut w = trip();
            w.begins();
            let epoch = w.ann.group.epoch();
            assert!(w.ann_commits().await);
            assert_eq!(w.answer_to(&w.ann.client, epoch), Answer::InTurn);
            assert_eq!(w.answer_to(&w.cat.client, epoch), Answer::InTurn);
            if let Some(point) = point {
                let points = w.node.failpoints_for_tests();
                points.arm(point, Action::Error, 1).unwrap();
            }
            let cat = &mut w.cat;
            let from = cat.client.instance().mailbox_id();
            let (sent_in, taken) = match what {
                "commit" => (w.ann.group.epoch(), w.ann_commits().await),
                "leave" => {
                    let out = cat.group.propose_leave(&cat.client).unwrap();
                    let taken = w.delivers("proposal", &from, epoch + 1, &out);
                    (epoch + 1, taken.await)
                }
                _ => {
                    let text = saying(cat.client.instance());
                    let mut inner: Value = serde_json::from_slice(&text).unwrap();
                    if what == "refused" {
                        inner["kind"] = "x.unknown".into();
                    }
                    let text = inner.to_string();
                    let ct = cat.group.seal(&cat.client, text.as_bytes()).unwrap();
                    let taken = w.delivers("application", &from, epoch + 1, &ct);
                    (epoch + 1, taken.await)
                }
            };
            assert_eq!(taken, point.is_none(), "{what} {point:?}");
            w.finish_journal().await;
            let dropped = "SELECT COUNT(*) FROM inbox WHERE state = 'dropped'";
            let dropped = w.texts(dropped) != ["0"];
            assert_eq!(dropped, what == "refused", "{what} {point:?}");
            let who = if what == "commit" { &w.ann } else { &w.cat };
            let answer = |last_sent| w.answer_to(&who.client, last_sent);
            assert_eq!(answer(sent_in - 1), Answer::Never, "{what} {point:?}");
            assert_eq!(answer(sent_in), Answer::InTurn, "{what} {point:?}");
        }
    }
}

/// After a return the node still knows whom it heard before it fell out. Whoever
/// may have sent something meanwhile is let in last, and from then on all is
/// known again. The same if the node stops while it comes back.
#[tokio::test]
async fn who_was_heard_before_is_still_known() {
    for point in [None, Some("welcome.after_core"), Some("welcome.in_tx")] {
        let mut w = trip();
        w.begins();
        let first = w.ann.group.epoch();
        assert!(w.ann_commits().await);
        w.missed();
        let asked = w.asks();
        let welcome = w.answer(&asked);
        if let Some(point) = point {
            let points = w.node.failpoints_for_tests();
            points.arm(point, Action::Error, 1).unwrap();
        }
        let back = w.node.route_env(&welcome).await;
        assert_eq!(back.is_ok(), point.is_none(), "{point:?}");
        w.finish_journal().await;
        let now = w.ann.group.epoch();
        assert_eq!(now, first + 3);
        for (last_sent, ann, cat) in [
            // Ann's commit was in this one.
            (first - 1, Answer::Never, Answer::Never),
            (first, Answer::Last, Answer::Last),
            (now - 2, Answer::Last, Answer::Last),
            (now - 1, Answer::InTurn, Answer::InTurn),
        ] {
            let got = (
                w.answer_to(&w.ann.client, last_sent),
                w.answer_to(&w.cat.client, last_sent),
            );
            assert_eq!(got, (ann, cat), "{point:?} {last_sent}");
        }
    }
}

/// The start of a node begins the record of a group that has none.
#[test]
fn a_start_begins_the_record() {
    let w = trip();
    let epoch = w.ann.group.epoch();
    let kept = "SELECT COUNT(*) FROM kv WHERE key LIKE 'last-heard/%'";
    write(&w.node, "DELETE FROM kv WHERE key LIKE 'last-heard/%'");
    assert_eq!(w.texts(kept), ["0"]);
    w.node.recover();
    assert_eq!(w.answer_to(&w.cat.client, epoch - 1), Answer::Never);
    assert_eq!(w.answer_to(&w.cat.client, epoch), Answer::InTurn);
}

/// A join that the store couldn't take in leaves nothing to go by until the
/// group's epoch is known.
#[test]
fn a_join_that_failed_answers_nobody_on_a_guess() {
    let w = trip();
    w.begins();
    let epoch = w.ann.group.epoch();
    let fails = |w: &Trip| {
        let joined = |t: &InTx<'_, _, _>| w.node.joined_out_of_sync(t, &w.group, None);
        w.node.transact(None, joined).unwrap();
    };
    fails(&w);
    assert_eq!(w.answer_to(&w.cat.client, epoch - 2), Answer::Never);
    assert_eq!(w.answer_to(&w.cat.client, epoch - 1), Answer::InTurn);
}

/// A message that the store can't take in fails for good once its tries ran
/// out. It was still sent: the sender isn't let back in as if it had been
/// silent. The same if not even that failure can be recorded in full.
#[tokio::test]
async fn a_message_given_up_for_good_was_still_sent() {
    for bare in [false, true] {
        let mut w = trip();
        w.begins();
        let epoch = w.ann.group.epoch();
        assert!(w.ann_commits().await);
        let cat = &mut w.cat;
        let from = cat.client.instance().mailbox_id();
        let said = saying(cat.client.instance());
        let ct = cat.group.seal(&cat.client, &said).unwrap();
        write(
            &w.node,
            "CREATE TRIGGER nope BEFORE INSERT ON inbox WHEN NEW.state = 'pending' \
             BEGIN SELECT RAISE(ABORT, 'x'); END",
        );
        assert!(!w.delivers("application", &from, epoch + 1, &ct).await);
        assert_eq!(w.answer_to(&w.cat.client, epoch), Answer::InTurn);
        let entries = w.node.journal_pending().unwrap();
        assert_eq!(entries.len(), 1);
        if bare {
            assert!(crate::journal::fail_entry_bare(&w.node, &entries[0]).await);
        } else {
            let failure = Failure {
                kind: crate::inbound::Kind::Fails,
                group_id: None,
                reason: crate::inbound::RETRIES_EXHAUSTED.into(),
            };
            assert!(Node::fail_entry(&w.node, &entries[0], &failure));
        }
        let failed = "SELECT COUNT(*) FROM inbox WHERE state = 'failed'";
        assert_eq!(w.texts(failed), ["1"]);
        assert_eq!(w.answer_to(&w.cat.client, epoch), Answer::Never, "{bare}");
        // The record goes on, from the group's epoch at the latest.
        assert!(w.ann_commits().await);
        assert_eq!(w.answer_to(&w.cat.client, epoch), Answer::Never, "{bare}");
        assert_eq!(
            w.answer_to(&w.cat.client, epoch + 1),
            Answer::InTurn,
            "{bare}"
        );
    }
}

/// An envelope that the core never opened says nothing: whoever forges one can't
/// make this instance forget whom it heard.
#[tokio::test]
async fn an_unchecked_message_forgets_nobody() {
    let mut w = trip();
    w.begins();
    let epoch = w.ann.group.epoch();
    assert!(w.ann_commits().await);
    let from = w.ann.client.instance().mailbox_id();
    let env = json!({"v": 0, "kind": "application", "msg_id": "m-forged",
        "group_id": w.group, "epoch": epoch, "sender": from, "ct": "AAAA"});
    assert!(crate::settle::fail_bare(&w.node, &env).await);
    let failure = Failure {
        kind: crate::inbound::Kind::Fails,
        group_id: None,
        reason: "x".into(),
    };
    let mut other = env.clone();
    other["msg_id"] = "m-other".into();
    w.node
        .fail_message(&other, &failure, None, None, false)
        .unwrap();
    assert_eq!(w.answer_to(&w.ann.client, epoch), Answer::InTurn);
}
