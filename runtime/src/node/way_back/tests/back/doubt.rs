//! The person asked for another way back, so they don't trust the group that the
//! node came back to. That stays until they confirm the group themselves, leave
//! it or join anew, whatever happens meanwhile (ADR-014 has the table).

use super::confirming::beacon;
use super::unconfirmed::{answer_of, goes_online, queues, sends};
use super::*;
use crate::tokens::HumanDigest;

const DOUBTED: &str = "SELECT key FROM kv WHERE key LIKE 'unconfirmed/%' \
     AND json_extract(value, '$.doubted')";
const AGAIN: &str = "SELECT json_extract(data, '$.answered_again') FROM events \
     WHERE type = 'group_resynced' ORDER BY seq DESC LIMIT 1";

impl Trip {
    fn is_doubted(&self) -> bool {
        self.texts(DOUBTED).len() == 1
    }

    /// The person asks, and can't have it now: a commit of the node's is out.
    pub(super) fn is_refused(&self) {
        write(&self.node, "DELETE FROM outbox");
        let sent = json!({"intent": {"type": "update"}, "env": {"epoch": 1}});
        queues(self, &[("commit", sent)]);
        assert_eq!(self.asks_again().unwrap_err().0, "change_in_flight");
        write(&self.node, "DELETE FROM outbox");
    }

    /// The node stops and starts again over what it had stored.
    fn restarts(self) -> Self {
        let Self {
            dir,
            node,
            keys,
            clock,
            group,
            ann,
            cat,
            ..
        } = self;
        drop(node);
        let (transport, incoming) =
            MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let node = crate::node::test_support::open_at_seed(
            dir.path(),
            Arc::clone(&clock),
            timer,
            Arc::clone(&keys) as Arc<dyn KeyStore>,
            Arc::new(transport),
            |_| {},
            2,
        )
        .unwrap();
        node.enable_resync_for_tests().unwrap();
        Self {
            dir,
            node,
            keys,
            clock,
            incoming,
            group,
            ann,
            cat,
        }
    }

    async fn is_caught_up(&mut self) -> Peer {
        let peer = goes_online(self).await;
        crate::receive::Dispatching::caught_up(&self.node, self.node.link.connections());
        peer
    }

    /// It missed a commit of Ann's.
    fn falls_out(&mut self) {
        self.clock.advance(Duration::from_hours(25));
        self.missed();
    }

    /// Ann and Cat speak for the group that they are in.
    async fn both_speak(&mut self) {
        let group = self.group.clone();
        for beacon in [beacon(&mut self.ann, &group), beacon(&mut self.cat, &group)] {
            self.node.route_env(&beacon).await.unwrap();
        }
    }

    /// Two beacons change nothing, and the person is told that only they can.
    async fn is_left_to_the_person(&mut self, what: &str) {
        self.both_speak().await;
        assert!(!self.is_confirmed(), "{what}");
        assert!(self.is_doubted(), "{what}");
        let ways = json!(["confirm", "ask_again", "leave"]);
        assert_eq!(self.looks()["ways"], ways, "{what}");
        write(
            &self.node,
            "DELETE FROM events WHERE type = 'group_unconfirmed'",
        );
        self.node.tell_waiting_changes().unwrap();
        let told = "SELECT json_extract(data, '$.ways') FROM events \
                    WHERE type = 'group_unconfirmed'";
        assert_eq!(self.texts(told), [ways.to_string()], "{what}");
    }

    /// The core has confirmed the group, and the store lost that.
    fn only_the_core_confirms(&self) {
        let gid = b64_decode(&self.group, "group_id").unwrap();
        let databases = self.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        let mut group = core.load_group(&gid).unwrap().unwrap();
        let request = group.unconfirmed(&core).unwrap().unwrap().request;
        group.confirm_resync(&core, &request).unwrap();
    }

    fn core_confirmed(&self) -> bool {
        let gid = b64_decode(&self.group, "group_id").unwrap();
        let databases = self.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        let group = core.load_group(&gid).unwrap().unwrap();
        group.unconfirmed(&core).unwrap().is_none()
    }
}

/// However the device comes back after the person asked, the doubt comes along: a
/// copy that answers once more isn't trusted for it. They hear if the same member
/// answered. It ends when they confirm the group, and a later return is as any.
#[tokio::test]
async fn the_doubt_outlasts_another_return() {
    #[derive(Debug, PartialEq)]
    enum Asked {
        /// The request went out.
        Sent,
        /// It was refused, and the device lost track by itself later.
        Refused,
        /// The device had lost track before the person asked.
        Late,
        /// Nobody answered for 30 days, and the person asked once more.
        Over,
    }
    for asked in [Asked::Sent, Asked::Refused, Asked::Late, Asked::Over] {
        let what = format!("{asked:?}");
        let mut w = trip();
        w.missed();
        w.returns();
        match asked {
            Asked::Sent => drop(w.asks_again().unwrap()),
            Asked::Refused => {
                w.is_refused();
                w.is_left_to_the_person(&what).await;
                w.falls_out();
            }
            Asked::Late => {
                w.falls_out();
                w.asks_again().unwrap();
            }
            Asked::Over => {
                w.asks_again().unwrap();
                write(
                    &w.node,
                    "UPDATE kv SET value = json_set(value, '$.over', json('true')) \
                     WHERE key LIKE 'asking/%'",
                );
                w.node.give_up_waiting(&w.group);
                assert!(w.is_doubted(), "{what}");
                w.asks_again().unwrap();
            }
        }
        assert!(w.is_doubted(), "{what}");
        w.returns();
        assert_eq!(w.texts(AGAIN), ["1"], "{what}");
        w.is_left_to_the_person(&what).await;

        w.compares(w.cat.client.instance());
        assert!(w.is_doubted(), "the codes alone end nothing: {what}");
        let mut stale = w.looks();
        stale["shown"] = json!("another");
        assert_eq!(w.confirms(&stale, &[]), Err("resync_changed".into()));
        assert!(w.is_doubted(), "nor does a refusal: {what}");
        w.confirms(&w.looks(), &[]).unwrap();
        assert!(w.is_confirmed(), "{what}");

        w.falls_out();
        w.returns();
        assert!(!w.is_doubted(), "{what}");
        w.both_speak().await;
        assert!(w.is_confirmed(), "{what}");
    }
}

/// Also if somebody else answers, who may be of the same copy, and if the return
/// can't be recorded.
#[tokio::test]
async fn the_doubt_outlasts_whoever_answers() {
    for fails in [false, true] {
        let mut w = trip();
        let mut dan = w.dan_joins();
        let missed = w.missed();
        dan.group.process(&dan.client, &missed).unwrap();
        w.returns();
        w.asks_again().unwrap();
        let asked = w.asks();
        let welcome = answer_of(&mut dan, &w, &asked);
        if fails {
            w.fails_to_return(&welcome, true).await;
        } else {
            w.node.on_welcome_env(&welcome).unwrap();
            assert_eq!(w.texts(AGAIN), ["0"]);
            assert_eq!(w.looks()["ways"], json!(["confirm", "ask_again", "leave"]));
        }
        assert!(w.is_doubted(), "{fails}");
    }
}

/// A return takes along that the person doubted, and nothing else: codes that
/// matched before it say nothing for the group after it.
#[tokio::test]
async fn codes_from_before_another_return_dont_count() {
    let mut w = trip();
    w.missed();
    w.returns();
    w.compares(w.cat.client.instance());
    w.asks_again().unwrap();
    w.returns();
    let shown = w.looks();
    assert_eq!(shown["compared"], json!([]));
    assert_eq!(shown["heard"], json!([]));
    let refused = w.confirms(&shown, &[]);
    assert_eq!(refused, Err("resync_unaccounted".into()));
}

/// The doubt is stored: it outlasts a restart, before and after the next return.
#[tokio::test]
async fn the_doubt_outlasts_a_restart() {
    let mut w = trip();
    w.missed();
    w.returns();
    w.is_refused();
    let mut w = w.restarts();
    w.is_left_to_the_person("refused").await;
    w.asks_again().unwrap();
    let mut w = w.restarts();
    w.returns();
    assert_eq!(w.texts(AGAIN), ["1"]);
    let mut w = w.restarts();
    w.is_left_to_the_person("back").await;
}

/// It begins also while the core can't say who had let the device in. The person
/// hears that nothing was asked, and nothing confirms the group meanwhile.
#[tokio::test]
async fn the_doubt_begins_without_the_core() {
    let mut w = trip();
    w.missed();
    w.returns();
    let databases = w.node.databases().unwrap();
    databases.core_faults().fail("", 11);
    assert_eq!(w.asks_again().unwrap_err().0, "internal");
    databases.core_faults().heal();
    w.is_left_to_the_person("not asked").await;
}

/// Two who are alone with each other need nobody else, but for the person who
/// doubted the other one's answer.
#[tokio::test]
async fn a_doubted_pair_isnt_confirmed_at_once() {
    for doubts in [false, true] {
        let mut w = trip();
        let cat = w.cat.client.instance().identity().to_owned();
        let ann = &mut w.ann;
        let out = ann.group.remove(&ann.client, &cat).unwrap();
        ann.group
            .confirm_pending_commit(&ann.client, &out.msg_id)
            .unwrap();
        w.cat_reads(&out.commit);
        w.node_reads(&out.commit);
        // Something is different, so the pair isn't the same.
        w.ann_sets(|policy| policy.max_members -= 1);
        w.falls_out();
        w.returns();
        assert!(!w.is_confirmed());
        if doubts {
            w.asks_again().unwrap();
        } else {
            w.falls_out();
        }
        // It is again.
        w.ann_sets(|policy| policy.max_members += 1);
        w.returns();
        assert_eq!(w.is_confirmed(), !doubts);
        assert_eq!(w.is_doubted(), doubts);
    }
}

/// A device that only lost track of a confirmed group is asked to try again:
/// there is nothing yet that the person distrusts.
#[tokio::test]
async fn asking_again_in_a_confirmed_group_begins_no_doubt() {
    let mut w = trip();
    w.missed();
    w.asks_again().unwrap();
    assert!(!w.is_doubted());
    w.returns();
    assert!(!w.is_doubted());
    assert_eq!(w.texts(AGAIN), ["0"]);
    w.both_speak().await;
    assert!(w.is_confirmed());
}

/// A change of the group's, here a removal, doesn't touch it.
#[tokio::test]
async fn the_doubt_outlasts_a_removal() {
    let mut w = trip();
    w.missed();
    w.returns();
    w.is_refused();
    let cat = w.cat.client.instance().identity().to_owned();
    let ann = &mut w.ann;
    let out = ann.group.remove(&ann.client, &cat).unwrap();
    ann.group
        .confirm_pending_commit(&ann.client, &out.msg_id)
        .unwrap();
    w.node_reads(&out.commit);
    assert!(w.is_doubted());
    assert_eq!(w.looks()["ways"], json!(["confirm", "ask_again", "leave"]));
}

/// It lasts while a leave waits, and ends with the group. Whoever joins it anew
/// by an invite was let in by somebody whom they trust.
#[tokio::test]
async fn the_doubt_ends_with_the_group() {
    for how in [
        "the person ends it",
        "the time is up",
        "a removal",
        "an invite",
    ] {
        let mut w = trip();
        w.missed();
        w.returns();
        w.is_refused();
        if how == "a removal" {
            let me = w.node.me();
            let before = w.ann.group.epoch();
            let ann = &mut w.ann;
            let out = ann.group.remove(&ann.client, &me).unwrap();
            let commit = json!({"v": 0, "kind": "commit", "msg_id": out.msg_id,
                "group_id": w.group, "epoch": before,
                "sender": ann.client.instance().mailbox_id(),
                "routing": {"add": out.routing.add, "remove": out.routing.remove},
                "ct": b64(&out.commit)});
            w.node.route_env(&commit).await.unwrap();
            assert_eq!(w.texts("SELECT status FROM groups"), ["removed"]);
        } else if how != "an invite" {
            let mut peer = w.is_caught_up().await;
            w.leaves_now().unwrap();
            assert!(w.is_doubted(), "{how}");
            if how == "the person ends it" {
                assert!(sends(&w, &mut peer).await.contains(&"proposal".into()));
                w.ends_leave().unwrap();
            } else {
                w.times_out();
            }
            assert_eq!(w.texts("SELECT status FROM groups"), ["left"], "{how}");
        }
        w.node
            .transact(None, |t| {
                w.node.joined_out_of_sync(t, &w.group, Some("inv-1"))
            })
            .unwrap();
        assert_eq!(w.texts("SELECT status FROM groups"), ["active"], "{how}");
        assert!(!w.is_doubted(), "{how}");
    }
}

/// The core had confirmed the group when the person asked, and the store had lost
/// that. No other way back is possible then: the core has dropped its old keys.
/// What waits isn't sent into a group at the moment that they say that they don't
/// trust it, but only once they confirm it.
#[tokio::test]
async fn a_confirmation_that_the_store_lost_waits_for_the_person() {
    for by_itself in [false, true] {
        let mut w = trip();
        w.missed();
        w.returns();
        w.only_the_core_confirms();
        let (code, text) = w.asks_again().unwrap_err();
        assert_eq!(code, "resync_unsupported");
        assert!(text.contains("nothing that waits was sent"));
        assert_eq!(w.texts("SELECT out_of_sync FROM groups"), ["0"]);
        assert!(w.is_doubted());

        w.both_speak().await;
        w.compares(w.cat.client.instance());
        let shown = w.looks();
        assert_eq!(shown["status"], "unconfirmed");
        assert_eq!(shown["ways"], json!(["confirm", "leave"]));
        assert!(
            shown["hint"]
                .as_str()
                .unwrap()
                .contains("nothing else speaks")
        );
        assert!(w.is_doubted() && w.core_confirmed());
        write(
            &w.node,
            "DELETE FROM events WHERE type = 'group_unconfirmed'",
        );
        w.node.tell_waiting_changes().unwrap();
        let told = "SELECT json_extract(data, '$.ways') FROM events \
                    WHERE type = 'group_unconfirmed'";
        assert_eq!(w.texts(told), [r#"["confirm","leave"]"#]);

        if by_itself {
            // Only the copy could answer a request of the device's own.
            w.falls_out();
            assert!(matches!(
                w.node.look(&w.group, true).unwrap(),
                Found::Wait(_)
            ));
            assert_eq!(w.texts("SELECT made FROM resyncs"), Vec::<String>::new());
            let (code, text) = w.asks_again().unwrap_err();
            assert_eq!(code, "resync_unsupported");
            assert!(text.contains("new invite"));
            let refused = w.confirms(&shown, &[]);
            assert_eq!(refused, Err("out_of_sync".into()));
            assert!(w.is_doubted());
            continue;
        }
        let stale = json!({"shown": "another"});
        assert_eq!(w.confirms(&stale, &[]), Err("resync_changed".into()));
        w.confirms(&shown, &[]).unwrap();
        assert!(w.is_confirmed());
        assert_eq!(w.looks(), json!({"status": "confirmed"}));
    }
}

/// What was kept of the return can't be read. It counts as doubted, since nobody
/// knows any more what was from before the return: asking again and leaving work,
/// and the next return makes a new one.
#[tokio::test]
async fn an_unreadable_return_is_doubted() {
    for leaves in [true, false] {
        let mut w = trip();
        w.missed();
        w.returns();
        write(
            &w.node,
            "UPDATE kv SET value = '{' WHERE key LIKE 'unconfirmed/%'",
        );
        let group = w.group.clone();
        let beacons = [beacon(&mut w.ann, &group), beacon(&mut w.cat, &group)];
        for beacon in beacons {
            w.node.route_env(&beacon).await.unwrap();
        }
        let shown = w.looks();
        assert_eq!(shown["status"], "unconfirmed");
        assert_eq!(shown["ways"], json!(["ask_again", "leave"]));
        assert_eq!(shown["to_account_for"], json!([]));
        w.node.tell_waiting_changes().unwrap();
        w.compares(w.cat.client.instance());
        let proof = HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let body = json!({"shown": shown["shown"]}).to_string();
        let body = crate::pyjson::loads(body.as_bytes(), 1 << 16).unwrap();
        let refused = w.node.confirm_resync(&human, &w.group, &body).unwrap_err();
        assert_eq!(refused.code, "resync_unaccounted");
        assert!(refused.message.contains("another way back"));
        if leaves {
            let _peer = w.is_caught_up().await;
            w.leaves_now().unwrap();
            w.times_out();
            assert_eq!(w.texts("SELECT status FROM groups"), ["left"]);
            continue;
        }
        assert_eq!(w.asks_again().unwrap()["status"], "asking");
        w.returns();
        w.is_left_to_the_person("a new one").await;
        w.compares(w.cat.client.instance());
        w.confirms(&w.looks(), &[]).unwrap();
        assert!(w.is_confirmed());
    }
}
