//! Leaving a group that isn't confirmed yet. A false copy can name another
//! owner, or leave nobody in it, so it decides nothing about the leave: the
//! policy that the instance last had confirmed does.

use super::unconfirmed::{answer_of, sends};
use super::*;
use crate::groups::{LeaveTimeoutHost as _, leave_timeout};
use crate::node::api::Caller;
use crate::node::groups::GroupsHost;
use crate::node::outbox::tests::incoming_peer;
use crate::tokens::HumanDigest;

const STATUS: &str = "SELECT status FROM groups";

/// What Ann does to her copy before she answers.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Copy {
    /// Its owner is this one, by the test's name.
    OwnedBy(&'static str),
    /// Nobody but the node is left in it, once it is back.
    Alone,
}

impl Trip {
    /// The node, whose person owns the group if `owner`, comes back into
    /// Ann's copy of it.
    async fn returns_to(&mut self, owner: bool, copy: Copy) -> Peer {
        let me = self.node.me();
        let dan = self.dan_joins();
        if owner {
            self.both_read(|policy| {
                policy.owner.clone_from(&me);
                policy.admins.clear();
            });
        }
        self.missed();
        let asked = self.asks();
        if let Copy::OwnedBy(who) = copy {
            let mut policy = self.ann.group.policy().unwrap();
            policy.owner = match who {
                "the node" => me,
                _ => self.ann.client.instance().identity().to_owned(),
            };
            policy.admins.clear();
            let policy = policy.to_json().unwrap();
            let ann = &mut self.ann;
            ann.group
                .commit_unchecked(&ann.client, &[], &[], None, Some(&policy))
                .unwrap();
        }
        // Nobody else follows her there.
        let mut ann = std::mem::replace(&mut self.ann, dan);
        let welcome = answer_of(&mut ann, self, &asked);
        self.node.on_welcome_env(&welcome).unwrap();
        if copy == Copy::Alone {
            // As the copy's others leave it, commit by commit.
            let gid = b64_decode(&self.group, "group_id").unwrap();
            let databases = self.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            let mut group = core.load_group(&gid).unwrap().unwrap();
            let mailbox = core.instance().mailbox_id();
            let others: Vec<u32> = (group.members().unwrap().iter())
                .filter(|m| m.mailbox_id != mailbox)
                .map(|m| m.leaf_index)
                .collect();
            group
                .commit_unchecked(&core, &[], &others, None, None)
                .unwrap();
        }
        let peer = incoming_peer(&self.node, &mut self.incoming).await;
        crate::receive::Dispatching::caught_up(&self.node, self.node.link.connections());
        write(&self.node, "DELETE FROM outbox");
        peer
    }

    pub(super) fn leaves_now(&self) -> Result<(), String> {
        let proof = HumanDigest::for_tests("human token");
        let human = Caller::Human(proof.admit("human token").unwrap());
        let answer = self.node.leave(&human, &self.group);
        answer.map(drop).map_err(|e| e.code)
    }

    /// `leave/end`, by the person.
    pub(super) fn ends_leave(&self) -> Result<(), String> {
        let proof = HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let answer = self.node.end_own_leave(&human, &self.group);
        answer.map(drop).map_err(|e| e.code)
    }

    /// The leave's time is up.
    pub(super) fn times_out(&self) {
        self.node
            .transact(None, |t| {
                let groups = GroupsHost::new(t);
                let long = groups.leave_timeout_secs() + 1;
                t.stored(|tx| {
                    let key = format!("leaving_since/{}", self.group);
                    let since = crate::store::kv::get(tx, &key)?.unwrap();
                    crate::store::leaves::set_for_test(tx, &self.group, &since, long);
                    Ok(())
                })?;
                crate::node::apply::run_to_end(leave_timeout(&groups, &self.group))
                    .unwrap()
                    .map_err(|e| groups.failure(&self.group, e))
            })
            .unwrap();
    }
}

/// A copy that makes the node the owner doesn't keep it: the person's word and
/// the timeout end the leave. The core proposes none for a group's only owner,
/// so nobody waits for that. In a copy that names somebody else, it goes out
/// and is waited for as in any group.
#[tokio::test]
async fn a_copy_that_names_the_node_as_its_owner_keeps_nobody() {
    for by_hand in [true, false] {
        let mut w = trip();
        let mut peer = w.returns_to(false, Copy::OwnedBy("the node")).await;
        assert_eq!(w.leaves_now(), Ok(()));
        let sent = sends(&w, &mut peer).await;
        assert!(!sent.contains(&"proposal".to_owned()), "{sent:?}");
        assert_eq!(w.texts(STATUS), ["active"]);
        if by_hand {
            assert_eq!(w.ends_leave(), Ok(()));
        } else {
            w.times_out();
        }
        assert_eq!(w.texts(STATUS), ["left"], "by hand: {by_hand}");
    }
    let mut w = trip();
    let mut peer = w.returns_to(false, Copy::OwnedBy("ann")).await;
    assert_eq!(w.leaves_now(), Ok(()));
    assert_eq!(w.ends_leave(), Err("leave_not_ended".into()));
    let sent = sends(&w, &mut peer).await;
    assert!(sent.contains(&"proposal".to_owned()), "{sent:?}");
    assert_eq!(w.ends_leave(), Ok(()));
    assert_eq!(w.texts(STATUS), ["left"]);
}

/// The owner doesn't leave because a copy names somebody else: in the real
/// group nobody could change anything after that.
#[tokio::test]
async fn an_owner_stays_the_owner_in_a_copy_that_names_another() {
    let mut w = trip();
    let mut peer = w.returns_to(true, Copy::OwnedBy("ann")).await;
    assert_eq!(w.leaves_now(), Err("forbidden".into()));
    // Nor does a leave from before the return go on by the copy's word.
    let now = w.node.now_secs();
    for (key, value) in [("leaving", 1), ("leaving_since", now)] {
        let row = format!("INSERT INTO kv VALUES ('{key}/{}', '{value}')", w.group);
        write(&w.node, &row);
    }
    assert_eq!(w.ends_leave(), Err("leave_not_ended".into()));
    w.times_out();
    assert_eq!(w.texts(STATUS), ["active"]);
    assert_eq!(sends(&w, &mut peer).await, Vec::<String>::new());
}

/// A copy with nobody else in it isn't a group that ended. A member may leave
/// it at once, but doesn't ask the relay to delete the group, which has others
/// in it. An owner can't.
#[tokio::test]
async fn being_alone_in_a_copy_ends_no_group() {
    let mut w = trip();
    let _peer = w.returns_to(false, Copy::Alone).await;
    assert_eq!(w.leaves_now(), Ok(()));
    assert_eq!(w.texts(STATUS), ["left"]);
    assert_eq!(w.texts("SELECT kind FROM outbox"), Vec::<String>::new());
    let told = "SELECT data FROM events WHERE type = 'left'";
    assert_eq!(w.texts(told), [r#"{"confirmed": false}"#]);

    let mut w = trip();
    let _peer = w.returns_to(true, Copy::Alone).await;
    assert_eq!(w.leaves_now(), Err("forbidden".into()));
    assert_eq!(w.texts(STATUS), ["active"]);
}

/// Codes that differ end the group for the person at once, as always. An owner
/// hands nothing over there: that commit would reach the copy only, and the
/// person hears that the group has no owner any more.
#[tokio::test]
async fn an_owner_hands_nothing_over_in_a_copy() {
    let mut w = trip();
    let mut peer = w.returns_to(true, Copy::OwnedBy("the node")).await;
    let proof = HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    let answer = w.node.sas_mismatch(&human, &w.group, None);
    let mut answer = std::pin::pin!(answer);
    assert!(futures_util::poll!(&mut answer).is_ready());
    assert_eq!(w.texts(STATUS), ["left"]);
    let mut step = std::pin::pin!(w.node.mismatch_leave_step());
    assert!(futures_util::poll!(&mut step).is_ready());
    assert!(peer.from_runtime.try_recv().is_err(), "nothing was sent");
    let told = "SELECT json_extract(data, '$.outcome') FROM events WHERE type = 'mismatch_leave'";
    assert_eq!(w.texts(told), ["no_owner"]);
}
