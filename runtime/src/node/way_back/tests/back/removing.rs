//! Whom the person was removing when the node fell out of sync goes first once
//! the group is confirmed, with and without a rule's connection.

use super::unconfirmed::{back_online, message, queues, sends};
use super::*;
use crate::json_object;
use crate::tokens::HumanDigest;

const WAITING: &str = "SELECT json_extract(payload, '$.msg_id') FROM outbox \
     WHERE state = 'queued' AND kind = 'app' AND payload NOT LIKE '%control.beacon%'";
/// A failed one says nothing any more.
const REMOVALS: &str = "SELECT state FROM outbox WHERE kind = 'commit' \
     AND json_extract(payload, '$.intent.type') LIKE 'remove%'";

impl Trip {
    /// The person removes Cat, and before that lands the node falls out of sync
    /// and comes back. A message of the agent's waits since.
    async fn back_while_removing(&mut self) -> (String, Peer) {
        self.removes_members();
        let cat = self.cat.client.instance().identity().to_owned();
        let proof = HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        self.node
            .remove_member(&human, &self.group, &cat, &json_object! {})
            .unwrap();
        let peer = back_online(self).await;
        assert_eq!(self.texts(REMOVALS), Vec::<String>::new());
        queues(self, &[message(self, "a2a.message", "agent")]);
        (cat, peer)
    }

    fn takes_back(&self, identity: &str) {
        let proof = HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        self.node
            .withdraw_removal(&human, &self.group, &json_object! {"identity": identity})
            .unwrap();
    }
}

/// The removal goes by itself, and the message only once it has landed.
#[tokio::test]
async fn a_pending_removal_goes_first() {
    let mut w = trip();
    let (cat, mut peer) = w.back_while_removing().await;
    assert_eq!(sends(&w, &mut peer).await, Vec::<String>::new());
    w.confirmed();
    assert_eq!(w.texts(REMOVALS), ["queued"]);
    let went = sends(&w, &mut peer).await;
    let at = |what: &str| went.iter().position(|w| w == what);
    let (removal, message) = (at("commit"), at("a2a.message/agent"));
    assert!(removal.is_some() && removal < message, "{went:?}");
    let members = w.texts("SELECT identity FROM members");
    assert!(!members.contains(&cat));
    assert_eq!(w.texts(WAITING), Vec::<String>::new());
}

/// If the removal fails for good, the message stays where it is: the member can
/// still read the group. The person is told, and lets it go by taking the
/// removal back.
#[tokio::test]
async fn a_failed_removal_holds_the_rest() {
    let mut w = trip();
    let (cat, mut peer) = w.back_while_removing().await;
    // They are an ordinary member by now, who may remove nobody.
    let me = w.node.me();
    w.both_read(|policy| policy.admins.retain(|a| *a != me));
    w.confirmed();
    let went = sends(&w, &mut peer).await;
    assert!(!went.iter().any(|one| one == "commit"), "{went:?}");
    assert_eq!(w.texts(REMOVALS), Vec::<String>::new());
    assert_eq!(w.texts(WAITING), ["a2a.message/agent"]);
    let told = "SELECT json_extract(data, '$.identity') FROM events WHERE type = 'removal_failed'";
    assert!(w.texts(told).contains(&cat));

    // It is told once why the message waits, and the relay isn't blamed.
    w.clock.advance(Duration::from_hours(1));
    w.node.tell_waiting_changes().unwrap();
    w.node.tell_waiting_changes().unwrap();
    let why = "SELECT type || ' ' || json_extract(data, '$.reason') FROM events \
               WHERE type IN ('messages_waiting', 'change_waiting')";
    assert_eq!(w.texts(why), ["messages_waiting removal_first"]);

    w.takes_back(&cat);
    assert_eq!(sends(&w, &mut peer).await, ["a2a.message/agent"]);
}

/// Nothing waits for a removal of somebody who left meanwhile, nor in a group in
/// which nobody was being removed.
#[tokio::test]
async fn nobody_left_to_remove_holds_nothing() {
    for leaves in [false, true] {
        let mut w = trip();
        w.removes_members();
        let cat = w.cat.client.instance().identity().to_owned();
        if leaves {
            let proof = HumanDigest::for_tests("human token");
            let human = proof.admit("human token").unwrap();
            w.node
                .remove_member(&human, &w.group, &cat, &json_object! {})
                .unwrap();
            w.missed();
            w.cat_goes();
            w.returns();
        } else {
            w.missed();
            w.returns();
        }
        w.confirmed();
        assert_eq!(w.texts(REMOVALS), Vec::<String>::new());
        let first = "SELECT key FROM kv WHERE key LIKE 'removal-first/%'";
        assert_eq!(w.texts(first), Vec::<String>::new());
    }
}
