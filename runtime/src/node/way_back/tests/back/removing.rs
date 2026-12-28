//! Whom the person was removing when the node fell out of sync goes first once
//! the group is confirmed, with and without a rule's connection.

use super::unconfirmed::{answer_of, back_online, goes_online, message, queues, sends, takes_out};
use super::*;
use crate::json_object;
use crate::pyjson::Json;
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

/// Everybody else has left the group by what Cat says, who let the node back in and
/// whom the person then revokes. Nobody is left to ask, and they are told so. If
/// they confirm the group all the same, she is out before anything else goes, and
/// never gets it.
#[tokio::test]
async fn the_only_other_member_is_out_before_anything_goes() {
    let mut w = trip();
    w.removes_members();
    let dan = w.dan_joins();
    let cat = w.ruled_cat();
    w.missed();
    let asked = w.asks();
    let out = [&w.ann, &dan].map(|m| m.client.instance().identity().to_owned());
    let mut cats = std::mem::replace(&mut w.cat, dan);
    for who in &out {
        takes_out(&mut cats, who);
    }
    let welcome = answer_of(&mut cats, &w, &asked);
    w.node.on_welcome_env(&welcome).unwrap();
    let mut peer = goes_online(&mut w).await;
    w.revokes(&cat, true);
    queues(&w, &[message(&w, "a2a.message", "agent")]);
    assert_eq!(sends(&w, &mut peer).await, Vec::<String>::new());

    let shown = w.looks();
    let asks = shown["to_account_for"].as_array().unwrap();
    assert_eq!(asks.len(), 2, "nobody else is left to ask: {asks:?}");
    let out: Vec<&str> = out.iter().map(String::as_str).collect();
    w.confirms(&shown, &out).unwrap();
    // Nobody is left to read the message once she is out, and the agent hears it.
    assert_eq!(sends(&w, &mut peer).await, ["commit"]);
    let here = format!(
        "SELECT identity FROM members WHERE group_id = '{}'",
        w.group
    );
    assert_eq!(w.texts(&here), [w.node.me()]);
    let told = "SELECT json_extract(data, '$.code') FROM events WHERE type = 'send_failed'";
    assert_eq!(w.texts(told), ["no_recipients"]);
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

/// If the person was removing one device of the member, only that one is named
/// again.
#[tokio::test]
async fn a_pending_removal_of_one_device_stays_one() {
    let mut w = trip();
    w.removes_members();
    let cat = w.cat.client.instance();
    let (identity, device) = (cat.identity().to_owned(), cat.cert().instance_id_hex());
    let proof = HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    let body = json_object! {"instances": Json::Array(vec![Json::from(device.as_str())])};
    w.node
        .remove_member(&human, &w.group, &identity, &body)
        .unwrap();
    back_online(&mut w).await;
    w.confirmed();
    let removal = "SELECT json_extract(payload, '$.intent.type') || ' ' || \
         json_extract(payload, '$.intent.instances') FROM outbox WHERE kind = 'commit'";
    let one = format!("remove_instances [\"{device}\"]");
    assert_eq!(w.texts(removal), [one]);
}
