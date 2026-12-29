//! What a group that isn't confirmed yet can't do: it may be a false copy,
//! made by a member for the node alone.

use super::decided::{CONNECTIONS, ENDS, QUEUED, TOLD};
use super::*;
use crate::commit::CommitHost as _;
use crate::node::api::Caller;
use crate::node::outbox::tests::incoming_peer;
use crate::pyjson;
use crate::receive::Dispatching as _;
use crate::rules::DisableOptions;
use crate::store::invites::Approval;
use crate::tokens::HumanDigest;
use agentconnect_core::policy::{InvitePermission, RemovePermission};

/// `who` answers what the node asked, in the group as `who` has it.
pub(super) fn answer_of(who: &mut Member, w: &Trip, asked: &Live) -> Value {
    let epoch = u64::try_from(asked.epoch).unwrap();
    let opened = who
        .group
        .open_resync(&who.client, &w.node.mailbox(), epoch, &asked.ct)
        .unwrap()
        .unwrap();
    let out = who.group.answer_resync(&who.client, &opened).unwrap();
    who.group
        .confirm_pending_commit(&who.client, &out.msg_id)
        .unwrap();
    let id: [u8; 16] = who.client.rng().array().unwrap();
    json!({"v": 0, "kind": "welcome_wrapped", "msg_id": b64(&id), "group_id": w.group,
        "epoch": who.group.epoch(), "sender": who.client.instance().mailbox_id(),
        "ct": b64(&out.welcome.unwrap())})
}

/// `who` takes the member `identity` out, in a copy of the group that nobody
/// else follows. The policy needn't allow it.
pub(super) fn takes_out(who: &mut Member, identity: &str) {
    let leaves: Vec<u32> = who
        .group
        .members()
        .unwrap()
        .iter()
        .filter(|m| m.identity == identity)
        .map(|m| m.leaf_index)
        .collect();
    assert_eq!(leaves.len(), 1);
    who.group
        .commit_unchecked(&who.client, &[], &leaves, None, None)
        .unwrap();
}

impl Trip {
    /// Dan joins too, and the node reads it.
    pub(super) fn dan_joins(&mut self) -> Member {
        let client = member(&self.clock, "dan");
        let (group, commit) = let_in(&self.ann.client, &mut self.ann.group, &client);
        self.cat_reads(&commit);
        self.node_reads(&commit);
        Member { client, group }
    }
}

/// A false copy without Cat ends nothing that the person decided about her,
/// whoever made it: the owner, or a member who may remove nobody. Back in the
/// real group, a revoked connection is held and its removal queued, and one
/// with a time limit still has it.
#[tokio::test]
async fn a_false_copy_ends_no_connection() {
    for case in 0..8 {
        let (by_owner, revoked, joined) = (case & 1 != 0, case & 2 != 0, case & 4 != 0);
        let what = format!("by the owner: {by_owner}, revoked: {revoked}, a join: {joined}");
        let mut w = trip();
        let mut dan = w.dan_joins();
        let me = w.node.me();
        let commit = w.both_read(|policy| policy.admins.push(me));
        dan.group.process(&dan.client, &commit).unwrap();
        let cat = w.ruled_cat();
        if joined {
            w.by_a_join(&cat);
        }
        if revoked {
            w.revokes(&cat, false);
        }
        let commit = w.missed();
        dan.group.process(&dan.client, &commit).unwrap();
        let ending = if revoked { "revoked" } else { "-" };
        let live = [format!("{ending} {ENDS} 1")];
        let removals = usize::from(revoked);

        let asked = w.asks();
        let welcome = if by_owner {
            takes_out(&mut w.ann, &cat);
            let mut ann = std::mem::replace(&mut w.ann, dan);
            let welcome = answer_of(&mut ann, &w, &asked);
            dan = ann;
            welcome
        } else {
            takes_out(&mut dan, &cat);
            answer_of(&mut dan, &w, &asked)
        };
        w.node.on_welcome_env(&welcome).unwrap();
        assert_eq!(w.texts("SELECT out_of_sync FROM groups"), ["0"], "{what}");
        assert_eq!(w.texts(CONNECTIONS), live, "in the copy, {what}");
        assert_eq!(w.held(), revoked, "in the copy, {what}");

        w.clock.advance(Duration::from_hours(25));
        w.node
            .out_of_sync(&w.group, "queue_overflow", None, Vec::new())
            .unwrap();
        // `w.ann` is now the one who has the real group.
        w.returns();
        w.confirmed();
        assert_eq!(w.texts(CONNECTIONS), live, "back, {what}");
        assert_eq!(w.held(), revoked, "back, {what}");
        assert_eq!(w.texts(QUEUED).len(), removals, "back, {what}");
        // The node's own key update of the copy failed with it.
        let told = format!("{TOLD} AND COALESCE(json_extract(data, '$.intent'), '') != 'update'");
        assert_eq!(w.texts(&told), Vec::<String>::new(), "{what}");
    }
}

/// What the person decides in a false copy about somebody missing from it, or
/// had decided before with a time limit, isn't lost: she can't bring the node
/// back, and in the real group she is held and her removal is queued.
#[tokio::test]
async fn a_decision_about_somebody_missing_holds() {
    let ways = ["revoked", "revoked with every device", "her time is up"];
    for (how, joined) in ways.into_iter().flat_map(|how| [(how, false), (how, true)]) {
        let what = format!("{how}, a join: {joined}");
        let mut w = trip();
        let mut dan = w.dan_joins();
        let me = w.node.me();
        let commit = w.both_read(|policy| policy.admins.push(me));
        dan.group.process(&dan.client, &commit).unwrap();
        let cat = w.ruled_cat();
        if joined {
            w.by_a_join(&cat);
        }
        let mailbox = w.cat.client.instance().mailbox_id();
        let commit = w.missed();
        dan.group.process(&dan.client, &commit).unwrap();
        let asked = w.asks();
        takes_out(&mut dan, &cat);
        let welcome = answer_of(&mut dan, &w, &asked);
        w.node.on_welcome_env(&welcome).unwrap();
        write(&w.node, "DELETE FROM events");

        match how {
            "revoked" => w.revokes(&cat, false),
            "revoked with every device" => w.revokes(&cat, true),
            _ => {
                let now = w.node.now_secs();
                write(
                    &w.node,
                    &format!("UPDATE auto_connections SET expires_at = {now}"),
                );
                let host = crate::node::knocks::NodeKnockHost::new(&w.node).unwrap();
                crate::knocks::owner::KnockOwnerHost::end_due(&host).unwrap();
            }
        }
        assert!(w.held(), "in the copy, {what}");
        assert_eq!(w.texts(TOLD), Vec::<String>::new(), "in the copy, {what}");
        let noted = {
            let gid = b64_decode(&w.group, "group_id").unwrap();
            let databases = w.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            let group = core.load_group(&gid).unwrap().unwrap();
            group.noted_removals(&core).unwrap()
        };
        let whole = how == "revoked with every device";
        assert!(
            noted
                .iter()
                .any(|n| n.identity == cat && n.mailbox == (!whole).then(|| mailbox.clone())),
            "{what}: {noted:?}"
        );

        w.clock.advance(Duration::from_hours(25));
        w.node
            .out_of_sync(&w.group, "queue_overflow", None, Vec::new())
            .unwrap();
        w.returns();
        w.confirmed();
        assert!(w.held(), "back, {what}");
        let removals = w.texts(QUEUED);
        assert_eq!(removals.len(), 1, "back, {what}: {removals:?}");
        assert_eq!(removals[0].contains("remove_instances"), !whole, "{what}");
        assert!(removals[0].contains(&cat), "{what}: {removals:?}");
    }
}

impl Trip {
    /// The node came back into a copy of Dan's, in which Cat is missing. She is in
    /// the real group through a rule of the person's. Her identity.
    fn in_a_copy_without_cat(&mut self) -> String {
        self.in_dans_copy().0
    }

    /// The same, and Dan, whose copy it is.
    fn in_dans_copy(&mut self) -> (String, Member) {
        let (cat, welcome, dan) = self.answered_without_cat();
        self.node.on_welcome_env(&welcome).unwrap();
        write(&self.node, "DELETE FROM events");
        (cat, dan)
    }

    /// Cat's identity, the Welcome into the copy without her, and Dan.
    fn answered_without_cat(&mut self) -> (String, Value, Member) {
        let mut dan = self.dan_joins();
        let me = self.node.me();
        let commit = self.both_read(|policy| {
            policy.admins.push(me);
            policy.invite = InvitePermission::Members;
        });
        dan.group.process(&dan.client, &commit).unwrap();
        let cat = self.ruled_cat();
        let commit = self.missed();
        dan.group.process(&dan.client, &commit).unwrap();
        let asked = self.asks();
        takes_out(&mut dan, &cat);
        let welcome = answer_of(&mut dan, self, &asked);
        (cat, welcome, dan)
    }

    /// The core joins by `welcome`, and the node can't record it: the message
    /// fails alone once its tries are used up, or `bare`, as the last resort.
    pub(super) async fn fails_to_return(&self, welcome: &Value, bare: bool) {
        let points = self.node.failpoints_for_tests();
        points.arm("welcome.in_tx", Action::Error, 1).unwrap();
        self.node.route_env(welcome).await.unwrap_err();
        let mut entries = self.node.journal_pending().unwrap();
        entries.retain(|e| e.welcome);
        let entry = entries.remove(0);
        if bare {
            assert!(crate::journal::fail_entry_bare(&self.node, &entry).await);
            return;
        }
        for _ in 0..crate::inbound::MAX_ENTRY_ATTEMPTS {
            self.node
                .tx(|tx| crate::store::attempts::attempt(tx, &entry.key, 0))
                .unwrap();
        }
        self.node.replay_journal().await.unwrap();
    }

    /// The person gives up on removing `cat`.
    fn abandons(&self, cat: &str) -> Result<(), (String, String)> {
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let done = self
            .node
            .trust_revoke(&human, &self.group, Some(cat), false, true);
        done.map(drop).map_err(|e| (e.code, e.message))
    }

    /// The rule let `cat` in by an invite, not by a knock.
    fn by_a_join(&self, cat: &str) {
        let (group, device) = (&self.group, self.cat.client.instance());
        let (mailbox, instance) = (device.mailbox_id(), device.instance_id());
        write(
            &self.node,
            &format!(
                "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, \
                 display_name, mailbox_id, received_at, status, instance_id) VALUES ('kn-1', \
                 'i-1', '{group}', '', '{cat}', 'cat', '{mailbox}', 0, 'approved', \
                 '{instance:016x}')"
            ),
        );
        let joined = "UPDATE auto_connections SET via = 'join', mailbox_id = NULL";
        write(&self.node, joined);
    }

    /// Dan has Cat in his copy again: his commit, as the relay delivers it.
    fn cat_is_in_dans_copy(&self, dan: &mut Member) -> Value {
        self.lets_in(dan, &self.cat.client)
    }

    /// `by` lets `joiner` in: the commit, as the relay delivers it.
    pub(super) fn lets_in(&self, by: &mut Member, joiner: &Client<MemoryStore>) -> Value {
        let before = by.group.epoch();
        let hour = Duration::from_hours(1);
        let (rng, clock) = (by.client.rng(), by.client.clock());
        let invite = Invite::create(rng, clock, "relay.example.org", hour).unwrap();
        let request = joiner.create_join_request(invite.secret(), "x");
        let theirs = request.unwrap().key_package;
        let out = (by.group)
            .commit_unchecked(&by.client, &[theirs], &[], None, None)
            .unwrap();
        json!({"v": 0, "kind": "commit", "msg_id": out.msg_id, "group_id": self.group,
            "epoch": before, "sender": by.client.instance().mailbox_id(),
            "routing": {"add": out.routing.add, "remove": out.routing.remove},
            "ct": b64(&out.commit)})
    }

    /// The node missed a commit of Dan's, and comes back through him.
    fn back_through(&self, dan: &mut Member) {
        (dan.group)
            .commit_unchecked(&dan.client, &[], &[], None, None)
            .unwrap();
        self.clock.advance(Duration::from_hours(25));
        self.node
            .out_of_sync(&self.group, "queue_overflow", None, Vec::new())
            .unwrap();
        let asked = self.asks();
        let welcome = answer_of(dan, self, &asked);
        self.node.on_welcome_env(&welcome).unwrap();
    }

    /// The human blocks `cat`, whose approved join isn't known to be in yet.
    fn blocks_a_joiner(&self, cat: &str) {
        write(&self.node, "DELETE FROM knock_requests");
        let sql = format!(
            "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, \
             display_name, mailbox_id, received_at, status) VALUES ('kn-1', 'i-1', '{}', '', \
             '{cat}', 'cat', '{}', 0, 'approving')",
            self.group,
            self.cat.client.instance().mailbox_id(),
        );
        write(&self.node, &sql);
        let withdrawn = crate::node::knocks::withdraw_joins(&self.node, cat).unwrap();
        assert_eq!(withdrawn, 1);
    }

    /// Cat's Add landed, and her approval was taken back meanwhile.
    fn undoes_the_join(&self, instance_id: Option<String>) {
        let cat = self.cat.client.instance();
        let approval = Approval {
            request_id: "kn-1".into(),
            invite_id: "i-1".into(),
            group_id: self.group.clone(),
            request: String::new(),
            identity: cat.identity().to_owned(),
            display_name: "cat".into(),
            mailbox_id: cat.mailbox_id().clone(),
            received_at: 0,
            status: "approving".into(),
            instance_id,
        };
        let get = |tx: &mut dyn crate::platform::Tx| crate::store::groups::get(tx, &self.group);
        let group = self.node.outbox_stored(get).unwrap().unwrap();
        crate::node::commits::Committer::new(&self.node)
            .undo_join(7, &group, &crate::pyjson::Json::Null, &approval)
            .unwrap();
    }

    /// Ann, who has the real group, lets the node back in, and it is confirmed.
    fn back_in_the_real_group(&mut self) {
        self.clock.advance(Duration::from_hours(25));
        self.node
            .out_of_sync(&self.group, "queue_overflow", None, Vec::new())
            .unwrap();
        self.returns();
        self.confirmed();
    }
}

const WENT_ON: &str = "SELECT identity || ' ' || (ended_at IS NULL) || ' ' || expires_at \
     || COALESCE(' ' || ending, '') FROM auto_connections";
const TOLD_OF_IT: &str = "SELECT type FROM events WHERE type LIKE 'auto_connection_%' ORDER BY seq";

/// Only the person confirmed a copy without Cat, so her connection ended. If she
/// is in the group after a later return, she had never left it, and the
/// connection goes on as it was, with its time limit or its revocation. If the
/// members had confirmed that she was gone, it has ended for good.
#[tokio::test]
async fn a_connection_that_the_person_was_wrong_about_goes_on() {
    for (word, revoked) in [(true, false), (true, true), (false, false)] {
        let mut w = trip();
        let (cat, mut dan) = w.in_dans_copy();
        if revoked {
            w.revokes(&cat, false);
        }
        w.confirmed_by(word);
        let limit = w.texts("SELECT expires_at FROM auto_connections").remove(0);
        let ending = if revoked { " revoked" } else { "" };
        assert_eq!(w.texts(WENT_ON), [format!("{cat} 0 {limit}{ending}")]);
        assert_eq!(w.texts(TOLD_OF_IT), ["auto_connection_ended"]);
        // Still without her: nothing is decided by that.
        w.back_through(&mut dan);
        w.confirmed_by(word);
        assert_eq!(w.texts(TOLD_OF_IT), ["auto_connection_ended"]);
        w.cat_is_in_dans_copy(&mut dan);
        w.back_through(&mut dan);
        w.confirmed();
        let live = i32::from(word);
        assert_eq!(w.texts(WENT_ON), [format!("{cat} {live} {limit}{ending}")]);
        assert_eq!(w.held(), revoked);
        assert_eq!(w.texts(QUEUED).len(), usize::from(revoked), "{word}");
        let mut told = vec!["auto_connection_ended"];
        told.extend(word.then_some("auto_connection_resumed"));
        assert_eq!(w.texts(TOLD_OF_IT), told);
        let marks = "SELECT key FROM kv WHERE key LIKE 'ended-by-word/%'";
        assert_eq!(w.texts(marks), Vec::<String>::new());
    }
}

/// What the person decided while the connection had ended holds when it goes on:
/// it isn't live for a moment beyond its time limit, nor after its rule was
/// disabled with its connections, or it was revoked itself or with those of whoever
/// introduced her. It is held at once, and her removal queued.
#[tokio::test]
async fn a_connection_that_goes_on_lifts_no_decision() {
    let proof = HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    let ways = [
        "lifetime",
        "rule_disabled",
        "revoked",
        "revoked by name",
        "revoked with every device",
        "another rule's",
    ];
    let joined = [("lifetime", true), ("revoked by name", true)];
    for (how, joined) in ways.map(|how| (how, false)).into_iter().chain(joined) {
        let mut w = trip();
        let (cat, mut dan) = w.in_dans_copy();
        if joined {
            w.by_a_join(&cat);
        }
        for rule in ["od", "other"] {
            write(
                &w.node,
                &format!(
                    "INSERT INTO trust_rules VALUES ('{rule}', 'pinned', 1, 0, 0, '{{}}', \
                     'standard', NULL, '{{\"entries\": [{{\"identity\": \"{cat}\"}}]}}')"
                ),
            );
        }
        let ivy = member(&w.clock, "ivy").instance().identity().to_owned();
        let introduced = format!("UPDATE auto_connections SET introducer = '{ivy}'");
        write(&w.node, &introduced);
        if how == "lifetime" {
            let soon = w.node.now_secs() + 3600;
            let limit = format!("UPDATE auto_connections SET expires_at = {soon}");
            write(&w.node, &limit);
        }
        w.confirmed_by(true);
        assert_eq!(w.texts(TOLD_OF_IT), ["auto_connection_ended"], "{how}");
        let disabled = match how {
            "rule_disabled" => Some("od"),
            "another rule's" => Some("other"),
            _ => None,
        };
        if let Some(rule) = disabled {
            let options = DisableOptions {
                end_connections: true,
                ..DisableOptions::default()
            };
            let said = w.node.trust_rule_disable(&human, rule, options).await;
            said.unwrap();
        }
        if how == "revoked" {
            let said = w.node.trust_revoke_introduced(&human, &ivy, &[]);
            said.unwrap();
        }
        let whole = how == "revoked with every device";
        if whole || how == "revoked by name" {
            let named = (!whole).then_some(cat.as_str());
            let said = w.node.trust_revoke(&human, &w.group, named, whole, false);
            let said: Value = serde_json::from_str(&pyjson::dumps(&said.unwrap())).unwrap();
            assert_eq!(
                (&said["status"], &said["identity"]),
                (&json!("ended"), &json!(cat))
            );
        }
        assert_eq!(w.texts(QUEUED), Vec::<String>::new(), "{how}");
        w.cat_is_in_dans_copy(&mut dan);
        w.back_through(&mut dan);
        w.confirmed();
        let held = how != "another rule's";
        let reason = if how.starts_with("revoked") {
            "revoked"
        } else {
            how
        };
        assert_eq!(w.held(), held, "{how}");
        let ending = "SELECT COALESCE(ending, '') FROM auto_connections WHERE ended_at IS NULL";
        assert_eq!(w.texts(ending), [if held { reason } else { "" }]);
        let removals = w.texts(QUEUED);
        assert_eq!(removals.len(), usize::from(held), "{how}: {removals:?}");
        assert!(removals.iter().all(|r| r.contains(&cat)), "{how}");
        let by_instance = removals.iter().any(|r| r.contains("remove_instances"));
        assert_eq!(by_instance, held && !whole, "{how}: {removals:?}");
        let told = "SELECT json_extract(data, '$.held') FROM events \
                    WHERE type = 'auto_connection_resumed'";
        assert_eq!(w.texts(told), [i32::from(held).to_string()], "{how}");
    }
}

/// Somebody who was seen to be added again since joined anew, whether or not the
/// group was confirmed at that time: their old connection doesn't go on.
#[tokio::test]
async fn a_connection_of_somebody_added_again_has_ended() {
    for unconfirmed in [false, true] {
        let mut w = trip();
        let (cat, mut dan) = w.in_dans_copy();
        w.confirmed_by(true);
        let marks = "SELECT key FROM kv WHERE key LIKE 'ended-by-word/%'";
        assert_eq!(w.texts(marks).len(), 1);
        if unconfirmed {
            w.back_through(&mut dan);
        }
        let commit = w.cat_is_in_dans_copy(&mut dan);
        w.node.route_env(&commit).await.unwrap();
        let there = format!("SELECT identity FROM members WHERE identity = '{cat}'");
        assert_eq!(w.texts(&there), [cat.as_str()], "{unconfirmed}");
        assert_eq!(w.texts(marks).len(), usize::from(unconfirmed));
        if !unconfirmed {
            w.back_through(&mut dan);
        }
        w.confirmed();
        assert_eq!(w.texts(marks), Vec::<String>::new());
        assert_eq!(w.texts(TOLD_OF_IT), ["auto_connection_ended"]);
    }
}

/// Cat has another connection since, or it is no longer kept: the ended one is
/// neither revoked nor goes on.
#[tokio::test]
async fn a_connection_that_another_one_followed_has_ended() {
    let proof = HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    for since in [
        "UPDATE auto_connections SET request_id = 'kn-2'",
        "DELETE FROM auto_connections",
    ] {
        let mut w = trip();
        let (cat, mut dan) = w.in_dans_copy();
        w.confirmed_by(true);
        write(&w.node, since);
        let said = w
            .node
            .trust_revoke(&human, &w.group, Some(&cat), false, false);
        assert_eq!(said.unwrap_err().code, "not_found", "{since}");
        w.cat_is_in_dans_copy(&mut dan);
        w.back_through(&mut dan);
        w.confirmed();
        assert_eq!(w.texts(TOLD_OF_IT), ["auto_connection_ended"], "{since}");
        assert!(!w.held(), "{since}");
        let marks = "SELECT key FROM kv WHERE key LIKE 'ended-by-word/%'";
        assert_eq!(w.texts(marks), Vec::<String>::new(), "{since}");
    }
}

/// An approval that is taken back in a false copy, after its Add came into the
/// real group unseen: the member is held although the copy doesn't have her, and
/// goes again once the node is back. If she is gone there too, nothing is held.
#[tokio::test]
async fn an_admission_taken_back_in_a_false_copy_is_undone() {
    let ways = [
        "a join",
        "a landed Add",
        "a block",
        "a knock",
        "a knock that can't be read",
    ];
    for how in ways {
        for there in [true, false] {
            let what = format!("{how}, still there: {there}");
            let mut w = trip();
            let cat = w.in_a_copy_without_cat();
            let ts = if how == "a knock" { "0" } else { "'x'" };
            write(
                &w.node,
                &format!(
                    "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, \
                     identity, mailbox_id, kp_ref, ts, lapses_at, received_at, status, group_id, \
                     rule, anchor, rule_hash, knock) VALUES ('kn-1', 'k-1', 'd', \
                     'directory.example.org', 'cat', '{cat}', '{}', 'kp', {ts}, 0, 0, \
                     'approving', '{}', 'od', 'owner_domain', 'h', x'00')",
                    w.cat.client.instance().mailbox_id(),
                    w.group
                ),
            );
            if how == "a join" {
                let withdraw = |t: &InTx<'_, _, _>| {
                    let host = crate::node::api::hosts::ApiHost::new(t);
                    t.stored(|tx| {
                        crate::rules::connections::withdraw_join(&host, tx, &w.group, &cat, "kn-1")
                    })
                };
                w.node.transact(None, withdraw).unwrap();
            } else if how == "a block" {
                w.blocks_a_joiner(&cat);
            } else if how == "a landed Add" {
                let cat = w.cat.client.instance().cert().instance_id_hex();
                w.undoes_the_join(Some(cat));
            } else {
                crate::node::knocks::add_failed(&w.node, "kn-1", "failed").unwrap();
            }
            assert!(w.held(), "in the copy, {what}");
            assert_eq!(w.texts(QUEUED).len(), 1, "in the copy, {what}");

            if !there {
                w.cat_goes();
            }
            w.back_in_the_real_group();
            assert_eq!(w.held(), there, "back, {what}");
            let live = if there { "withdrawn" } else { "" };
            let connection = w.texts(CONNECTIONS);
            assert!(connection[0].starts_with(live), "{what}: {connection:?}");
            assert!(connection[0].ends_with(if there { "1" } else { "0" }));
            let removals = w.texts(QUEUED);
            assert_eq!(removals.len(), usize::from(there), "{what}: {removals:?}");
            assert!(removals.iter().all(|r| r.contains(&cat)), "back, {what}");
        }
    }
}

/// The same without a word of which device was added: her connection is held, and
/// the person hears that nothing is removed until they say whom.
#[tokio::test]
async fn an_unknown_device_that_stays_is_told() {
    let mut w = trip();
    let cat = w.in_a_copy_without_cat();
    w.undoes_the_join(None);
    assert!(w.held());
    assert_eq!(w.texts(QUEUED), Vec::<String>::new());
    let told = "SELECT json_extract(data, '$.identity') || ' ' || json_extract(data, '$.code') \
                FROM events WHERE type = 'auto_connection_end_failed'";
    assert_eq!(w.texts(told), [format!("{cat} no_instance")]);
}

/// Nobody is removed on a guess by who is in a false copy: if it can't be told
/// who knocked, the person hears that.
#[tokio::test]
async fn an_unknown_knocker_is_not_guessed_in_a_false_copy() {
    let mut w = trip();
    let mut dan = w.dan_joins();
    let me = w.node.me();
    let commit = w.both_read(|policy| policy.admins.push(me));
    dan.group.process(&dan.client, &commit).unwrap();
    let commit = w.missed();
    dan.group.process(&dan.client, &commit).unwrap();
    let asked = w.asks();
    for who in [&w.cat, &w.ann] {
        takes_out(&mut dan, who.client.instance().identity());
    }
    let welcome = answer_of(&mut dan, &w, &asked);
    w.node.on_welcome_env(&welcome).unwrap();
    write(&w.node, "DELETE FROM invites");
    write(
        &w.node,
        &format!(
            "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, \
             identity, mailbox_id, kp_ref, ts, lapses_at, received_at, status, group_id, knock) \
             VALUES ('kn-1', 'k-1', 'd', 'directory.example.org', 'x', x'00', 'mb', 'kp', 0, 0, \
             0, 'approving', '{}', x'00')",
            w.group
        ),
    );
    crate::node::knocks::add_failed(&w.node, "kn-1", "failed").unwrap();
    assert_eq!(w.texts(QUEUED), Vec::<String>::new());
    let code =
        "SELECT json_extract(data, '$.code') FROM events WHERE type = 'knock_approval_failed'";
    assert_eq!(w.texts(code), ["knocker_unknown"]);
}

/// Nobody is let go in a false copy: the person can't give up on removing a
/// member there, who would go on in the real group.
#[tokio::test]
async fn an_ending_is_not_abandoned_in_an_unconfirmed_group() {
    let mut w = trip();
    let cat = w.in_a_copy_without_cat();
    w.revokes(&cat, false);
    let (code, message) = w.abandons(&cat).unwrap_err();
    assert_eq!(code, "resync_unconfirmed");
    // In the real group Cat stays with the others, whatever the copy says.
    let parts = [
        format!("the connection with {cat} stays held"),
        "compare short codes with ".into(),
        format!(
            "leave the group (`agentconnect leave {}`), in which {cat} stays",
            w.group
        ),
        format!("`agentconnect resync {}`", w.group),
    ];
    for (n, part) in parts.iter().enumerate() {
        assert!(message.contains(part), "part {n}");
    }
    // The refusal needs the core, and there is another if it can't be read.
    let databases = w.node.databases().unwrap();
    databases.core_faults().fail("", 11);
    assert_eq!(w.abandons(&cat).unwrap_err().0, "internal");
    databases.core_faults().heal();
    assert!(w.held());
    assert_eq!(w.texts(QUEUED).len(), 1);
    w.back_in_the_real_group();
    assert_eq!(w.abandons(&cat), Ok(()));
    assert!(!w.held());
}

/// What the outbox sends: the `msg_id` of a message, the kind of the rest.
pub(super) async fn sends(w: &Trip, peer: &mut Peer) -> Vec<String> {
    let name = |env: Value| {
        let kind = env["kind"].as_str().unwrap();
        let named = if kind == "application" {
            "msg_id"
        } else {
            "kind"
        };
        env[named].as_str().unwrap().to_owned()
    };
    sends_all(w, peer).await.into_iter().map(name).collect()
}

/// The envelopes themselves.
pub(super) async fn sends_all(w: &Trip, peer: &mut Peer) -> Vec<Value> {
    let accepted = |env: &Value| json!({"t": "accepted", "msg_id": env["msg_id"]});
    sends_with(w, peer, accepted).await
}

/// The same, with the relay's answer to each.
async fn sends_with(w: &Trip, peer: &mut Peer, answer: impl Fn(&Value) -> Value) -> Vec<Value> {
    let mut worker = std::pin::pin!(w.node.outbox_worker());
    let mut sent = Vec::new();
    for _ in 0..200 {
        assert!(futures_util::poll!(&mut worker).is_pending());
        tokio::task::yield_now().await;
        let Ok(frame) = peer.from_runtime.try_recv() else {
            continue;
        };
        let frame: Value = serde_json::from_str(&frame).unwrap();
        let env = &frame["env"];
        say(peer, &answer(env));
        sent.push(env.clone());
    }
    sent
}

impl Trip {
    /// The node's person is an admin, and admins may remove members.
    pub(super) fn removes_members(&mut self) {
        let me = self.node.me();
        self.both_read(|policy| {
            policy.admins.push(me);
            policy.remove = RemovePermission::Admins;
        });
    }
}

/// The node is back in the group, connected, with nothing queued.
pub(super) async fn back_online(w: &mut Trip) -> Peer {
    w.missed();
    w.returns();
    goes_online(w).await
}

/// The node, back in the group, is online and has nothing to send.
pub(super) async fn goes_online(w: &mut Trip) -> Peer {
    let peer = incoming_peer(&w.node, &mut w.incoming).await;
    held_since_now(&w.node);
    w.clock.advance(Duration::from_secs(61));
    let now = w.node.now_secs();
    let renewed = format!("UPDATE groups SET last_own_commit_at = {now}, msgs_since_commit = 0");
    write(&w.node, &renewed);
    write(&w.node, "DELETE FROM outbox");
    peer
}

/// A message of the node's; its `msg_id` says what it is.
pub(super) fn message(w: &Trip, kind: &str, origin: &str) -> (&'static str, Value) {
    let mut inner: Value = serde_json::from_slice(&saying(w.node.instance())).unwrap();
    inner["kind"] = kind.into();
    inner["origin"] = origin.into();
    if kind != "a2a.message" {
        inner["body"] = json!({});
    }
    (
        "app",
        json!({"msg_id": format!("{kind}/{origin}"), "inner": inner}),
    )
}

pub(super) fn queues(w: &Trip, rows: &[(&str, Value)]) {
    for (kind, payload) in rows {
        write(
            &w.node,
            &format!(
                "INSERT INTO outbox (kind, group_id, payload, state, created_at) \
                 VALUES ('{kind}', '{}', '{payload}', 'queued', 0)",
                w.group
            ),
        );
    }
}

/// The core is back in the group, but that can't be recorded: the Welcome
/// fails for good. The group counts as unconfirmed all the same, however the
/// failure is recorded, and what was last confirmed is kept. When the next
/// request goes out isn't changed by it.
#[tokio::test]
async fn a_return_that_fails_leaves_the_group_unconfirmed() {
    for (bare, leaves) in [(false, false), (false, true), (true, false), (true, true)] {
        let what = format!("bare: {bare}, leaves: {leaves}");
        let mut w = trip();
        let (cat, welcome, _) = w.answered_without_cat();
        w.revokes(&cat, false);
        write(&w.node, "UPDATE members SET verified = 1");
        let id = w.group.clone();
        let of = |table: &str, w: &Trip| {
            w.texts(&format!(
                "SELECT identity FROM {table} WHERE group_id = '{id}' ORDER BY 1"
            ))
        };
        let kept = |w: &Trip| {
            let asked = w.texts("SELECT hex(digest) || ' ' || made || ' ' || made_at FROM resyncs");
            (w.texts(CONNECTIONS), of("members", w), asked)
        };
        let (before, known) = (kept(&w), of("admissions", &w));
        assert!(before.1.contains(&cat) && !known.is_empty());

        w.fails_to_return(&welcome, bare).await;
        assert_eq!(w.node.journal_pending().unwrap().len(), 0, "{what}");
        let group = w.texts("SELECT status || ' ' || out_of_sync_reason FROM groups");
        assert_eq!(group, ["active welcome_failed"], "{what}");
        let unconfirmed = "SELECT COUNT(*) FROM kv WHERE key LIKE 'unconfirmed/%'";
        assert_eq!(w.texts(unconfirmed), ["1"], "{what}");
        assert_eq!(kept(&w), before, "{what}");
        let untold = "SELECT key FROM kv WHERE key LIKE 'members_untold/%'";
        assert_eq!(w.texts(untold), Vec::<String>::new(), "{what}");
        assert_eq!(of("admissions_confirmed", &w), known, "{what}");
        let verified = format!("SELECT SUM(verified) FROM members WHERE group_id = '{id}'");
        assert_eq!(w.texts(&verified), ["0"], "{what}");
        assert!(w.held(), "{what}");
        let (code, _) = w.abandons(&cat).unwrap_err();
        assert_eq!(code, "resync_unconfirmed", "{what}");

        if leaves {
            assert_eq!(w.leaves_now(), Ok(()), "{what}");
            continue;
        }
        w.back_in_the_real_group();
        assert_eq!(w.texts(unconfirmed), ["0"], "{what}");
        assert!(w.held(), "{what}");
        assert_eq!(w.abandons(&cat), Ok(()), "{what}");
    }
}

/// A join by invite isn't taken for a return, whatever the core says of the
/// group: one that had ended is active again. A return brings none back.
#[tokio::test]
async fn a_failed_join_by_invite_is_no_return() {
    for (invite, status) in [(Some("inv-1"), "active"), (None, "left")] {
        let mut w = trip();
        w.missed();
        w.returns();
        assert!(!w.is_confirmed());
        write(&w.node, "UPDATE groups SET status = 'left'");
        w.node
            .transact(None, |t| w.node.joined_out_of_sync(t, &w.group, invite))
            .unwrap();
        assert_eq!(w.texts("SELECT status FROM groups"), [status]);
    }
}

/// Not even the failure can be recorded: the entry stays, and nothing takes the
/// group for a confirmed one meanwhile. Once the store works again, the failure
/// is recorded.
#[tokio::test]
async fn a_failed_return_that_cant_be_recorded_is_tried_again() {
    let unconfirmed = "SELECT COUNT(*) FROM kv WHERE key LIKE 'unconfirmed/%'";
    for revoked_before in [true, false] {
        let mut w = trip();
        let (cat, welcome, _) = w.answered_without_cat();
        if revoked_before {
            w.revokes(&cat, false);
        }
        let points = w.node.failpoints_for_tests();
        points.arm("welcome.in_tx", Action::Error, 1).unwrap();
        w.node.route_env(&welcome).await.unwrap_err();
        write(
            &w.node,
            "CREATE TRIGGER no_mark BEFORE INSERT ON kv WHEN NEW.key LIKE 'unconfirmed/%' \
             BEGIN SELECT RAISE(ABORT, 'full'); END",
        );
        let entry = w.node.journal_pending().unwrap().remove(0);
        assert!(!crate::journal::fail_entry_bare(&w.node, &entry).await);
        assert_eq!(w.node.journal_pending().unwrap().len(), 1);
        let group = w.texts("SELECT status || ' ' || out_of_sync_reason FROM groups");
        assert_eq!(group, ["active queue_overflow"]);
        assert_eq!(w.texts(unconfirmed), ["0"]);
        if !revoked_before {
            w.revokes(&cat, false);
        }
        assert!(w.held(), "revoked before: {revoked_before}");

        write(&w.node, "DROP TRIGGER no_mark");
        w.node.replay_journal().await.unwrap();
        assert_eq!(w.node.journal_pending().unwrap().len(), 0);
        assert_eq!(w.texts(unconfirmed), ["1"]);
        assert!(w.held(), "revoked before: {revoked_before}");
        w.back_in_the_real_group();
        assert_eq!(w.texts(unconfirmed), ["0"]);
        assert!(w.held(), "revoked before: {revoked_before}");
        assert_eq!(w.texts(QUEUED).len(), 1);
    }
}

const OPEN: &str = "SELECT kind || ' ' || state FROM outbox WHERE state != 'done' ORDER BY seq";

/// Two months in a copy whose relay refuses every commit. The node, an admin's,
/// goes on trying to renew its key, always with the same commit, so it costs no
/// more than one key. It can still ask for its way back to the real group.
#[tokio::test]
async fn the_way_back_outlasts_a_copy_that_refuses_everything() {
    let mut w = trip();
    w.removes_members();
    let mut peer = back_online(&mut w).await;
    let connection = w.node.link.connections();
    crate::receive::Dispatching::caught_up(&w.node, connection);
    let refuses = |env: &Value| match env["kind"].as_str() {
        Some("commit") => json!({"t": "error", "code": "bad_request", "msg_id": env["msg_id"]}),
        _ => json!({"t": "accepted", "msg_id": env["msg_id"]}),
    };
    let mut commits = Vec::new();
    for _ in 0..20 {
        w.clock.advance(Duration::from_hours(3 * 24));
        w.node
            .transact(None, |t| crate::node::renewal::check(t, &w.group))
            .unwrap();
        for env in sends_with(&w, &mut peer, refuses).await {
            if env["kind"] == "commit" {
                commits.push(env["msg_id"].clone());
            }
        }
    }
    let sent = commits.len();
    assert!(sent > 5, "{sent}");
    commits.dedup();
    assert_eq!(commits.len(), 1);
    w.missed();
    w.node
        .out_of_sync(&w.group, "queue_overflow", None, Vec::new())
        .unwrap();
    let asked = w.asks();
    // Ann reads it. She couldn't answer here: MLS holds the lifetime of the key in
    // it against the system's clock, which isn't two months ahead.
    let epoch = u64::try_from(asked.epoch).unwrap();
    let ann = &w.ann;
    let opened = (ann.group).open_resync(&ann.client, &w.node.mailbox(), epoch, &asked.ct);
    assert!(opened.unwrap().is_some());
}

/// Until the group is confirmed, only what every copy may see goes out, past
/// what waits before it. The rest goes then, each once and in its order.
#[tokio::test]
async fn nothing_is_said_or_changed_in_an_unconfirmed_group() {
    let mut w = trip();
    w.removes_members();
    let cat = w.cat.client.instance().identity().to_owned();
    let mut peer = back_online(&mut w).await;
    let rows = [
        message(&w, "a2a.message", "agent"),
        message(&w, "control.pause", "human"),
        (
            "commit",
            json!({"intent": {"type": "remove", "identity": cat}}),
        ),
        message(&w, "control.beacon", "agent"),
        message(&w, "control.capabilities", "agent"),
        ("commit", json!({"intent": {"type": "update"}})),
        message(&w, "control.leave", "human"),
    ];
    queues(&w, &rows);
    let goes = [
        "control.capabilities/agent",
        "commit",
        "control.leave/human",
    ];
    assert_eq!(sends(&w, &mut peer).await, goes);
    let waits = ["app queued", "app queued", "commit queued", "app queued"];
    assert_eq!(w.texts(OPEN), waits);

    // The beacon from before that is the one that says it's confirmed.
    w.confirmed();
    let goes = [
        "a2a.message/agent",
        "control.pause/human",
        "commit",
        "control.beacon/agent",
    ];
    assert_eq!(sends(&w, &mut peer).await, goes);
    assert_eq!(w.texts(OPEN), Vec::<String>::new());
}

const BEACONS: &str =
    "SELECT seq FROM outbox WHERE state = 'queued' AND payload LIKE '%control.beacon%'";

/// No beacon is made until the group is confirmed, also with `freshness`. One is
/// then, also without it, and also if the node stops before it goes out. Nobody
/// is told that anything of the person's or the agent's waits.
#[tokio::test]
async fn a_beacon_says_that_the_group_is_confirmed() {
    for fresh in [true, false] {
        let mut w = trip();
        if fresh {
            w.both_read(|policy| {
                policy.freshness = Some(agentconnect_core::policy::Freshness {
                    interval: Some(60),
                    anchor: None,
                    identities: 2,
                });
            });
        }
        let _peer = back_online(&mut w).await;
        for _ in 0..5 {
            w.clock.advance(Duration::from_mins(2));
            w.node.fresh_step().unwrap();
        }
        assert_eq!(w.texts(BEACONS), Vec::<String>::new(), "fresh: {fresh}");
        write(&w.node, "DELETE FROM events");
        w.node.tell_waiting_changes().unwrap();
        assert_eq!(w.texts("SELECT type FROM events"), Vec::<String>::new());
        w.confirmed();
        assert_eq!(w.texts(BEACONS).len(), 1, "fresh: {fresh}");
    }
}

/// The same if the node came back just after a row was chosen, when the store
/// didn't say yet that the group isn't confirmed: the core does. Nothing goes
/// out and nothing is finished, not even the removal of somebody who isn't in
/// the copy.
#[tokio::test]
async fn a_row_chosen_before_the_return_waits_too() {
    for (what, there) in [
        ("message", true),
        ("beacon", true),
        ("removal", true),
        ("removal", false),
    ] {
        let mut w = trip();
        w.removes_members();
        let mut cat = w.cat.client.instance().identity().to_owned();
        if !there {
            cat = member(&w.clock, "somebody else")
                .instance()
                .identity()
                .to_owned();
        }
        let mut peer = back_online(&mut w).await;
        write(&w.node, "DELETE FROM kv WHERE key LIKE 'unconfirmed/%'");
        let row = if what == "message" {
            message(&w, "a2a.message", "agent")
        } else if what == "beacon" {
            message(&w, "control.beacon", "agent")
        } else {
            (
                "commit",
                json!({"intent": {"type": "remove", "identity": cat}}),
            )
        };
        let waits = format!("{} queued", row.0);
        queues(&w, &[row]);
        let none = Vec::<String>::new();
        assert_eq!(sends(&w, &mut peer).await, none, "{what}, there: {there}");
        assert_eq!(w.texts(OPEN), [waits], "{what}, there: {there}");
    }
}

/// The node goes on renewing its key while a change waits for the group to be
/// confirmed.
#[tokio::test]
async fn a_waiting_change_stops_no_new_key() {
    let mut w = trip();
    w.removes_members();
    let cat = w.cat.client.instance().identity().to_owned();
    let _peer = back_online(&mut w).await;
    crate::receive::Dispatching::caught_up(&w.node, w.node.link.connections());
    assert!(w.node.link_drained());
    queues(
        &w,
        &[(
            "commit",
            json!({"intent": {"type": "remove", "identity": cat}}),
        )],
    );
    let look = || {
        let check = |t: &InTx<'_, _, _>| crate::node::renewal::check(t, &w.group);
        w.node.transact(None, check).unwrap();
    };
    look();
    // The renewal is due now.
    let key = crate::groups::renewal::key(&w.group);
    let due = format!(
        "UPDATE kv SET value = json_set(value, '$.from', {}, '$.after', 0) WHERE key = '{key}'",
        w.node.now_secs()
    );
    write(&w.node, &due);
    look();
    let renewals = "SELECT 1 FROM outbox WHERE payload LIKE '%\"update\"%'";
    assert_eq!(w.texts(renewals), ["1"]);
}

/// The person hears that the group isn't confirmed after an hour, and once a week
/// from then on, however often the node looks; at once if nobody else can
/// confirm it. Time alone never confirms it.
#[tokio::test]
async fn the_person_is_reminded_of_an_unconfirmed_group() {
    let told = |w: &Trip| {
        w.node.tell_waiting_changes().unwrap();
        w.node.tell_waiting_changes().unwrap();
        w.texts(
            "SELECT json_extract(data, '$.ways') FROM events \
             WHERE type = 'group_unconfirmed' ORDER BY seq",
        )
    };
    let others = r#"["wait","confirm","ask_again","leave"]"#;
    let mut w = trip();
    w.missed();
    w.returns();
    let since = w.node.now_secs();
    write(&w.node, "DELETE FROM outbox");
    assert_eq!(w.node.tell_waiting_changes().unwrap(), Some(since + 3600));
    assert_eq!(told(&w), Vec::<String>::new());
    w.clock.advance(Duration::from_secs(3599));
    assert_eq!(told(&w), Vec::<String>::new());
    w.clock.advance(Duration::from_secs(1));
    assert_eq!(told(&w), [others]);
    let week = 7 * 24 * 3600;
    let next = w.node.tell_waiting_changes().unwrap();
    assert_eq!(next, Some(since + 3600 + week));
    w.clock
        .advance(Duration::from_secs(week.unsigned_abs() - 1));
    assert_eq!(told(&w).len(), 1);
    w.clock.advance(Duration::from_secs(1));
    assert_eq!(told(&w), [others; 2]);
    // Off for three weeks: once, not once for each.
    w.clock
        .advance(Duration::from_secs(3 * week.unsigned_abs()));
    assert_eq!(told(&w), [others; 3]);
    w.confirmed();
    w.clock
        .advance(Duration::from_secs(2 * week.unsigned_abs()));
    assert_eq!(told(&w).len(), 3);
    assert_eq!(w.node.tell_waiting_changes().unwrap(), None);

    let mut w = trip();
    w.missed();
    w.cat_goes();
    w.returns();
    let only_they = r#"["confirm","ask_again","leave"]"#;
    assert_eq!(told(&w), [only_they]);
    w.clock.advance(Duration::from_hours(1));
    assert_eq!(told(&w), [only_they], "they know");
    w.clock.advance(Duration::from_secs(week.unsigned_abs()));
    assert_eq!(told(&w), [only_they; 2]);
}

/// In a browser, where the person can't confirm a group, the event sends nobody
/// there: it says to wait if the members can still do it, or to leave.
#[tokio::test]
async fn a_browser_members_person_isnt_told_to_confirm() {
    for others_can in [true, false] {
        let mut w = trip();
        w.node.may_own = false;
        w.missed();
        if !others_can {
            w.cat_goes();
        }
        w.returns();
        w.clock.advance(Duration::from_hours(1));
        w.node.tell_waiting_changes().unwrap();
        let told = "SELECT data FROM events WHERE type = 'group_unconfirmed'";
        let told = w.texts(told);
        assert_eq!(told.len(), 1);
        let told: Value = serde_json::from_str(&told[0]).unwrap();
        let ways = if others_can {
            json!(["wait", "leave"])
        } else {
            json!(["leave"])
        };
        assert_eq!(told["ways"], ways);
        let hint = told["hint"].as_str().unwrap();
        assert!(hint.contains("for a new invite"));
        assert_eq!(hint.contains("wait until"), others_can);
        assert!(!hint.contains("confirm the group yourself"));
    }
}

/// The person hears that messages wait for the group to be confirmed as soon as
/// the first one does, and once for each return, not once for each message. Of
/// what the runtime does by itself they hear nothing, and no change that waits
/// for that is put down to the relay.
#[tokio::test]
async fn the_person_hears_of_the_first_message_that_waits() {
    let told = "SELECT type || ' ' || data FROM events \
                WHERE type IN ('messages_waiting', 'change_waiting') ORDER BY seq";
    let mut w = trip();
    w.removes_members();
    let cat = w.cat.client.instance().identity().to_owned();
    let removal = json!({"intent": {"type": "remove", "identity": cat}});
    w.missed();
    let since = w.node.now_secs();
    w.returns();
    write(&w.node, "DELETE FROM outbox");
    let looks = |w: &Trip| {
        w.node.tell_waiting_changes().unwrap();
        w.texts(told)
    };
    queues(
        &w,
        &[
            message(&w, "control.beacon", "agent"),
            message(&w, "control.capabilities", "agent"),
            ("commit", json!({"intent": {"type": "update"}})),
            ("commit", json!({"intent": {"type": "drop_roles"}})),
        ],
    );
    assert_eq!(looks(&w), Vec::<String>::new());
    queues(&w, &[message(&w, "a2a.message", "agent")]);
    let first = format!(r#"messages_waiting {{"reason": "group_unconfirmed", "since": {since}}}"#);
    assert_eq!(looks(&w), [first.as_str()]);
    queues(
        &w,
        &[
            message(&w, "control.pause", "human"),
            ("commit", removal.clone()),
        ],
    );
    w.clock.advance(Duration::from_hours(25));
    assert_eq!(looks(&w), [first.as_str()]);

    // A second return, with a change of theirs alone.
    w.node
        .out_of_sync(&w.group, "queue_overflow", None, Vec::new())
        .unwrap();
    write(&w.node, "DELETE FROM outbox");
    let since = w.node.now_secs();
    w.returns();
    write(&w.node, "DELETE FROM outbox");
    queues(&w, &[("commit", removal)]);
    let second = format!(r#"messages_waiting {{"reason": "group_unconfirmed", "since": {since}}}"#);
    assert_eq!(looks(&w), [first.as_str(), second.as_str()]);

    // Confirmed at last, the change waits for the relay, and from now on.
    w.clock.advance(Duration::from_hours(25));
    let since = w.node.now_secs();
    w.confirmed();
    assert_eq!(looks(&w), [first.as_str(), second.as_str()]);
    w.clock.advance(Duration::from_mins(10));
    let change = format!(
        r#"change_waiting {{"intent": "remove", "since": {since}, "messages_waiting": 0}}"#
    );
    assert_eq!(looks(&w), [first, second, change]);
}

/// Each change to the group is refused until it is confirmed, and leaves
/// nothing behind: "done" would be a lie if this is a false copy. The person's
/// leave is taken.
#[tokio::test]
async fn changes_are_refused_until_the_group_is_confirmed() {
    let mut w = trip();
    w.removes_members();
    let cat = w.cat.client.instance().identity().to_owned();
    let instance = format!("{:016x}", w.cat.client.instance().instance_id());
    w.missed();
    w.returns();
    write(&w.node, "DELETE FROM outbox");
    let proof = crate::tokens::HumanDigest::for_tests("human token");
    let caller = Caller::Human(proof.admit("human token").unwrap());
    let human = proof.admit("human token").unwrap();
    let body = |v: Value| pyjson::loads(v.to_string().as_bytes(), 8).unwrap();
    let node = &w.node;
    let invite = body(json!({}));
    let by_agent = node.create_invite(&Caller::Agent, &w.group, &invite).await;
    let by_human = node.create_invite(&caller, &w.group, &invite).await;
    let of_cats = body(json!({"instances": [instance]}));
    let answers = [
        ("the agent's invite", by_agent),
        ("an invite", by_human),
        (
            "the policy",
            node.change_policy(&caller, &w.group, &body(json!({"max_members": 5}))),
        ),
        (
            "a role",
            node.set_role(&human, &w.group, &cat, &body(json!({"role": "admin"}))),
        ),
        (
            "the owner",
            node.transfer_ownership(&human, &w.group, &body(json!({"identity": cat}))),
        ),
        (
            "a removal",
            node.remove_member(&human, &w.group, &cat, &body(json!({}))),
        ),
        (
            "a device's removal",
            node.remove_member(&human, &w.group, &cat, &of_cats),
        ),
    ];
    for (what, answer) in answers {
        let refused = answer.expect_err(what);
        assert_eq!(
            (refused.status, refused.code.as_str()),
            (409, "resync_unconfirmed"),
            "{what}"
        );
    }
    assert_eq!(w.texts(OPEN), Vec::<String>::new());
    assert_eq!(
        w.texts("SELECT invite_id FROM invites"),
        Vec::<String>::new()
    );

    node.leave(&caller, &w.group).unwrap();
    // What it tells the others, and the leave itself.
    assert_eq!(w.texts(OPEN), ["app queued", "proposal queued"]);
}
