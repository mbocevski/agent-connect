//! What a person is told when they want something that an instance which lost
//! track of the group can't do, or that nobody can do for it: the step that
//! helps. And how they have it ask again.

use super::*;
use crate::node::api::Caller;
use crate::pyjson::Json;
use crate::tokens::HumanDigest;

const REQUESTED: &str = "SELECT 1 FROM events WHERE type = 'resync_requested'";

impl Trip {
    /// The person has the node ask again: the answer, or the refusal's code and
    /// text.
    pub(super) fn asks_again(&self) -> Result<Value, (String, String)> {
        let proof = HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let said = self.node.ask_resync(&human, &self.group);
        said.map(|a| Value::from(&a))
            .map_err(|e| (e.code, e.message))
    }

    /// The request that is out was taken by the relay.
    fn is_asking(&self) {
        self.asks();
        self.node
            .transact(None, |t| super::super::told::requested(t, &self.group))
            .unwrap();
    }

    /// Each change that needs the group, asked for by `caller`: the refusals.
    async fn wants(&self) -> Vec<(String, String)> {
        let proof = HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let caller = Caller::Human(proof.admit("human token").unwrap());
        let cat = self.cat.client.instance().identity();
        let body = |v: Value| Json::from(&v);
        let node = &self.node;
        let said = [
            node.change_policy(&caller, &self.group, &body(json!({"floor": "moderated"}))),
            node.set_role(&human, &self.group, cat, &body(json!({"role": "admin"}))),
            node.transfer_ownership(&human, &self.group, &body(json!({"identity": cat}))),
            node.create_invite(&caller, &self.group, &body(json!({})))
                .await,
        ];
        said.into_iter()
            .map(|a| a.unwrap_err())
            .map(|e| (e.code, e.message))
            .collect()
    }

    fn owned_by_the_node(&self) {
        let me = self.node.me();
        let sql = format!("UPDATE groups SET policy = json_set(policy, '$.owner', '{me}')");
        write(&self.node, &sql);
    }
}

/// An instance that is out of sync changes nothing in the group: the person hears
/// that it asked for a way back, and for how long, or why it can't, and what
/// helps then.
#[tokio::test]
async fn a_change_from_an_instance_that_lost_track_names_the_next_step() {
    let mut w = trip();
    w.missed();
    let all = |said: Vec<(String, String)>, part: &str| {
        assert_eq!(said.len(), 4);
        for (code, text) in said {
            assert_eq!(code, "out_of_sync");
            assert!(text.contains(part));
        }
    };
    all(w.wants().await, "by itself");
    w.is_asking();
    let again = format!("`agentconnect resync {}` asks again", w.group);
    all(w.wants().await, &again);
    let unable = |why: &str, who: &[String]| {
        w.node
            .transact(None, |t| {
                super::super::told::unanswered(t, &w.group, why, who)
            })
            .unwrap();
    };
    unable("old_member", &["ac:v0:old".into()]);
    all(
        w.wants().await,
        "until these members have updated: ac:v0:old",
    );
    unable("not_member", &[]);
    all(w.wants().await, "a new invite");
    write(
        &w.node,
        "UPDATE kv SET value = json_set(value, '$.over', json('true')) WHERE key LIKE 'asking/%'",
    );
    all(w.wants().await, "and stopped");
}

/// As every version that is out: nothing is said of a way back that there isn't.
#[tokio::test]
async fn without_a_way_back_none_is_named() {
    let mut w = trip();
    let me = w.node.me();
    w.both_read(|policy| policy.admins.push(me));
    w.missed();
    {
        let databases = w.node.databases().unwrap();
        let mut core = databases.client().lock().unwrap();
        core.keep_epoch_keys_for_testing(false);
        core.keep_leaf_keys_for_testing(false);
    }
    for (_, text) in w.wants().await {
        assert!(text.contains("remove this device"));
        assert!(!text.contains("resync"));
    }
    let (code, text) = w.asks_again().unwrap_err();
    assert_eq!(code, "resync_unsupported");
    assert!(text.contains("remove this device"));
    // Nor to an admin, who can't remove the owner's device either.
    let proof = HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    let ann = w.ann.client.instance().identity();
    let said = w
        .node
        .remove_member(&human, &w.group, ann, &Json::from(&json!({})));
    let refused = said.unwrap_err();
    assert_eq!(refused.code, "not_permitted");
    assert!(!refused.message.contains("resync"));
}

/// An instance that came back and can't ask any more stays in the group that it
/// has: asking again would only put it out of step.
#[tokio::test]
async fn one_that_cant_ask_again_stays_in_the_group() {
    let mut w = trip();
    w.missed();
    w.returns();
    {
        let databases = w.node.databases().unwrap();
        let mut core = databases.client().lock().unwrap();
        core.keep_epoch_keys_for_testing(false);
        core.keep_leaf_keys_for_testing(false);
    }
    assert_eq!(w.asks_again().unwrap_err().0, "resync_unsupported");
    assert_eq!(w.texts("SELECT out_of_sync FROM groups"), ["0"]);
    assert_eq!(w.looks()["status"], "unconfirmed");
}

/// The same if no request can be made: as far as the node and its agent go,
/// nobody asked. Only that the person doubts the group is kept.
#[tokio::test]
async fn one_that_no_request_can_be_made_for_stays_in_the_group() {
    let mut w = trip();
    w.missed();
    // A request that nobody answered: with it the next has too much to name.
    w.asks();
    write(
        &w.node,
        "UPDATE resyncs SET made_at = made_at - 172800, sent_at = made_at - 172800",
    );
    w.returns();
    crate::node::commits::renewal_tests::keeps_in(&w.node, &w.group, 255);
    let all = |w: &Trip| {
        let rows = ["groups", "outbox", "kv", "events", "resyncs"];
        rows.map(|table| {
            let sql = match table {
                "kv" => "SELECT * FROM kv WHERE key NOT LIKE 'unconfirmed/%'".to_owned(),
                _ => format!("SELECT * FROM {table}"),
            };
            query(&w.node, &sql)
        })
    };
    let before = all(&w);
    for _ in 0..2 {
        let (code, text) = w.asks_again().unwrap_err();
        assert_eq!(code, "resync_unsupported");
        assert!(text.contains("it can't ask for a way back"));
        assert!(all(&w) == before, "something was kept");
    }
    assert_eq!(w.looks()["status"], "unconfirmed");
}

/// Nor is it put out of the group while a commit that it sent has no answer yet:
/// no request can be made before.
#[tokio::test]
async fn a_commit_that_is_out_ends_before_the_person_can_ask_again() {
    let mut w = trip();
    w.missed();
    w.returns();
    write(&w.node, "DELETE FROM outbox");
    let sql = format!(
        "INSERT INTO outbox (kind, group_id, payload, state, created_at) VALUES ('commit', \
         '{}', '{{\"intent\": {{\"type\": \"update\"}}, \"env\": {{\"epoch\": 1}}}}', 'queued', 0)",
        w.group
    );
    write(&w.node, &sql);
    assert_eq!(w.asks_again().unwrap_err().0, "change_in_flight");
    assert_eq!(w.texts("SELECT out_of_sync FROM groups"), ["0"]);
    write(&w.node, "DELETE FROM outbox");
    assert_eq!(w.asks_again().unwrap()["status"], "asking");
    // Out of it already, it asks as soon as that has ended.
    write(&w.node, &sql);
    assert_eq!(w.asks_again().unwrap()["status"], "asking");
}

/// The person hears it if the request can't be made, and can ask once more.
#[tokio::test]
async fn a_request_that_fails_can_be_asked_for_once_more() {
    let mut w = trip();
    w.missed();
    let databases = w.node.databases().unwrap();
    databases.core_faults().fail("", 11);
    assert_eq!(w.asks_again().unwrap_err().0, "internal");
    databases.core_faults().heal();
    assert_eq!(w.asks_again().unwrap()["status"], "asking");
}

/// The person has it ask again. It goes out at once, the days begin anew, and
/// what the relay said before is forgotten.
#[tokio::test]
async fn the_person_has_it_ask_again() {
    let mut w = trip();
    assert_eq!(w.asks_again().unwrap_err().0, "in_sync");
    w.missed();
    w.is_asking();
    write(&w.node, "UPDATE resyncs SET sent_at = made_at");
    write(
        &w.node,
        "UPDATE kv SET value = json_set(value, '$.over', json('true'), '$.ran', 2592000) \
         WHERE key LIKE 'asking/%'",
    );
    w.node.give_up_waiting(&w.group);
    assert!(matches!(
        w.node.look(&w.group, true).unwrap(),
        Found::Wait(_)
    ));
    assert!(!w.node.may_return(&w.group));

    w.clock.advance(std::time::Duration::from_secs(5));
    let said = w.asks_again().unwrap();
    assert_eq!(said, json!({"status": "asking", "connected": false}));
    assert!(w.node.may_return(&w.group));
    let asked = w.asks();
    let ran = "SELECT json_extract(value, '$.ran') FROM kv WHERE key LIKE 'asking/%'";
    assert_eq!(w.texts(ran), ["0"]);
    let told = w.texts(REQUESTED).len();
    w.is_asking();
    assert_eq!(w.texts(REQUESTED).len(), told + 1, "and they hear of it");

    // Answered as any other.
    let welcome = w.answer(&asked);
    w.node.on_welcome_env(&welcome).unwrap();
    assert!(!w.is_confirmed());
}

/// In a group that isn't confirmed it asks once more, if the person thinks that
/// it is a false copy: the next answer leads into the group of whoever gives it.
/// If that is the same member again, the person hears so.
#[tokio::test]
async fn the_person_has_it_ask_again_out_of_a_false_copy() {
    const SAME: &str = "SELECT json_extract(data, '$.answered_again') FROM events \
                        WHERE type = 'group_resynced' ORDER BY seq";
    for same in [false, true] {
        let mut w = trip();
        let mut dan = w.dan_joins();
        let missed = w.missed();
        dan.group.process(&dan.client, &missed).unwrap();
        w.returns();
        assert!(!w.is_confirmed());
        let status = Value::from(&w.node.status(&Caller::Agent).unwrap());
        assert_eq!(status["unconfirmed"], json!([w.group]));
        assert_eq!(w.asks_again().unwrap()["status"], "asking");
        let reason = "SELECT out_of_sync_reason FROM groups";
        assert_eq!(w.texts(reason), ["asked_again"]);
        let by = if same {
            w.returns();
            w.ann.client.instance().identity()
        } else {
            let asked = w.asks();
            let welcome = super::unconfirmed::answer_of(&mut dan, &w, &asked);
            w.node.on_welcome_env(&welcome).unwrap();
            dan.client.instance().identity()
        };
        let shown = w.looks();
        assert_eq!(shown["status"], "unconfirmed");
        assert_eq!(shown["answered_by"]["identity"], *by);
        assert_eq!(w.texts(SAME), ["0", if same { "1" } else { "0" }]);
    }
}

/// Nobody but the owner's own devices can take one of theirs out. An admin who
/// tries hears so at once, and that it can come back by itself; so does whoever
/// approves its rejoin while it is still listed.
#[tokio::test]
async fn an_owners_device_isnt_removed_by_others() {
    let mut w = trip();
    let me = w.node.me();
    w.both_read(|policy| policy.admins.push(me));
    let proof = HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    let ann = w.ann.client.instance();
    let queued = "SELECT 1 FROM outbox WHERE kind = 'commit' AND payload LIKE '%remove%'";
    let one = json!({"instances": [ann.cert().instance_id_hex()]});
    for body in [json!({}), one] {
        let body = Json::from(&body);
        let said = w
            .node
            .remove_member(&human, &w.group, ann.identity(), &body);
        let refused = said.unwrap_err();
        assert_eq!((refused.status, &*refused.code), (403, "not_permitted"));
        let again = format!("`agentconnect resync {}` on it", w.group);
        assert!(refused.message.contains(&again), "{}", refused.message);
    }
    assert_eq!(w.texts(queued), Vec::<String>::new());

    let group = &w.group;
    let (identity, mailbox) = (ann.identity(), ann.mailbox_id());
    for sql in [
        format!(
            "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at) \
             VALUES ('i', '{group}', 4000000000, 5, 0)"
        ),
        format!(
            "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, \
             display_name, mailbox_id, received_at, status) VALUES ('r', 'i', '{group}', '{{}}', \
             '{identity}', 'Ann', '{mailbox}', {}, 'pending')",
            w.node.now_secs()
        ),
        format!(
            "INSERT INTO inbox (sender, msg_id, state, received_at) \
             VALUES ('{mailbox}', 'r', 'done', {})",
            w.node.now_secs()
        ),
    ] {
        write(&w.node, &sql);
    }
    // Nor does a standing rule let it in, which asks nobody.
    let by_a_rule = w.node.transact(None, |t| {
        let host = crate::node::join_requests::TxJoins::new(t);
        let said = crate::approvals::approve_join(&host, &mut **t.lend(), "r");
        Ok(matches!(
            said,
            Err(crate::groups::GroupError::Refused(e)) if e.code == "already_member"
        ))
    });
    assert!(by_a_rule.unwrap());
    let refused = w.node.approve(&human, "r", None).unwrap_err();
    assert_eq!((refused.status, &*refused.code), (409, "already_member"));
    for part in ["owner's own devices", "asks for a way back by itself"] {
        assert!(refused.message.contains(part), "{}", refused.message);
    }
}

/// An owner whose device lost track can't leave from there: they can hand the
/// group on once it is back.
#[tokio::test]
async fn an_owner_who_lost_track_hears_how_to_leave() {
    let mut w = trip();
    let me = w.node.me();
    w.both_read(|policy| policy.owner = me);
    w.owned_by_the_node();
    let proof = HumanDigest::for_tests("human token");
    let caller = Caller::Human(proof.admit("human token").unwrap());
    let before = w.node.leave(&caller, &w.group).unwrap_err();
    w.node
        .out_of_sync(&w.group, "queue_overflow", None, Vec::new())
        .unwrap();
    let refused = w.node.leave(&caller, &w.group).unwrap_err();
    assert_eq!(refused.code, before.code);
    assert!(!before.message.contains("lost track"), "{}", before.message);
    for part in ["possible once it is back", "by itself"] {
        assert!(refused.message.contains(part), "{}", refused.message);
    }
}
