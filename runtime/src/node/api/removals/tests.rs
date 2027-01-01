//! The human sees the noted removals and takes one back.

use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::{Identity, Rng};
use serde_json::{Value, json};

use super::*;
use crate::node::group_timer::tests::core_member;
use crate::node::noted::tests::{World, in_core, world, world_with_a_core_to_fail};
use crate::node::test_support::{node_on, query};
use crate::platform::{FakeClock, SqlValue, TokioTimer};
use crate::tokens::HumanDigest;

const TOKEN: &str = "human token";

/// The core's notes, and the removals in the outbox.
type State = (Vec<(String, Option<String>)>, Vec<Value>);

fn human<R>(f: impl FnOnce(&Human<'_>) -> R) -> R {
    f(&HumanDigest::for_tests(TOKEN).admit(TOKEN).unwrap())
}

impl World {
    fn remove(&self, body: &Value) {
        human(|h| {
            self.node
                .remove_member(h, &self.group, &self.peer, &Json::from(body))
                .unwrap()
        });
    }

    fn remove_one(&self) {
        self.remove(&json!({"instances": [self.instance]}));
    }

    fn withdraw(&self, mailbox: Option<&str>) -> Result<Value, (u16, String)> {
        let body = Json::from(&json!({"identity": self.peer, "mailbox_id": mailbox}));
        human(|h| self.node.withdraw_removal(h, &self.group, &body))
            .map(|answer| Value::from(&answer))
            .map_err(|e| (e.status, e.code.as_str().to_owned()))
    }

    fn listed(&self) -> Value {
        Value::from(&human(|h| self.node.removals(h, &self.group)).unwrap())["removals"].clone()
    }

    /// The states of the queued commits, in order.
    fn rows(&self) -> Vec<String> {
        let rows = query(
            &self.node,
            "SELECT state FROM outbox WHERE kind = 'commit' ORDER BY seq",
        );
        let state = |mut r: Vec<SqlValue>| match r.remove(0) {
            SqlValue::Text(state) => state,
            other => panic!("{other:?}"),
        };
        rows.into_iter().map(state).collect()
    }

    /// A rule's connection with the peer is ending.
    fn end_connection(&self) {
        self.execute(&format!(
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at, ending) \
             VALUES ('{}', '{}', 'od', 'owner_domain', 'knock', 'kn-1', 'h', 0, 'revoked')",
            self.group, self.peer
        ));
    }

    /// The first or the second step of a take-back.
    fn step(&self, second: bool, mailbox: Option<&str>) -> Result<(), (u16, String)> {
        self.node
            .route(|t| {
                let done = if second {
                    let mailbox = mailbox.map(str::to_owned);
                    let ended = self.node.end_note(t, &self.group, &self.peer, mailbox);
                    ended.map(drop)
                } else {
                    self.node.unqueue(t, &self.group, &self.peer, mailbox)
                };
                (done, None)
            })
            .map_err(|e| (e.status, e.code.as_str().to_owned()))
    }

    /// The core holds a commit that removes the peer.
    fn build_removal(&self) {
        in_core(&self.node, &self.group, |g, c| {
            g.remove(c, &self.peer).map(drop)
        })
        .unwrap();
    }

    fn execute(&self, sql: &str) {
        self.node.tx(|tx| tx.execute(sql, &[])).unwrap();
    }
}

fn refusal<T>(status: u16, code: &str) -> Result<T, (u16, String)> {
    Err((status, code.to_owned()))
}

fn done() -> Value {
    json!({"status": "withdrawn", "succession_waits": false})
}

/// Taken back before it was built: nothing is sent, and the note is gone. A
/// removal queued twice goes with it.
#[tokio::test]
async fn a_removal_that_waits_is_taken_back() {
    for whole in [true, false] {
        let w = world();
        let mailbox = (!whole).then(|| w.mailbox.clone());
        for _ in 0..2 {
            if whole {
                w.remove(&json!({}));
            } else {
                w.remove_one();
            }
        }
        let instance = (!whole).then(|| w.instance.clone());
        let short_id = crate::names::identity_short_id(&w.peer).unwrap();
        assert_eq!(
            w.listed(),
            json!([{
                "identity": w.peer, "short_id": short_id, "display_name": null,
                "mailbox_id": mailbox, "instance_id": instance,
            }])
        );
        assert_eq!(w.withdraw(mailbox.as_deref()), Ok(done()));
        assert_eq!((w.listed(), w.noted()), (json!([]), vec![]));
        assert_eq!(w.rows(), ["failed", "failed"]);
        assert_eq!(w.withdraw(mailbox.as_deref()), refusal(404, "not_found"));
    }
}

/// The removal failed for good and only the note is left.
#[tokio::test]
async fn a_note_alone_is_taken_back() {
    let w = world();
    w.remove_one();
    w.execute("DELETE FROM outbox WHERE kind = 'commit'");
    assert_eq!(w.withdraw(Some(&w.mailbox)), Ok(done()));
    assert_eq!(w.noted(), []);
}

/// The whole member and one of its devices are two removals: taking back the
/// one leaves the other, and a device doesn't count as let off while the whole
/// member is to go.
#[tokio::test]
async fn taking_back_one_removal_leaves_the_other() {
    let w = world();
    w.remove(&json!({}));
    assert_eq!(
        w.withdraw(Some(&w.mailbox)),
        refusal(409, "whole_member_noted")
    );
    w.remove_one();
    assert_eq!(
        w.withdraw(Some(&w.mailbox)),
        refusal(409, "whole_member_noted")
    );
    assert_eq!(w.noted().len(), 2);
    assert_eq!(w.rows(), ["queued", "queued"]);
    assert_eq!(w.withdraw(None), Ok(done()));
    assert_eq!(w.noted(), [Some(w.mailbox.clone())]);
    assert_eq!(w.rows(), ["failed", "queued"]);
}

/// A removal that landed counts until another member is seen to follow. The
/// device isn't in the group's list any more, and can be let off all the same.
#[tokio::test]
async fn a_device_that_is_gone_from_the_list_is_taken_back() {
    let w = world();
    in_core(&w.node, &w.group, |g, c| {
        let members = g.members().unwrap();
        let leaf = members.iter().find(|m| m.mailbox_id == w.mailbox).unwrap();
        let out = g.remove_instances(c, &[leaf.leaf_index]).unwrap();
        g.confirm_pending_commit(c, &out.msg_id).unwrap();
    });
    let listed = w.listed();
    assert_eq!(listed[0]["mailbox_id"], json!(w.mailbox));
    assert_eq!(listed[0]["instance_id"], Value::Null);
    assert_eq!(w.withdraw(Some(&w.mailbox)), Ok(done()));
    assert_eq!(w.noted(), []);
}

/// A removal of several devices goes on for the others.
#[tokio::test]
async fn the_other_devices_of_a_removal_are_still_removed() {
    let w = world();
    w.remove_one();
    let two = json!({"undoes_join": true, "intent": {
        "type": "remove_instances", "identity": w.peer,
        "instances": [w.instance, "00000000000000aa"],
    }});
    w.execute(&format!(
        "UPDATE outbox SET payload = '{two}' WHERE kind = 'commit'"
    ));
    assert_eq!(w.withdraw(Some(&w.mailbox)), Ok(done()));
    assert_eq!(w.noted(), []);
    let left = query(
        &w.node,
        "SELECT payload FROM outbox WHERE state = 'queued' AND kind = 'commit'",
    );
    let SqlValue::Text(left) = &left[0][0] else {
        panic!("{left:?}")
    };
    let mut rest = two;
    rest["intent"]["instances"] = json!(["00000000000000aa"]);
    assert_eq!(serde_json::from_str::<Value>(left).unwrap(), rest);
}

/// Its commit is built, so it may land unseen: nothing changes, also if the
/// relay refused it and the core still holds it.
#[tokio::test]
async fn a_removal_in_flight_cant_be_taken_back() {
    for (state, pending) in [("queued", false), ("queued", true), ("refused", true)] {
        let w = world();
        w.remove_one();
        w.execute(&format!(
            "UPDATE outbox SET state = '{state}', payload = json_set(payload, '$.env', '{{}}') \
             WHERE kind = 'commit'"
        ));
        if pending {
            in_core(&w.node, &w.group, |g, c| {
                let members = g.members().unwrap();
                let leaf = members.iter().find(|m| m.mailbox_id == w.mailbox);
                g.remove_instances(c, &[leaf.unwrap().leaf_index]).map(drop)
            })
            .unwrap();
        }
        let before: State = w.state();
        assert_eq!(
            w.withdraw(Some(&w.mailbox)),
            refusal(409, "removal_in_flight"),
            "{state} {pending}"
        );
        assert_eq!(w.state(), before);
        assert_eq!(w.rows(), [state]);
    }
    // Refused, and nothing of it is left in the core: it can't land any more,
    // whatever else the core holds.
    for other in [false, true] {
        let w = world();
        w.remove_one();
        w.execute("UPDATE outbox SET state = 'refused', payload = json_set(payload, '$.env', '{}') WHERE kind = 'commit'");
        if other {
            in_core(&w.node, &w.group, |g, c| g.update(c).map(drop)).unwrap();
        }
        assert_eq!(w.withdraw(Some(&w.mailbox)), Ok(done()), "{other}");
        assert_eq!((w.noted(), w.rows()), (vec![], vec!["refused".to_owned()]));
    }
}

/// A succession removes the old owner. Once its commit is built it may land
/// unseen, so the note stays; one that isn't built yet is no removal, and
/// taking the note back leaves it waiting.
#[tokio::test]
async fn a_built_succession_is_in_flight_too() {
    let cases = [
        ("queued", true, "", true),
        ("refused", true, "it", true),
        ("refused", true, "", false),
        ("refused", true, "another", false),
        ("queued", false, "", false),
        ("queued", false, "another", false),
        // Built in the core, and its row doesn't have the commit yet.
        ("queued", false, "it", true),
    ];
    for (state, built, pending, stays) in cases {
        let w = world();
        let mut row = json!({"intent": w.succession()});
        if built {
            row["env"] = json!({});
        }
        w.old_row(&row.to_string(), state);
        in_core(&w.node, &w.group, |g, c| {
            g.note_removal(c, &w.peer, None).unwrap();
            if pending == "another" {
                g.update(c).unwrap();
            }
        });
        if pending == "it" {
            w.build_removal();
        }
        let (answer, left) = if stays {
            (refusal(409, "removal_in_flight"), vec![None])
        } else {
            // Its old owner is noted again if it is built after all.
            let waits = state == "queued";
            let answer = json!({"status": "withdrawn", "succession_waits": waits});
            (Ok(answer), vec![])
        };
        let what = format!("{state}, built: {built}, pending: {pending}");
        assert_eq!(w.withdraw(None), answer, "{what}");
        assert_eq!(
            (w.noted(), w.rows()),
            (left, vec![state.to_owned()]),
            "{what}"
        );
    }
}

/// Built just after the check found nothing of it: the note stays.
#[tokio::test]
async fn a_succession_built_as_its_note_is_taken_back_keeps_it() {
    let w = world();
    let row = json!({"intent": w.succession()}).to_string();
    w.old_row(&row, "queued");
    in_core(&w.node, &w.group, |g, c| {
        g.note_removal(c, &w.peer, None).unwrap();
    });
    assert_eq!(w.step(false, None), Ok(()));
    w.build_removal();
    assert_eq!(w.step(true, None), refusal(409, "removal_in_flight"));
    assert_eq!(w.noted(), [None]);
}

/// Built between the last look at the outbox and the end of the note: that
/// takes the core's lock alone, so no transaction keeps it out.
#[tokio::test]
async fn a_succession_built_at_the_last_moment_keeps_its_note() {
    let w = Arc::new(world());
    let row = json!({"intent": w.succession()}).to_string();
    w.old_row(&row, "queued");
    in_core(&w.node, &w.group, |g, c| {
        g.note_removal(c, &w.peer, None).unwrap();
    });
    let meanwhile = w.clone();
    CHECKED.set(Some(Box::new(move || meanwhile.build_removal())));
    assert_eq!(w.withdraw(None), refusal(409, "removal_in_flight"));
    assert_eq!(w.noted(), [None]);
}

/// Asked for again just after the first one was dropped, by a second client of
/// the human's: the new one stays, with its note.
#[tokio::test]
async fn a_removal_asked_for_again_as_its_note_is_taken_back_keeps_it() {
    for (whole, built) in [(true, false), (true, true), (false, false), (false, true)] {
        let w = world();
        let mailbox = (!whole).then_some(w.mailbox.as_str());
        let remove = || {
            if whole {
                w.remove(&json!({}));
            } else {
                w.remove_one();
            }
        };
        remove();
        assert_eq!(w.step(false, mailbox), Ok(()));
        remove();
        if built {
            w.execute("UPDATE outbox SET payload = json_set(payload, '$.env', '{}') WHERE state = 'queued' AND kind = 'commit'");
        }
        let what = format!("whole: {whole}, built: {built}");
        assert_eq!(
            w.step(true, mailbox),
            refusal(409, "removal_in_flight"),
            "{what}"
        );
        assert_eq!(w.noted(), [mailbox.map(str::to_owned)], "{what}");
        assert_eq!(w.rows(), ["failed", "queued"], "{what}");
    }
}

/// A rule's connection that begins to end just then keeps the note as well.
#[tokio::test]
async fn a_connection_that_ends_as_its_note_is_taken_back_keeps_it() {
    let w = world();
    w.remove(&json!({}));
    assert_eq!(w.step(false, None), Ok(()));
    w.end_connection();
    assert_eq!(w.step(true, None), refusal(409, "connection_ending"));
    assert_eq!(w.noted(), [None]);
}

/// Taken back after the outbox took up the row and before it built the commit:
/// nothing is built or sent. If only one of its devices was taken back, the
/// row's next turn removes the others.
#[tokio::test]
async fn a_removal_taken_back_before_its_build_isnt_built() {
    use crate::node::commits::Committer;
    use crate::send::{Ran, Stop as Stopped};

    for others in [false, true] {
        let w = world();
        w.remove_one();
        if others {
            w.execute(&format!(
                "UPDATE outbox SET payload = json_set(payload, '$.intent.instances', \
                 json_array('{}', '00000000000000aa')) WHERE kind = 'commit'",
                w.instance
            ));
        }
        let (row, group) = w
            .node
            .tx(|tx| {
                let row = outbox::queued_removals(tx, &w.group, &w.peer)?.remove(0);
                Ok((row, groups::get(tx, &w.group)?.unwrap()))
            })
            .unwrap();
        assert_eq!(w.withdraw(Some(&w.mailbox)), Ok(done()));
        let commits = "SELECT state, payload FROM outbox WHERE kind = 'commit'";
        let before = query(&w.node, commits);
        let ran = Committer::new(&w.node).run(&row, &group).await;
        if others {
            assert!(matches!(ran, Err(Stopped::Transient)), "{ran:?}");
        } else {
            assert!(
                matches!(&ran, Ok(Ran::Failed(code)) if code == "benign"),
                "{ran:?}"
            );
        }
        assert_eq!(w.noted(), []);
        assert_eq!(query(&w.node, commits), before);
        let pending = in_core(&w.node, &w.group, |g, _| g.has_pending_commit());
        assert!(!pending, "nothing was built");
    }
}

/// The store or the core fails: the human hears of it, and the removal isn't
/// gone. Nor is the note, which can only be read while the core works.
#[tokio::test]
async fn a_take_back_that_fails_changes_nothing() {
    let w = world();
    w.remove_one();
    w.execute("DROP TABLE auto_connections");
    assert_eq!(w.withdraw(Some(&w.mailbox)), refusal(500, "internal"));
    assert_eq!(w.noted(), [Some(w.mailbox.clone())]);
    assert_eq!(w.rows(), ["queued"]);

    let (w, fail_core) = world_with_a_core_to_fail();
    w.remove_one();
    fail_core();
    assert_eq!(w.withdraw(Some(&w.mailbox)), refusal(500, "internal"));
    assert_eq!(w.rows(), ["queued"]);
}

/// A damaged row: what isn't an instance's id names none, and one that names
/// no instances at all isn't a removal of this one.
#[tokio::test]
async fn a_row_that_names_no_instance_isnt_this_instances_removal() {
    for (instances, state) in [("json_array(5, '{}')", "failed"), ("'{}'", "queued")] {
        let w = world();
        w.remove_one();
        let instances = instances.replace("{}", &w.instance);
        w.execute(&format!(
            "UPDATE outbox SET payload = json_set(payload, '$.intent.instances', {instances}) \
             WHERE kind = 'commit'"
        ));
        assert_eq!(w.withdraw(Some(&w.mailbox)), Ok(done()), "{state}");
        assert_eq!((w.noted(), w.rows()), (vec![], vec![state.to_owned()]));
    }
}

/// A rule's connection that is ending has its own way out.
#[tokio::test]
async fn the_removal_that_ends_a_connection_isnt_taken_back_here() {
    let w = world();
    w.remove_one();
    w.end_connection();
    assert_eq!(
        w.withdraw(Some(&w.mailbox)),
        refusal(409, "connection_ending")
    );
    assert_eq!((w.noted().len(), w.rows()), (1, vec!["queued".to_owned()]));
    w.execute("UPDATE auto_connections SET ended_at = 1");
    assert_eq!(w.withdraw(Some(&w.mailbox)), Ok(done()));
}

/// A group that isn't there, or that this instance left.
#[tokio::test]
async fn only_an_active_group_has_removals() {
    let w = world();
    w.remove_one();
    let gone = |group: &str| {
        let body = Json::from(&json!({"identity": w.peer}));
        human(|h| {
            let listed = w.node.removals(h, group).unwrap_err();
            let withdrawn = w.node.withdraw_removal(h, group, &body).unwrap_err();
            assert_eq!((listed.status, withdrawn.status), (404, 404), "{group}");
        });
    };
    gone("bm9uZQ");
    gone("not base64!");
    w.execute("UPDATE groups SET status = 'left'");
    gone(&w.group);
    // One that the core doesn't have.
    w.execute("UPDATE groups SET status = 'active', group_id = 'bm9uZQ'");
    gone("bm9uZQ");
}

/// Until a group that this device came back to is confirmed, whoever let it in
/// may be the one that a removal was for: nothing is taken back.
#[tokio::test]
async fn nothing_is_taken_back_before_the_group_is_confirmed() {
    // When the group was made: its leaf has the certificate of that second.
    let clock = Arc::new(FakeClock::new(Duration::from_secs(1_796_216_536)));
    let (_dir, node, group) = node_on(clock, Arc::new(TokioTimer));
    let id = Identity::generate(&Rng::for_test("removals/peer")).unwrap();
    let peer = id.id();
    {
        let databases = node.databases().unwrap();
        let mut client = databases.client().lock().unwrap();
        client.keep_epoch_keys_for_testing(true);
        client.keep_leaf_keys_for_testing(true);
        client.list_resync_for_testing();
    }
    let (mut theirs, mut there) = core_member(&node, &group, &id);
    theirs.keep_epoch_keys_for_testing(true);
    theirs.keep_leaf_keys_for_testing(true);
    theirs.list_resync_for_testing();
    // Both leaves say that they take a re-sync.
    let out = there.update(&theirs).unwrap();
    there.confirm_pending_commit(&theirs, &out.msg_id).unwrap();
    let ours = in_core(&node, &group, |g, c| {
        g.process(c, &out.commit).unwrap();
        let ours = g.update(c).unwrap();
        g.confirm_pending_commit(c, &ours.msg_id).unwrap();
        ours
    });
    there.process(&theirs, &ours.commit).unwrap();
    // The peer goes on alone, and lets this device back in.
    let missed = there.update(&theirs).unwrap();
    there
        .confirm_pending_commit(&theirs, &missed.msg_id)
        .unwrap();
    let (asked, mailbox) = in_core(&node, &group, |g, c| {
        let own = agentconnect_core::identity::mailbox_id(&c.instance().public_key());
        (g.request_resync(c, 3600).unwrap(), own)
    });
    let opened = there.open_resync(&theirs, &mailbox, asked.epoch, &asked.ct);
    let answer = there
        .answer_resync(&theirs, &opened.unwrap().unwrap())
        .unwrap();
    in_core(&node, &group, |g, c| {
        c.join_resynced(g.group_id(), &answer.welcome.unwrap(), "k", b"")
            .unwrap();
    });
    in_core(&node, &group, |g, c| {
        g.note_removal(c, &peer, None).unwrap();
        assert!(g.unconfirmed(c).unwrap().is_some());
    });

    let body = Json::from(&json!({"identity": peer, "mailbox_id": null}));
    let taken = human(|h| node.withdraw_removal(h, &group, &body)).unwrap_err();
    assert_eq!(
        (taken.status, taken.code.as_str()),
        (409, "resync_unconfirmed")
    );
    let noted = in_core(&node, &group, |g, c| g.noted_removals(c).unwrap());
    assert_eq!(noted.len(), 1);
}
