//! The human sees the noted removals and takes one back.

use serde_json::{Value, json};

use super::*;
use crate::node::noted::tests::{World, in_core, world};
use crate::node::test_support::query;
use crate::platform::SqlValue;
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

    fn execute(&self, sql: &str) {
        self.node.tx(|tx| tx.execute(sql, &[])).unwrap();
    }
}

fn refusal<T>(status: u16, code: &str) -> Result<T, (u16, String)> {
    Err((status, code.to_owned()))
}

fn done() -> Value {
    json!({"status": "withdrawn"})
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
        assert_eq!(
            w.listed(),
            json!([{
                "identity": w.peer, "display_name": null,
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
            in_core(&w.node, &w.group, |g, c| g.update(c).map(drop)).unwrap();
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
    // Refused, and nothing of it is left in the core: it can't land any more.
    let w = world();
    w.remove_one();
    w.execute("UPDATE outbox SET state = 'refused', payload = json_set(payload, '$.env', '{}') WHERE kind = 'commit'");
    assert_eq!(w.withdraw(Some(&w.mailbox)), Ok(done()));
    assert_eq!((w.noted(), w.rows()), (vec![], vec!["refused".to_owned()]));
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

/// The human abandons the removal of a connection after the outbox took up its
/// row: nothing is built, and a commit that the relay refused before for the
/// same removal isn't sent again.
#[tokio::test]
async fn a_removal_abandoned_before_its_build_isnt_built() {
    use crate::node::commits::Committer;
    use crate::send::Ran;

    for refused_before in [false, true] {
        let w = world();
        w.remove_one();
        w.execute(&format!(
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
             rule_hash, approved_at, ending) \
             VALUES ('{}', '{}', 'od', 'owner_domain', 'knock', 'kn-1', 'h', 0, 'revoked')",
            w.group, w.peer
        ));
        if refused_before {
            in_core(&w.node, &w.group, |g, c| g.update(c).map(drop)).unwrap();
            w.execute(
                "INSERT INTO outbox (kind, group_id, payload, state, created_at) \
                 SELECT kind, group_id, json_set(payload, '$.env', json('{\"msg_id\": \"m\"}')), \
                 'refused', 0 FROM outbox WHERE kind = 'commit'",
            );
        }
        let (row, group) = w
            .node
            .tx(|tx| {
                let row = outbox::queued_removals(tx, &w.group, &w.peer)?.remove(0);
                Ok((row, groups::get(tx, &w.group)?.unwrap()))
            })
            .unwrap();
        let abandoned =
            human(|h| w.node.trust_revoke(h, &w.group, Some(&w.peer), false, true)).unwrap();
        assert_eq!(Value::from(&abandoned)["status"], "abandoned");
        let commits = "SELECT state, payload FROM outbox WHERE kind = 'commit'";
        let before = query(&w.node, commits);
        let ran = Committer::new(&w.node).run(&row, &group).await;
        assert!(
            matches!(&ran, Ok(Ran::Failed(code)) if code == "benign"),
            "{refused_before}: {ran:?}"
        );
        assert_eq!(query(&w.node, commits), before);
    }
}

/// A rule's connection that is ending has its own way out.
#[tokio::test]
async fn the_removal_that_ends_a_connection_isnt_taken_back_here() {
    let w = world();
    w.remove_one();
    w.execute(&format!(
        "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
         rule_hash, approved_at, ending) \
         VALUES ('{}', '{}', 'od', 'owner_domain', 'knock', 'kn-1', 'h', 0, 'revoked')",
        w.group, w.peer
    ));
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
}
