//! `GET /v0/groups/{gid}/safety` (`Engine.safety_settings`, and the agent's
//! `AgentApi.safety`): a group's safety settings in force and its stored
//! overrides, over the node's store and its own safety policy (the
//! settings a tier group's profile clamps).
//!
//! The human reads any active group's. The agent reads only a group it
//! sees: one hidden from it (an approved knock's, before the knocker is in),
//! the restricted tier's, or one with no row answers as no such group, in
//! the words an inactive one gets, so the two can't be told apart.
//!
//! `POST /v0/groups/{gid}/safety` (`Engine.update_safety`) changes them:
//! the human's only.

use std::cell::RefCell;

use serde_json::{Map, Value};

use super::super::Node;
use super::super::events::{flags, hidden};
use super::{ApiError, Caller, Stop, named, refuse};
use crate::inbound::Failure;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::safety::{self, SafetyError, SafetyHost};
use crate::store::{groups, policy};
use crate::tokens::Human;

/// The safety routes' host over one of the node's transactions.
pub(super) struct SafetyView<'a, 't, T: Transport, M: Timer> {
    node: &'a Node<T, M>,
    tx: RefCell<&'t mut dyn Tx>,
}

impl<'a, 't, T: Transport, M: Timer> SafetyView<'a, 't, T, M> {
    pub(super) fn new(node: &'a Node<T, M>, tx: &'t mut dyn Tx) -> Self {
        Self {
            node,
            tx: RefCell::new(tx),
        }
    }
}

fn failed(e: &StorageError) -> Failure {
    Failure::of_storage(e)
}

impl<T: Transport, M: Timer> SafetyHost for SafetyView<'_, '_, T, M> {
    fn group_active(&self, group_id: &str) -> Result<bool, Failure> {
        let tx = self.tx.borrow();
        Ok(groups::get(&**tx, group_id)
            .map_err(|e| failed(&e))?
            .is_some_and(|g| g.status == "active"))
    }

    fn settings(&self, group_id: &str) -> Result<Map<String, Value>, Failure> {
        let tx = self.tx.borrow();
        self.node
            .safety
            .settings(&**tx, group_id)
            .map(|s| s.as_json())
            .map_err(|_| failed(&StorageError::Backend("safety settings".into())))
    }

    fn overrides(&self, group_id: &str) -> Result<Map<String, Value>, Failure> {
        let tx = self.tx.borrow();
        policy::safety_overrides(&**tx, group_id).map_err(|e| failed(&e))
    }

    fn set_overrides(&self, group_id: &str, overrides: &Map<String, Value>) -> Result<(), Failure> {
        let mut tx = self.tx.borrow_mut();
        policy::set_safety_overrides(&mut **tx, group_id, overrides).map_err(|e| failed(&e))
    }

    fn agent_sees(&self, group_id: &str) -> Result<bool, Failure> {
        let tx = self.tx.borrow();
        Ok(!hidden(flags(&**tx, group_id).map_err(|e| failed(&e))?))
    }
}

fn answered(out: Result<Json, SafetyError>) -> Result<Json, ApiError> {
    out.map_err(|e| match e {
        SafetyError::Refused(e) => e,
        SafetyError::Failed(failure) => {
            tracing::warn!(reason = %failure.reason, "api_internal");
            refuse(500, "internal", "internal error")
        }
    })
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `GET /v0/groups/{gid}/safety`: the group's settings in force and its
    /// overrides, for the human, or for the agent where it sees the group.
    /// It writes nothing.
    ///
    /// # Errors
    ///
    /// `404 not_found` for a group that isn't active, or that the agent
    /// doesn't see; for the restricted tier's agent, which the route doesn't
    /// let in; or `500 internal`.
    pub fn safety_settings(&self, caller: &Caller<'_>, group_id: &str) -> Result<Json, ApiError> {
        let answer = self.api_tx(|tx| {
            let host = SafetyView::new(self, tx);
            Ok(match caller {
                Caller::Human(proof) => safety::safety_settings(&host, proof, group_id),
                Caller::Agent => safety::visible_to_agent(&host, group_id)
                    .and_then(|group| safety::agent_safety_settings(&host, &group)),
                Caller::Restricted => Err(SafetyError::Refused(refuse(
                    404,
                    "not_found",
                    "no such endpoint",
                ))),
            })
        })?;
        let mut answer = answered(answer)?;
        let senders = senders(&answer);
        if !senders.is_empty() {
            let known = self.api_tx(|tx| named::members(tx, group_id))?;
            named::say_no_effect(&mut answer, senders.iter().map(String::as_str), &known);
        }
        Ok(answer)
    }

    /// `POST /v0/groups/{gid}/safety` (`ApiServer._set_safety`,
    /// `Engine.update_safety`): change the active group's overrides with
    /// the body's `set` (`null` clears one), for one `sender` if it names
    /// one (its limits only). Answers what the read then shows. The change
    /// and its answer are one transaction: a refusal or a failure keeps
    /// nothing.
    ///
    /// # Errors
    ///
    /// `400 bad_request` for a `set` that isn't an object, a `sender` that
    /// isn't a string, or a change that fails its check; `404 not_found`
    /// for a group that isn't active; or `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    /// use agentconnect_runtime::pyjson::Json;
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>, body: &Json) {
    ///     let _ = node.update_safety("gA", body);
    /// }
    /// ```
    pub fn update_safety(
        &self,
        human: &Human<'_>,
        group_id: &str,
        body: &Json,
    ) -> Result<Json, ApiError> {
        let Some(Value::Object(changes)) = body.get("set").map(Value::from) else {
            return Err(refuse(400, "bad_request", "set must be an object"));
        };
        let sender = match body.get("sender") {
            None | Some(Json::Null) => None,
            Some(Json::String(s)) => Some(s.as_str()),
            Some(_) => return Err(refuse(400, "bad_request", "sender must be a string")),
        };
        self.route(|t| {
            let mut tx = t.lend();
            let answer = (|| {
                let known = named::members(&**tx, group_id)?;
                let before = Value::Object(policy::safety_overrides(&**tx, group_id)?);
                let host = SafetyView::new(self, &mut **tx);
                let mut answer = safety::update_safety(&host, human, group_id, &changes, sender)
                    .map_err(|e| match e {
                        SafetyError::Refused(e) => Stop::Refused(e),
                        SafetyError::Failed(failure) => {
                            Stop::Storage(StorageError::Backend(failure.reason))
                        }
                    })?;
                // What an earlier version stored for no identity can be cleared.
                let clears = changes.values().all(Value::is_null)
                    && sender.is_some_and(|s| !before["senders"][s].is_null());
                if !clears {
                    named::check(sender, &known, Some("sender"))?;
                }
                let senders = senders(&answer);
                named::say_no_effect(&mut answer, senders.iter().map(String::as_str), &known);
                if !clears {
                    named::say_unknown(&mut answer, sender, &known);
                }
                Ok(answer)
            })();
            (answer, None)
        })
    }
}

/// The senders an answer's overrides hold limits for.
fn senders(answer: &Json) -> Vec<String> {
    let overrides = answer.get("overrides").map_or(Value::Null, Value::from);
    overrides["senders"]
        .as_object()
        .map_or_else(Vec::new, |s| s.keys().cloned().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::test_support::node;
    use crate::platform::SqlValue;

    fn read(
        node: &crate::node::test_support::Native,
        caller: &Caller<'_>,
        g: &str,
    ) -> (u16, String) {
        match node.safety_settings(caller, g) {
            Ok(json) => (200, serde_json::Value::from(&json)["group_id"].to_string()),
            Err(e) => (e.status, e.message),
        }
    }

    fn flag(node: &crate::node::test_support::Native, column: &str, group: &str) {
        node.tx(|tx| {
            tx.execute(
                &format!("UPDATE groups SET {column} = 1 WHERE group_id = ?"),
                &[SqlValue::Text(group.into())],
            )
            .map(drop)
        })
        .unwrap();
    }

    /// The human reads any active group's settings; the agent only one it
    /// sees: a hidden or tier group answers as no such group, in the words
    /// an unknown one gets. The restricted tier's agent isn't let in.
    #[tokio::test]
    async fn the_agent_reads_only_a_group_it_sees() {
        let (_dir, node, group) = node();
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let gone = (404, "no such active group".to_owned());
        let shown = (200, format!("{group:?}"));
        assert_eq!(
            read(
                &node,
                &Caller::Human(proof.admit("human token").unwrap()),
                &group
            ),
            shown
        );
        assert_eq!(read(&node, &Caller::Agent, &group), shown);
        assert_eq!(read(&node, &Caller::Agent, "gNone"), gone);
        assert_eq!(
            read(
                &node,
                &Caller::Human(proof.admit("human token").unwrap()),
                "gNone"
            ),
            gone
        );
        assert_eq!(read(&node, &Caller::Restricted, &group).0, 404);
        flag(&node, "hidden", &group);
        assert_eq!(read(&node, &Caller::Agent, &group), gone);
        assert_eq!(
            read(
                &node,
                &Caller::Human(proof.admit("human token").unwrap()),
                &group
            ),
            shown
        );
        node.tx(|tx| {
            tx.execute("UPDATE groups SET hidden = 0, tier = 1", &[])
                .map(drop)
        })
        .unwrap();
        assert_eq!(read(&node, &Caller::Agent, &group), gone);
        assert_eq!(read(&node, &Caller::Restricted, &group).0, 404);
    }

    /// The node's host keeps the human's change, and the read shows it.
    #[tokio::test]
    async fn a_change_through_the_nodes_host_is_read_back() {
        let (_dir, node, group) = node();
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let changes: Map<String, Value> =
            serde_json::from_str(r#"{"max_message_bytes": 4096}"#).unwrap();
        node.api_tx(|tx| {
            let host = SafetyView::new(&node, tx);
            Ok(safety::update_safety(&host, &human, &group, &changes, None).map(drop))
        })
        .unwrap()
        .unwrap_or_else(|_| panic!("refused"));
        let got = serde_json::Value::from(&node.safety_settings(&Caller::Agent, &group).unwrap());
        assert_eq!(got["overrides"]["max_message_bytes"], 4096);
        assert_eq!(got["settings"]["max_message_bytes"], 4096);
    }

    fn human_token() -> crate::tokens::HumanDigest {
        crate::tokens::HumanDigest::for_tests("human token")
    }

    fn body(text: &str) -> Json {
        crate::pyjson::loads(text.as_bytes(), 64).unwrap()
    }

    fn rows(node: &crate::node::test_support::Native, sql: &str) -> Vec<Vec<SqlValue>> {
        crate::node::test_support::query(node, sql)
    }

    fn cell(v: &SqlValue) -> Value {
        match v {
            SqlValue::Null => Value::Null,
            SqlValue::Text(s) => Value::String(s.clone()),
            other => panic!("a column these routes don't write: {other:?}"),
        }
    }

    fn state(node: &crate::node::test_support::Native, sql: &str) -> Value {
        Value::Array(
            rows(node, sql)
                .iter()
                .map(|r| Value::Array(r.iter().map(cell).collect()))
                .collect(),
        )
    }

    fn sql_value(v: &Value) -> SqlValue {
        match v {
            Value::Null => SqlValue::Null,
            Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
            Value::String(s) => SqlValue::Text(s.clone()),
            other => panic!("a parameter the seed doesn't use: {other}"),
        }
    }

    fn answer(got: Result<Json, ApiError>) -> Value {
        match got {
            Ok(json) => serde_json::json!({ "ok": Value::from(&json) }),
            Err(e) => serde_json::json!({"status": e.status, "code": e.code, "message": e.message}),
        }
    }

    /// The change answers and stores as the Python's
    /// (`runtime-safety-update.json`), one call after another: each call's
    /// answer or refusal and the `group_safety` rows after it.
    #[tokio::test]
    async fn the_changes_answer_and_store_as_the_pythons() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/runtime-safety-update.json"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        // The bodies as written: a change's keys are checked in order.
        let ordered = crate::pyjson::loads(text.as_bytes(), 64).unwrap();
        let Some(Json::Array(ordered_steps)) = ordered.get("steps") else {
            panic!("no steps")
        };
        let (_dir, node, _) = node();
        node.tx(|tx| {
            for s in v["seed_sql"].as_array().unwrap() {
                let params: Vec<SqlValue> =
                    s[1].as_array().unwrap().iter().map(sql_value).collect();
                tx.execute(s[0].as_str().unwrap(), &params)?;
            }
            // Whom the recording sets limits for: no identity could be called
            // this, so it is taken for a member's only.
            for group in ["gA", "gB"] {
                let named = [group, "ac:v0:alice"].map(|s| SqlValue::Text(s.into()));
                tx.execute(
                    "INSERT INTO members (group_id, identity) VALUES (?, ?)",
                    &named,
                )?;
            }
            Ok(())
        })
        .unwrap();
        let proof = human_token();
        let human = proof.admit("human token").unwrap();
        let safety_rows = "SELECT group_id, settings FROM group_safety ORDER BY group_id";
        let (mut changed, mut refused) = (0, 0);
        for (i, (step, ordered_step)) in v["steps"]
            .as_array()
            .unwrap()
            .iter()
            .zip(ordered_steps)
            .enumerate()
        {
            let g = step["group_id"].as_str().unwrap();
            let body = ordered_step.get("body").unwrap();
            let at = format!("step {i}: {g} {}", step["body"]);
            let got = answer(node.update_safety(&human, g, body));
            assert_eq!(got, step["answer"], "{at}");
            if got.get("status").is_some() {
                refused += 1;
            } else {
                changed += 1;
            }
            assert_eq!(state(&node, safety_rows), step["state"], "{at}");
        }
        assert!(
            changed > 3 && refused > 8,
            "{changed} changes, {refused} refusals"
        );
    }

    /// The change's answer is what a read of the group's settings shows
    /// right after it.
    #[tokio::test]
    async fn a_change_answers_what_the_read_then_shows() {
        let (_dir, node, group) = node();
        let me = node.me();
        let proof = human_token();
        let human = proof.admit("human token").unwrap();
        let changed = node
            .update_safety(
                &human,
                &group,
                &body(r#"{"set": {"max_message_bytes": 2048, "transcript": true}}"#),
            )
            .unwrap();
        let per_sender = node
            .update_safety(
                &human,
                &group,
                &body(&format!(
                    r#"{{"set": {{"sender_per_minute": 3}}, "sender": "{me}"}}"#
                )),
            )
            .unwrap();
        let read = node
            .safety_settings(&Caller::Human(proof.admit("human token").unwrap()), &group)
            .unwrap();
        assert_eq!(per_sender, read);
        assert_ne!(changed, read, "the second change shows");
        let read = Value::from(&read);
        assert_eq!(read["overrides"]["max_message_bytes"], 2048);
        assert_eq!(read["overrides"]["senders"][&me]["sender_per_minute"], 3);
    }

    /// A store that fails after the change was written answers 500 and
    /// keeps nothing of it: the route's one transaction rolls back.
    #[tokio::test]
    async fn a_store_that_fails_after_the_change_keeps_nothing() {
        let (_dir, node, group) = node();
        let proof = human_token();
        let human = proof.admit("human token").unwrap();
        node.update_safety(
            &human,
            &group,
            &body(r#"{"set": {"max_message_bytes": 2048}}"#),
        )
        .unwrap();
        let sql = "SELECT group_id, settings FROM group_safety ORDER BY group_id";
        let before = rows(&node, sql);
        // The write goes through; the read of the answer after it can't
        // parse what it finds.
        node.tx(|tx| {
            tx.execute(
                "CREATE TRIGGER spoil AFTER UPDATE OF settings ON group_safety \
                 WHEN NEW.settings <> 'spoilt' \
                 BEGIN UPDATE group_safety SET settings = 'spoilt'; END",
                &[],
            )
            .map(drop)
        })
        .unwrap();
        let refused = node
            .update_safety(&human, &group, &body(r#"{"set": {"transcript": true}}"#))
            .unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (500, "internal"));
        assert_eq!(rows(&node, sql), before, "rolled back");
    }

    /// Only the human reaches the changes: the agent's token isn't admitted
    /// to a human route, so it has no [`Human`] to call them with (and a
    /// call without one doesn't compile: the methods' doc tests).
    #[tokio::test]
    async fn the_agents_token_cant_reach_the_changes() {
        let (dir, node, _) = node();
        let agent =
            std::fs::read_to_string(dir.path().join(crate::tokens::API_TOKEN_FILE)).unwrap();
        let presented = crate::tokens::Presented::new(agent.trim().to_owned());
        let access = super::super::Access {
            human: true,
            restricted: false,
        };
        let peer = super::super::Peer {
            restricted_socket: false,
            human_allowed: true,
            restricted_allowed: false,
        };
        let refused = node.admit(Some(&presented), access, peer).unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (403, "human_only"));
    }

    /// A store the read can't use answers 500.
    #[tokio::test]
    async fn a_read_the_store_cant_give_is_a_failure() {
        let (_dir, node, group) = node();
        node.tx(|tx| tx.execute("DROP TABLE group_safety", &[]).map(drop))
            .unwrap();
        assert_eq!(read(&node, &Caller::Agent, &group).0, 500);
        node.tx(|tx| tx.execute("DROP TABLE groups", &[]).map(drop))
            .unwrap();
        assert_eq!(read(&node, &Caller::Agent, &group).0, 500);
    }
}
