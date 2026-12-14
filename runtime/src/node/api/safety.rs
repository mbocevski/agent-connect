//! `GET /v0/groups/{gid}/safety` (`Engine.safety_settings`, and the agent's
//! `AgentApi.safety`): a group's safety settings in force and its stored
//! overrides, over the node's store and its own safety policy (the
//! settings a tier group's profile clamps).
//!
//! The human reads any active group's. The agent reads only a group it
//! sees: one hidden from it (an approved knock's, before the knocker is in),
//! the restricted tier's, or one with no row answers as no such group, in
//! the words an inactive one gets, so the two can't be told apart.

use std::cell::RefCell;

use serde_json::{Map, Value};

use super::super::Node;
use super::super::events::{flags, hidden};
use super::{ApiError, Caller, refuse};
use crate::inbound::Failure;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::safety::{self, SafetyError, SafetyHost};
use crate::store::{groups, policy};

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
            if !matches!(caller, Caller::Human(_)) && hidden(flags(&*tx, group_id)?) {
                return Ok(Err(SafetyError::Refused(refuse(
                    404,
                    "not_found",
                    "no such active group",
                ))));
            }
            let host = SafetyView::new(self, tx);
            Ok(match caller {
                Caller::Human(proof) => safety::safety_settings(&host, proof, group_id),
                Caller::Agent => safety::agent_safety_settings(&host, group_id),
                Caller::Restricted => Err(SafetyError::Refused(refuse(
                    404,
                    "not_found",
                    "no such endpoint",
                ))),
            })
        })?;
        answered(answer)
    }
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
