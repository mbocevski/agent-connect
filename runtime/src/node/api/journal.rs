//! The human's reads of what the daemon kept: the audit log
//! (`GET /v0/audit`) and a group's transcript
//! (`GET /v0/groups/{gid}/transcript`), as the Python's `ApiServer._audit`
//! and `Engine.transcript` answer them. Each takes the human's proof, so no
//! agent path reaches them.

use super::super::Node;
use super::{ApiError, refuse};
use crate::errors::status_for;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::{groups, policy};
use crate::tokens::Human;

/// How many rows a read answers at most (the store's `limit`).
const PAGE: i64 = 200;

/// The audit read's answer (`{audit, suppressed}`), read through `tx`.
///
/// # Errors
///
/// The store's.
pub fn audit(tx: &dyn Tx, group_id: Option<&str>, after: i64) -> Result<Json, StorageError> {
    Ok(Json::Object(vec![
        (
            "audit".into(),
            Json::Array(policy::audit(tx, group_id, after, PAGE)?),
        ),
        (
            "suppressed".into(),
            Json::Array(policy::audit_suppressed(tx, group_id)?),
        ),
    ]))
}

/// The transcript read's answer (`{transcript, untrusted: true}`) of an
/// active group, read through `tx`; `None` for a group that isn't active.
///
/// # Errors
///
/// The store's.
pub fn transcript(tx: &dyn Tx, group_id: &str, after: i64) -> Result<Option<Json>, StorageError> {
    if groups::get(tx, group_id)?.is_none_or(|g| g.status != "active") {
        return Ok(None);
    }
    Ok(Some(Json::Object(vec![
        (
            "transcript".into(),
            Json::Array(policy::transcript(tx, group_id, after, PAGE)?),
        ),
        ("untrusted".into(), Json::Bool(true)),
    ])))
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `GET /v0/audit`: the audit's rows after `after`, of `group_id` or of
    /// every group, at most 200, and the security rows counted instead of
    /// kept (`{audit, suppressed}`).
    ///
    /// # Errors
    ///
    /// `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.audit(None, 0);
    /// }
    /// ```
    pub fn audit(
        &self,
        _human: &Human<'_>,
        group_id: Option<&str>,
        after: i64,
    ) -> Result<Json, ApiError> {
        self.api_tx(|tx| audit(&*tx, group_id, after))
    }

    /// `GET /v0/groups/{gid}/transcript` (`Engine.transcript`): the active
    /// group's transcript after `after`, at most 200 entries, marked
    /// untrusted (`{transcript, untrusted: true}`): what peers sent is theirs.
    ///
    /// # Errors
    ///
    /// `404 not_found` for a group that isn't active, or `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.transcript("gA", 0);
    /// }
    /// ```
    pub fn transcript(
        &self,
        _human: &Human<'_>,
        group_id: &str,
        after: i64,
    ) -> Result<Json, ApiError> {
        self.api_tx(|tx| transcript(&*tx, group_id, after))?
            .ok_or_else(|| refuse(status_for("not_found"), "not_found", "no such active group"))
    }
}

#[cfg(test)]
mod tests {
    use crate::node::test_support::node;
    use crate::platform::SqlValue;

    /// The node's reads answer through its own store: the fixture's audit
    /// rows, none for another group, and the test node's group's transcript; a group that isn't active, or a
    /// store that can't be read, is refused.
    #[tokio::test]
    async fn the_node_reads_its_journal_for_the_human() {
        let (_dir, node, group) = node();
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let audit = serde_json::Value::from(&node.audit(&human, None, 0).unwrap());
        assert_eq!(audit["suppressed"], serde_json::json!([]));
        let rows = audit["audit"].as_array().unwrap();
        assert!(
            !rows.is_empty() && rows.iter().all(|r| r["seq"].is_i64()),
            "{audit}"
        );
        let elsewhere = serde_json::Value::from(&node.audit(&human, Some("gNone"), 0).unwrap());
        assert_eq!(
            elsewhere,
            serde_json::json!({"audit": [], "suppressed": []})
        );
        let transcript = serde_json::Value::from(&node.transcript(&human, &group, 0).unwrap());
        assert_eq!(
            transcript,
            serde_json::json!({"transcript": [], "untrusted": true})
        );
        let gone = node.transcript(&human, "gNone", 0).unwrap_err();
        assert_eq!(
            (gone.status, gone.message.as_str()),
            (404, "no such active group")
        );
        node.tx(|tx| {
            tx.execute(
                "UPDATE groups SET status = 'left' WHERE group_id = ?",
                &[SqlValue::Text(group.clone())],
            )
            .map(drop)
        })
        .unwrap();
        assert_eq!(node.transcript(&human, &group, 0).unwrap_err().status, 404);
        node.tx(|tx| tx.execute("DROP TABLE audit", &[]).map(drop))
            .unwrap();
        assert_eq!(node.audit(&human, None, 0).unwrap_err().status, 500);
    }
}
