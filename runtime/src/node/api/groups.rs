//! `GET /v0/groups` (`Engine.list_groups`, and the agent's
//! `AgentApi.list_groups`): every group this instance holds, with its
//! members count, whether it is out of sync, and whether it is stale now
//! (SPEC 9.5).
//!
//! The human sees every group. The agent sees the groups it may: never an
//! approved knock's group before the knocker is in (hidden), nor the
//! restricted tier's. The restricted tier's agent sees its tier groups only,
//! once each is its (ADR-007 Decision 6).

use super::super::Node;
use super::super::events::{hidden, restricted};
use super::{ApiError, Caller};
use crate::freshness::{self, FreshRead};
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::Json;

/// Who asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Viewer {
    /// The human: every group.
    Human,
    /// The main agent: the groups it sees.
    Agent,
    /// The restricted tier's agent: its tier groups.
    Restricted,
}

/// The groups list (`{groups: [...]}`), for `viewer`. It leaves out what
/// `viewer` doesn't see before it reads anything more of a group, so a
/// group's freshness that can't be read fails the list only for a caller
/// who sees the group. The Python reads every group's first, so its agent's
/// list fails on a hidden group's: the node's answer depends on nothing the
/// caller can't see.
///
/// # Errors
///
/// The store's, also for a stored freshness policy or state this runtime
/// wouldn't write.
pub fn list(host: &dyn FreshRead, viewer: Viewer) -> Result<Json, StorageError> {
    let mut listed = Vec::new();
    for g in host.groups()? {
        let flags = Some((g.hidden, g.tier));
        let shown = match viewer {
            Viewer::Human => true,
            Viewer::Agent => !hidden(flags),
            Viewer::Restricted => restricted(flags),
        };
        if shown {
            let stale = freshness::is_stale(host, &g)?;
            let members = host.members(&g.group_id)?.len();
            listed.push(Json::Object(vec![
                ("group_id".into(), Json::String(g.group_id)),
                ("name".into(), Json::String(g.name)),
                ("status".into(), Json::String(g.status)),
                ("epoch".into(), Json::Number(g.epoch.into())),
                ("members".into(), Json::Number(members.into())),
                ("out_of_sync".into(), Json::Bool(g.out_of_sync)),
                ("stale".into(), Json::Bool(stale)),
            ]));
        }
    }
    Ok(Json::Object(vec![("groups".into(), Json::Array(listed))]))
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `GET /v0/groups`, for the human, the agent or the restricted tier's
    /// agent ([`list`]). It writes nothing.
    ///
    /// # Errors
    ///
    /// `500 internal`.
    pub fn list_groups(&self, caller: &Caller<'_>) -> Result<Json, ApiError> {
        let viewer = match caller {
            Caller::Human(_) => Viewer::Human,
            Caller::Agent => Viewer::Agent,
            Caller::Restricted => Viewer::Restricted,
        };
        self.api_tx(|tx| list(&self.fresh_view(&*tx), viewer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::test_support::node;

    /// The node lists its groups for each caller from its own store: the
    /// test node's one group is the human's and the agent's, and isn't the
    /// restricted tier's.
    #[tokio::test]
    async fn the_node_lists_its_groups_for_each_caller() {
        let (_dir, node, group) = node();
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let ids = |caller: &Caller<'_>| -> Vec<String> {
            let got = serde_json::Value::from(&node.list_groups(caller).unwrap());
            got["groups"]
                .as_array()
                .unwrap()
                .iter()
                .map(|g| g["group_id"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(ids(&Caller::Human(human)), std::slice::from_ref(&group));
        assert_eq!(ids(&Caller::Agent), [group]);
        assert_eq!(ids(&Caller::Restricted), Vec::<String>::new());
    }

    /// A hidden group whose freshness can't be read fails the human's list,
    /// who sees it, and leaves the agent's working: the agent's answer
    /// depends on nothing it can't see (the Python's fails both).
    #[tokio::test]
    async fn a_hidden_groups_unreadable_freshness_leaves_the_agents_list_working() {
        let (_dir, node, group) = node();
        node.tx(|tx| {
            tx.execute(
                r#"INSERT INTO groups (group_id, name, purpose, policy, adapter, created_at,
                   last_own_commit_at, hidden)
                   VALUES ('gHidden', 'h', '', '{"freshness": 5}', 'none', 0, 0, 1)"#,
                &[],
            )
            .map(drop)
        })
        .unwrap();
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let refused = node.list_groups(&Caller::Human(human)).unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (500, "internal"));
        let got = serde_json::Value::from(&node.list_groups(&Caller::Agent).unwrap());
        assert_eq!(got["groups"][0]["group_id"], group.as_str());
        assert_eq!(got["groups"].as_array().unwrap().len(), 1);
    }

    /// A store the list can't read answers 500.
    #[tokio::test]
    async fn a_list_the_store_cant_read_is_a_failure() {
        let (_dir, node, _group) = node();
        node.tx(|tx| tx.execute("DROP TABLE members", &[]).map(drop))
            .unwrap();
        let refused = node.list_groups(&Caller::Agent).unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (500, "internal"));
    }
}
