//! `GET /v0/approvals` (`ApiServer._list_approvals`): what waits for the
//! human's decision, and for the agent its own held sends only.
//!
//! The human's list is, in the Python's order: the held messages expired
//! first (a failing pass is logged by its kind and the list still
//! answers); the join requests, then the knocks waiting
//! (`Engine.approvals`: `join_approvals`, which expires the join requests
//! past their hour, then `KnockService.approvals`); the held messages with
//! those set aside (`held_messages(set_aside=True)`); and the connections
//! the standing rules made, live or ended within the audit retention
//! (`Engine.automatic`).
//!
//! The agent's (`AgentApi.approvals`) holds no join request and no peer's
//! held message: their sender, msg id and task would tell the agent what the
//! policy did (SPEC 10.2). Only its own held sends are listed, in the groups
//! it sees: never a restricted tier's group, which is the restricted agent's
//! alone (ADR-007 Decision 6), nor a hidden one.

use super::super::Node;
use super::super::holds::NodeHolds;
use super::hosts::ApiHost;
use super::{ApiError, Caller, Stop, internal, refuse};
use crate::approvals::{self, ApproveHost};
use crate::groups::GroupError;
use crate::held;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::rules::connections;
use crate::tokens::Human;
use crate::trust::Introduced;

/// The join requests' listing needs the time only: the list approves
/// nothing, so the rest of [`ApproveHost`] is never asked, and answers a
/// failure if it were.
struct Listing {
    now: i64,
}

impl ApproveHost for Listing {
    fn now(&self) -> i64 {
        self.now
    }

    fn rules_active(&self) -> bool {
        false
    }

    fn room(&self, _: &dyn Tx, _: &str) -> Result<Option<i64>, GroupError> {
        Err(GroupError::Failed(
            "the approvals list approves nothing".into(),
        ))
    }

    fn used_by(&self, _: &dyn Tx, _: Option<&str>) -> Result<Vec<Introduced>, StorageError> {
        Err(StorageError::Backend(
            "the approvals list approves nothing".into(),
        ))
    }

    fn withdraw_join(&self, _: &mut dyn Tx, _: &str, _: &str, _: &str) -> Result<(), StorageError> {
        Err(StorageError::Backend(
            "the approvals list approves nothing".into(),
        ))
    }

    fn wake_outbox(&self) {}
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `GET /v0/approvals`, for the human or for the agent (the module's
    /// docs).
    ///
    /// # Errors
    ///
    /// `404 not_found` for the restricted tier's agent, which the route
    /// doesn't let in; `501 not_ported` while the node has no knock
    /// service; `500 internal` for the store's failure.
    pub fn approvals_list(&self, caller: &Caller<'_>) -> Result<Json, ApiError> {
        match caller {
            Caller::Human(human) => self.humans_approvals(human),
            Caller::Agent => {
                // The groups the agent sees (`AgentApi._shown`): its held
                // sends in any other aren't its to list.
                let seen: std::collections::BTreeSet<String> = self
                    .api_tx(|tx| crate::store::groups::all(tx))?
                    .into_iter()
                    .filter(|g| !crate::store::groups::hidden(Some((g.hidden, g.tier))))
                    .map(|g| g.group_id)
                    .collect();
                let messages = self.held_list(|h| held::own_held_sends(h, |g| seen.contains(g)))?;
                Ok(Json::Object(vec![
                    ("approvals".into(), Json::Array(Vec::new())),
                    ("messages".into(), Json::Array(messages)),
                ]))
            }
            Caller::Restricted => Err(refuse(404, "not_found", "no such endpoint")),
        }
    }

    fn humans_approvals(&self, human: &Human<'_>) -> Result<Json, ApiError> {
        let messages = self.held_list(|h| {
            let mut shown = held::held_messages(h, human, None)?;
            h.marked(&mut shown)?;
            Ok(shown)
        })?;
        let now = self.now_secs();
        let me = self.me();
        let mut waiting =
            self.route(|t| {
                let mut tx = t.lend();
                let joins = approvals::join_approvals(&Listing { now }, &mut **tx, &me, human)
                    .map_err(|e| match e {
                        GroupError::Refused(e) => Stop::Refused(e),
                        GroupError::Failed(why) | GroupError::Corrupt(why) => {
                            Stop::Storage(StorageError::Backend(why))
                        }
                        GroupError::Locked => {
                            Stop::Storage(StorageError::Backend("keystore".into()))
                        }
                    });
                (joins, None)
            })?;
        match self.knock_approvals(human)? {
            Json::Array(knocks) => waiting.extend(knocks),
            _ => return Err(internal("knock approvals")),
        }
        let automatic = self.route(|t| {
            let host = ApiHost::new(t);
            let answer = connections::automatic(&host).map_err(Stop::Storage);
            (answer, host.seam())
        })?;
        Ok(Json::Object(vec![
            ("approvals".into(), Json::Array(waiting)),
            ("messages".into(), Json::Array(messages)),
            ("automatic".into(), Json::Array(automatic)),
        ]))
    }

    /// A held listing, after the held messages' expiry pass, as the held
    /// routes run it.
    fn held_list(
        &self,
        list: impl FnOnce(&NodeHolds<'_, '_, T, M>) -> Result<Vec<Json>, held::RouteError>,
    ) -> Result<Vec<Json>, ApiError> {
        self.held_route(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{MemoryStorage, Storage as _};

    /// The list's host answers the time and nothing it would need to
    /// approve: asked to approve, it fails rather than act.
    #[test]
    fn the_lists_host_approves_nothing() {
        let host = Listing { now: 7 };
        assert_eq!(host.now(), 7);
        assert!(!host.rules_active());
        host.wake_outbox();
        MemoryStorage::new()
            .transaction(|tx| {
                assert!(host.room(&*tx, "g").is_err());
                assert!(host.used_by(&*tx, None).is_err());
                assert!(host.withdraw_join(tx, "g", "i", "r").is_err());
                Ok(())
            })
            .unwrap();
    }

    /// What waits for the human isn't the restricted tier's agent's to read:
    /// to it there is no such endpoint.
    #[tokio::test]
    async fn the_restricted_tier_has_no_approvals_to_list() {
        let (_dir, node, _group) = crate::node::test_support::node();
        let refused = node.approvals_list(&Caller::Restricted).unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (404, "not_found"));
        assert!(node.approvals_list(&Caller::Agent).is_ok());
    }
}
