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
                let messages = self.held_list(|h| {
                    let mut shown = held::own_held_sends(h, |g| seen.contains(g))?;
                    h.with_senders(&mut shown)?;
                    Ok(shown)
                })?;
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
        for item in &mut waiting {
            crate::names::enrich_named_object(item, true);
        }
        let automatic = self.route(|t| {
            let host = ApiHost::new(t);
            let answer = connections::automatic(&host)
                .map_err(Stop::Storage)
                .and_then(|mut all| {
                    t.stored(|tx| {
                        for item in &mut all {
                            crate::names::enrich_named_object(item, true);
                            super::trust::enrich_verified_connection(tx, item, &me)?;
                        }
                        Ok(())
                    })
                    .map_err(|e| Stop::Storage(StorageError::Backend(e.reason)))?;
                    Ok(all)
                });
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
    use crate::platform::{FakeClock, ManualTimer, MemoryStorage, SqlValue, Storage as _};
    use std::sync::Arc;
    use std::time::Duration;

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

    /// A join request waits for the human for an hour, also if the clock is put
    /// back meanwhile: then it isn't listed, counted or approved any more. With a
    /// clock that is right it waits for the hour to the second.
    #[tokio::test]
    async fn a_clock_put_back_makes_no_join_request_wait_longer() {
        let secs = Duration::from_secs;
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = || Caller::Human(proof.admit("human token").unwrap());
        for back in [0, 1800, 40_000] {
            let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
            let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
            let (_dir, node, group) = crate::node::test_support::node_on(clock, timer);
            let node = Arc::new(node);
            node.start_knocks();
            let run = |sql: &str, params: &[SqlValue]| {
                node.tx(|tx| tx.execute(sql, params).map(drop)).unwrap();
            };
            let txt = |s: &str| SqlValue::Text(s.to_owned());
            let me = node.me();
            run("DELETE FROM approvals", &[]);
            let now = SqlValue::Integer(node.now_secs());
            run(
                "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, \
                 display_name, mailbox_id, received_at) \
                 VALUES ('r', 'i', ?, '', ?, 'J', 'mb', ?)",
                &[txt(&group), txt(&me), now.clone()],
            );
            run(
                "INSERT INTO inbox (sender, msg_id, state, received_at) \
                 VALUES ('mb', 'r', 'done', ?)",
                &[now],
            );
            let counted = || {
                let status = serde_json::Value::from(&node.status(&Caller::Agent).unwrap());
                status["pending_approvals"].as_i64()
            };
            node.count_running();
            node.timer.advance(secs(2000));
            node.count_running();
            node.timer.set_clock(node.timer.now() - secs(back));
            // Being approved for a while, and then not after all.
            run("UPDATE approvals SET status = 'approving'", &[]);
            node.count_running();
            run("UPDATE approvals SET status = 'pending'", &[]);
            let step = u64::from(back > 0);
            node.timer.advance(secs(1600 + step));
            assert_eq!(counted(), Some(1), "{back}");
            let listed = || {
                let list = serde_json::Value::from(&node.approvals_list(&human()).unwrap());
                list["approvals"].as_array().unwrap().len()
            };
            assert_eq!(listed(), 1, "{back}");
            node.timer.advance(secs(1));
            let Caller::Human(by) = human() else {
                unreachable!()
            };
            let refused = node.approve(&by, "r", None).unwrap_err();
            assert_eq!(refused.code, "expired", "{back}");
            assert!(refused.message.contains("1 hour"), "{}", refused.message);
            run("UPDATE approvals SET status = 'pending'", &[]);
            assert_eq!(counted(), Some(0), "{back}");
            run("UPDATE approvals SET status = 'pending'", &[]);
            assert_eq!(listed(), 0, "{back}");
        }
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

    #[tokio::test]
    async fn approvals_and_connections_include_short_id_and_clean_id_lookalike_names() {
        let (_dir, node, group) = crate::node::test_support::node();
        let node = Arc::new(node);
        node.start_knocks();
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = || proof.admit("human token").unwrap();
        let me = node.me();
        let want_short = crate::names::identity_short_id(&me).unwrap();
        let now = SqlValue::Integer(node.now_secs());
        let txt = |s: &str| SqlValue::Text(s.to_owned());
        node.tx(|tx| {
            tx.execute("DELETE FROM approvals", &[])?;
            tx.execute(
                "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, \
                 display_name, mailbox_id, received_at) VALUES ('r-lookalike', 'i', ?, '', ?, ?, 'mb', ?)",
                &[txt(&group), txt(&me), txt(&me), now.clone()],
            )?;
            tx.execute(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
                 rule_hash, approved_at, display_name) VALUES (?, ?, 'pinned', 'pinned', 'join', \
                 'r-auto', 'h', ?, 'cd59-3c15-df4c-cccc')",
                &[txt(&group), txt(&me), now],
            )
            .map(drop)
        })
        .unwrap();
        let listed =
            serde_json::Value::from(&node.approvals_list(&Caller::Human(human())).unwrap());
        assert_eq!(listed["approvals"][0]["short_id"], want_short);
        assert_eq!(listed["approvals"][0]["display_name"], "");
        assert_eq!(listed["automatic"][0]["short_id"], want_short);
        assert_eq!(listed["automatic"][0]["display_name"], "");

        let conns = serde_json::Value::from(&node.trust_connections(&human()).unwrap());
        assert_eq!(conns["connections"][0]["short_id"], want_short);
        assert_eq!(conns["connections"][0]["display_name"], "");
    }
}
