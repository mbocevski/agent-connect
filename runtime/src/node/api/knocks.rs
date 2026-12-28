//! The local API's knock routes on the node (`/v0/listings/search`,
//! `/v0/knocks/inspect`, `/v0/knocks`, `/v0/trust/claim-domain`), each
//! read as the Python server's handler reads it ([`crate::knocks::routes`])
//! and answered by the node's knocker.
//!
//! Who reaches them is the route table's: the claim routes are the human's
//! alone (their methods take [`Human`]), the others either token's. An
//! agent's knock is refused `403 human_only` where `knock.agent_may_knock`
//! is off, and wherever it names an owner domain.

use std::sync::Arc;

use serde_json::Value;

use super::{Caller, internal, not_ported};
use agentconnect_core::identity::parse_identity;

use crate::errors::ApiError;
use crate::json_object;
use crate::knocks::LookupError;
use crate::knocks::routes::{self, Who};
use crate::node::Node;
use crate::node::knocker::KnockerPort;
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::Json;
use crate::store::knockers;
use crate::tokens::Human;
use crate::trust::identity_fingerprint;

/// The port the knock routes wait for while the node's knocker isn't
/// started.
const KNOCKER: &str = "knocker";

/// The port the knock half of the approvals waits for while the node's
/// knock service isn't started.
const OWNER_KNOCKS: &str = "knocks";

fn looked_up(e: LookupError) -> ApiError {
    match e {
        LookupError::Api(e) => e,
        LookupError::Storage(_) => internal("StorageError"),
    }
}

fn stored(_: StorageError) -> ApiError {
    internal("StorageError")
}

/// Who the route's caller is, for a route either token reaches. The
/// restricted tier's agent reaches none of them (its admission refuses it
/// first); here it is refused as an unknown route all the same.
fn who<'c, 'r>(caller: &'c Caller<'r>) -> Result<(Who, Option<&'c Human<'r>>), ApiError> {
    match caller {
        Caller::Human(human) => Ok((Who::Human, Some(human))),
        Caller::Agent => Ok((Who::Agent, None)),
        Caller::Restricted => Err(ApiError::new(404, "not_found", "no such endpoint")),
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    fn knocker_port(&self) -> Result<Arc<dyn KnockerPort>, ApiError> {
        self.knocking
            .knocker
            .get()
            .cloned()
            .ok_or_else(|| not_ported(KNOCKER))
    }

    /// `POST /v0/listings/search` (`_listings_search`): a pinned
    /// directory's summary of the listings it found, `untrusted`.
    ///
    /// # Errors
    ///
    /// `400 bad_request` for a body field of the wrong type; the search's
    /// own refusals; `500 internal` for the store's failure.
    pub async fn listings_search(
        &self,
        caller: &Caller<'_>,
        body: &Json,
    ) -> Result<Json, ApiError> {
        who(caller)?;
        let search = routes::search(body)?;
        let port = self.knocker_port()?;
        let found = port.search(&search).await.map_err(looked_up)?;
        Ok(Json::from(&found))
    }

    /// `POST /v0/knocks/inspect` (`_knock_inspect`): a listing, checked as
    /// a knock would check it, its text marked `untrusted`.
    ///
    /// # Errors
    ///
    /// `400 bad_request` for a body field of the wrong type; the check's
    /// own refusals; `500 internal` for the store's failure.
    pub async fn knock_inspect(&self, caller: &Caller<'_>, body: &Json) -> Result<Json, ApiError> {
        who(caller)?;
        let inspect = routes::inspect(body)?;
        let port = self.knocker_port()?;
        let shown = port.inspect(&inspect).await.map_err(looked_up)?;
        Ok(Json::from(&shown))
    }

    /// `POST /v0/knocks` (`_knock`): knock on a listing, with either
    /// token.
    ///
    /// # Errors
    ///
    /// `400 bad_request` for a body field of the wrong type; `403
    /// human_only` for the agent where `knock.agent_may_knock` is off or
    /// for an owner domain it names; the knock's own refusals; `500
    /// internal` for the store's failure.
    pub async fn knock(&self, caller: &Caller<'_>, body: &Json) -> Result<Json, ApiError> {
        let (who, human) = who(caller)?;
        let knock = routes::knock(who, body)?;
        let port = self.knocker_port()?;
        port.knock(human, &knock).await.map_err(looked_up)
    }

    /// `GET /v0/listing` (`_listing_status`): the runtime's listing, if it
    /// has one, as the listing manager shows it (the one it holds, else the
    /// latest, with its door; no door key is read), with either token. On a
    /// listing, the human's token also gets the pending knocks and how many
    /// knocks were dropped (`knocks::routes::listing_status`). A knock
    /// service that never started dropped none.
    ///
    /// # Errors
    ///
    /// `404 not_found` for the restricted tier's agent; `500 internal` for
    /// the store's failure.
    pub fn listing_status(&self, caller: &Caller<'_>) -> Result<Json, ApiError> {
        let (who, _) = who(caller)?;
        let me = self.me();
        let fingerprint =
            crate::trust::identity_fingerprint(&me).map_err(|_| internal("IdentityError"))?;
        let now = self.now_secs();
        // The pending count is the human's alone: an agent's request reads
        // no knock row at all.
        let (rows, doors, pending) = self
            .tx(|tx| {
                Ok((
                    crate::store::listings::all(tx)?,
                    crate::store::doors::of(tx, None, None)?,
                    match who {
                        Who::Human => crate::store::knocks::count_in_state(tx, "pending")?,
                        Who::Agent => 0,
                    },
                ))
            })
            .map_err(|_| internal("StorageError"))?;
        let status = crate::listing::plan::status(
            &rows,
            |r| {
                doors
                    .iter()
                    .filter(|d| d.directory == r.directory && d.name == r.name)
                    .cloned()
                    .collect()
            },
            &me,
            &fingerprint,
            now,
        );
        let dropped = self.owner_knocks().map_or(0, |k| k.dropped());
        Ok(status_in_order(&routes::listing_status(
            status, who, pending, dropped,
        )))
    }

    /// `GET /v0/knocks` (`_knocks`): this runtime's own knocks, with
    /// either token. What they knocked on is the listing owner's text, so
    /// `untrusted`.
    ///
    /// # Errors
    ///
    /// `500 internal` for the store's failure.
    pub fn knocks(&self, caller: &Caller<'_>) -> Result<Json, ApiError> {
        who(caller)?;
        let knocks = self.knocker_port()?.knocks().map_err(stored)?;
        Ok(Json::Object(vec![
            ("knocks".into(), knocks),
            ("untrusted".into(), Json::Bool(true)),
        ]))
    }

    /// `GET /v0/trust/claim-domain` (`_claimed_domain`): the owner domain
    /// the knocks claim, or `null`. The human's alone; the agent can't call
    /// it:
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.claimed_domain();
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// `500 internal` for the store's failure.
    pub fn claimed_domain(&self, human: &Human<'_>) -> Result<Json, ApiError> {
        let claimed: Value = self.knocker_port()?.claimed_domain(human).map_err(stored)?;
        Ok(Json::from(&claimed))
    }

    /// `POST /v0/trust/claim-domain` (`_claim_domain`): claim an owner
    /// domain on every knock from now on (`domain`; `null` stops). The
    /// human's alone; the agent can't call it:
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    /// use agentconnect_runtime::pyjson::Json;
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>, body: &Json) {
    ///     let _ = node.claim_domain(body);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// `400 bad_request` for a body that isn't `domain` alone, a string or
    /// `null`, or a domain that can't be an owner domain; `500 internal`
    /// for the store's failure.
    pub fn claim_domain(&self, human: &Human<'_>, body: &Json) -> Result<Json, ApiError> {
        let domain = routes::claim(body)?;
        let claimed = self
            .knocker_port()?
            .claim_domain(human, domain.as_deref())
            .map_err(looked_up)?;
        Ok(Json::from(&claimed))
    }

    fn owner_knock_port(&self) -> Result<Arc<dyn crate::node::knocks::KnockPort>, ApiError> {
        self.owner_knocks()
            .cloned()
            .ok_or_else(|| not_ported(OWNER_KNOCKS))
    }

    /// Whether `request_id` is a knock request (`Engine.approve`'s and
    /// `reject`'s test: a row in any state), so the approvals route takes
    /// the knock half rather than the join's.
    fn is_knock_request(&self, request_id: &str) -> Result<bool, ApiError> {
        self.api_tx(|tx| Ok(crate::store::knocks::get(tx, request_id)?.is_some()))
    }

    /// The knock half of `GET /v0/approvals` (`knocks.approvals()`): the
    /// knocks waiting for the human's decision. The route answers the join
    /// requests first, then these, as `Engine.approvals` does. The human's
    /// alone:
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.knock_approvals();
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// `500 internal` for the store's failure.
    pub fn knock_approvals(&self, human: &Human<'_>) -> Result<Json, ApiError> {
        let waiting = self
            .owner_knock_port()?
            .approvals(human)
            .map_err(|f| internal(&f.reason))?;
        Ok(Json::Array(waiting))
    }

    /// The knock half of `POST /v0/approvals/{rid}/approve`
    /// (`Engine.approve`'s knock branch): `None` when `request_id` is no
    /// knock request, so the route takes the join's. The knock's new group
    /// is created in the core and the store, its frame and the knocker's
    /// Add queued for the outbox, the request `approving`. The human's
    /// alone:
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.knock_approve("kn-1", None);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// The approval's refusals (`404 not_found` for no such waiting knock,
    /// `409 expired` for a lapsed one, `400 bad_request` for a purpose that
    /// isn't one line or a group the core refused); `501 not_ported`
    /// before the knock service started; `500 internal` for the store's
    /// failure.
    pub fn knock_approve(
        &self,
        human: &Human<'_>,
        request_id: &str,
        purpose: Option<&str>,
    ) -> Result<Option<Json>, ApiError> {
        if !self.is_knock_request(request_id)? {
            return Ok(None);
        }
        match self.owner_knock_port()?.approve(human, request_id, purpose) {
            Ok(done) => Ok(Some(done)),
            Err(crate::knocks::owner::OwnerError::Api(e)) => Err(e),
            Err(crate::knocks::owner::OwnerError::Failed(f)) => Err(internal(&f.reason)),
        }
    }

    /// The knock half of `POST /v0/approvals/{rid}/reject`
    /// (`Engine.reject`'s knock branch): `None` when `request_id` is no
    /// knock request, so the route takes the join's. Neither peer is told.
    /// The human's alone:
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.knock_reject("kn-1");
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// `404 not_found` for a knock no longer waiting; `500 internal` for
    /// the store's failure.
    pub fn knock_reject(
        &self,
        human: &Human<'_>,
        request_id: &str,
    ) -> Result<Option<Json>, ApiError> {
        if !self.is_knock_request(request_id)? {
            return Ok(None);
        }
        match self.owner_knock_port()?.reject(human, request_id) {
            Ok(done) => Ok(Some(Json::from(&done))),
            Err(crate::knocks::owner::OwnerError::Api(e)) => Err(e),
            Err(crate::knocks::owner::OwnerError::Failed(f)) => Err(internal(&f.reason)),
        }
    }

    /// `GET /v0/trust/blocks`: the identities the human blocks, and those that
    /// are paused after a rejected or lapsed knock. **The human's only.**
    ///
    /// # Errors
    ///
    /// `500 internal`.
    pub fn blocks(&self, _human: &Human<'_>) -> Result<Json, ApiError> {
        let now = self.now_secs();
        let all = self.api_tx(|tx| knockers::refused(tx, now))?;
        let shown = all.iter().map(|k| {
            let fingerprint = identity_fingerprint(&k.identity).unwrap_or_default();
            let paused = (k.paused_until > now).then_some(k.paused_until);
            json_object! {
                "identity": k.identity.as_str(),
                "fingerprint": fingerprint.as_str(),
                "blocked_at": k.blocked_at.map_or(Json::Null, Json::from),
                "paused_until": paused.map_or(Json::Null, Json::from),
                "rejected": k.rejected,
                "lapsed": k.lapsed,
            }
        });
        Ok(json_object! {"blocks": Json::Array(shown.collect())})
    }

    /// `POST /v0/trust/blocks` ([`crate::knocks::owner::OwnerKnocks::block`]).
    /// **The human's only.**
    ///
    /// # Errors
    ///
    /// `400 bad_request` for what can't be blocked, or `500 internal`.
    pub fn block(&self, human: &Human<'_>, identity: &str) -> Result<Json, ApiError> {
        self.owner_knock_port()?
            .block(human, identity)
            .map_err(|e| match e {
                crate::knocks::owner::OwnerError::Api(e) => e,
                crate::knocks::owner::OwnerError::Failed(f) => internal(&f.reason),
            })
    }

    /// `DELETE /v0/trust/blocks/{identity}`: its block and its pause end, and
    /// what was counted is forgotten. **The human's only.**
    ///
    /// # Errors
    ///
    /// `400 bad_request` for what isn't an identity, `404 not_found` for one that
    /// is neither blocked nor remembered, or `500 internal`.
    pub fn unblock(&self, _human: &Human<'_>, identity: &str) -> Result<Json, ApiError> {
        if parse_identity(identity).is_err() {
            return Err(ApiError::new(400, "bad_request", knockers::NOT_AN_IDENTITY));
        }
        if self.api_tx(|tx| knockers::unblock(tx, identity))? {
            Ok(json_object! {"identity": identity})
        } else {
            let why = "that identity is neither blocked nor paused";
            Err(ApiError::new(404, "not_found", why))
        }
    }
}

/// The listing's status with its keys in the Python's order
/// (`ListingManager.status`, and the human's counts after them): the plan
/// builds it as a map, which sorts them.
fn status_in_order(status: &serde_json::Value) -> Json {
    const LISTING: [&str; 17] = [
        "directory",
        "name",
        "url",
        "state",
        "seq",
        "published_at",
        "identity",
        "fingerprint",
        "door",
        "doors_open",
        "token",
        "owner_domain",
        "owner_state",
        "last_error",
        "retrying",
        "pending_knocks",
        "knocks_dropped",
    ];
    let ordered = |v: &serde_json::Value, keys: &[&str]| -> Json {
        let Some(object) = v.as_object() else {
            return Json::from(v);
        };
        let mut out: Vec<(String, Json)> = keys
            .iter()
            .filter_map(|k| object.get(*k).map(|x| ((*k).to_owned(), Json::from(x))))
            .collect();
        for (k, x) in object {
            if !keys.contains(&k.as_str()) {
                out.push((k.clone(), Json::from(x)));
            }
        }
        Json::Object(out)
    };
    let Some(listing) = status.get("listing").filter(|l| l.is_object()) else {
        return Json::from(status);
    };
    let mut shown = ordered(listing, &LISTING);
    if let Json::Object(members) = &mut shown {
        for (k, v) in members.iter_mut() {
            let keys: &[&str] = match k.as_str() {
                "door" => &["expires_at", "renews_at", "expiring"],
                "token" => &["expires_at", "warn_at"],
                "retrying" => &["since", "code"],
                // Kept as `json.dumps({"code": ..., "at": ...})` wrote it.
                "last_error" => &["code", "at"],
                _ => continue,
            };
            *v = ordered(&listing[k.as_str()], keys);
        }
    }
    Json::Object(vec![("listing".into(), shown)])
}

#[cfg(test)]
mod tests {
    //! The knock half of the approvals routes, on the node's knock service.

    use std::sync::Arc;

    use agentconnect_core::rng::Rng;

    use crate::node::test_support::{Native, node};
    use crate::platform::{SqlValue, Storage as _};
    use crate::pyjson::Json;
    use crate::tokens::HumanDigest;

    /// A lookup's store failure answers `500 internal`, never the store's
    /// text; its own refusal is the answer as it is.
    #[test]
    fn a_lookups_store_failure_is_internal() {
        use crate::knocks::LookupError;
        use crate::platform::StorageError;
        let failed = super::looked_up(LookupError::Storage(StorageError::Backend(
            "disk detail".into(),
        )));
        assert_eq!(
            (failed.status, failed.code.as_str(), failed.message.as_str()),
            (500, "internal", "internal error")
        );
        let refused = crate::errors::ApiError::new(404, "not_found", "no such listing");
        assert_eq!(super::looked_up(LookupError::Api(refused.clone())), refused);
    }

    fn execute(node: &Native, sql: &str, params: &[SqlValue]) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute(sql, params))
            .unwrap();
    }

    fn status(node: &Native) -> SqlValue {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query("SELECT status FROM knock_requests", &[]))
            .unwrap()[0][0]
            .clone()
    }

    /// A knock waiting for the human, from a real identity.
    fn waiting() -> (tempfile::TempDir, Arc<Native>) {
        let (dir, node, _group) = node();
        let node = Arc::new(node);
        let knocker = agentconnect_core::Identity::generate(&Rng::for_test("api-knocks"))
            .unwrap()
            .id();
        let now = node.now_secs();
        execute(
            &node,
            "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, \
             identity, mailbox_id, kp_ref, display_name, ts, lapses_at, received_at, status, \
             knock) VALUES ('kn-1', 'k-1', 'door-a', 'directory.example.org', 'alice', ?, \
             'mb-k', 'kp-1', 'Knocker', ?, ?, ?, 'pending', x'09')",
            &[
                SqlValue::Text(knocker),
                SqlValue::Integer(now - 5),
                SqlValue::Integer(now + 3_600),
                SqlValue::Integer(now),
            ],
        );
        node.start_knocks();
        (dir, node)
    }

    /// An id no knock has is the join's: each knock-half method says so,
    /// and touches nothing.
    #[test]
    fn a_request_that_is_no_knock_is_left_to_the_joins() {
        let (_dir, node) = waiting();
        let digest = HumanDigest::for_tests("t");
        let human = digest.admit("t").unwrap();
        assert_eq!(node.knock_approve(&human, "jr-1", None), Ok(None));
        assert_eq!(node.knock_reject(&human, "jr-1"), Ok(None));
        // A join's request id is its message's random id, which can start
        // as a knock's does: the stored knocks decide, not the prefix.
        assert_eq!(
            node.knock_approve(&human, "kn-Xq3vT0mZr7aYb2Lc9dEfg", None),
            Ok(None)
        );
        assert_eq!(
            node.knock_reject(&human, "kn-Xq3vT0mZr7aYb2Lc9dEfg"),
            Ok(None)
        );
        assert_eq!(status(&node), SqlValue::Text("pending".into()));
    }

    /// The waiting knock is listed; rejecting it answers once, then it is
    /// no longer waiting (404).
    #[test]
    fn a_waiting_knock_is_listed_and_rejected() {
        let (_dir, node) = waiting();
        let digest = HumanDigest::for_tests("t");
        let human = digest.admit("t").unwrap();
        let listed = serde_json::Value::from(&node.knock_approvals(&human).unwrap());
        assert_eq!(listed.as_array().map(Vec::len), Some(1), "{listed}");
        assert_eq!(listed[0]["request_id"], "kn-1");
        assert_eq!(listed[0]["kind"], "knock");
        let rejected = node.knock_reject(&human, "kn-1").unwrap().unwrap();
        assert_eq!(
            serde_json::Value::from(&rejected),
            serde_json::json!({"status": "rejected"})
        );
        assert_eq!(status(&node), SqlValue::Text("rejected".into()));
        let again = node.knock_reject(&human, "kn-1").unwrap_err();
        assert_eq!((again.status, again.code.as_str()), (404, "not_found"));
        let listed = node.knock_approvals(&human).unwrap();
        assert_eq!(listed, Json::Array(Vec::new()));
    }

    /// Approving a waiting knock on the node: its new group in the core and
    /// the store, hidden from the agent until the knocker is in, this
    /// instance its owner as the core shows it; its frame and the knocker's
    /// Add queued for the outbox; the request `approving` and the human
    /// told. It is no longer waiting: approving or rejecting it again is
    /// 404.
    #[test]
    fn a_waiting_knock_is_approved_into_a_new_group() {
        let (_dir, node) = waiting();
        // The fixture's seeded core draws the fixture group's id first: a
        // group id is drawn once, never reused.
        {
            let databases = node.databases().unwrap();
            let client = databases.client().lock().unwrap();
            assert!(
                client.create_group("spent", "").is_err(),
                "the fixture's id"
            );
        }
        let digest = HumanDigest::for_tests("t");
        let human = digest.admit("t").unwrap();
        let answer = node
            .knock_approve(&human, "kn-1", Some("Plans"))
            .unwrap()
            .unwrap();
        let answer = serde_json::Value::from(&answer);
        assert_eq!(answer["status"], "approving");
        let gid = answer["group_id"].as_str().unwrap().to_owned();
        assert_eq!(status(&node), SqlValue::Text("approving".into()));
        let read = |sql: &str| {
            node.databases()
                .unwrap()
                .store()
                .transaction(|tx| tx.query(sql, &[SqlValue::Text(gid.clone())]))
                .unwrap()
        };
        assert_eq!(
            read("SELECT name, purpose, hidden, status, epoch FROM groups WHERE group_id = ?"),
            vec![vec![
                SqlValue::Text("alice".into()),
                SqlValue::Text("Plans".into()),
                SqlValue::Integer(1),
                SqlValue::Text("active".into()),
                SqlValue::Integer(0),
            ]]
        );
        assert_eq!(
            read("SELECT identity, role FROM members WHERE group_id = ?"),
            vec![vec![
                SqlValue::Text(node.me()),
                SqlValue::Text("owner".into())
            ]]
        );
        let commit = read("SELECT payload FROM outbox WHERE kind = 'commit' AND group_id = ?");
        let SqlValue::Text(payload) = &commit[0][0] else {
            panic!("{commit:?}");
        };
        let payload: serde_json::Value = serde_json::from_str(payload).unwrap();
        assert_eq!(
            payload["intent"],
            serde_json::json!({"type": "knock_add", "request_id": "kn-1"})
        );
        let frames = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query("SELECT payload FROM outbox WHERE kind = 'frame'", &[]))
            .unwrap();
        assert!(
            frames.iter().any(|f| matches!(&f[0], SqlValue::Text(p) if p.contains("group.create") && p.contains(&gid))),
            "the group's frame: {frames:?}"
        );
        assert_eq!(
            read("SELECT type FROM events WHERE type = 'knock_approved' AND data LIKE '%' || ? || '%'").len(),
            1
        );
        // Hidden from the agent until the knocker is in: neither it nor the
        // restricted tier's sees the group or any event about the knock.
        assert_eq!(
            read(
                "SELECT COUNT(*) FROM events WHERE (group_id = ? OR type LIKE 'knock%') \
                 AND (agent_seq IS NOT NULL OR restricted_seq IS NOT NULL)"
            )[0][0],
            SqlValue::Integer(0),
            "no event the agent sees"
        );
        let gid_bytes = agentconnect_core::encoding::b64_decode(&gid, "group_id").unwrap();
        let databases = node.databases().unwrap();
        assert!(
            databases
                .client()
                .lock()
                .unwrap()
                .load_group(&gid_bytes)
                .unwrap()
                .is_some()
        );
        let again = node.knock_approve(&human, "kn-1", None).unwrap_err();
        assert_eq!((again.status, again.code.as_str()), (404, "not_found"));
        let rejected = node.knock_reject(&human, "kn-1").unwrap_err();
        assert_eq!(
            (rejected.status, rejected.code.as_str()),
            (404, "not_found")
        );
    }

    /// Searching the directories and inspecting a listing on the node: the
    /// restricted tier's agent reaches neither (404), a body field of the
    /// wrong type is refused before anything else (400), neither runs
    /// before the knocker started (501), and once it has, a directory that
    /// can't answer is the lookup's own refusal (502), never a store failure.
    #[tokio::test]
    async fn the_search_and_inspect_routes_run_over_the_knocker() {
        use crate::node::api::Caller;

        let (_dir, node, _group, cfg, _both) = crate::node::listing::tests::node();
        let search = serde_json::json!({"q": "plans"});
        let inspect = serde_json::json!({"listing": "directory.example.org/a/planner"});
        let (search, inspect) = (Json::from(&search), Json::from(&inspect));
        let refused = |r: Result<Json, crate::errors::ApiError>| {
            let e = r.unwrap_err();
            (e.status, e.code)
        };
        let not_found = (404, "not_found".to_owned());
        assert_eq!(
            refused(node.listings_search(&Caller::Restricted, &search).await),
            not_found
        );
        assert_eq!(
            refused(node.knock_inspect(&Caller::Restricted, &inspect).await),
            not_found
        );
        let bad = Json::from(&serde_json::json!({"q": 7}));
        assert_eq!(
            refused(node.listings_search(&Caller::Agent, &bad).await).0,
            400
        );
        let bad = Json::from(&serde_json::json!({"listing": 7}));
        assert_eq!(
            refused(node.knock_inspect(&Caller::Agent, &bad).await).0,
            400
        );
        let unported = (501, "not_ported".to_owned());
        assert_eq!(
            refused(node.listings_search(&Caller::Agent, &search).await),
            unported
        );
        assert_eq!(
            refused(node.knock_inspect(&Caller::Agent, &inspect).await),
            unported
        );
        node.start_knocker(&cfg);
        for answer in [
            node.listings_search(&Caller::Agent, &search).await,
            node.knock_inspect(&Caller::Agent, &inspect).await,
        ] {
            let e = answer.unwrap_err();
            assert_eq!((e.status, e.code.as_str()), (502, "directory"), "{e:?}");
        }
        node.stop().await;
    }

    /// The owner's knock routes before its knock service started: 501.
    #[test]
    fn the_owner_routes_wait_for_the_knock_service() {
        let (_dir, node, _group) = node();
        let digest = HumanDigest::for_tests("t");
        let human = digest.admit("t").unwrap();
        let e = node.knock_approvals(&human).unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (501, "not_ported"));
    }

    /// This runtime's own knocks: the restricted tier's agent reaches none
    /// (404), none before the knocker started (501), an empty list marked
    /// untrusted, and a kept listing that doesn't read fails the list
    /// (500), never shown half. An agent may knock only where the config
    /// says so.
    #[tokio::test]
    async fn the_own_knocks_list_fails_closed_on_a_row_that_doesnt_read() {
        use crate::node::api::Caller;

        let (_dir, node, _group, mut cfg, _both) = crate::node::listing::tests::node();
        cfg.knock_agent_may_knock = false;
        let code = |r: Result<Json, crate::errors::ApiError>| {
            let e = r.unwrap_err();
            (e.status, e.code)
        };
        assert_eq!(
            code(node.knocks(&Caller::Restricted)),
            (404, "not_found".into())
        );
        assert_eq!(
            code(node.knocks(&Caller::Agent)),
            (501, "not_ported".into())
        );
        node.start_knocker(&cfg);
        assert_eq!(
            serde_json::Value::from(&node.knocks(&Caller::Agent).unwrap()),
            serde_json::json!({"knocks": [], "untrusted": true})
        );
        let body = Json::from(&serde_json::json!({"listing": "directory.example.org/a/planner"}));
        assert_eq!(
            code(node.knock(&Caller::Agent, &body).await),
            (403, "human_only".into())
        );
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "INSERT INTO knocks (knock_id, directory, name, identity, door_id, listing, \
                     listing_sha256, owner_state, display_name, msg_id, ts, gives_up_at, \
                     created_at, status) VALUES ('k-1', 'directory.example.org', 'planner', \
                     'ac:v0:x', 'd', x'00', 'sha', 'unclaimed', 'Me', 'm-1', 0, 3900, 0, 'sent')",
                    &[],
                )
            })
            .unwrap();
        assert_eq!(code(node.knocks(&Caller::Agent)), (500, "internal".into()));
        node.stop().await;
    }

    /// `GET /v0/listing` on the node: no listing is the same answer for
    /// both tokens; on one, the human's token sees the pending knocks and
    /// the dropped count, the agent's never does; the restricted tier's
    /// agent reaches neither.
    #[test]
    fn the_listing_route_shows_pending_knocks_to_the_human_only() {
        use crate::node::api::Caller;
        use crate::store::listings::{ListingRow, put};

        let (_dir, node) = waiting();
        let digest = HumanDigest::for_tests("t");
        let human = Caller::Human(digest.admit("t").unwrap());
        let value = |r: Result<Json, crate::errors::ApiError>| serde_json::Value::from(&r.unwrap());
        let no_listing = serde_json::json!({"listing": null});
        assert_eq!(value(node.listing_status(&human)), no_listing);
        assert_eq!(value(node.listing_status(&Caller::Agent)), no_listing);
        let e = node.listing_status(&Caller::Restricted).unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (404, "not_found"));
        let now = node.now_secs();
        let row = ListingRow {
            directory: "directory.example.org".into(),
            name: "alice".into(),
            state: "published".into(),
            content: "{}".into(),
            token: "tok".into(),
            token_expires_at: now + 86_400,
            owner_domain: None,
            pending: None,
            pending_door: None,
            next_renewal_at: None,
            retry_at: None,
            attempts: 0,
            failing_since: None,
            last_error: None,
            token_warned: 0,
            restore_state: None,
            restore_renewal_at: None,
            created_at: now,
            updated_at: now,
            seq: 1,
            max_signed_seq: 1,
            published: None,
            published_sha256: None,
            published_at: Some(now),
            owner_state: None,
            stale_since: None,
        };
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                put(tx, &row)?;
                // Its door, and another listing's, which isn't its.
                for (door, name) in [("d-alice", "alice"), ("d-bob", "bob")] {
                    tx.execute(
                        "INSERT INTO doors (door_id, directory, name, secret, expires_at, \
                         created_at, state) VALUES (?, 'directory.example.org', ?, NULL, ?, ?, \
                         'published')",
                        &[
                            crate::platform::SqlValue::Text(door.into()),
                            crate::platform::SqlValue::Text(name.into()),
                            crate::platform::SqlValue::Integer(now + 3_600),
                            crate::platform::SqlValue::Integer(now),
                        ],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let shown = value(node.listing_status(&human));
        assert_eq!(shown["listing"]["name"], "alice");
        assert_eq!(shown["listing"]["state"], "published");
        assert_eq!(shown["listing"]["pending_knocks"], 1, "the waiting knock");
        assert_eq!(shown["listing"]["knocks_dropped"], 0);
        let agents = value(node.listing_status(&Caller::Agent));
        assert_eq!(agents["listing"]["name"], "alice");
        let fields = agents["listing"].as_object().unwrap();
        assert!(!fields.contains_key("pending_knocks") && !fields.contains_key("knocks_dropped"));
    }

    /// The listing's status is answered in the Python's key order, its
    /// stored error as `json.dumps({"code": ..., "at": ...})` wrote it, and
    /// the human's counts last; no listing stays `{"listing": null}`.
    #[test]
    fn the_listing_status_keeps_the_pythons_key_order() {
        let status = serde_json::json!({"listing": {
            "retrying": {"code": "busy", "since": 5},
            "last_error": {"at": 4, "code": "busy"},
            "token": {"warn_at": 2, "expires_at": 3},
            "door": {"expiring": false, "renews_at": null, "expires_at": 9},
            "name": "alice", "directory": "d", "url": "u", "state": "publishing",
            "seq": 1, "published_at": null, "identity": "i", "fingerprint": "f",
            "doors_open": 1, "owner_domain": null, "owner_state": null,
            "knocks_dropped": 0, "pending_knocks": 2,
        }});
        assert_eq!(
            crate::pyjson::dumps(&crate::node::api::knocks::status_in_order(&status)),
            "{\"listing\": {\"directory\": \"d\", \"name\": \"alice\", \"url\": \"u\", \
             \"state\": \"publishing\", \"seq\": 1, \"published_at\": null, \"identity\": \"i\", \
             \"fingerprint\": \"f\", \"door\": {\"expires_at\": 9, \"renews_at\": null, \
             \"expiring\": false}, \"doors_open\": 1, \"token\": {\"expires_at\": 3, \
             \"warn_at\": 2}, \"owner_domain\": null, \"owner_state\": null, \"last_error\": \
             {\"code\": \"busy\", \"at\": 4}, \"retrying\": {\"since\": 5, \"code\": \"busy\"}, \
             \"pending_knocks\": 2, \"knocks_dropped\": 0}}"
        );
        let none = serde_json::json!({"listing": null});
        assert_eq!(
            crate::pyjson::dumps(&crate::node::api::knocks::status_in_order(&none)),
            "{\"listing\": null}"
        );
    }
}
