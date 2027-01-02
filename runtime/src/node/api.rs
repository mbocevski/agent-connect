//! The node's face to the local API (ADR-011 §3): a typed method per route,
//! which a host's HTTP server calls (today the Python `ApiServer`, through
//! the bindings). The server keeps the transport, the route table, the
//! request shapes, the per-scope caps and the separate-OS-user check; the
//! node admits the caller from the token the request presented, runs the
//! route in its own transaction with itself as every service's host, and
//! answers JSON or an [`ApiError`].
//!
//! Admission happens inside each call, from the raw token
//! ([`Presented`], zeroized when dropped and never shown): a [`Human`] can't
//! cross into the host, so a proof never outlives the request that gave it.

mod adapters;
mod approvals;
pub mod decisions;
pub mod devices;
mod events;
mod group_admin;
mod group_create;
pub(in crate::node) mod group_info;
pub mod groups;
pub mod held;
pub(super) mod hosts;
mod invites;
pub mod journal;
pub mod knocks;
mod listing;
mod named;
mod removals;
pub(in crate::node) mod resync;
mod safety;
mod send;
#[cfg(any(test, not(feature = "native")))]
pub use events::PersonsReading;
pub use send::Receipt;
pub mod status;
pub mod trust;
#[cfg(test)]
mod unreadable;

use std::cell::Cell;

use serde_json::Value;

use crate::pyjson::Json;

fn own_card_refused_view(refusal: crate::capabilities::CardRefusal) -> Json {
    let mut fields = Vec::new();
    if let crate::capabilities::CardRefusal::Limit(over) = refusal {
        fields.extend([
            ("limit".into(), Json::String(over.limit.into())),
            ("value".into(), Json::Number(over.value.into())),
            ("max".into(), Json::Number(over.max.into())),
        ]);
    }
    fields.push(("warning".into(), Json::String(refusal.warning())));
    Json::Object(fields)
}

fn own_card_unavailable_view(unavailable: super::adapters::CardMissing) -> Json {
    let mut fields = Vec::new();
    let warning = match unavailable {
        super::adapters::CardMissing::Known(u) => {
            fields.extend([
                ("endpoint".into(), Json::String(u.endpoint().to_owned())),
                ("reason".into(), Json::String(u.reason.code().to_owned())),
            ]);
            u.warning()
        }
        super::adapters::CardMissing::Awaited => {
            crate::capabilities::CARD_AWAITED_WARNING.to_owned()
        }
    };
    fields.push(("warning".into(), Json::String(warning)));
    Json::Object(fields)
}

use crate::errors::ApiError;
use crate::inbound::{Failure, Kind};
#[cfg(feature = "native")]
use crate::isolation::PeerGate;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::store::clocks;
use crate::tokens::{Human, Presented};

use super::Node;

/// What the open's check found of the separate-OS-user mode
/// (`PeerGate`): whether standing rules count (`RuleService.active`: the
/// mode on, with a config file root owns), and whether there is a
/// restricted tier to connect into. Neither with the mode off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Isolation {
    /// Standing rules count.
    pub rules_active: bool,
    /// There is a restricted tier.
    pub serves_restricted: bool,
}

impl Isolation {
    /// What `gate`, the checked one, says; neither with none.
    #[cfg(feature = "native")]
    #[must_use]
    pub fn found(gate: Option<&PeerGate>) -> Self {
        gate.map_or_else(Self::default, |gate| Self {
            rules_active: gate.config_locked(),
            serves_restricted: gate.serves_restricted(),
        })
    }
}

/// [`Node::set_isolation`] was called before.
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("a test sets the isolation once")]
pub struct IsolationSet;

/// Who a route lets in: its `RouteSpec`'s `human` and `restricted`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    /// The human token only.
    pub human: bool,
    /// The restricted tier's agent may call it too, for its groups (ADR-007
    /// Decision 6).
    pub restricted: bool,
}

/// What the server knows of the request's connection: the socket it came
/// on, and the separate-OS-user gate's verdicts on its peer
/// (`PeerGate.human_allowed`, `restricted_allowed`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// It came on the restricted tier's socket.
    pub restricted_socket: bool,
    /// The human token is accepted from this peer.
    pub human_allowed: bool,
    /// The restricted token is accepted from this peer.
    pub restricted_allowed: bool,
}

/// Who the presented token proved, for a route that let it in.
#[derive(Debug)]
pub enum Caller<'req> {
    /// The human, with its proof for the human-only services.
    Human(Human<'req>),
    /// The agent.
    Agent,
    /// The restricted tier's agent.
    Restricted,
}

/// How a route's body stopped short of an answer.
pub(super) enum Stop {
    /// A refusal for the caller: the route rolls back and answers it.
    Refused(ApiError),
    /// The store or a host failed.
    Storage(StorageError),
}

impl From<StorageError> for Stop {
    fn from(e: StorageError) -> Self {
        Self::Storage(e)
    }
}

impl From<crate::groups::GroupError> for Stop {
    fn from(e: crate::groups::GroupError) -> Self {
        use crate::groups::GroupError;
        match e {
            GroupError::Refused(e) => Self::Refused(e),
            GroupError::Failed(why) => Self::Storage(StorageError::Backend(why)),
            GroupError::Corrupt(what) => Self::Storage(StorageError::Corrupt(what)),
            GroupError::Locked => Self::Storage(StorageError::Backend("keystore".into())),
        }
    }
}

impl From<crate::freshness::WarningError> for Stop {
    fn from(e: crate::freshness::WarningError) -> Self {
        use crate::freshness::WarningError;
        match e {
            WarningError::Api(e) => Self::Refused(e),
            WarningError::Storage(e) => Self::Storage(e),
        }
    }
}

impl From<crate::rules::Error> for Stop {
    fn from(e: crate::rules::Error) -> Self {
        match e {
            crate::rules::Error::Refused(e) => Self::Refused(e),
            crate::rules::Error::Storage(e) => Self::Storage(e),
        }
    }
}

impl From<crate::rules::revoke::RevokeError> for Stop {
    fn from(e: crate::rules::revoke::RevokeError) -> Self {
        match e {
            crate::rules::revoke::RevokeError::Api(e) => Self::Refused(e),
            crate::rules::revoke::RevokeError::Storage(e) => Self::Storage(e),
        }
    }
}

impl From<crate::floor::register::GrantError> for Stop {
    fn from(e: crate::floor::register::GrantError) -> Self {
        use crate::floor::register::{Error, GrantError};
        match e {
            GrantError::Refused(e) => Self::Refused(e),
            GrantError::Failed(Error::Storage(e)) => Self::Storage(e),
            GrantError::Failed(e) => Self::Storage(StorageError::Backend(e.to_string())),
        }
    }
}

impl From<crate::succession::SuccessionError> for Stop {
    fn from(e: crate::succession::SuccessionError) -> Self {
        match e {
            crate::succession::SuccessionError::Api(e) => Self::Refused(e),
            crate::succession::SuccessionError::Storage(e) => Self::Storage(e),
        }
    }
}

impl From<crate::sas::run::RunError> for Stop {
    fn from(e: crate::sas::run::RunError) -> Self {
        use crate::sas::run::{Error, RunError};
        match e {
            RunError::Refused(e) => Self::Refused(e),
            RunError::Failed(Error::Storage(e)) => Self::Storage(e),
            RunError::Failed(e) => Self::Storage(StorageError::Backend(e.to_string())),
        }
    }
}

impl From<crate::introductions::IntroductionError> for Stop {
    fn from(e: crate::introductions::IntroductionError) -> Self {
        match e {
            crate::introductions::IntroductionError::Api(e) => Self::Refused(e),
            crate::introductions::IntroductionError::Storage(e) => Self::Storage(e),
        }
    }
}

/// A path the node doesn't run yet, named by the port that fills it.
fn not_ported(port: &str) -> ApiError {
    tracing::warn!(port, "api_not_ported");
    refuse(501, "not_ported", port)
}

fn rolled_back() -> Failure {
    Failure {
        kind: Kind::Fails,
        group_id: None,
        reason: "rolled_back".into(),
    }
}

fn refuse(status: u16, code: &str, message: &str) -> ApiError {
    ApiError::new(status, code, message)
}

/// An unexpected failure, as the Python's catch-all answers it: its reason
/// (a code, never an error's text) stays in the daemon's log.
fn internal(reason: &str) -> ApiError {
    tracing::warn!(reason, "api_internal");
    refuse(500, "internal", "internal error")
}

/// The data of `verified_by_device`, of what the update left (`told`), for
/// an instance of the identity `me`.
fn verified_by_device(told: &Value, me: &str, required: bool) -> Json {
    let mut members = Vec::new();
    let (mut compare_each, mut open) = (Vec::new(), false);
    let own = told.get(me).map_or(&Value::Null, |of| &of["confirmed"]);
    let own = own.as_array().map_or(&[][..], |v| v);
    let all = told.as_object().into_iter().flatten();
    for (identity, of) in all.filter(|(identity, _)| *identity != me) {
        let ids = |k: &str| of.get(k).and_then(Value::as_array).map_or(&[][..], |v| v);
        if ids("confirmed").len() > 1 {
            compare_each.push(Value::from(identity.as_str()));
        }
        open |= !ids("unconfirmed").is_empty();
        members.push(serde_json::json!({
            "identity": identity,
            "confirmed": ids("confirmed"),
            "unconfirmed": ids("unconfirmed"),
        }));
    }
    let unread = members.is_empty() && own.is_empty();
    let mut reason = VERIFIED_BY_DEVICE.to_owned();
    if unread {
        reason.push_str(NOBODY_VERIFIED);
    }
    if required && (open || unread) {
        reason.push_str(MESSAGES_WAIT);
    }
    if !own.is_empty() {
        reason.push_str(OWN_DEVICES);
    }
    crate::json_object! {
        "reason": reason,
        "members": Json::from(&Value::from(members)),
        "compare_each": Json::from(&Value::from(compare_each)),
        "own": Json::from(&Value::from(own)),
    }
}

/// Why every member is unverified again (`VERIFICATIONS_RESET`).
const VERIFICATIONS_RESET: &str = "This version derives the short code from a comparison run \
    between two daemons (SPEC 11). Earlier verifications used a code an attacker in the middle \
    could choose, so every member is unverified again: run `agentconnect verify <group> <member>` \
    with each of them.";

/// What changed for the members that were verified before "verified" was
/// kept for each device.
const VERIFIED_BY_DEVICE: &str = "This version keeps \"verified\" for each device, not for each \
    member. A device that was in the group when you compared short codes keeps the mark. One \
    under `unconfirmed` came later, or nobody knows when it came: compare codes with it. A \
    member in `compare_each` had several devices when you compared, and only one of them was \
    compared: compare codes with each. The command is `agentconnect verify <group> <member> \
    --instance <instance>`. Ask the member to remove a device it doesn't know.";
const MESSAGES_WAIT: &str = " This group asks for verified members: its messages wait until \
    every device in it is compared or removed.";
const NOBODY_VERIFIED: &str = " The list of this group's devices couldn't be read, so no member \
    of it counts as verified any more: compare codes with each.";
const OWN_DEVICES: &str = " The devices under `own` have your own identity and count as \
    verified, since nothing told them apart before. If you don't know one, take that back with \
    `agentconnect unverify <group> <your identity> --instance <instance>` and remove it.";

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// The part of the update to admissions that needs this instance's
    /// identity. One that fails leaves its other instances unconfirmed. The
    /// next start tries again, unless something changed in a group since.
    pub(super) fn confirm_own_instances(&self) {
        let own = self.transact(None, |t| {
            t.stored(|tx| crate::store::admissions::confirm_own(tx, &self.me(), &self.mailbox()))
        });
        if let Err(failure) = own {
            tracing::warn!(reason = %failure.reason, "own_instances_unconfirmed");
        }
    }

    /// Tell the human once, for each group with a member that was verified,
    /// which devices keep the mark since the update that keeps it for each
    /// device (SPEC 11.5). The update left the notices; each goes in the
    /// transaction that records its `verified_by_device` event. One that
    /// can't be recorded is logged, and stays for the next start.
    pub(super) fn announce_admissions(&self) {
        let left = self.tx(|tx| crate::store::admissions::notices(tx));
        let told = left.and_then(|all| {
            all.iter()
                .try_for_each(|(group, told)| self.announce_admissions_of(group, told))
        });
        if let Err(failure) = told {
            tracing::warn!(reason = %failure.reason, "verified_by_device_unrecorded");
        }
    }

    fn announce_admissions_of(&self, group_id: &str, told: &Value) -> Result<(), Failure> {
        self.transact(None, |t| {
            let group = t.stored(|tx| crate::store::groups::get(tx, group_id))?;
            if let Some(g) = group.filter(|g| g.status == "active") {
                let required = g.policy.get("require_verified") == Some(&Value::Bool(true));
                let me = self.me();
                let data = verified_by_device(told, &me, required);
                // Its own devices alone may follow at a later start.
                let more = told.as_object().is_some_and(|o| o.keys().any(|k| *k != me));
                let own = told.get(&me).is_some() && !more;
                let cause = if own { "own" } else { "update" };
                t.emit(Some(group_id), "verified_by_device", Some(cause), &data)?;
            }
            t.stored(|tx| crate::store::admissions::noticed(tx, group_id))
        })
    }

    /// Tell the human why its members are unverified, once (SPEC 11.8): the
    /// open that reset them left a notice, which goes in the transaction
    /// that records the `verifications_reset` event. One that can't be
    /// recorded is logged, and stays for the next start.
    pub(super) fn announce_reset(&self) {
        use crate::store::{kv, schema::SAS_RESET_NOTICE};
        let told = self.transact(None, |t| {
            let notice = t.stored(|tx| kv::get(tx, SAS_RESET_NOTICE))?;
            if notice.is_none_or(|n| n.is_empty()) {
                return Ok(());
            }
            let data = crate::json_object! { "reason": VERIFICATIONS_RESET };
            t.emit(None, "verifications_reset", None, &data)?;
            t.stored(|tx| kv::set(tx, SAS_RESET_NOTICE, ""))
        });
        if let Err(failure) = told {
            tracing::warn!(reason = %failure.reason, "verifications_reset_unrecorded");
        }
    }

    /// **Tests only**: say what the open's check found, once, in place of
    /// what it did. No host has this: a node goes by its config alone.
    ///
    /// Before [`Node::start`], which tells the human of rules that count
    /// for nothing here.
    ///
    /// # Errors
    ///
    /// [`IsolationSet`] on a second call.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_isolation(&self, isolation: Isolation) -> Result<(), IsolationSet> {
        self.isolation.set(isolation).map_err(|_| IsolationSet)
    }

    /// Tell the human, once per start, of the rules that count for nothing
    /// here (`RuleService.announce_inert`): when the open's check left the
    /// rules inactive, a `rules_inert` event with how
    /// many there are, a disabled one included. Rules the store can't count,
    /// or an event it can't record, are logged, and the start goes on.
    pub(super) fn announce_inert(&self) {
        use std::sync::atomic::Ordering;
        if self.isolation().rules_active || self.rules_inert_told.load(Ordering::SeqCst) {
            return;
        }
        let counted = self.tx(|tx| {
            let rows = tx.query("SELECT COUNT(*) FROM trust_rules", &[])?;
            match rows.first().and_then(|r| r.first()) {
                Some(crate::platform::SqlValue::Integer(n)) => Ok(*n),
                _ => Err(StorageError::Corrupt("trust_rules count".into())),
            }
        });
        let rules = match counted {
            Ok(0) => return,
            Ok(n) => n,
            Err(failure) => {
                tracing::warn!(reason = %failure.reason, "rules_inert_uncounted");
                return;
            }
        };
        self.rules_inert_told.store(true, Ordering::SeqCst);
        let data = crate::pyjson::Json::Object(vec![(
            "rules".into(),
            crate::pyjson::Json::Number(rules.into()),
        )]);
        if let Err(failure) = self.emit_event(None, "rules_inert", None, &data) {
            tracing::warn!(reason = %failure.reason, "rules_inert_unrecorded");
        }
    }

    /// The audit's limits the node writes with, as `Safety.audit` passes
    /// them: all rows of a class, and the config's per group and per sender
    /// (the node's one source of them, `safety::Kept`).
    #[must_use]
    pub fn audit_keep(&self) -> crate::store::policy::AuditKeep {
        self.kept.audit
    }

    /// What the open's check found.
    #[cfg_attr(
        not(feature = "native"),
        allow(clippy::unused_self, reason = "only a native node has a gate")
    )]
    pub(crate) fn isolation(&self) -> Isolation {
        #[cfg(any(test, feature = "testing"))]
        if let Some(said) = self.isolation.get() {
            return *said;
        }
        #[cfg(feature = "native")]
        return Isolation::found(self.gate.as_ref());
        // The separate-OS-user mode is a native host's.
        #[cfg(not(feature = "native"))]
        Isolation::default()
    }

    /// The gate the local API's server asks: the one the open's check made,
    /// or the open one with the separate-OS-user mode off.
    #[cfg(feature = "native")]
    #[must_use]
    pub fn gate(&self) -> std::sync::Arc<dyn crate::api_server::gate::Gate> {
        crate::isolation::served(self.gate.as_ref())
    }

    /// Check the request's token against the route (`ApiServer._authorize`
    /// and the restricted-tier check of `_route`). `token` is the bearer
    /// token, or `None` when the request had no bearer authorization. The
    /// comparison is against the tokens' SHA-256s, in constant time, and no
    /// refusal carries the token.
    ///
    /// # Errors
    ///
    /// `401 auth_failed` for no token or one that is none of the three;
    /// `403 peer_refused` for the restricted token off its socket, or a
    /// token the peer may not use; `403 human_only` for another token on a
    /// human route; `404 not_found` for the restricted token on a route its
    /// tier doesn't reach.
    pub fn admit<'req>(
        &self,
        token: Option<&'req Presented>,
        access: Access,
        peer: Peer,
    ) -> Result<Caller<'req>, ApiError> {
        let Some(token) = token.filter(|t| !t.as_str().is_empty()) else {
            return Err(refuse(401, "auth_failed", "missing bearer token"));
        };
        let human = self
            .tokens
            .human
            .as_ref()
            .and_then(|human| human.admit(token.as_str()));
        let agent = self.tokens.agent.matches(token.as_str());
        let restricted = self
            .tokens
            .restricted
            .as_ref()
            .is_some_and(|restricted| restricted.matches(token.as_str()));
        if human.is_none() && !agent && !restricted {
            return Err(refuse(401, "auth_failed", "invalid token"));
        }
        if peer.restricted_socket != restricted || (restricted && !peer.restricted_allowed) {
            return Err(refuse(
                403,
                "peer_refused",
                "this token isn't accepted here",
            ));
        }
        if restricted {
            // The tier's agent reaches its groups and nothing else.
            if !access.restricted {
                return Err(if access.human {
                    refuse(403, "human_only", "this operation needs the human token")
                } else {
                    refuse(404, "not_found", "no such endpoint")
                });
            }
            return Ok(Caller::Restricted);
        }
        if human.is_some() && !peer.human_allowed {
            return Err(refuse(
                403,
                "peer_refused",
                "the human token is not accepted from this user",
            ));
        }
        match human {
            Some(proof) => Ok(Caller::Human(proof)),
            None if access.human => Err(refuse(
                403,
                "human_only",
                "this operation needs the human token",
            )),
            None => Ok(Caller::Agent),
        }
    }

    /// `GET /v0/status` (`Engine.status`, and the agent's
    /// `AgentApi.status`): for the human, or for the agent with what is
    /// hidden from it left out ([`status::status`]). As the Python's lists
    /// the approvals to count them, it first expires the join requests past
    /// their hour and, for the human, lapses the knocks that are due, with
    /// their audit rows and events; then it counts.
    ///
    /// # Errors
    ///
    /// `404 not_found` for the restricted tier's agent, which the route
    /// doesn't let in, or `500 internal`.
    pub fn status(&self, caller: &Caller<'_>) -> Result<crate::pyjson::Json, ApiError> {
        let scope = match caller {
            Caller::Human(_) => status::Scope::Human,
            Caller::Agent => status::Scope::Agent,
            Caller::Restricted => return Err(refuse(404, "not_found", "no such endpoint")),
        };
        // `join_approvals`, then for the human `knocks.approvals()`: what is
        // due expires before it is counted. The knocks' service lapses them
        // once it has started; before that the count leaves them out alone.
        self.count_running();
        let now = self.now_secs();
        self.api_tx(|tx| crate::approvals::expire_lapsed(tx, now))?;
        if let (Caller::Human(human), Some(knocks)) = (caller, self.owner_knocks()) {
            knocks.approvals(human).map_err(|f| internal(&f.reason))?;
        }
        let (me, fingerprint) = (self.me(), self.identity.fingerprint());
        let (instance_id, mailbox_id) = (self.instance.cert().instance_id_hex(), self.mailbox());
        let device_key = crate::device_key::device_key(&self.instance.public_key());
        // The relay by its origin only: a password or a token in the
        // configured URL isn't the caller's to see.
        let relay_url = crate::platform::url_origin(&self.relay_url);
        let facts = status::Facts {
            identity: &me,
            fingerprint: &fingerprint,
            instance_id: &instance_id,
            device_key: &device_key,
            mailbox_id: &mailbox_id,
            relay_url: &relay_url,
            keystore: self.keystore_kind,
            connected: self.link.connected(),
            serves_queue: self.serves_deliveries(),
            now: self.now_secs(),
        };
        let mut status = self.api_tx(|tx| {
            let held = crate::store::held::held_items(tx, "pending")?;
            let held = self.held_ending(tx, facts.now, held)?;
            status::status(tx, &facts, scope, &held)
        })?;
        if let crate::pyjson::Json::Object(fields) = &mut status
            && let Some((_, crate::pyjson::Json::Object(relay))) =
                fields.iter_mut().find(|(name, _)| name == "relay")
        {
            let missing = self.missing_features();
            let missing = missing.into_iter().map(crate::pyjson::Json::from).collect();
            relay.push((
                "missing_features".into(),
                crate::pyjson::Json::Array(missing),
            ));
        }
        // Read last: a database that failed for the counts above is in it.
        let mut unusable = self.unusable_now();
        if !unusable.is_empty() {
            self.tell_unusable();
            unusable = self.unusable_now();
        }
        // For the human only: whether a clock is wrong is a person's to judge.
        if let (Caller::Human(_), crate::pyjson::Json::Object(fields)) = (caller, &mut status)
            && let Some(warning) = self.clock_warning(self.api_tx(|tx| clocks::load(tx))?)
        {
            fields.push((
                "clock_warning".into(),
                crate::pyjson::Json::String(warning.into()),
            ));
        }
        if let (false, crate::pyjson::Json::Object(fields)) = (unusable.is_empty(), &mut status) {
            fields.push((
                "databases_unusable".into(),
                crate::pyjson::Json::Array(unusable),
            ));
        }
        if let (Some(running), crate::pyjson::Json::Object(fields)) =
            (self.adapters.running.get(), &mut status)
            && let Some(refusal) = running
                .registry
                .own_card_refusal(matches!(caller, Caller::Human(_)))
        {
            fields.push(("own_card_refused".into(), own_card_refused_view(refusal)));
        }
        if let (Some(running), crate::pyjson::Json::Object(fields)) =
            (self.adapters.running.get(), &mut status)
            && let Some(unavailable) = running
                .registry
                .own_card_unavailable(scope == status::Scope::Human)
        {
            match scope {
                status::Scope::Human => fields.push((
                    "own_card_unavailable".into(),
                    own_card_unavailable_view(unavailable),
                )),
                status::Scope::Agent => {
                    fields.push(("own_card_unloaded".into(), crate::pyjson::Json::Bool(true)));
                }
            }
        }
        Ok(status)
    }

    /// Run one of an adapter's own calls, its send or a withdrawal.
    ///
    /// It is taken while the node stops, until the stop has closed the
    /// adapters: a message whose handler ends in the stop's grace is done,
    /// so an answer refused then would be lost. The stop waits for the call.
    /// Refused as `503 busy` from then on, with nothing kept.
    pub(super) fn adapter_call<R>(
        &self,
        call: impl FnOnce() -> Result<R, ApiError>,
    ) -> Result<R, ApiError> {
        let stopped = || refuse(503, "busy", "the node is stopped");
        let _lent = self.lend().ok_or_else(stopped)?;
        let outcome = self.outcome();
        call().map_err(|e| {
            let e = outcome.of(e, true);
            // The stop took the databases before the call did.
            if e.code == "internal" && self.databases().is_none() {
                stopped()
            } else {
                e
            }
        })
    }

    /// Run a route's `body` in one transaction ([`Node::transact`]): what
    /// it writes, the events it raises and what it wakes are kept together
    /// on an answer, and dropped together on a refusal (as the Python's
    /// `with store.tx()` drops what it wrote when it raises), a failure, or
    /// a seam. `body` answers with the first seam its hosts hit, if any: a
    /// seam rolls the route back and answers `501 not_ported` naming its
    /// port, even where a service swallowed its failure.
    pub(super) fn route<R>(
        &self,
        body: impl FnOnce(&super::tx::InTx<'_, T, M>) -> (Result<R, Stop>, Option<&'static str>),
    ) -> Result<R, ApiError> {
        let refused: Cell<Option<ApiError>> = Cell::new(None);
        let seam = Cell::new(None);
        let out = self.transact(None, |t| {
            let (answer, hit) = body(t);
            if let Some(port) = hit {
                if answer.is_ok() {
                    // A host swallowed its seam's failure: the route still
                    // rolls back and answers the seam.
                    tracing::warn!(port, "api_seam_swallowed");
                }
                seam.set(Some(port));
                return Err(rolled_back());
            }
            match answer {
                Ok(answer) => Ok(answer),
                Err(Stop::Refused(e)) => {
                    refused.set(Some(e));
                    Err(rolled_back())
                }
                // A lock-order bug is said as one (`Failure::of_storage`),
                // never read as a store hiccup.
                Err(Stop::Storage(e @ StorageError::LockOrder(_))) => Err(Failure::of_storage(&e)),
                Err(Stop::Storage(e)) => Err(Failure {
                    kind: Kind::Transient,
                    group_id: None,
                    reason: if matches!(e, StorageError::NotPorted(_)) {
                        "not_ported".into()
                    } else {
                        "StorageError".into()
                    },
                }),
            }
        });
        out.map_err(|failure| {
            if let Some(port) = seam.take() {
                not_ported(port)
            } else if let Some(e) = refused.take() {
                e
            } else {
                internal(&failure.reason)
            }
        })
    }

    /// Run `f` in one transaction of the daemon store ([`Node::tx`], the
    /// node's one transaction helper), a failure answered `500 internal`.
    pub(crate) fn api_tx<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, ApiError> {
        self.tx(f).map_err(|failure| internal(&failure.reason))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::log::{Collector, Record};
    use crate::node::test_support::{Native, node, query};
    use crate::platform::{SqlValue, TokioSpawn};

    fn rule(node: &Native, name: &str, enabled: bool) {
        node.tx(|tx| {
            tx.execute(
                "INSERT INTO trust_rules VALUES (?, 'pinned', ?, 0, 0, '{}', 'standard', NULL, '{}')",
                &[SqlValue::Text(name.into()), SqlValue::Integer(i64::from(enabled))],
            )
            .map(drop)
        })
        .unwrap();
    }

    /// A service's error keeps its kind as the route's stop: a row that
    /// can't be read stays the store's corrupt row (so the route fails
    /// rather than retries), a store failure stays the store's.
    #[test]
    fn a_services_error_keeps_its_kind_as_the_routes_stop() {
        use crate::floor::register::{Error, GrantError};
        use crate::freshness::WarningError;
        use crate::groups::GroupError;
        let corrupt = |what: &str| StorageError::Corrupt(what.into());
        assert!(matches!(
            Stop::from(GroupError::Corrupt("groups.policy".into())),
            Stop::Storage(StorageError::Corrupt(what)) if what == "groups.policy"
        ));
        assert!(matches!(
            Stop::from(WarningError::Storage(corrupt("kv"))),
            Stop::Storage(StorageError::Corrupt(what)) if what == "kv"
        ));
        assert!(matches!(
            Stop::from(GrantError::Failed(Error::Storage(corrupt("floor")))),
            Stop::Storage(StorageError::Corrupt(what)) if what == "floor"
        ));
    }

    /// A database whose members were verified before the short code came
    /// from a run (SPEC 11.8): the open takes the flags away, and the start
    /// tells the human why, once; the next open does neither.
    #[tokio::test]
    async fn verifications_an_open_reset_are_told_to_the_human_once() {
        use crate::node::test_support::{node_on, open_at};
        use crate::platform::{FakeClock, TokioTimer};
        use crate::store::schema::SAS_RUN_MARKER;

        let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
        let (dir, node, group) = node_on(Arc::clone(&clock), Arc::new(TokioTimer));
        node.tx(|tx| {
            tx.execute(
                "INSERT INTO members (group_id, identity, verified, verified_epoch, instances) \
                 VALUES (?, 'ac:v0:early', 1, 1, '[]')",
                &[SqlValue::Text(group)],
            )?;
            crate::store::kv::delete(tx, SAS_RUN_MARKER.0)
        })
        .unwrap();
        node.stop().await;
        drop(node);
        let verified = "SELECT COUNT(*) FROM members \
                        WHERE verified = 1 AND identity = 'ac:v0:early'";
        let told = "SELECT group_id, json_extract(data, '$.reason'), agent_seq FROM events \
                    WHERE type = 'verifications_reset'";
        for open in ["first", "second"] {
            let node =
                Arc::new(open_at(dir.path(), Arc::clone(&clock), Arc::new(TokioTimer)).unwrap());
            assert_eq!(query(&node, verified), [[SqlValue::Integer(0)]], "{open}");
            node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
            assert_eq!(
                query(&node, told),
                [[
                    SqlValue::Null,
                    SqlValue::Text(VERIFICATIONS_RESET.into()),
                    SqlValue::Null,
                ]],
                "{open}: once, and the human's alone"
            );
            // Seen here too: an event raised again would have the same id,
            // both opens' randomness being the test's.
            assert_eq!(
                query(&node, "SELECT value FROM kv WHERE key = 'notice/sas_reset'"),
                [[SqlValue::Text(String::new())]],
                "{open}: the notice is used"
            );
            node.stop().await;
            drop(node);
        }
    }

    /// A notice that can't be read is told to nobody and isn't lost: the start
    /// goes on, and the next one finds it again.
    #[tokio::test]
    async fn a_notice_that_cant_be_read_stays() {
        let (_dir, node, group) = crate::node::test_support::node();
        let key = format!("notice/admissions/{group}");
        let put = |value: &str| {
            node.tx(|tx| crate::store::kv::set(tx, &key, value))
                .unwrap();
        };
        put("not json");
        node.announce_admissions();
        assert_eq!(told_by_device(&node).len(), 0);
        let kept = node.tx(|tx| crate::store::kv::get(tx, &key)).unwrap();
        assert_eq!(kept.as_deref(), Some("not json"));
        put("{}");
        node.announce_admissions();
        assert_eq!(told_by_device(&node).len(), 1);
        node.announce_admissions();
        assert_eq!(told_by_device(&node).len(), 1, "once");
    }

    /// Each `verified_by_device` event that only the human sees, by group.
    fn told_by_device(node: &Native) -> Vec<(String, Value)> {
        query(
            node,
            "SELECT group_id, data FROM events WHERE type = 'verified_by_device' \
                 AND agent_seq IS NULL ORDER BY group_id",
        )
        .into_iter()
        .map(|r| match &r[..] {
            [SqlValue::Text(g), SqlValue::Text(d)] => (g.clone(), serde_json::from_str(d).unwrap()),
            other => panic!("{other:?}"),
        })
        .collect()
    }

    /// Two groups with another device, `9`, of this node's identity, one of
    /// them, `mine`, with nobody verified.
    fn beside_own(tx: &mut dyn Tx, me: &str, mailbox: &str) -> Result<(), StorageError> {
        tx.execute(
            "INSERT INTO groups (group_id, name, purpose, policy, adapter, status, \
             created_at, last_own_commit_at) VALUES ('mine', 'n', 'p', '{}', 'a', 'active', 0, 0)",
            &[],
        )?;
        let devices = serde_json::json!([
            {"instance_id": "0", "mailbox_id": mailbox, "joined_epoch": 0},
            {"instance_id": "9", "mailbox_id": "9", "joined_epoch": 4},
        ])
        .to_string();
        for group in ["both", "mine"] {
            tx.execute(
                "INSERT INTO members (group_id, identity, verified, instances) \
                 VALUES (?, ?, 0, ?)",
                &[group, me, &devices].map(|s| SqlValue::Text(s.into())),
            )?;
        }
        Ok(())
    }

    /// A database that kept "verified" for each member (SPEC 11.5): the
    /// start says once, for each group, which devices keep the mark, and
    /// whether messages wait for the others. A group that is gone is told
    /// of nowhere.
    #[tokio::test]
    async fn what_the_update_did_to_verified_members_is_told_once() {
        use crate::node::test_support::{node_on, open_at};
        use crate::platform::{FakeClock, TokioTimer};
        use crate::store::schema::ADMISSIONS_MARKER;

        let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
        let (dir, node, _) = node_on(Arc::clone(&clock), Arc::new(TokioTimer));
        let of = |id: &str, joined: i64| serde_json::json!({"instance_id": id, "mailbox_id": id, "joined_epoch": joined});
        node.tx(|tx| {
            for (group, status, policy, devices) in [
                (
                    "both",
                    "active",
                    "{}",
                    serde_json::json!([of("1", 1), of("2", 3)]),
                ),
                (
                    "later",
                    "active",
                    r#"{"require_verified": true}"#,
                    serde_json::json!([of("1", 1), of("2", 4)]),
                ),
                ("left", "left", "{}", serde_json::json!([of("1", 1)])),
                (
                    "unread",
                    "active",
                    r#"{"require_verified": true}"#,
                    serde_json::json!([{}]),
                ),
            ] {
                tx.execute(
                    "INSERT INTO groups (group_id, name, purpose, policy, adapter, status, \
                     created_at, last_own_commit_at) VALUES (?, 'n', 'p', ?, 'a', ?, 0, 0)",
                    &[group, policy, status].map(|s| SqlValue::Text(s.into())),
                )?;
                tx.execute(
                    "INSERT INTO members (group_id, identity, verified, verified_epoch, \
                     instances) VALUES (?, 'ac:v0:early', 1, 3, ?)",
                    &[group, &devices.to_string()].map(|s| SqlValue::Text(s.into())),
                )?;
            }
            beside_own(tx, &node.me(), &node.mailbox())?;
            tx.execute("DELETE FROM admissions", &[])?;
            crate::store::kv::delete(tx, ADMISSIONS_MARKER.0)
        })
        .unwrap();
        node.stop().await;
        drop(node);
        for open in ["first", "second"] {
            let node =
                Arc::new(open_at(dir.path(), Arc::clone(&clock), Arc::new(TokioTimer)).unwrap());
            node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
            let told = told_by_device(&node);
            let early = |confirmed: Value, unconfirmed: Value| {
                serde_json::json!([{
                    "identity": "ac:v0:early",
                    "confirmed": confirmed,
                    "unconfirmed": unconfirmed,
                }])
            };
            let each = serde_json::json!(["ac:v0:early"]);
            let nobody = serde_json::json!([]);
            let expected = [
                (
                    "both",
                    early(serde_json::json!(["1", "2"]), nobody.clone()),
                    &each,
                    OWN_DEVICES.into(),
                ),
                (
                    "later",
                    early(serde_json::json!(["1"]), serde_json::json!(["2"])),
                    &nobody,
                    MESSAGES_WAIT.into(),
                ),
                ("mine", nobody.clone(), &nobody, OWN_DEVICES.into()),
                (
                    "unread",
                    nobody.clone(),
                    &nobody,
                    format!("{NOBODY_VERIFIED}{MESSAGES_WAIT}"),
                ),
            ];
            assert_eq!(told.len(), expected.len(), "{open}: {told:?}");
            for ((group, data), (name, members, compare, more)) in told.iter().zip(expected) {
                assert_eq!(group, name, "{open}");
                assert_eq!(data["members"], members, "{open}: {name}");
                assert_eq!(&data["compare_each"], compare, "{open}: {name}");
                let own = ["both", "mine"].contains(&name);
                let own = own.then_some("9").into_iter().collect::<Vec<_>>();
                assert_eq!(data["own"], serde_json::json!(own), "{open}: {name}");
                assert_eq!(
                    data["reason"],
                    format!("{VERIFIED_BY_DEVICE}{more}"),
                    "{open}: {name}"
                );
            }
            let left = "SELECT COUNT(*) FROM kv WHERE key LIKE 'notice/admissions/%'";
            assert_eq!(query(&node, left), [[SqlValue::Integer(0)]], "{open}");
            node.stop().await;
            drop(node);
        }
    }

    fn inert(node: &Native) -> Vec<Vec<SqlValue>> {
        query(
            node,
            "SELECT group_id, data FROM events WHERE type = 'rules_inert'",
        )
    }

    /// Rules outside the mode (the start-up check left them inactive) are
    /// told to the human once per start, with how many there are, a
    /// disabled one included, as `RuleService.announce_inert` does.
    #[tokio::test]
    async fn rules_outside_the_mode_are_inert_and_said_so_once_per_start() {
        let (_dir, node, _group) = node();
        rule(&node, "a", true);
        rule(&node, "b", false);
        let node = Arc::new(node);
        node.start(&TokioSpawn::new(tokio::runtime::Handle::current()));
        let told = [vec![
            SqlValue::Null,
            SqlValue::Text(r#"{"rules": 2}"#.into()),
        ]];
        assert_eq!(inert(&node), told, "the start tells it");
        node.announce_inert();
        assert_eq!(inert(&node), told, "once per start");
        node.stop().await;
    }

    /// No rules, or rules the mode lets count, say nothing.
    #[tokio::test]
    async fn no_rules_or_the_mode_on_says_nothing() {
        let (_dir, node, _group) = node();
        node.announce_inert();
        assert_eq!(inert(&node), Vec::<Vec<SqlValue>>::new());
        rule(&node, "a", true);
        node.set_isolation(Isolation {
            rules_active: true,
            serves_restricted: false,
        })
        .unwrap();
        node.announce_inert();
        assert_eq!(inert(&node), Vec::<Vec<SqlValue>>::new());
    }

    /// A node opened without a human's token (as the browser host opens it)
    /// takes nobody for the human, whatever the connection allows: the
    /// agent's token is refused on a human route, and any other everywhere.
    #[tokio::test]
    async fn without_a_human_token_nobody_is_the_human() {
        let (_dir, mut node, _group) = node();
        let (agent, other) = (
            Presented::new("the agent's token".into()),
            Presented::new("another token".into()),
        );
        node.tokens = crate::tokens::Tokens::agent_only(&agent);
        for restricted_socket in [false, true] {
            let peer = Peer {
                restricted_socket,
                human_allowed: true,
                restricted_allowed: true,
            };
            for human in [false, true] {
                let access = Access {
                    human,
                    restricted: true,
                };
                let ask = |t| node.admit(t, access, peer).map_err(|e| e.code);
                let said = ask(Some(&agent));
                match (restricted_socket, human) {
                    (false, false) => assert!(matches!(said, Ok(Caller::Agent))),
                    (false, true) => assert_eq!(said.unwrap_err(), "human_only"),
                    (true, _) => assert_eq!(said.unwrap_err(), "peer_refused"),
                }
                assert_eq!(ask(Some(&other)).unwrap_err(), "auth_failed");
                assert_eq!(ask(None).unwrap_err(), "auth_failed");
            }
        }
    }

    /// With the mode off, the local API's gate takes its main socket's
    /// peers, the human among them, and has no restricted tier.
    #[tokio::test]
    async fn the_gate_with_the_mode_off_serves_no_restricted_tier() {
        let (_dir, node, _group) = node();
        let gate = node.gate();
        let admitted = gate.admit(None, false).expect("the main socket's peer");
        assert!(admitted.human_allowed && !admitted.restricted_allowed);
        assert!(gate.admit(None, true).is_none());
        assert_eq!(gate.restricted_socket(), None);
        node.stop().await;
    }

    /// An event the store can't record is logged, and the start goes on.
    #[tokio::test]
    async fn an_inert_notice_the_store_cant_record_is_logged() {
        let (_dir, node, _group) = node();
        rule(&node, "a", true);
        node.tx(|tx| tx.execute("DROP TABLE events", &[]).map(drop))
            .unwrap();
        node.announce_inert();
    }

    /// Rules the store can't count are logged, and the start goes on.
    #[tokio::test]
    async fn rules_the_store_cant_count_are_logged_not_announced() {
        let (_dir, node, _group) = node();
        node.tx(|tx| tx.execute("DROP TABLE trust_rules", &[]).map(drop))
            .unwrap();
        node.announce_inert();
        assert_eq!(inert(&node), Vec::<Vec<SqlValue>>::new());
    }

    /// A route that met a lock-order bug answers `500 internal`, as any
    /// failure does, and the bug is logged as an error, never read as a
    /// store hiccup; a store failure is still the store's.
    #[test]
    fn a_lock_order_bug_in_a_route_is_logged_as_one() {
        let (_dir, node, _) = node();
        let records = Arc::new(Mutex::new(Vec::<Record>::new()));
        let kept = Arc::clone(&records);
        let collector = Collector::new(tracing::Level::TRACE, move |r| {
            kept.lock().unwrap().push(r);
        });
        let (bug, other) = tracing::subscriber::with_default(collector, || {
            let failed = |e: StorageError| node.route::<()>(|_| (Err(Stop::Storage(e)), None));
            (
                failed(StorageError::LockOrder(
                    crate::platform::UNDER_CORE_LOCK.into(),
                )),
                failed(StorageError::Backend("disk".into())),
            )
        });
        assert_eq!(bug.unwrap_err().status, 500);
        assert_eq!(other.unwrap_err().status, 500);
        let logged: Vec<_> = records
            .lock()
            .unwrap()
            .iter()
            .map(|r| {
                let reason = r
                    .fields
                    .iter()
                    .find(|(k, _)| k == "reason")
                    .map(|(_, v)| v.to_string());
                (r.level, r.event.clone(), reason)
            })
            .collect();
        assert_eq!(
            logged,
            [
                (
                    tracing::Level::ERROR,
                    "store_lock_order_broken".to_owned(),
                    None
                ),
                (
                    tracing::Level::WARN,
                    "api_internal".to_owned(),
                    Some(r#""LockOrder""#.to_owned())
                ),
                (
                    tracing::Level::WARN,
                    "api_internal".to_owned(),
                    Some(r#""StorageError""#.to_owned())
                ),
            ]
        );
    }

    /// The status says the node's own facts: its identity, mailbox,
    /// instance, relay and keystore, and the link down. The restricted
    /// tier's agent, which the route doesn't let in, gets none of it.
    #[tokio::test]
    async fn the_status_says_the_nodes_own_facts() {
        let (_dir, node, _group) = node();
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        for caller in [Caller::Human(human), Caller::Agent] {
            let got = serde_json::Value::from(&node.status(&caller).unwrap());
            assert_eq!(got["identity"], node.me());
            assert_eq!(got["fingerprint"], node.identity.fingerprint());
            assert_eq!(got["instance_id"], node.instance().cert().instance_id_hex());
            assert_eq!(got["mailbox_id"], node.mailbox());
            assert_eq!(
                got["relay"],
                serde_json::json!({"url": "ws://127.0.0.1:9", "connected": false,
                    "missing_features": []})
            );
            assert_eq!(got["keystore"], "file");
        }
        let refused = node.status(&Caller::Restricted).unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (404, "not_found"));
    }

    fn sql(v: &serde_json::Value) -> SqlValue {
        match v {
            serde_json::Value::Null => SqlValue::Null,
            serde_json::Value::Number(n) => SqlValue::Integer(n.as_i64().unwrap()),
            serde_json::Value::String(t) => SqlValue::Text(t.clone()),
            other => panic!("{other}"),
        }
    }

    fn json(v: &SqlValue) -> serde_json::Value {
        match v {
            SqlValue::Text(t) => serde_json::from_str(t).unwrap_or_else(|_| t.clone().into()),
            SqlValue::Integer(n) => (*n).into(),
            SqlValue::Null => serde_json::Value::Null,
            other => panic!("{other:?}"),
        }
    }

    /// What the status left in the store and raised after the events' and
    /// the audit's `seq`s, in the shape of `runtime-status.json`'s `after`.
    fn written(node: &Native, events: i64, audit: i64) -> serde_json::Value {
        let rows = |sql: &str| -> serde_json::Value {
            query(node, sql)
                .iter()
                .map(|r| r.iter().map(json).collect::<Vec<_>>().into())
                .collect::<Vec<serde_json::Value>>()
                .into()
        };
        let audited = query(
            node,
            &format!(
                "SELECT sender, msg_id, size, decision, reason FROM audit \
                 WHERE seq > {audit} ORDER BY seq"
            ),
        )
        .iter()
        .map(|r| {
            let keys = ["sender", "msg_id", "size", "decision", "reason"];
            keys.iter()
                .zip(r)
                .map(|(k, v)| ((*k).to_owned(), json(v)))
                .collect()
        })
        .collect::<Vec<serde_json::Map<_, _>>>();
        serde_json::json!({
            "approvals": rows("SELECT request_id, status FROM approvals ORDER BY request_id"),
            "knocks": rows("SELECT request_id, status FROM knock_requests ORDER BY request_id"),
            "events": rows(&format!(
                "SELECT group_id, type, data FROM events WHERE seq > {events} ORDER BY seq"
            )),
            "audit": audited,
        })
    }

    /// The status writes what the Python's writes (`runtime-status.json`'s
    /// `after`): listing the approvals to count them, the human's status
    /// expires the join requests past their hour and lapses the knocks
    /// that are due, with their audit rows and `knock_expired` events; the
    /// agent's then finds nothing more to expire. Each case's statuses,
    /// events and audit rows are the Python's, in order.
    #[tokio::test]
    async fn the_status_expires_what_the_pythons_does() {
        use crate::platform::{FakeClock, TokioTimer};
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../testdata/runtime-status.json");
        let vectors: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let cases = vectors["cases"].as_array().unwrap();
        for (c, case) in cases.iter().enumerate() {
            let now = u64::try_from(case["now"].as_i64().unwrap()).unwrap();
            let clock = Arc::new(FakeClock::new(std::time::Duration::from_secs(now)));
            let (_dir, node, _group) =
                crate::node::test_support::node_on(clock, Arc::new(TokioTimer));
            let node = Arc::new(node);
            node.start_knocks();
            node.tx(|tx| {
                for s in case["seed_sql"].as_array().unwrap() {
                    let params: Vec<SqlValue> = s[1].as_array().unwrap().iter().map(sql).collect();
                    tx.execute(s[0].as_str().unwrap(), &params)?;
                }
                Ok(())
            })
            .unwrap();
            let last = |table: &str| {
                let sql = format!("SELECT COALESCE(MAX(seq), 0) FROM {table}");
                json(&query(&node, &sql)[0][0]).as_i64().unwrap()
            };
            let (events, audit) = (last("events"), last("audit"));
            let human = proof.admit("human token").unwrap();
            for (caller, key) in [(Caller::Human(human), "human"), (Caller::Agent, "agent")] {
                let answered = serde_json::Value::from(&node.status(&caller).unwrap());
                let mut want = case[key]["pending_approvals"].as_i64().unwrap();
                if key == "agent" {
                    // The Python's counted those of a group that is gone.
                    let gone = "SELECT COUNT(*) FROM approvals WHERE status = 'pending' \
                                AND group_id NOT IN (SELECT group_id FROM groups)";
                    want -= json(&query(&node, gone)[0][0]).as_i64().unwrap();
                }
                assert_eq!(answered["pending_approvals"], want, "case {c}, {key}");
            }
            let mut want = case["after"].clone();
            // The Python's events as recorded: group, kind, cause, data.
            want["events"] = want["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| serde_json::json!([e[0], e[1], e[3]]))
                .collect();
            assert_eq!(written(&node, events, audit), want, "case {c}");
            node.stop().await;
        }
        assert!(cases.len() > 40);
    }

    /// The agent's status expires the join requests past their hour, as
    /// `join_approvals` does for it, but lapses no knock: the knocks are
    /// the human's (`knocks.approvals()` is the human's list alone).
    #[tokio::test]
    async fn the_agents_status_lapses_no_knock() {
        let (_dir, node, group) = node();
        let node = Arc::new(node);
        node.start_knocks();
        let now = node.now_secs();
        node.tx(|tx| {
            tx.execute(
                "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, \
                 display_name, mailbox_id, received_at, status) \
                 VALUES ('r-due', 'i1', ?, 'e30=', 'ac:v0:x', '', 'mb-1', ?, 'pending')",
                &[SqlValue::Text(group.clone()), SqlValue::Integer(now - 3601)],
            )?;
            tx.execute(
                "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, \
                 identity, mailbox_id, kp_ref, ts, lapses_at, received_at, status) \
                 VALUES ('k-due', 'kn', 'd1', 'directory.example.org', 'listing', 'ac:v0:y', \
                 'mb-2', 'kp', ?, ?, ?, 'pending')",
                &[
                    SqlValue::Integer(now - 3600),
                    SqlValue::Integer(now),
                    SqlValue::Integer(now - 3600),
                ],
            )
            .map(drop)
        })
        .unwrap();
        node.status(&Caller::Agent).unwrap();
        assert_eq!(
            query(
                &node,
                "SELECT status FROM approvals WHERE request_id = 'r-due'"
            ),
            [[SqlValue::Text("expired".into())]]
        );
        assert_eq!(
            query(
                &node,
                "SELECT status FROM knock_requests WHERE request_id = 'k-due'"
            ),
            [[SqlValue::Text("pending".into())]],
            "the human's to lapse"
        );
        node.stop().await;
    }

    /// The status shows the relay by its origin: a password or a token in
    /// the configured URL reaches neither the human nor the agent.
    #[tokio::test]
    async fn the_status_shows_the_relay_by_its_origin() {
        let (_dir, mut node, _group) = node();
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        for (url, shown) in [
            ("ws://agent:pw-x@127.0.0.1:9/v0?token=tok-x", "<redacted>"),
            ("ws://127.0.0.1:9/v0?token=tok-x", "ws://127.0.0.1:9"),
        ] {
            node.relay_url = url.into();
            let human = proof.admit("human token").unwrap();
            for caller in [Caller::Human(human), Caller::Agent] {
                let got = serde_json::Value::from(&node.status(&caller).unwrap());
                assert_eq!(got["relay"]["url"], shown);
                assert!(!got.to_string().contains("-x"), "{got}");
            }
        }
    }

    /// A store the status can't read answers 500, never a partial status.
    #[tokio::test]
    async fn a_status_the_store_cant_read_is_a_failure() {
        let (_dir, node, _group) = node();
        node.tx(|tx| tx.execute("DROP TABLE held", &[]).map(drop))
            .unwrap();
        let refused = node.status(&Caller::Agent).unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (500, "internal"));
    }

    /// A pending held row the store can't read doesn't fail the status: it
    /// is left out of the count, as the held timer sets it aside. A row
    /// whose hold id itself can't be read is a corrupt store, as anywhere
    /// else: the status answers 500.
    #[tokio::test]
    async fn a_held_row_that_cant_be_read_is_left_out_of_the_status() {
        let (_dir, node, group) = node();
        let until = node.now_secs() + 3600;
        let hold = |hold_id: &str, payload: &str| {
            format!(
                "INSERT INTO held (hold_id, group_id, direction, sender, msg_id, kind, size, \
                 payload, created_at, expires_at) VALUES ({hold_id}, '{group}', 'in', \
                 'ac:v0:peer', {hold_id}, 'a2a.message', 2, {payload}, 0, {until})"
            )
        };
        node.tx(|tx| {
            tx.execute(&hold("'h-good'", "'{}'"), &[])?;
            tx.execute(&hold("'h-bad'", "'{'"), &[]).map(drop)
        })
        .unwrap();
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let got = serde_json::Value::from(&node.status(&Caller::Human(human)).unwrap());
        assert_eq!(got["held_messages"], 1, "{got}");
        node.tx(|tx| tx.execute(&hold("X'00'", "'{}'"), &[]).map(drop))
            .unwrap();
        let human = proof.admit("human token").unwrap();
        let refused = node.status(&Caller::Human(human)).unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (500, "internal"));
    }

    /// A stored `last_online` that isn't a number is a corrupt store, as
    /// Python's `int()` of it fails: the status answers 500.
    #[tokio::test]
    async fn a_last_online_that_isnt_a_number_is_a_failure() {
        let (_dir, node, _group) = node();
        node.tx(|tx| {
            tx.execute(
                "INSERT INTO kv (key, value) VALUES ('last_online', 'soon')",
                &[],
            )
            .map(drop)
        })
        .unwrap();
        let refused = node.status(&Caller::Agent).unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (500, "internal"));
    }
}
