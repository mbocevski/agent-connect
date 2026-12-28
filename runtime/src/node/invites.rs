//! The invites' host on the node ([`InviteApiHost`]), for the invite routes
//! (creating, revoking and inspecting an invite) over [`NodeInvites`], the
//! group timer's host for closing them: outside any transaction, each store
//! call its own short one, as the Python's store commits each, and the
//! relay's REST calls awaited outside them.
//!
//! Accepting an invite isn't on the node yet: its join request, its join's
//! record and its frame through the outbox answer their seam.

use agentconnect_core::invite::{Invite, InviteLink};
use futures_util::future::BoxFuture;

use super::Node;
use super::group_timer::NodeInvites;
use crate::config::Config;
use crate::errors::ApiError;
use crate::groups::GroupError;
use crate::invites::InviteApiHost;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::relay::RelayError;
use crate::resync::lost::WayBack;
use crate::store::invites::{self, InviteRow, NewInvite};
use crate::store::{groups, kv, members, membership};

/// What the invites' host keeps on the node: what it reads of the
/// configuration, and the invites being registered in this run
/// (`_registering`).
#[derive(Debug)]
pub(super) struct InviteState {
    /// `config.display_name`, an invite's inviter by default.
    display_name: String,
    /// `config.relay_host`, the relay an invite is for.
    relay_host: String,
    /// `policy.join_ledger_per_invite`.
    join_ledger_per_invite: i64,
    /// The invites being registered in this run.
    pub(super) registering: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Held while a join's secret is kept and its row added
    /// ([`InviteApiHost::start_join`]), and while the secrets of ended joins
    /// ([`Node::forget_join_secrets`]) and of accepts that ended in none
    /// ([`Node::forget_unstarted`]) are read and deleted, and while one
    /// join's secret is ([`Node::delete_ended`]): a sweep that
    /// read an invite's old join as ended never deletes the secret of the
    /// same invite accepted again. Taken before any store transaction.
    pub(super) join_secrets: std::sync::Mutex<()>,
    /// Test hooks into the join secrets' steps.
    #[cfg(test)]
    pub(super) hooks: JoinSecretHooks,
}

/// Test hooks into the join secrets' steps: `between` runs once inside
/// [`InviteApiHost::start_join`], after the secret is kept and before the
/// join is added; `adding` runs once before an invite's row is stored;
/// `blocked` hears when a sweep of the join secrets waits
/// for a join being started.
#[cfg(test)]
#[derive(Default)]
pub(super) struct JoinSecretHooks {
    pub(super) between: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub(super) blocked: std::sync::Mutex<Option<std::sync::mpsc::Sender<&'static str>>>,
    pub(super) adding: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

#[cfg(test)]
impl std::fmt::Debug for JoinSecretHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JoinSecretHooks")
    }
}

impl InviteState {
    pub(super) fn of(config: &Config) -> Self {
        Self {
            #[cfg(test)]
            hooks: JoinSecretHooks::default(),
            join_secrets: std::sync::Mutex::new(()),
            registering: std::sync::Mutex::new(std::collections::HashSet::new()),
            display_name: config.display_name.clone(),
            relay_host: config.relay_host.clone(),
            join_ledger_per_invite: config
                .policy_limits
                .iter()
                .find(|(key, _)| *key == "join_ledger_per_invite")
                .map_or(crate::config::MIN_JOIN_LEDGER_PER_INVITE, |(_, v)| *v),
        }
    }
}

/// The core's failure, as the API answers an error that isn't the
/// daemon's: `500 internal`, by its kind.
fn core(e: &agentconnect_core::Error) -> GroupError {
    GroupError::Failed(format!("core: {}", e.kind().as_str()))
}

impl<T: Transport + 'static, M: Timer + 'static> InviteApiHost for NodeInvites<'_, T, M> {
    fn me(&self) -> String {
        self.node.me()
    }

    fn signing_key(&self) -> [u8; 32] {
        self.node.instance().public_key()
    }

    fn mailbox(&self) -> String {
        self.node.mailbox()
    }

    fn display_name(&self) -> String {
        self.node.invites.display_name.clone()
    }

    fn relay_host(&self) -> String {
        self.node.invites.relay_host.clone()
    }

    fn require_rules_active(&self) -> Result<(), ApiError> {
        if self.node.isolation().rules_active {
            Ok(())
        } else {
            Err(ApiError::new(
                409,
                "needs_isolation",
                crate::rules::NEEDS_ISOLATION,
            ))
        }
    }

    fn join_ledger_per_invite(&self) -> i64 {
        self.node.invites.join_ledger_per_invite
    }

    /// `_join_capacity`: the core ledger's default capacity.
    fn join_capacity(&self) -> i64 {
        i64::try_from(agentconnect_core::ledger::DEFAULT_LEDGER_CAPACITY).unwrap_or(i64::MAX)
    }

    /// `client.create_invite(relay_host, ttl_secs)`.
    fn new_invite(&self, ttl_secs: u64) -> Result<Invite, GroupError> {
        let databases = self
            .node
            .databases()
            .ok_or_else(|| GroupError::Failed("stopped".into()))?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Invite::create(
            client.rng(),
            client.clock(),
            &self.node.invites.relay_host,
            std::time::Duration::from_secs(ttl_secs),
        )
        .map_err(|e| core(&e))
    }

    /// The group's leaves (`len(client.members(gid))`); a group the core
    /// doesn't hold fails, as core-py's lookup raises.
    fn member_count(&self, group_id: &str) -> Result<usize, GroupError> {
        let gid =
            agentconnect_core::encoding::b64_decode(group_id, "group_id").map_err(|e| core(&e))?;
        let databases = self
            .node
            .databases()
            .ok_or_else(|| GroupError::Failed("stopped".into()))?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let group = client
            .load_group(&gid)
            .map_err(|e| core(&e))?
            .ok_or_else(|| core(&agentconnect_core::Error::Malformed("unknown group id")))?;
        group.members().map(|m| m.len()).map_err(|e| core(&e))
    }

    fn stored_members(&self, group_id: &str) -> Result<Vec<String>, GroupError> {
        self.node.stored(|tx| {
            Ok(members::of(tx, group_id)?
                .into_iter()
                .map(|m| m.identity)
                .collect())
        })
    }

    fn in_transaction(&self) -> bool {
        crate::platform::in_transaction()
    }

    fn is_unconfirmed(&self, group_id: &str) -> Result<bool, GroupError> {
        self.node
            .stored(|tx| membership::is_unconfirmed(tx, group_id))
    }

    fn way_back(&self, group_id: &str) -> Result<WayBack, GroupError> {
        self.node.stored(|tx| self.node.way_back(tx, group_id))
    }

    fn add_invite(
        &self,
        invite: &NewInvite<'_>,
        allowed: &crate::invites::Allowed<'_>,
    ) -> Result<(), GroupError> {
        #[cfg(test)]
        if let Some(adding) = super::lock(&self.node.invites.hooks.adding).take() {
            adding();
        }
        let now = self.node.now_secs();
        self.node.stored(|tx| {
            let unconfirmed = membership::is_unconfirmed(&*tx, invite.group_id)?;
            if let Err(refused) = allowed(groups::get(&*tx, invite.group_id)?.as_ref(), unconfirmed)
            {
                return Ok(Err(refused));
            }
            invites::add_invite(tx, invite, now).map(Ok)
        })?
    }

    fn delete_invite(&self, invite_id: &str) -> Result<(), GroupError> {
        self.node.stored(|tx| invites::delete_invite(tx, invite_id))
    }

    fn invite(&self, invite_id: &str) -> Result<Option<InviteRow>, GroupError> {
        self.node.stored(|tx| invites::invite(tx, invite_id))
    }

    fn put_secret(&self, name: &str, secret: &[u8]) -> Result<(), GroupError> {
        self.node
            .keys()
            .put(name, secret)
            .map_err(|_| GroupError::Failed("KeyStoreError".into()))
    }

    fn secrets_durable(&self) -> crate::send::BoxFuture<'_, Result<(), GroupError>> {
        Box::pin(async {
            let kept = self.node.keys().durable().await;
            kept.map_err(|_| GroupError::Failed("KeyStoreError".into()))
        })
    }

    fn set_registering(&self, invite_id: &str, registering: bool) {
        let mut set = super::lock(&self.node.invites.registering);
        if registering {
            set.insert(invite_id.to_owned());
        } else {
            set.remove(invite_id);
        }
    }

    fn open_registered_invite(&self, invite_id: &str) -> Result<bool, GroupError> {
        self.node
            .stored(|tx| invites::open_registered_invite(tx, invite_id))
    }

    fn hit(&self, name: &str) -> Result<(), GroupError> {
        self.node
            .hit(name)
            .map_err(|_| GroupError::Failed("FailpointError".into()))
    }

    fn register_invite<'a>(&'a self, meta: &'a Json) -> BoxFuture<'a, Result<(), RelayError>> {
        // The service builds the metadata as an object.
        let meta = serde_json::Value::from(meta)
            .as_object()
            .cloned()
            .unwrap_or_default();
        Box::pin(async move { self.node.rest().create_invite(meta).await.map(drop) })
    }

    fn relay_revoke<'a>(&'a self, invite_id: &'a str) -> BoxFuture<'a, Result<(), RelayError>> {
        Box::pin(self.node.rest().revoke_invite(invite_id))
    }

    fn invite_meta<'a>(&'a self, invite_id: &'a str) -> BoxFuture<'a, Result<Json, RelayError>> {
        Box::pin(async move {
            let meta = self.node.rest().invite_meta(invite_id).await?;
            Ok(Json::from(&meta))
        })
    }

    fn kv_get(&self, key: &str) -> Result<Option<String>, GroupError> {
        self.node.stored(|tx| kv::get(tx, key))
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), GroupError> {
        self.node.stored(|tx| kv::set(tx, key, value))
    }

    /// Under the core's client lock, outside any store transaction (the
    /// accept holds none); a refusal is the core's message, as the
    /// binding's `AgentConnectError` carries it.
    fn create_join_request(
        &self,
        link: &InviteLink,
        display_name: &str,
    ) -> Result<Vec<u8>, String> {
        let databases = self.node.databases().ok_or_else(|| "stopped".to_owned())?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        client
            .join_request_for(link, display_name)
            .map_err(|e| e.to_string())
    }

    /// The join, in one transaction with the agent's bound counted again
    /// (other accepts may have added theirs since the route counted): a new
    /// join past it isn't added, the secret the accept kept is deleted, and
    /// the accept is refused. A join already pending is replaced.
    fn add_join(&self, invite_id: &str, meta: &Json, display_name: &str) -> Result<(), GroupError> {
        let now = self.node.now_secs();
        let cap = self.agent_cap;
        let added = self.node.stored(|tx| {
            if cap {
                // A join already pending is replaced, the set no larger: only
                // a new one is bounded, so a refusal deletes only the secret
                // this accept just kept, which no pending join holds.
                let pending = invites::pending_joins(tx)?;
                let replaced = pending.iter().any(|j| j.invite_id == invite_id);
                if !replaced && pending.len() >= crate::invites::MAX_AGENT_PENDING_JOINS {
                    return Ok(false);
                }
            }
            // The join holds its secret from here on.
            super::unstarted::note(tx, invite_id, false)?;
            invites::add_join(tx, invite_id, meta, display_name, now).map(|()| true)
        })?;
        if added {
            // Due once it expires, on a connection that stays quiet too.
            let expires = meta.get("expires_at").map(serde_json::Value::from);
            if let Some(expires) = crate::expire::py_int(expires.as_ref()) {
                let lapses = expires.saturating_add(crate::expire::JOIN_CLOSED_GRACE_SECS);
                self.node.check_joins_at(Some(lapses));
            }
            return Ok(());
        }
        if self
            .node
            .keys()
            .delete(&format!("join/{invite_id}"))
            .is_err()
        {
            tracing::warn!(error = "KeyStoreError", "secret_not_forgotten");
        }
        Err(GroupError::Refused(crate::invites::too_many_joins()))
    }

    /// The invite is noted before its secret is kept ([`super::unstarted`]):
    /// a crash or a failure before the join is added leaves the note, and the
    /// secret is deleted by it.
    fn start_join(
        &self,
        invite_id: &str,
        url: &str,
        meta: &Json,
        display_name: &str,
    ) -> Result<(), GroupError> {
        let _started = super::lock(&self.node.invites.join_secrets);
        self.node.note_unstarted(invite_id)?;
        let started = (|| {
            self.put_secret(&format!("join/{invite_id}"), url.as_bytes())?;
            #[cfg(test)]
            if let Some(between) = super::lock(&self.node.invites.hooks.between).take() {
                between();
            }
            self.add_join(invite_id, meta, display_name)
        })();
        if started.is_err() {
            self.node.erase_soon();
        }
        started
    }

    fn new_msg_id(&self) -> String {
        self.node.new_msg_id().unwrap_or_default()
    }

    /// One transaction, then the outbox's wake (`_enqueue`).
    fn enqueue_frame(&self, payload: Json) -> Result<(), GroupError> {
        let now = self.node.now_secs();
        self.node.stored(|tx| {
            crate::store::outbox::enqueue(tx, "frame", None, &payload, now).map(drop)
        })?;
        self.node.wake_outbox();
        Ok(())
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// The invites' host over this node.
    pub(super) fn invites_host(&self) -> NodeInvites<'_, T, M> {
        NodeInvites {
            node: self,
            agent_cap: false,
        }
    }

    /// The invites' host for the agent's accept: its join is added only
    /// within the agent's pending joins' bound.
    pub(super) fn agent_invites_host(&self) -> NodeInvites<'_, T, M> {
        NodeInvites {
            node: self,
            agent_cap: true,
        }
    }
}

#[cfg(test)]
mod tests {
    //! The invite routes on the node, over the data-directory fixture and a
    //! relay this test answers.

    use std::sync::{Arc, Mutex};

    use agentconnect_core::clock::FakeClock;
    use serde_json::{Value, json};

    use crate::groups::InviteRevokeHost as _;
    use crate::invites::InviteApiHost as _;
    use crate::node::Node;
    use crate::node::api::Caller;
    use crate::node::test_support::{invite_meta, node_over};
    use crate::platform::{
        HttpRequest, HttpResponse, KeyStore as _, ManualTimer, MemoryConnection, MemoryKeyStore,
        MemoryTransport, SqlValue, Storage as _, Transport, TransportError,
    };
    use crate::pyjson::Json;
    use crate::tokens::HumanDigest;

    use super::{NewInvite, kv};

    type Answers = Arc<Mutex<Vec<(u16, Value)>>>;

    struct World {
        _dir: tempfile::TempDir,
        node: Node<MemoryTransport, ManualTimer>,
        relay: Arc<MemoryTransport>,
        keys: Arc<MemoryKeyStore>,
        group: String,
        /// What the relay answers next, in order; then 200 `{}`.
        answers: Answers,
    }

    /// The invites' host speaks for this instance: its identity, instance
    /// and mailbox are the node's own.
    #[test]
    fn the_host_is_this_instances() {
        let w = world();
        let host = w.node.invites_host();
        assert_eq!(host.me(), w.node.me());
        assert_eq!(host.mailbox(), w.node.mailbox());
    }

    fn world() -> World {
        let answers: Answers = Arc::new(Mutex::new(Vec::new()));
        let next = Arc::clone(&answers);
        let (relay, _links) = MemoryTransport::new(move |_: &HttpRequest| {
            let mut queue = next.lock().unwrap();
            let (status, body) = if queue.is_empty() {
                (200, json!({}))
            } else {
                queue.remove(0)
            };
            Ok(HttpResponse {
                status,
                headers: Vec::new(),
                body: body.to_string().into_bytes(),
            })
        });
        let relay = Arc::new(relay);
        let keys = Arc::new(MemoryKeyStore::new());
        let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
        let (dir, node, group) = node_over(
            Arc::clone(&clock),
            Arc::new(ManualTimer::new(clock)),
            Arc::clone(&keys) as Arc<dyn crate::platform::KeyStore>,
            Arc::clone(&relay),
        );
        World {
            _dir: dir,
            node,
            relay,
            keys,
            group,
            answers,
        }
    }

    fn body(v: &Value) -> Json {
        Json::from(v)
    }

    fn answer(w: &World, status: u16, body: Value) {
        w.answers.lock().unwrap().push((status, body));
    }

    fn requests(w: &World) -> Vec<(String, String)> {
        w.relay
            .requests()
            .into_iter()
            .map(|r| {
                (
                    r.method,
                    r.url
                        .rsplit_once("/v0/")
                        .map(|(_, p)| p.to_owned())
                        .unwrap_or(r.url),
                )
            })
            .collect()
    }

    fn status(w: &World, invite_id: &str) -> Option<String> {
        let rows = w
            .node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.query(
                    "SELECT status FROM invites WHERE invite_id = ?",
                    &[SqlValue::Text(invite_id.into())],
                )
            })
            .unwrap();
        rows.first().map(|r| match &r[0] {
            SqlValue::Text(t) => t.clone(),
            other => format!("{other:?}"),
        })
    }

    fn secret_kept(w: &World, invite_id: &str) -> bool {
        w.keys
            .get(&format!("invite/{invite_id}"))
            .unwrap()
            .is_some()
    }

    /// The one row's one column `sql` reads, as text.
    fn column(w: &World, sql: &str) -> String {
        let rows = w
            .node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query(sql, &[]))
            .unwrap();
        match &rows[0][0] {
            SqlValue::Text(t) => t.clone(),
            other => format!("{other:?}"),
        }
    }

    async fn created(w: &World, caller: &Caller<'_>, b: Value) -> Value {
        Value::from(
            &w.node
                .create_invite(caller, &w.group, &body(&b))
                .await
                .unwrap(),
        )
    }

    /// The human's invite and the agent's are created, kept open with
    /// their secrets, and registered at the relay with their public
    /// metadata only; the answer carries the URL for the caller.
    #[tokio::test(flavor = "current_thread")]
    async fn an_invite_is_created_registered_and_answered() {
        let w = world();
        let digest = HumanDigest::for_tests("t");
        let human = Caller::Human(digest.admit("t").unwrap());
        let made = created(&w, &human, json!({"ttl_secs": 600, "inviter_name": "Ann"})).await;
        let id = made["invite_id"].as_str().unwrap().to_owned();
        assert!(
            made["url"]
                .as_str()
                .unwrap()
                .starts_with("https://relay.test/"),
            "{made}"
        );
        assert_eq!(made["expires_at"], w.node.now_secs() + 600);
        assert_eq!(status(&w, &id).as_deref(), Some("open"));
        assert!(secret_kept(&w, &id));
        assert_eq!(requests(&w), [("POST".to_owned(), "invites".to_owned())]);
        let sent: Value = serde_json::from_slice(&w.relay.requests()[0].body).unwrap();
        assert_eq!(
            (&sent["invite_id"], &sent["inviter_name"]),
            (&json!(id), &json!("Ann"))
        );
        assert!(!String::from_utf8_lossy(&w.relay.requests()[0].body).contains('#'));
        let agents = created(&w, &Caller::Agent, json!({})).await;
        assert_ne!(agents["invite_id"], made["invite_id"]);
        // A replica invite, the human's: as plain to the relay.
        let replica = created(&w, &human, json!({"replica": true})).await;
        assert_eq!(
            status(&w, replica["invite_id"].as_str().unwrap()).as_deref(),
            Some("open")
        );
    }

    /// A browser member (ADR-011 §7) makes no invite of any kind, since
    /// nobody there could approve the join: nothing is kept, and nothing
    /// reaches the relay.
    #[tokio::test(flavor = "current_thread")]
    async fn a_browser_member_makes_no_invite() {
        let mut w = world();
        w.node.may_own = false;
        let digest = HumanDigest::for_tests("t");
        let human = Caller::Human(digest.admit("t").unwrap());
        for (caller, new) in [
            (&Caller::Agent, json!({})),
            (&human, json!({})),
            (&human, json!({"replica": true})),
        ] {
            let refused = w
                .node
                .create_invite(caller, &w.group, &body(&new))
                .await
                .unwrap_err();
            assert_eq!(
                (refused.status, refused.code.as_str()),
                (403, "not_permitted"),
                "{new}"
            );
        }
        assert_eq!(requests(&w), []);
    }

    /// A plain invite is the agent's API's, for the human too: a group the
    /// agent doesn't see is no group. Nothing reaches the relay.
    #[tokio::test(flavor = "current_thread")]
    async fn a_group_hidden_from_the_agent_takes_no_plain_invite() {
        let w = world();
        w.node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE groups SET hidden = 1 WHERE group_id = ?",
                    &[SqlValue::Text(w.group.clone())],
                )
            })
            .unwrap();
        let digest = HumanDigest::for_tests("t");
        let human = Caller::Human(digest.admit("t").unwrap());
        for caller in [Caller::Agent, human] {
            let e = w
                .node
                .create_invite(&caller, &w.group, &body(&json!({})))
                .await
                .unwrap_err();
            assert_eq!(
                (e.status, e.code.as_str(), e.message.as_str()),
                (404, "not_found", "no such active group")
            );
        }
        assert_eq!(requests(&w), Vec::<(String, String)>::new());
    }

    /// A registration the relay refuses is answered with its code; the
    /// invite is revoked there and its row and secret are gone.
    #[tokio::test(flavor = "current_thread")]
    async fn a_refused_registration_leaves_nothing_behind() {
        let w = world();
        answer(&w, 409, json!({"code": "quota", "detail": "too many"}));
        let e = w
            .node
            .create_invite(&Caller::Agent, &w.group, &body(&json!({})))
            .await
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (502, "relay"));
        let calls = requests(&w);
        assert_eq!(calls.len(), 2, "{calls:?}");
        let id = calls[1].1.trim_start_matches("invites/").to_owned();
        assert_eq!(calls[1].0, "DELETE");
        assert_eq!(status(&w, &id), None);
        assert!(!secret_kept(&w, &id));
    }

    /// A keystore that writes behind: what it took is durable once `written`
    /// has a permit, or never if that is closed.
    struct Behind {
        keys: MemoryKeyStore,
        written: tokio::sync::Semaphore,
    }

    impl crate::platform::KeyStore for Behind {
        fn get(
            &self,
            name: &str,
        ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, crate::platform::KeyStoreError> {
            self.keys.get(name)
        }
        fn put(&self, name: &str, secret: &[u8]) -> Result<(), crate::platform::KeyStoreError> {
            self.keys.put(name, secret)
        }
        fn put_new(
            &self,
            name: &str,
            secret: &[u8],
        ) -> Result<bool, crate::platform::KeyStoreError> {
            self.keys.put_new(name, secret)
        }
        fn delete(&self, name: &str) -> Result<bool, crate::platform::KeyStoreError> {
            self.keys.delete(name)
        }
        fn durable(
            &self,
        ) -> crate::send::BoxFuture<'_, Result<(), crate::platform::KeyStoreError>> {
            Box::pin(async {
                let written = self.written.acquire().await;
                written
                    .map(tokio::sync::SemaphorePermit::forget)
                    .map_err(|_| crate::platform::KeyStoreError::Backend("the write failed".into()))
            })
        }
    }

    /// With a keystore that writes behind, the relay hears of an invite, and
    /// the caller gets its link, only once the secret is durable; so it is
    /// for a join and its request. If the write fails, the call fails and
    /// nothing is sent.
    #[tokio::test(flavor = "current_thread")]
    async fn nothing_is_sent_before_its_secret_is_durable() {
        for (join, fails) in [(false, false), (false, true), (true, false), (true, true)] {
            let meta = Arc::new(Mutex::new(json!({})));
            let answers = Arc::clone(&meta);
            let (relay, _links) = MemoryTransport::new(move |r: &HttpRequest| {
                let open = r.method == "GET";
                let body = if open {
                    answers.lock().unwrap().clone()
                } else {
                    json!({})
                };
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: body.to_string().into_bytes(),
                })
            });
            let relay = Arc::new(relay);
            let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
            let keys = Arc::new(Behind {
                keys: MemoryKeyStore::new(),
                written: tokio::sync::Semaphore::new(0),
            });
            let (_dir, node, group) = node_over(
                Arc::clone(&clock),
                Arc::new(ManualTimer::new(clock)),
                Arc::clone(&keys) as Arc<dyn crate::platform::KeyStore>,
                Arc::clone(&relay),
            );
            let mut options = json!({});
            let mut invite_id = None;
            if join {
                // This member's own invite, which it then accepts.
                keys.written.add_permits(1);
                let own = body(&options);
                let made = node.create_invite(&Caller::Agent, &group, &own).await;
                let made = Value::from(&made.unwrap());
                *meta.lock().unwrap() = invite_meta(&made, "open");
                options = json!({"url": made["url"]});
                invite_id = Some(made["invite_id"].as_str().unwrap().to_owned());
            }
            // What the relay is told: a request that changes something, and
            // the frames queued for it.
            let told = || {
                let posts = relay
                    .requests()
                    .iter()
                    .filter(|r| r.method == "POST")
                    .count();
                let queued = node
                    .stored(|tx| tx.query("SELECT seq FROM outbox", &[]))
                    .unwrap();
                (posts, queued.len())
            };
            let before = told();
            let options = body(&options);
            let mut call: crate::send::BoxFuture<'_, _> = if join {
                Box::pin(node.accept_invite(&Caller::Agent, &options))
            } else {
                Box::pin(node.create_invite(&Caller::Agent, &group, &options))
            };
            assert!(futures_util::poll!(&mut call).is_pending(), "join {join}");
            let kept = if let Some(id) = invite_id {
                keys.get(&format!("join/{id}"))
            } else {
                let newest = "SELECT invite_id FROM invites ORDER BY rowid DESC LIMIT 1";
                let mut row = node.stored(|tx| tx.query(newest, &[])).unwrap().remove(0);
                let SqlValue::Text(id) = row.remove(0) else {
                    panic!("an invite id");
                };
                keys.get(&format!("invite/{id}"))
            };
            assert!(kept.unwrap().is_some(), "it waits on the write");
            assert_eq!(told(), before, "join {join}: before the secret is durable");
            if fails {
                keys.written.close();
                let e = call.await.unwrap_err();
                assert_eq!((e.status, e.code.as_str()), (500, "internal"));
                assert_eq!(told(), before, "join {join}: the write failed");
            } else {
                keys.written.add_permits(1);
                call.await.unwrap();
                assert_ne!(told(), before, "join {join}: durable now");
            }
        }
    }

    /// The relay takes an invite's registration, and answers it only once
    /// `release` is told; with `revoke`, a revoke only once that is told.
    struct Slow {
        relay: MemoryTransport,
        release: tokio::sync::Notify,
        revoke: Option<tokio::sync::Notify>,
    }

    impl Transport for Slow {
        type Conn = MemoryConnection;

        fn connect(
            &self,
            url: &str,
        ) -> impl Future<Output = Result<Self::Conn, TransportError>> + Send {
            self.relay.connect(url)
        }

        async fn request(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
            if request.method == "POST" {
                self.release.notified().await;
            }
            if let Some(revoke) = self.revoke.as_ref().filter(|_| request.method == "DELETE") {
                revoke.notified().await;
            }
            self.relay.request(request).await
        }
    }

    fn slow(revoke: bool) -> Arc<Slow> {
        let (relay, _links) = MemoryTransport::new(|_: &HttpRequest| {
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: b"{}".to_vec(),
            })
        });
        Arc::new(Slow {
            relay,
            release: tokio::sync::Notify::new(),
            revoke: revoke.then(tokio::sync::Notify::new),
        })
    }

    /// An invite revoked, or closed with its group's, while the relay
    /// registers it never opens: the relay isn't asked meanwhile, no link
    /// comes back, and it is revoked there after the registration. A
    /// creation that is cut off wakes the timer too, which may ask then.
    #[tokio::test(flavor = "current_thread")]
    async fn a_revoke_wins_over_a_registration_still_running() {
        for (close, cut) in [(false, false), (true, false), (false, true), (true, true)] {
            let slow = slow(false);
            let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
            let keys = Arc::new(MemoryKeyStore::new());
            let (_dir, node, group) = node_over(
                Arc::clone(&clock),
                Arc::new(ManualTimer::new(clock)),
                keys as Arc<dyn crate::platform::KeyStore>,
                Arc::clone(&slow),
            );
            let row = || {
                node.stored(|tx| {
                    tx.query(
                        "SELECT invite_id, status FROM invites ORDER BY rowid DESC LIMIT 1",
                        &[],
                    )
                })
                .unwrap()
                .remove(0)
            };
            let asked = || -> Vec<String> {
                let sent = slow.relay.requests();
                sent.into_iter().map(|r| r.method).collect()
            };
            let woken = async || {
                tokio::time::timeout(std::time::Duration::ZERO, node.group_wake.notified())
                    .await
                    .is_ok()
            };
            let options = body(&json!({}));
            let mut creating = Box::pin(node.create_invite(&Caller::Agent, &group, &options));
            assert!(futures_util::poll!(&mut creating).is_pending());
            let SqlValue::Text(id) = row().remove(0) else {
                panic!("an invite id");
            };
            if close {
                node.transact(None, |t| {
                    let host = crate::node::groups::GroupsHost::new(t);
                    crate::groups::close_invites(&host, &group, false).unwrap();
                    Ok(())
                })
                .unwrap();
            } else {
                let done = node.revoke_invite(&Caller::Agent, &id).await.unwrap();
                assert_eq!(Value::from(&done), json!({"revoking": id}));
            }
            assert_eq!(row()[1], SqlValue::Text("revoking".into()));
            assert!(woken().await);
            assert_eq!(asked(), Vec::<String>::new());
            assert!(node.invites_host().registering(&id));
            if cut {
                drop(creating);
            } else {
                slow.release.notify_one();
                let e = creating.await.unwrap_err();
                assert_eq!((e.status, e.code.as_str()), (409, "invite_revoked"));
                assert_eq!(asked(), ["POST", "DELETE"]);
            }
            assert!(woken().await, "the timer finishes it");
            assert!(!node.invites_host().registering(&id));
            assert_eq!(row()[1], SqlValue::Text("revoking".into()));
        }
    }

    /// A connect that finds an invite this run is registering, next to one an
    /// earlier run left, and gets to it only once its registration ended:
    /// it is open and its link handed out, so it stays; the other is revoked.
    #[tokio::test(flavor = "current_thread")]
    async fn a_connect_keeps_an_invite_registered_while_it_revokes_another() {
        let slow = slow(true);
        let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
        let keys = Arc::new(MemoryKeyStore::new());
        let (_dir, node, group) = node_over(
            Arc::clone(&clock),
            Arc::new(ManualTimer::new(clock)),
            Arc::clone(&keys) as Arc<dyn crate::platform::KeyStore>,
            Arc::clone(&slow),
        );
        let now = node.now_secs();
        node.tx(|tx| {
            crate::store::invites::add_invite(
                tx,
                &NewInvite {
                    invite_id: "left",
                    group_id: &group,
                    expires_at: now + 600,
                    max_uses: 1,
                    status: "registering",
                    replica: false,
                    instance: None,
                    pinned_only: false,
                    no_fallback: false,
                    or_introduced: false,
                },
                now - 60,
            )
        })
        .unwrap();
        let secret = node.event_rng().array::<32>().unwrap();
        keys.put("invite/left", &secret).unwrap();

        let options = body(&json!({}));
        let mut creating = Box::pin(node.create_invite(&Caller::Agent, &group, &options));
        assert!(futures_util::poll!(&mut creating).is_pending());
        let mut connected = Box::pin(node.on_connected());
        assert!(futures_util::poll!(&mut connected).is_pending());
        slow.release.notify_one();
        let made = Value::from(&creating.await.unwrap());
        let id = made["invite_id"].as_str().unwrap();
        slow.revoke.as_ref().unwrap().notify_one();
        assert!(
            futures_util::poll!(&mut connected).is_ready(),
            "a revoke more"
        );

        let state = |id: &str| {
            node.stored(|tx| crate::store::invites::invite(tx, id))
                .unwrap()
                .unwrap()
        };
        assert_eq!(state(id).status, "open");
        assert!(keys.get(&format!("invite/{id}")).unwrap().is_some());
        assert_eq!(state("left").status, "revoked");
        assert!(keys.get("invite/left").unwrap().is_none());
        let revoked: Vec<String> = slow
            .relay
            .requests()
            .into_iter()
            .filter(|r| r.method == "DELETE")
            .map(|r| r.url)
            .collect();
        assert_eq!(revoked.len(), 1);
        assert!(revoked[0].ends_with("/v0/invites/left"), "{revoked:?}");
    }

    /// Revoking an invite revokes it at the relay, marks it, and forgets
    /// its secret; one this node doesn't hold is `404`.
    #[tokio::test(flavor = "current_thread")]
    async fn an_invite_is_revoked_at_the_relay_then_forgotten() {
        let w = world();
        let made = created(&w, &Caller::Agent, json!({})).await;
        let id = made["invite_id"].as_str().unwrap();
        let done = w.node.revoke_invite(&Caller::Agent, id).await.unwrap();
        assert_eq!(Value::from(&done), json!({"revoked": id}));
        assert_eq!(
            requests(&w)[1],
            ("DELETE".to_owned(), format!("invites/{id}"))
        );
        assert_eq!(status(&w, id).as_deref(), Some("revoked"));
        assert!(!secret_kept(&w, id));
        let e = w
            .node
            .revoke_invite(&Caller::Agent, "no-such")
            .await
            .unwrap_err();
        assert_eq!(
            (e.status, e.code.as_str(), e.message.as_str()),
            (404, "not_found", "no such invite")
        );
    }

    /// The answer says whether the relay confirmed the revoke. A relay that
    /// can't be asked now, or refuses it for now, leaves it stored for the
    /// group timer, which is woken; another refusal is the error it was.
    #[tokio::test(flavor = "current_thread")]
    async fn a_revoke_says_whether_the_relay_confirmed_it() {
        let cases = [
            (404, "invite_not_open", Ok("revoked")), // the relay holds none
            (429, "rate_limited", Ok("revoking")),
            (500, "internal", Ok("revoking")),
            (403, "auth_failed", Err("relay")),
        ];
        for (http, code, want) in cases {
            let w = world();
            let made = created(&w, &Caller::Agent, json!({})).await;
            let id = made["invite_id"].as_str().unwrap();
            answer(&w, http, json!({"code": code, "detail": "no"}));
            let done = w.node.revoke_invite(&Caller::Agent, id).await;
            let kept = match want {
                Ok(state) => {
                    assert_eq!(Value::from(&done.unwrap()), json!({state: id}), "{code}");
                    state
                }
                Err(refusal) => {
                    let e = done.unwrap_err();
                    assert_eq!((e.status, e.code.as_str()), (502, refusal));
                    "revoking"
                }
            };
            assert_eq!(status(&w, id).as_deref(), Some(kept), "{code}");
            assert!(!secret_kept(&w, id));
            let woken =
                tokio::time::timeout(std::time::Duration::ZERO, w.node.group_wake.notified())
                    .await
                    .is_ok();
            assert_eq!(woken, kept == "revoking", "{code}");
        }
    }

    /// Revoking an invite frees its requests' room in the join ledger: its
    /// rows leave the store and the ledger held in memory is read again, so
    /// another invite's request finds the room they took. The other
    /// invite's entries stay.
    #[tokio::test(flavor = "current_thread")]
    async fn a_revoked_invites_requests_leave_the_ledger_in_memory_too() {
        let w = world();
        let made = created(&w, &Caller::Agent, json!({})).await;
        let id = made["invite_id"].as_str().unwrap();
        let rng = agentconnect_core::Rng::for_test("node-revoke-frees");
        let row = |invite: &str| {
            let (request, kp) = (rng.array::<16>().unwrap(), rng.array::<32>().unwrap());
            let (request, kp) = (
                agentconnect_core::encoding::b64(&request),
                agentconnect_core::encoding::b64(&kp),
            );
            let invite = invite.to_owned();
            w.node
                .tx(|tx| {
                    tx.execute(
                        "INSERT INTO join_ledger (request_id, invite_id, kp_ref, forget_after) \
                         VALUES (?, ?, ?, ?)",
                        &[
                            SqlValue::Text(request),
                            SqlValue::Text(invite),
                            SqlValue::Text(kp),
                            SqlValue::Integer(i64::MAX / 2),
                        ],
                    )
                    .map(drop)
                })
                .unwrap();
        };
        row(id);
        row(id);
        row("another");
        w.node.joins.reload();
        let held = || {
            w.node
                .stored(|tx| Ok(w.node.joins.with_ledger(tx, |l| l.len())))
                .unwrap()
                .unwrap()
        };
        assert_eq!(held(), 3);
        w.node.revoke_invite(&Caller::Agent, id).await.unwrap();
        assert_eq!(held(), 1, "the room its requests took is free");
        let left = w
            .node
            .tx(|tx| tx.query("SELECT invite_id FROM join_ledger", &[]))
            .unwrap();
        assert_eq!(left, [[SqlValue::Text("another".into())]]);
    }

    /// Inspecting a link asks the relay for its public metadata, marked
    /// untrusted, with a warning for one closed; a link for another relay
    /// is refused before anything is asked, and one the relay calls closed
    /// is `invite_not_open`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_link_is_inspected_as_its_relay_answers() {
        let w = world();
        let made = created(&w, &Caller::Agent, json!({})).await;
        let url = made["url"].as_str().unwrap().to_owned();
        answer(&w, 200, invite_meta(&made, "revoked"));
        let shown = Value::from(
            &w.node
                .inspect_invite(&Caller::Agent, &body(&json!({"url": url})))
                .await
                .unwrap(),
        );
        assert_eq!(shown["untrusted"], true);
        assert_eq!(shown["meta"]["group_name"], "Fixture");
        assert!(shown["warning"].is_string(), "{shown}");
        assert_eq!(requests(&w)[1].0, "GET");
        let other = url.replace("relay.test", "relay.example.org");
        let e = w
            .node
            .inspect_invite(&Caller::Agent, &body(&json!({"url": other})))
            .await
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (400, "wrong_relay"));
        // A link's relay with a login in it: the link is refused, no more.
        let login = url.replace("relay.test", "user:hidden@relay.test");
        let e = w
            .node
            .inspect_invite(&Caller::Agent, &body(&json!({"url": login})))
            .await
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (400, "bad_request"));
        assert!(e.message.contains("user name or password"), "{}", e.message);
        assert!(!e.message.contains("hidden"), "{}", e.message);
        answer(&w, 404, json!({"code": "invite_not_open"}));
        let e = w
            .node
            .inspect_invite(&Caller::Agent, &body(&json!({"url": url})))
            .await
            .unwrap_err();
        assert_eq!(e.code, "invite_not_open");
        let e = w
            .node
            .inspect_invite(&Caller::Agent, &body(&json!({})))
            .await
            .unwrap_err();
        assert_eq!(
            (e.status, e.message.as_str()),
            (400, "url must be a string")
        );
        assert_eq!(requests(&w).len(), 3);
    }

    /// An invite is accepted as the Python accepts it: the relay says it is
    /// open, the join's secret (its URL) is kept, the join starts pending and
    /// its request goes out through the outbox as a `join` frame.
    #[tokio::test(flavor = "current_thread")]
    async fn an_invite_is_accepted_through_the_outbox() {
        let w = world();
        let made = created(&w, &Caller::Agent, json!({})).await;
        let url = made["url"].as_str().unwrap().to_owned();
        let invite_id = made["invite_id"].as_str().unwrap().to_owned();
        answer(&w, 200, invite_meta(&made, "open"));
        let wakes = w.node.outbox_wakes();
        let accepted = Value::from(
            &w.node
                .accept_invite(
                    &Caller::Agent,
                    &body(&json!({"url": url, "display_name": "Jo"})),
                )
                .await
                .unwrap(),
        );
        assert_eq!(accepted["invite_id"], invite_id);
        assert_eq!(accepted["status"], "pending");
        assert_eq!(accepted["meta"]["status"], "open");
        let kept = w.keys.get(&format!("join/{invite_id}")).unwrap().unwrap();
        assert_eq!(kept.as_slice(), url.as_bytes());
        assert_eq!(
            column(
                &w,
                &format!("SELECT status FROM joins WHERE invite_id = '{invite_id}'")
            ),
            "pending"
        );
        let row: Value = serde_json::from_str(&column(
            &w,
            &format!("SELECT payload FROM outbox WHERE json_extract(payload, '$.frame.invite_id') = '{invite_id}'"),
        ))
        .unwrap();
        let frame = &row["frame"];
        assert_eq!(
            (frame["t"].as_str(), frame["invite_id"].as_str()),
            (Some("join"), Some(invite_id.as_str()))
        );
        let env = &frame["env"];
        assert_eq!(env["kind"], "join_request");
        assert_eq!(env["sender"], w.node.mailbox());
        assert_eq!(env["msg_id"], row["msg_id"]);
        assert!(env["ct"].as_str().is_some_and(|ct| !ct.is_empty()));
        assert_eq!(w.node.outbox_wakes(), wakes + 1);
    }

    /// The human accepts through the route as the agent does, and the
    /// human's rejoin reaches the rejoin: a group this instance is still
    /// in is refused before anything of the invite is kept.
    #[tokio::test(flavor = "current_thread")]
    async fn the_human_accepts_and_asks_to_rejoin_through_the_route() {
        let w = world();
        let digest = HumanDigest::for_tests("t");
        let human = Caller::Human(digest.admit("t").unwrap());
        let made = created(&w, &Caller::Agent, json!({})).await;
        let url = made["url"].as_str().unwrap().to_owned();
        let invite_id = made["invite_id"].as_str().unwrap().to_owned();
        let e = w
            .node
            .accept_invite(&human, &body(&json!({"url": url, "rejoin": w.group})))
            .await
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (409, "not_rejoinable"));
        assert!(w.keys.get(&format!("join/{invite_id}")).unwrap().is_none());
        answer(&w, 200, invite_meta(&made, "open"));
        let accepted = Value::from(
            &w.node
                .accept_invite(&human, &body(&json!({"url": url})))
                .await
                .unwrap(),
        );
        assert_eq!(accepted["status"], "pending");
    }

    /// A group the core joined from a Welcome whose message then failed
    /// (`_joined_out_of_sync`, its store row new) can be rejoined by the
    /// human: it is recorded out of sync, with its creator and members, so
    /// the rejoin has what it checks the group against.
    #[tokio::test(flavor = "current_thread")]
    async fn the_human_can_rejoin_a_group_joined_from_a_failed_welcome() {
        use crate::platform::Storage as _;
        let w = world();
        // Another member's invite into the group, made before this
        // instance lost it.
        let made = created(&w, &Caller::Agent, json!({})).await;
        let url = made["url"].as_str().unwrap().to_owned();
        let invite_id = made["invite_id"].as_str().unwrap().to_owned();
        let creator_key = format!("{}/{}", crate::invites::CREATOR_KEY, w.group);
        w.node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                for (sql, key) in [
                    ("DELETE FROM members WHERE group_id = ?", &w.group),
                    ("DELETE FROM floor_state WHERE group_id = ?", &w.group),
                    ("DELETE FROM groups WHERE group_id = ?", &w.group),
                    ("DELETE FROM kv WHERE key = ?", &creator_key),
                ] {
                    tx.execute(sql, &[crate::platform::SqlValue::Text(key.clone())])?;
                }
                Ok(())
            })
            .unwrap();
        w.node
            .transact(None, |t| w.node.joined_out_of_sync(t, &w.group, None))
            .unwrap();
        let digest = HumanDigest::for_tests("t");
        let human = Caller::Human(digest.admit("t").unwrap());
        answer(&w, 200, invite_meta(&made, "open"));
        let accepted = Value::from(
            &w.node
                .accept_invite(&human, &body(&json!({"url": url, "rejoin": w.group})))
                .await
                .unwrap(),
        );
        assert_eq!(accepted["status"], "pending");
        let target = w
            .node
            .invites_host()
            .kv_get(&format!("{}/{invite_id}", crate::invites::REJOIN_KEY))
            .unwrap()
            .unwrap();
        let target: Value = serde_json::from_str(&target).unwrap();
        assert_eq!(target["group_id"], json!(w.group));
        assert_eq!(target["created_by"], json!(w.node.me()));
        assert_eq!(target["roster"], json!([w.node.me()]));
    }

    /// What waits in the outbox for the link's join.
    fn queued_request(w: &World) -> Value {
        let frame = column(
            w,
            "SELECT payload FROM outbox WHERE json_extract(payload, '$.frame.t') = 'join'",
        );
        let row: Value = serde_json::from_str(&frame).unwrap();
        let ct = row["frame"]["env"]["ct"].as_str().unwrap();
        serde_json::from_slice(&agentconnect_core::encoding::b64_decode(ct, "ct").unwrap()).unwrap()
    }

    /// The link alone decides what is sent: with `j=1` a sealed request, also
    /// when the relay's answer names another version or asks for the readable
    /// form; without it, the readable form, as before.
    #[tokio::test(flavor = "current_thread")]
    async fn an_accept_sends_the_form_the_link_asks_for() {
        for seals in [true, false] {
            let w = world();
            let made = created(&w, &Caller::Agent, json!({})).await;
            let mut url = made["url"].as_str().unwrap().to_owned();
            assert!(url.contains("&j=1&s="), "a new link asks for the seal");
            if !seals {
                url = url.replace("&j=1", "");
            }
            let mut meta = invite_meta(&made, "open");
            for (key, value) in [("j", json!(0)), ("seals", json!(false))] {
                meta[key] = value;
            }
            answer(&w, 200, meta);
            w.node
                .accept_invite(
                    &Caller::Agent,
                    &body(&json!({"url": url, "display_name": "Jo"})),
                )
                .await
                .unwrap();
            let sent = queued_request(&w);
            let fields: Vec<&String> = sent.as_object().unwrap().keys().collect();
            if seals {
                assert_eq!(fields, ["invite_id", "sealed", "v"]);
            } else {
                assert_eq!(sent["display_name"], "Jo");
            }
        }
    }

    /// A link that asks for a form this version doesn't know is refused with
    /// what to do about it, before the relay is asked or anything is kept.
    #[tokio::test(flavor = "current_thread")]
    async fn a_link_for_a_newer_version_is_refused_and_says_so() {
        let w = world();
        let made = created(&w, &Caller::Agent, json!({})).await;
        let url = made["url"].as_str().unwrap().replace("j=1", "j=2");
        let asked = requests(&w).len();
        let e = w
            .node
            .accept_invite(&Caller::Agent, &body(&json!({"url": url})))
            .await
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (400, "bad_request"));
        assert!(e.message.contains("needs a newer version"), "{}", e.message);
        assert_eq!(requests(&w).len(), asked);
        assert_eq!(
            column(
                &w,
                "SELECT COUNT(*) FROM outbox WHERE json_extract(payload, '$.frame.t') = 'join'"
            ),
            "Integer(0)"
        );
    }

    /// Accepting is refused, with nothing kept, for an invite that isn't
    /// open, the agent's rejoin, and the restricted tier.
    #[tokio::test(flavor = "current_thread")]
    async fn an_accept_is_refused_with_nothing_kept() {
        let w = world();
        let made = created(&w, &Caller::Agent, json!({})).await;
        let url = made["url"].as_str().unwrap().to_owned();
        let invite_id = made["invite_id"].as_str().unwrap().to_owned();
        answer(&w, 200, invite_meta(&made, "exhausted"));
        let e = w
            .node
            .accept_invite(&Caller::Agent, &body(&json!({"url": url})))
            .await
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (409, "invite_not_open"));
        let e = w
            .node
            .accept_invite(
                &Caller::Agent,
                &body(&json!({"url": url, "rejoin": w.group})),
            )
            .await
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (403, "human_only"));
        let e = w
            .node
            .accept_invite(&Caller::Restricted, &body(&json!({"url": url})))
            .await
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (404, "not_found"));
        assert!(w.keys.get(&format!("join/{invite_id}")).unwrap().is_none());
        assert_eq!(
            column(
                &w,
                "SELECT COUNT(*) FROM outbox WHERE json_extract(payload, '$.frame.t') = 'join'"
            ),
            "Integer(0)"
        );
    }

    /// The agent's accepts stop at its pending joins' bound: the accept
    /// that makes the 64th pending join is taken, the next is refused
    /// (`too_many_joins`, saying the human may still accept) with nothing
    /// kept, and the human's accept past the bound is taken.
    #[tokio::test(flavor = "current_thread")]
    async fn the_agents_accepts_stop_at_its_pending_joins_bound() {
        let w = world();
        let now = w.node.now_secs();
        let meta = Json::Object(vec![("protocol".into(), Json::Number(0.into()))]);
        w.node
            .tx(|tx| {
                for n in 1..crate::invites::MAX_AGENT_PENDING_JOINS {
                    crate::store::invites::add_join(tx, &format!("seeded-{n}"), &meta, "Me", now)?;
                }
                Ok(())
            })
            .unwrap();
        let pending = || {
            w.node
                .tx(|tx| crate::store::invites::pending_joins(tx))
                .unwrap()
                .len()
        };
        let accept = |caller| {
            let w = &w;
            async move {
                let made = created(w, &Caller::Agent, json!({})).await;
                let url = made["url"].as_str().unwrap().to_owned();
                let invite_id = made["invite_id"].as_str().unwrap().to_owned();
                answer(w, 200, invite_meta(&made, "open"));
                let answered = w
                    .node
                    .accept_invite(caller, &body(&json!({"url": url})))
                    .await;
                (answered, invite_id)
            }
        };
        let (taken, _) = accept(&Caller::Agent).await;
        assert_eq!(Value::from(&taken.unwrap())["status"], "pending");
        assert_eq!(pending(), crate::invites::MAX_AGENT_PENDING_JOINS);
        let (refused, invite_id) = accept(&Caller::Agent).await;
        let e = refused.unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (409, "too_many_joins"));
        assert!(
            e.message.contains("the human can still accept"),
            "{}",
            e.message
        );
        assert!(w.keys.get(&format!("join/{invite_id}")).unwrap().is_none());
        assert_eq!(pending(), crate::invites::MAX_AGENT_PENDING_JOINS);
        let digest = HumanDigest::for_tests("t");
        let human = Caller::Human(digest.admit("t").unwrap());
        let (taken, _) = accept(&human).await;
        assert_eq!(Value::from(&taken.unwrap())["status"], "pending");
        assert_eq!(pending(), crate::invites::MAX_AGENT_PENDING_JOINS + 1);
    }

    /// The bound holds however accepts interleave: two agent accepts that
    /// both counted 63 others before either added its join, the second's
    /// add (in the transaction that counts again) is refused, the secret it
    /// kept deleted and no join added. Adding again a join already pending
    /// replaces it and passes; the human's add passes at the bound.
    #[tokio::test(flavor = "current_thread")]
    async fn the_agents_bound_is_counted_again_where_the_join_is_added() {
        let w = world();
        let now = w.node.now_secs();
        let meta = Json::Object(vec![("protocol".into(), Json::Number(0.into()))]);
        let bound = crate::invites::MAX_AGENT_PENDING_JOINS;
        w.node
            .tx(|tx| {
                for n in 1..bound {
                    crate::store::invites::add_join(tx, &format!("seeded-{n}"), &meta, "Me", now)?;
                }
                Ok(())
            })
            .unwrap();
        let pending = || {
            w.node
                .tx(|tx| crate::store::invites::pending_joins(tx))
                .unwrap()
                .len()
        };
        let agent = w.node.agent_invites_host();
        // The first of the two takes the last place.
        w.keys.put("join/first", b"url").unwrap();
        agent.add_join("first", &meta, "Me").unwrap();
        assert_eq!(pending(), bound);
        // The second, past the bound now: refused, its secret gone.
        w.keys.put("join/second", b"url").unwrap();
        let e = agent.add_join("second", &meta, "Me").unwrap_err();
        let crate::groups::GroupError::Refused(e) = e else {
            panic!("{e:?}")
        };
        assert_eq!((e.status, e.code.as_str()), (409, "too_many_joins"));
        assert_eq!(
            e,
            crate::invites::too_many_joins(),
            "the same answer as the route's"
        );
        assert!(w.keys.get("join/second").unwrap().is_none());
        assert_eq!(pending(), bound);
        // A join already pending is replaced, not added: it passes.
        agent.add_join("first", &meta, "Me").unwrap();
        assert_eq!(pending(), bound);
        // The human's isn't bounded.
        w.node
            .invites_host()
            .add_join("human", &meta, "Me")
            .unwrap();
        assert_eq!(pending(), bound + 1);
        // Past the bound now by the human's, the agent's accept of the
        // pending "first" again (its secret put again, as `accept` does
        // before adding) is a replace: taken, and the secret kept, so the
        // join still matches its Welcome.
        w.keys.put("join/first", b"url again").unwrap();
        agent.add_join("first", &meta, "Me").unwrap();
        assert_eq!(pending(), bound + 1);
        let first = w
            .node
            .tx(|tx| crate::store::invites::pending_joins(tx))
            .unwrap();
        assert!(
            first.iter().any(|j| j.invite_id == "first"),
            "still pending"
        );
        assert_eq!(
            w.keys
                .get("join/first")
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(&b"url again"[..]),
            "its secret kept"
        );
    }

    /// The routes aren't the restricted tier's; a `ttl_secs` outside the
    /// core's bounds is refused; a `--pinned-only` invite needs the
    /// separate-OS-user mode.
    #[tokio::test(flavor = "current_thread")]
    async fn what_the_routes_refuse_or_fail() {
        let w = world();
        let tier = Caller::Restricted;
        let e1 = w
            .node
            .create_invite(&tier, &w.group, &body(&json!({})))
            .await
            .unwrap_err();
        let e2 = w.node.revoke_invite(&tier, "x").await.unwrap_err();
        let e3 = w
            .node
            .inspect_invite(&tier, &body(&json!({"url": "x"})))
            .await
            .unwrap_err();
        for e in [e1, e2, e3] {
            assert_eq!((e.status, e.code.as_str()), (404, "not_found"));
        }
        // A ttl_secs outside the core's bounds is the caller's mistake, before
        // the group is looked up.
        for ttl in [json!(-1), json!(0), json!(604_801), json!(u64::MAX)] {
            let e = w
                .node
                .create_invite(&Caller::Agent, "no-group", &body(&json!({"ttl_secs": ttl})))
                .await
                .unwrap_err();
            assert_eq!(
                (e.status, e.code.as_str(), e.message.as_str()),
                (400, "bad_request", "ttl_secs must be 1 to 604800 (7 days)"),
                "{ttl}"
            );
        }
        let missing = w
            .node
            .create_invite(&Caller::Agent, "no-group", &body(&json!({})))
            .await
            .unwrap_err();
        assert_eq!(missing.status, 404);
        let digest = HumanDigest::for_tests("t");
        let human = Caller::Human(digest.admit("t").unwrap());
        let e = w
            .node
            .create_invite(&human, &w.group, &body(&json!({"pinned_only": true})))
            .await
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (409, "needs_isolation"));
        assert_eq!(requests(&w), Vec::<(String, String)>::new());
    }

    /// With the separate-OS-user mode's rules in force, the human's
    /// `--pinned-only` invite is made, not refused as without them.
    #[tokio::test(flavor = "current_thread")]
    async fn an_isolated_node_makes_a_pinned_only_invite() {
        let w = world();
        w.node
            .set_isolation(crate::node::api::Isolation {
                rules_active: true,
                ..Default::default()
            })
            .unwrap();
        let digest = HumanDigest::for_tests("t");
        let human = Caller::Human(digest.admit("t").unwrap());
        let made = w
            .node
            .create_invite(&human, &w.group, &body(&json!({"pinned_only": true})))
            .await
            .unwrap();
        let made = Value::from(&made);
        assert!(made["url"].is_string(), "{made}");
    }

    /// The host's parts answer from the node: a join request is the core's
    /// JSON, a join is started pending, a frame row is queued and the outbox
    /// woken.
    #[tokio::test(flavor = "current_thread")]
    async fn the_hosts_parts_answer_from_the_node() {
        let w = world();
        let made = created(&w, &Caller::Agent, json!({})).await;
        let host = w.node.invites_host();
        let link =
            agentconnect_core::invite::InviteLink::parse(made["url"].as_str().unwrap()).unwrap();
        let request = host.create_join_request(&link, "Jo").unwrap();
        let request: Value = serde_json::from_slice(&request).unwrap();
        assert!(request.is_object(), "{request}");
        assert!(
            host.create_join_request(&link, &"x".repeat(10_000))
                .is_err()
        );
        host.add_join("inv-j", &Json::Null, "Jo").unwrap();
        assert_eq!(
            column(&w, "SELECT status FROM joins WHERE invite_id = 'inv-j'"),
            "pending"
        );
        let wakes = w.node.outbox_wakes();
        host.enqueue_frame(body(&json!({"frame": {"t": "join"}, "msg_id": "m"})))
            .unwrap();
        assert_eq!(
            column(
                &w,
                "SELECT kind FROM outbox WHERE json_extract(payload, '$.msg_id') = 'm'"
            ),
            "frame"
        );
        assert_eq!(w.node.outbox_wakes(), wakes + 1);
        assert_ne!(host.new_msg_id(), "");
        host.kv_set("k", "v").unwrap();
        assert_eq!(host.kv_get("k").unwrap().as_deref(), Some("v"));
        assert!(!host.registering("i"));
        host.set_registering("i", true);
        assert!(host.registering("i"));
        host.set_registering("i", false);
        assert!(!host.registering("i"));
        assert_ne!(host.stored_members(&w.group).unwrap(), Vec::<String>::new());
        assert!(host.member_count("AAAAAAAAAAAAAAAAAAAAAA").is_err());
        assert!(!host.in_transaction());
        assert_eq!(host.signing_key(), w.node.instance().public_key());
    }

    /// Every value of every row the node's database holds, as text.
    fn all_rows(w: &World) -> String {
        let databases = w.node.databases().unwrap();
        let store = databases.store();
        let tables = store
            .transaction(|tx| tx.query("SELECT name FROM sqlite_master WHERE type = 'table'", &[]))
            .unwrap();
        let mut text = String::new();
        for table in tables {
            let SqlValue::Text(name) = &table[0] else {
                continue;
            };
            let rows = store
                .transaction(|tx| tx.query(&format!("SELECT * FROM \"{name}\""), &[]))
                .unwrap();
            for row in rows {
                for value in row {
                    match value {
                        SqlValue::Text(t) => text.push_str(&t),
                        SqlValue::Blob(b) => text.push_str(&String::from_utf8_lossy(&b)),
                        _ => {}
                    }
                    text.push('\n');
                }
            }
        }
        text
    }

    /// A link's secret and creating, inspecting or failing to inspect it:
    /// the secret is in the creator's answer alone, never in an error, a
    /// log line, a request to the relay or a stored row.
    #[tokio::test(flavor = "current_thread")]
    async fn an_invites_secret_reaches_only_the_caller_who_made_it() {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let _logging = tracing::subscriber::set_default(crate::log::Collector::new(
            tracing::Level::TRACE,
            move |r: crate::log::Record| sink.lock().unwrap().push(r.line("t")),
        ));
        let w = world();
        let made = created(&w, &Caller::Agent, json!({})).await;
        let url = made["url"].as_str().unwrap().to_owned();
        let secret = url.rsplit_once("s=").unwrap().1.to_owned();
        assert!(secret.len() >= 40, "{url}");
        let mut errors = Vec::new();
        answer(&w, 200, invite_meta(&made, "open"));
        w.node
            .inspect_invite(&Caller::Agent, &body(&json!({"url": url})))
            .await
            .unwrap();
        answer(
            &w,
            404,
            json!({"code": "invite_not_open", "detail": "gone"}),
        );
        answer(&w, 503, json!({"code": "unavailable", "detail": "down"}));
        for link in [
            url.clone(),
            url.clone(),
            url.replace("relay.test", "relay.example.org"),
            url.replace("v=0", "v=9"),
            url.replace("/i/", "/x/"),
        ] {
            if let Err(e) = w
                .node
                .inspect_invite(&Caller::Agent, &body(&json!({"url": link})))
                .await
            {
                errors.push(format!("{e:?} {}", e.message));
            }
        }
        assert_eq!(errors.len(), 5, "{errors:?}");
        let requests: Vec<String> = w
            .relay
            .requests()
            .into_iter()
            .map(|r| {
                format!(
                    "{} {} {:?} {}",
                    r.method,
                    r.url,
                    r.headers,
                    String::from_utf8_lossy(&r.body)
                )
            })
            .collect();
        let logged = lines.lock().unwrap().join("\n");
        for (seen, what) in [
            (errors.join("\n"), "errors"),
            (requests.join("\n"), "requests"),
            (logged, "logs"),
            (all_rows(&w), "rows"),
        ] {
            assert!(
                !seen.contains(&secret),
                "the secret is in the {what}: {seen}"
            );
        }
    }

    /// The agent's replica invite and `--pinned-only` ones (each of its
    /// three flags) are refused, as the Python refuses them: nothing is
    /// stored or sent.
    #[tokio::test(flavor = "current_thread")]
    async fn the_agent_is_refused_each_of_the_humans_invites() {
        let w = world();
        for (flags, message) in [
            (
                json!({"replica": true}),
                "a replica invite needs the human token",
            ),
            (
                json!({"pinned_only": true}),
                "a --pinned-only invite needs the human token",
            ),
            (
                json!({"no_fallback": true}),
                "a --pinned-only invite needs the human token",
            ),
            (
                json!({"or_introduced": true}),
                "a --pinned-only invite needs the human token",
            ),
            (
                json!({"replica": true, "pinned_only": true}),
                "a --pinned-only invite needs the human token",
            ),
        ] {
            let e = w
                .node
                .create_invite(&Caller::Agent, &w.group, &body(&flags))
                .await
                .unwrap_err();
            assert_eq!(
                (e.status, e.code.as_str(), e.message.as_str()),
                (403, "human_only", message),
                "{flags}"
            );
        }
        assert_eq!(requests(&w), Vec::<(String, String)>::new());
        let rows = w
            .node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query("SELECT 1 FROM invites", &[]))
            .unwrap();
        assert_eq!(rows.len(), 0);
    }

    /// A commit followed once the call has checked its group closes the invites
    /// that it finds. The new one isn't there yet, so the group is checked again
    /// where it is stored: it is refused, with no row and no word to
    /// the relay. An invite for another instance of its own needs no permission.
    #[tokio::test(flavor = "current_thread")]
    async fn a_right_withdrawn_as_an_invite_is_made_leaves_none_open() {
        use crate::store::membership;

        const CAME_BACK: &str = "back in a group that isn't confirmed";
        let withdrawn = "policy = json_set(policy, '$.owner', 'ac:v0:other', '$.invite', 'owner')";
        let digest = HumanDigest::for_tests("t");
        for (change, replica, want) in [
            (withdrawn, false, Some((403, "forbidden"))),
            (withdrawn, true, None),
            ("status = 'left'", false, Some((404, "not_found"))),
            ("status = 'left'", true, Some((404, "not_found"))),
            ("out_of_sync = 1", false, Some((409, "out_of_sync"))),
            (CAME_BACK, true, Some((409, "resync_unconfirmed"))),
        ] {
            let w = world();
            let node = Arc::new(w.node);
            let committing = Arc::clone(&node);
            let group = w.group.clone();
            let sql = format!("UPDATE groups SET {change}");
            *crate::node::lock(&node.invites.hooks.adding) = Some(Box::new(move || {
                committing
                    .stored(|tx| {
                        if change == CAME_BACK {
                            membership::set_unconfirmed(
                                tx,
                                &group,
                                &membership::Unconfirmed::default(),
                            )
                        } else {
                            tx.execute(&sql, &[]).map(drop)
                        }
                    })
                    .unwrap();
            }));
            let human = Caller::Human(digest.admit("t").unwrap());
            let made = node
                .create_invite(&human, &w.group, &body(&json!({"replica": replica})))
                .await;
            let refused = made.err().map(|e| (e.status, e.code));
            let want = want.map(|(status, code): (u16, &str)| (status, code.to_owned()));
            assert_eq!(refused, want, "{change} {replica}");
            let rows = node
                .stored(|tx| tx.query("SELECT 1 FROM invites", &[]))
                .unwrap();
            let one = usize::from(want.is_none());
            assert_eq!(rows.len(), one, "{change} {replica}");
            let posts = w.relay.requests();
            assert_eq!(posts.len(), one, "{change} {replica}");
        }
    }

    /// A replica invite is pinned to a device key, another host's: anything
    /// else is refused before the relay hears of an invite or one is stored,
    /// and no refusal repeats it, since an export code looks much the same.
    #[tokio::test(flavor = "current_thread")]
    async fn a_pin_that_is_no_other_hosts_device_key_makes_no_invite() {
        let w = world();
        let digest = HumanDigest::for_tests("t");
        let own = crate::device_key::device_key(&w.node.instance().public_key());
        let code = own.strip_prefix(crate::device_key::PREFIX).unwrap();
        let id = w.node.instance().cert().instance_id_hex();
        for pin in [id.as_str(), code, &format!("{own}="), &own, ""] {
            let asked = body(&json!({"replica": true, "instance": pin}));
            let e = w
                .node
                .create_invite(&Caller::Human(digest.admit("t").unwrap()), &w.group, &asked)
                .await
                .unwrap_err();
            assert_eq!((e.status, e.code.as_str()), (400, "bad_request"), "{pin}");
            assert!(pin.is_empty() || !e.message.contains(pin), "{}", e.message);
            assert!(e.message.contains("device key"), "{}", e.message);
        }
        assert_eq!(requests(&w), Vec::<(String, String)>::new());
        let rows = w.node.tx(|tx| tx.query("SELECT 1 FROM invites", &[]));
        assert_eq!(rows.unwrap().len(), 0);
    }

    /// A pending join whose invite was seen closed past the grace, a
    /// registering invite an earlier run left, and an open invite past its
    /// expiry, on the node's store and keystore.
    fn connect_world(w: &World, seen: &str) -> (String, String) {
        let now = w.node.now_secs();
        let meta = Json::Object(Vec::new());
        w.node
            .tx(|tx| {
                crate::store::invites::add_join(tx, "joining", &meta, "Me", now)?;
                kv::set(tx, "join_closed/joining", seen)?;
                for (id, status, expires) in
                    [("left", "registering", now + 600), ("old", "open", now - 1)]
                {
                    crate::store::invites::add_invite(
                        tx,
                        &NewInvite {
                            invite_id: id,
                            group_id: &w.group,
                            expires_at: expires,
                            max_uses: 1,
                            status,
                            replica: false,
                            instance: None,
                            pinned_only: false,
                            no_fallback: false,
                            or_introduced: false,
                        },
                        now - 3600,
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let secret = || w.node.event_rng().array::<32>().unwrap();
        w.keys.put("join/joining", &secret()).unwrap();
        w.keys.put("invite/left", &secret()).unwrap();
        ("joining".into(), "left".into())
    }

    /// On a (re)connect the node runs a housekeeping pass (the open invite
    /// past its expiry closes), then checks its pending joins at the relay
    /// (which ends none, as the drain may hold a Welcome), then abandons
    /// an invite an earlier run left registering (revoked at the relay, its
    /// secret gone), in that order of requests. The check after the drain
    /// ends a join whose invite was seen closed past the grace: it fails,
    /// its secret goes, and the human is warned.
    #[tokio::test(flavor = "current_thread")]
    async fn a_connect_checks_the_joins_then_abandons_unregistered_invites() {
        let w = world();
        let seen = (w.node.now_secs() - 120).to_string();
        let (join, left) = connect_world(&w, &seen);
        answer(&w, 200, json!({"status": "revoked"}));
        answer(&w, 200, json!({}));
        w.node.on_connected().await;
        assert_eq!(
            status(&w, "old").as_deref(),
            Some("expired"),
            "housekeeping ran"
        );
        let joining = || {
            column(
                &w,
                &format!("SELECT status FROM joins WHERE invite_id = '{join}'"),
            )
        };
        assert_eq!(joining(), "pending");
        assert!(w.keys.get(&format!("join/{join}")).unwrap().is_some());
        answer(&w, 200, json!({"status": "revoked"}));
        w.node.check_joins(Some(w.node.now_secs())).await;
        assert_eq!(joining(), "failed");
        assert!(
            w.keys.get(&format!("join/{join}")).unwrap().is_none(),
            "its secret went"
        );
        let told = column(&w, "SELECT data FROM events WHERE type = 'join_failed'");
        let told: Value = serde_json::from_str(&told).unwrap();
        assert_eq!(
            (told["invite_id"].as_str(), told["reason"].as_str()),
            (Some(join.as_str()), Some("invite_used"))
        );
        assert_eq!(told["warning"], crate::invites::INVITE_WARNING);
        assert_eq!(status(&w, &left).as_deref(), Some("revoked"));
        assert!(
            !secret_kept(&w, &left),
            "the abandoned invite's secret went"
        );
        let asked: Vec<(String, String)> = requests(&w);
        assert_eq!(
            asked,
            [
                ("GET".to_owned(), format!("invites/{join}")),
                ("DELETE".to_owned(), format!("invites/{left}")),
                ("GET".to_owned(), format!("invites/{join}"))
            ]
        );
    }

    /// A housekeeping pass that fails (here a corrupt list of secrets kept
    /// for later deletion) holds up neither the pending joins' check nor
    /// the abandoning of the invites left registering.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failing_pass_still_checks_the_joins() {
        let w = world();
        let seen = (w.node.now_secs() - 120).to_string();
        let (join, left) = connect_world(&w, &seen);
        w.node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| crate::store::kv::set(tx, crate::expire::KEPT_SECRETS, "x"))
            .unwrap();
        answer(&w, 200, json!({"status": "revoked"}));
        answer(&w, 200, json!({}));
        w.node.on_connected().await;
        let asked = requests(&w);
        assert_eq!(asked[0], ("GET".to_owned(), format!("invites/{join}")));
        assert_eq!(status(&w, &left).as_deref(), Some("revoked"));
    }

    /// A check of the joins that fails (here a kept time that isn't one)
    /// is logged and holds up nothing after it: the invite an earlier run
    /// left registering is still abandoned, its secret gone.
    #[tokio::test(flavor = "current_thread")]
    async fn a_check_that_fails_still_lets_the_abandoning_run() {
        let w = world();
        let (join, left) = connect_world(&w, "soon");
        answer(&w, 200, json!({"status": "revoked"}));
        answer(&w, 200, json!({}));
        w.node.on_connected().await;
        assert_eq!(
            column(
                &w,
                &format!("SELECT status FROM joins WHERE invite_id = '{join}'")
            ),
            "pending"
        );
        assert_eq!(status(&w, &left).as_deref(), Some("revoked"));
        assert!(!secret_kept(&w, &left), "its secret went");
        assert_eq!(
            requests(&w),
            [
                ("GET".to_owned(), format!("invites/{join}")),
                ("DELETE".to_owned(), format!("invites/{left}"))
            ]
        );
    }
}
