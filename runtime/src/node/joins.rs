//! The Add of an approved join on the node (the `add` arm of the Python
//! runtime's `Engine._build`): [`build_join_add`] runs
//! [`crate::joins::add::build_add`] over the node's keystore, its core and
//! a transaction of its own.
//!
//! The transaction commits on every answer but a passing failure: a
//! refusal's bookkeeping (an approval handed back to the human once its
//! rule no longer approves it, its queued intent failed) stays, as the
//! Python's savepoint keeps it, and a store or keystore failure rolls the
//! whole of it back for the commit worker to try again. What isn't on the
//! node yet is a seam that fails, and so rolls back, naming its port:
//! withdrawing a join whose rule connection's lifetime passed (the rule
//! connections). The room left in a group ([`room`]) is the node's.
//!
//! The invite's secret is read from the keystore into zeroized buffers and
//! handed to the core; it is never logged, and no error carries it.

use std::cell::Cell;

use agentconnect_core::encoding::b64_decode;
use agentconnect_core::group::VerifiedJoinRequest;
use agentconnect_core::invite::{Invite, InviteSecret};
use agentconnect_core::{Error as CoreError, JoinRequest};
use zeroize::Zeroizing;

use super::Node;
use super::inbound::storage;
use super::introductions::IntroHost;
use super::join_requests::{group_error, split_cause};
use super::tx::InTx;
use crate::approvals::ApproveHost;
use crate::commit::Built;
use crate::errors::ApiError;
use crate::groups::GroupError;
use crate::joins::add::{AddError, AddHost, build_add};
use crate::platform::{KeyStoreError, StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::invites::{self, InviteRow};
use crate::tokens::Human;
use crate::trust::Introduced;

/// A group's size (SPEC §8.3, `MAX_INSTANCES`): what a policy without
/// `max_members` allows.
const MAX_INSTANCES: i64 = agentconnect_core::policy::MAX_GROUP_SIZE as i64;

/// How many more instances `group_id` admits (`GroupService.room`), or
/// `None` for a group that isn't active: its policy's `max_members` (a
/// restricted tier's group never more than its profile's, ADR-007 Decision
/// 6), less the members staying (a pending leave counts as gone) and the
/// Adds under way (an approved join not yet among the members counts as
/// in).
///
/// # Errors
///
/// The store's, the core's, or a policy whose `max_members` isn't a number.
pub(super) fn room<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    tx: &dyn Tx,
    group_id: &str,
) -> Result<Option<i64>, GroupError> {
    let active = crate::store::groups::get(tx, group_id)?.is_some_and(|g| g.status == "active");
    if !active {
        return Ok(None);
    }
    let core = |e: CoreError| GroupError::Failed(format!("core: {:?}", e.kind()));
    let gid = b64_decode(group_id, "group_id").map_err(core)?;
    let databases = node
        .databases()
        .ok_or_else(|| GroupError::Failed("stopped".into()))?;
    let (members, leaving, policy) = {
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let group = client
            .load_group(&gid)
            .map_err(core)?
            .ok_or_else(|| core(CoreError::Malformed("unknown group id")))?;
        let policy = group.policy().and_then(|p| p.to_json()).map_err(core)?;
        (
            group.members().map_err(core)?,
            group.pending_leaves().map_err(core)?.len(),
            policy,
        )
    };
    let policy: serde_json::Value =
        serde_json::from_slice(&policy).map_err(|_| GroupError::Corrupt("policy".into()))?;
    let mut limit = match policy.get("max_members") {
        None => MAX_INSTANCES,
        Some(n) => n
            .as_i64()
            .ok_or_else(|| GroupError::Corrupt("policy.max_members".into()))?,
    };
    let profile = super::tier::tier_profile(tx, group_id)?;
    if let Some(&tier) = profile.as_ref().and_then(|p| p.get("max_members")) {
        limit = limit.min(tier);
    }
    let staying = i64::try_from(members.len().saturating_sub(leaving)).unwrap_or(i64::MAX);
    // An Add that merged already counts in the members until its Welcome
    // went out and its approval is done: count it once.
    let adding = invites::adding_to(tx, group_id)?
        .iter()
        .filter(|mb| !members.iter().any(|m| &m.mailbox_id == *mb))
        .count();
    Ok(Some(
        limit - staying - i64::try_from(adding).unwrap_or(i64::MAX),
    ))
}

/// The role above a member's that `identity` has in the group, if any
/// ([`ApproveHost::role_held`]): by the core's policy or by the store's copy,
/// which follows a merged commit a little later. A role that only one of them
/// has counts too.
///
/// # Errors
///
/// The store's or the core's.
pub(super) fn role_held<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
) -> Result<Option<&'static str>, GroupError> {
    let core = |e: CoreError| GroupError::Failed(format!("core: {:?}", e.kind()));
    let gid = b64_decode(group_id, "group_id").map_err(core)?;
    let databases = node
        .databases()
        .ok_or_else(|| GroupError::Failed("stopped".into()))?;
    let policy = {
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match client.load_group(&gid).map_err(core)? {
            Some(group) => Some(group.policy().and_then(|p| p.to_json()).map_err(core)?),
            None => None,
        }
    };
    let merged = match policy {
        Some(policy) => {
            let policy: serde_json::Value = serde_json::from_slice(&policy)
                .map_err(|_| GroupError::Corrupt("policy".into()))?;
            crate::approvals::role_in(&Json::from(&policy), identity)
        }
        None => None,
    };
    match merged {
        Some(role) => Ok(Some(role)),
        None => Ok(crate::approvals::role_held(tx, group_id, identity)?),
    }
}

/// The invite with its secret from the keystore (`_invite_object`):
/// `None` when the keystore holds none. A keystore that can't be read now
/// waits for its unlock; a stored invite id or secret that isn't one, or
/// an expiry before 1970, is a row nothing can be built on.
///
/// # Errors
///
/// `Locked` for a keystore that can't be read now, `Failed` for a name it
/// refuses, `Corrupt` for such a row.
pub(super) fn invite_object<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    invite: &InviteRow,
) -> Result<Option<Invite>, GroupError> {
    let name = format!("invite/{}", invite.invite_id);
    let Some(secret) = node.keys().get(&name).map_err(|e| match e {
        // A name the keystore refuses is the code's, never its state's.
        KeyStoreError::Name => GroupError::Failed("keystore".into()),
        KeyStoreError::Backend(_) | KeyStoreError::Unwritten => GroupError::Locked,
    })?
    else {
        return Ok(None);
    };
    let corrupt = |what: &str| GroupError::Corrupt(format!("invites.{what}"));
    let id: [u8; 16] = b64_decode(&invite.invite_id, "invite_id")
        .ok()
        .and_then(|id| id.try_into().ok())
        .ok_or_else(|| corrupt("invite_id"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    if secret.len() != key.len() {
        return Err(GroupError::Corrupt("keystore.invite".into()));
    }
    key.copy_from_slice(&secret);
    let expires_at = u64::try_from(invite.expires_at).map_err(|_| corrupt("expires_at"))?;
    Ok(Some(Invite::from_parts(
        node.relay_host().to_owned(),
        InviteSecret::from_parts(id, &key),
        expires_at,
    )))
}

/// Build the Add of `request_id`'s approved join in `group_id`, in a
/// transaction of its own that commits unless the Add failed in a way that
/// may pass ([`AddError::Failed`], [`AddError::Locked`], or a seam: then it
/// rolls back).
///
/// # Errors
///
/// [`AddError`]: the refusals and the core's, with their bookkeeping
/// committed; a passing failure, rolled back.
pub(super) fn build_join_add<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    group_id: &str,
    request_id: &str,
) -> Result<Built, AddError> {
    // The failure that rolled it back, as it is: the transaction's own
    // reports a code only.
    let rolled_back = Cell::new(None);
    let done = node.transact(None, |t| {
        let host = JoinAddHost::new(t);
        let built = build_add(&host, &mut **t.lend(), group_id, request_id);
        let why = match (host.seam(), built) {
            (Some(port), _) => AddError::Failed(format!("not_ported: {port}")),
            (None, Err(e @ (AddError::Failed(_) | AddError::Locked))) => e,
            (None, other) => return Ok(other),
        };
        rolled_back.set(Some(why));
        Err(storage("rolled back"))
    });
    done.unwrap_or_else(|failure| {
        Err(rolled_back
            .take()
            .unwrap_or(AddError::Failed(failure.reason)))
    })
}

/// Whether the join `approval` approved may no longer be admitted, now
/// that the relay accepted its Add (`_join_withdrawn`,
/// [`crate::approvals::join_withdrawn`]), read in a transaction of its own:
/// the restricted tier's lifetime, if the group is a tier's, bounds its
/// rule connection as the Python's `tier_limits` does.
///
/// # Errors
///
/// The store's.
pub(super) fn join_withdrawn<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    group_id: &str,
    approval: &invites::Approval,
) -> Result<bool, crate::inbound::Failure> {
    node.transact(None, |t| {
        let host = JoinAddHost::new(t);
        let tx = t.lend();
        let tier = super::tier::tier_profile(&**tx, group_id)
            .map_err(storage)?
            .and_then(|profile| profile.get("lifetime_secs").copied());
        crate::approvals::join_withdrawn(&host, &**tx, group_id, approval, tier).map_err(storage)
    })
}

/// The human's approval of join request `request_id`
/// ([`crate::approvals::approve`]) in the route's transaction `t`, with
/// the first seam its host hit; only from the device of `device_key`, if
/// the human names one. A refusal is answered with the
/// transaction kept, as the Python's store keeps what `_approve_join`
/// marked before it raised (a request past its hour, or whose invite
/// closed); any other failure stops the route, which rolls back.
pub(super) fn human_approve<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    human: &Human<'_>,
    request_id: &str,
    purpose: Option<&str>,
    device_key: Option<&str>,
) -> (
    Result<Result<Json, ApiError>, super::api::Stop>,
    Option<&'static str>,
) {
    let host = JoinAddHost::new(t);
    let approved = {
        let mut tx = t.lend();
        let expected = device_key.map_or(Ok(()), |key| {
            crate::approvals::expect_device(&**tx, request_id, key)
        });
        expected
            .and_then(|()| crate::approvals::approve(&host, &mut **tx, request_id, purpose, human))
    };
    let answer = match approved {
        Ok(done) => Ok(Ok(done)),
        Err(GroupError::Refused(e)) => Ok(Err(e)),
        Err(e) => Err(super::api::Stop::from(e)),
    };
    (answer, host.seam())
}

/// The Add's host over a node transaction.
struct JoinAddHost<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    seam: Cell<Option<&'static str>>,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> JoinAddHost<'b, 'a, T, M> {
    fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self {
            t,
            seam: Cell::new(None),
        }
    }

    /// The port a seam hit, if one did: the first one.
    fn seam(&self) -> Option<&'static str> {
        self.seam.get()
    }

    fn hit(&self, port: &'static str) -> String {
        if self.seam.get().is_none() {
            self.seam.set(Some(port));
        }
        format!("not_ported: {port}")
    }

    /// `f` over the core's client, under its lock.
    fn with_client<R>(
        &self,
        f: impl FnOnce(
            &agentconnect_core::Client<agentconnect_core::provider::SqliteStore>,
        ) -> Result<R, CoreError>,
    ) -> Result<R, CoreError> {
        let databases = self
            .t
            .node
            .databases()
            .ok_or(CoreError::Internal("stopped"))?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&client)
    }
}

impl<T: Transport + 'static, M: Timer + 'static> ApproveHost for JoinAddHost<'_, '_, T, M> {
    fn now(&self) -> i64 {
        self.t.now_secs()
    }

    /// The standing rules count only once the start-up isolation check
    /// found the separate-OS-user mode.
    fn rules_active(&self) -> bool {
        self.t.node.isolation().rules_active
    }

    fn room(&self, tx: &dyn Tx, group_id: &str) -> Result<Option<i64>, GroupError> {
        room(self.t.node, tx, group_id)
    }

    fn role_held(
        &self,
        tx: &dyn Tx,
        group_id: &str,
        identity: &str,
    ) -> Result<Option<&'static str>, GroupError> {
        role_held(self.t.node, tx, group_id, identity)
    }

    fn used_by(
        &self,
        tx: &dyn Tx,
        intro_id: Option<&str>,
    ) -> Result<Vec<Introduced>, StorageError> {
        crate::introductions::used_by(&IntroHost::new(self.t), tx, intro_id)
    }

    /// A rule's join whose lifetime passed before its Add
    /// (`RuleService.withdraw_join`), in this transaction.
    fn withdraw_join(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        identity: &str,
        request_id: &str,
    ) -> Result<(), StorageError> {
        // The routes' host hits no seam here: withdrawing a join reads and
        // writes the approval, the connection and the queued Add alone.
        let host = super::api::hosts::ApiHost::new(self.t);
        crate::rules::connections::withdraw_join(&host, tx, group_id, identity, request_id)
    }

    /// An approval queued its Add as a commit row: the outbox builds it
    /// once the transaction commits.
    fn wake_outbox(&self) {
        self.t.wake_outbox();
    }
}

impl<T: Transport + 'static, M: Timer + 'static> AddHost for JoinAddHost<'_, '_, T, M> {
    type Request = VerifiedJoinRequest;

    fn tell(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        kind: &str,
        data: Json,
    ) -> Result<(), GroupError> {
        let (cause, data) = split_cause(data);
        self.t
            .emit_with(tx, Some(group_id), kind, cause.as_deref(), &data)
            .map_err(group_error)
    }

    fn invite_object(&self, invite: &InviteRow) -> Result<Option<Invite>, GroupError> {
        invite_object(self.t.node, invite)
    }

    fn verify(
        &self,
        raw: &[u8],
        invite: &Invite,
        mailbox: &str,
    ) -> Result<VerifiedJoinRequest, CoreError> {
        let request = JoinRequest::from_json(raw)?;
        self.with_client(|client| client.verify_join_request(&request, invite, mailbox))
    }

    /// The Add and its Welcome; the floor switches to the joiner, as the
    /// Python's `add_member` does by default.
    fn add_member(
        &self,
        group_id: &str,
        request: &VerifiedJoinRequest,
        invite: &Invite,
    ) -> Result<Built, CoreError> {
        let gid = b64_decode(group_id, "group_id")?;
        self.with_client(|client| {
            let mut group = client
                .load_group(&gid)?
                .ok_or(CoreError::Malformed("unknown group id"))?;
            group
                .add_member(client, request, invite, true)
                .map(Built::from)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use crate::commit::NotBuilt;
    use agentconnect_core::clock::FakeClock;
    use agentconnect_core::encoding::b64;
    use agentconnect_core::provider::MemoryStore;
    use agentconnect_core::{Client, Identity, Rng};

    use super::*;
    use crate::envelope::inbox_sender;
    use crate::node::test_support::node_on_keys;
    use crate::platform::{KeyStore, KeyStoreError, MemoryKeyStore, TokioTimer};
    use crate::store::{inbox, invites, trust};

    type Native = Node<crate::platform::NativeTransport, TokioTimer>;

    const START: Duration = Duration::from_hours(482_136);

    /// A keystore whose reads fail while `failing` is set, as a locked
    /// one's do.
    #[derive(Default)]
    struct Locked {
        keys: MemoryKeyStore,
        failing: AtomicBool,
    }

    impl KeyStore for Locked {
        fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
            if self.failing.load(Ordering::SeqCst) {
                return Err(KeyStoreError::Backend("locked".into()));
            }
            self.keys.get(name)
        }
        fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
            self.keys.put(name, secret)
        }
        fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool, KeyStoreError> {
            self.keys.put_new(name, secret)
        }
        fn delete(&self, name: &str) -> Result<bool, KeyStoreError> {
            self.keys.delete(name)
        }
    }

    /// The node over the fixture's data directory, on `keys`, its group,
    /// and a joiner's core client on the same clock.
    struct World {
        _dir: tempfile::TempDir,
        node: Native,
        group: String,
        keys: Arc<Locked>,
        joiner: Client<MemoryStore>,
    }

    fn world(label: &str) -> World {
        world_at(label, START)
    }

    fn world_at(label: &str, start: Duration) -> World {
        let clock = Arc::new(FakeClock::new(start));
        let keys = Arc::new(Locked::default());
        let (dir, node, group) = node_on_keys(
            Arc::clone(&clock),
            Arc::new(TokioTimer),
            Arc::clone(&keys) as Arc<dyn KeyStore>,
        );
        let rng = Rng::for_test(&format!("node-join-add/{label}"));
        let id = Identity::generate(&rng).unwrap();
        let instance = id.create_instance(&rng, clock.as_ref()).unwrap();
        let joiner = Client::new(
            MemoryStore::new(),
            Rng::for_test(&format!("node-join-add/{label}/client")),
            instance,
            clock,
        )
        .unwrap();
        World {
            _dir: dir,
            node,
            group,
            keys,
            joiner,
        }
    }

    /// An invite of the group, its secret in the keystore unless not
    /// `kept`, and the joiner's request on it, approved (`approving`) as
    /// `request_id`; the request's inbox row from its mailbox unless not
    /// `received`.
    fn approved(w: &World, request_id: &str, kept: bool, received: bool) {
        let secret =
            InviteSecret::generate(&Rng::for_test(&format!("invite/{request_id}"))).unwrap();
        let invite_id = secret.id_b64();
        let request = w.joiner.create_join_request(&secret, "Jo").unwrap();
        let mailbox = request.mailbox_id.clone();
        if kept {
            w.keys
                .put(&format!("invite/{invite_id}"), secret.secret())
                .unwrap();
        }
        let now = w.node.now_secs();
        let group = w.group.clone();
        w.node
            .tx(|tx| {
                invites::add_invite(
                    tx,
                    &invites::NewInvite {
                        invite_id: &invite_id,
                        group_id: &group,
                        expires_at: now + 3600,
                        max_uses: 1,
                        status: "open",
                        replica: false,
                        instance: None,
                        pinned_only: false,
                        no_fallback: false,
                        or_introduced: false,
                    },
                    now,
                )?;
                invites::add_approval(
                    tx,
                    &invites::NewApproval {
                        request_id,
                        invite_id: &invite_id,
                        group_id: &group,
                        request: &b64(&request.to_json().unwrap()),
                        identity: "ac:v0:jo",
                        display_name: "Jo",
                        mailbox_id: &mailbox,
                        received_at: now,
                        kp_ref: Some("kp1"),
                        instance_id: None,
                    },
                )?;
                invites::set_approval_status(tx, request_id, "approving")?;
                if received {
                    let env = serde_json::json!({"kind": "join_request", "sender": mailbox});
                    inbox::record(
                        tx,
                        &inbox_sender(&env),
                        request_id,
                        None,
                        "done",
                        now,
                        None,
                        None,
                    )?;
                }
                Ok(())
            })
            .unwrap();
    }

    fn status(w: &World, request_id: &str) -> String {
        w.node
            .tx(|tx| invites::approval(tx, request_id))
            .unwrap()
            .unwrap()
            .status
    }

    /// An approved join's Add is the core's, with the joiner's Welcome, and
    /// its approval stays `approving` until the Add merges.
    #[tokio::test(flavor = "current_thread")]
    async fn an_approved_join_is_added_with_its_welcome() {
        let w = world("added");
        approved(&w, "r1", true, true);
        let built = build_join_add(&w.node, &w.group, "r1").unwrap();
        assert!(built.welcome.is_some(), "the joiner's Welcome");
        let mailbox = w.joiner.instance().mailbox_id();
        assert_eq!(
            crate::pyjson::dumps(&built.routing),
            format!(r#"{{"add": ["{mailbox}"], "remove": []}}"#)
        );
        assert_eq!(status(&w, "r1"), "approving");
        w.node.stop().await;
    }

    /// A refusal's bookkeeping is kept: a request that didn't come from the
    /// mailbox it names expires, and stays expired.
    #[tokio::test(flavor = "current_thread")]
    async fn a_refused_add_keeps_what_its_refusal_wrote() {
        let w = world("expired");
        approved(&w, "r1", true, false);
        let refused = build_join_add(&w.node, &w.group, "r1").unwrap_err();
        assert!(
            matches!(&refused, AddError::Refused(e) if e.code == "expired"),
            "{refused:?}"
        );
        assert_eq!(status(&w, "r1"), "expired", "committed");
        // Without its secret the approval is gone, as is one never made.
        approved(&w, "r2", false, true);
        let gone = build_join_add(&w.node, &w.group, "r2").unwrap_err();
        assert!(
            matches!(&gone, AddError::Refused(e) if e.code == "gone"),
            "{gone:?}"
        );
        let none = build_join_add(&w.node, &w.group, "r3").unwrap_err();
        assert!(
            matches!(&none, AddError::Refused(e) if e.code == "gone"),
            "{none:?}"
        );
        // A secret deleted since the request was approved: gone too.
        approved(&w, "r4", true, true);
        let invite_id = w
            .node
            .tx(|tx| invites::approval(tx, "r4"))
            .unwrap()
            .unwrap()
            .invite_id;
        assert!(w.keys.delete(&format!("invite/{invite_id}")).unwrap());
        let deleted = build_join_add(&w.node, &w.group, "r4").unwrap_err();
        assert!(
            matches!(&deleted, AddError::Refused(e) if e.code == "gone"),
            "{deleted:?}"
        );
        w.node.stop().await;
    }

    /// A keystore that can't be read waits for its unlock: the whole of it
    /// rolls back and the commit worker tries again, uncounted.
    #[tokio::test(flavor = "current_thread")]
    async fn a_locked_keystore_rolls_the_add_back() {
        let w = world("locked");
        approved(&w, "r1", true, true);
        w.keys.failing.store(true, Ordering::SeqCst);
        let failed = build_join_add(&w.node, &w.group, "r1").unwrap_err();
        assert!(matches!(&failed, AddError::Locked), "{failed:?}");
        assert_eq!(failed.not_built(), Some(NotBuilt::Requeue));
        assert_eq!(status(&w, "r1"), "approving");
        w.keys.failing.store(false, Ordering::SeqCst);
        assert!(
            build_join_add(&w.node, &w.group, "r1").is_ok(),
            "the next try"
        );
        w.node.stop().await;
    }

    /// The runtime's database fails once the core has built the Add, as it
    /// does when what the transaction read turns out wrong: the request stays
    /// approved, the commit no row holds is discarded, and the next try builds.
    #[tokio::test(flavor = "current_thread")]
    async fn an_add_the_runtimes_database_lost_is_built_again() {
        let w = world("lost");
        approved(&w, "r1", true, true);
        let databases = w.node.databases().unwrap();
        let gid = agentconnect_core::encoding::b64_decode(&w.group, "group_id").unwrap();
        let pending = || {
            let client = databases.client().lock().unwrap();
            let group = client.load_group(&gid).unwrap().unwrap();
            (group.has_pending_commit(), group.epoch())
        };
        let (_, epoch) = pending();
        let faults = databases.store().faults();
        faults.fail(agentconnect_core::commit_check::COMMIT, 11);
        let lost = build_join_add(&w.node, &w.group, "r1").unwrap_err();
        assert!(matches!(&lost, AddError::Failed(_)), "{lost:?}");
        assert_eq!(pending(), (true, epoch), "the core built it");
        faults.heal();
        assert_eq!(status(&w, "r1"), "approving");
        // As the outbox does before it builds a row's commit.
        w.node.discard_unsent_commit(&w.group);
        assert_eq!(pending(), (false, epoch));
        build_join_add(&w.node, &w.group, "r1").unwrap();
        assert_eq!(pending(), (true, epoch), "one Add, not two");
        w.node.stop().await;
    }

    /// A stored secret or invite row the Add can't be built on fails it
    /// alone; one of a group the core doesn't hold is the core's refusal.
    #[tokio::test(flavor = "current_thread")]
    async fn a_corrupt_secret_or_row_fails_the_add_alone() {
        let w = world("corrupt");
        approved(&w, "r1", true, true);
        let invite_id = w
            .node
            .tx(|tx| invites::approval(tx, "r1"))
            .unwrap()
            .unwrap()
            .invite_id;
        w.keys
            .put(&format!("invite/{invite_id}"), b"short")
            .unwrap();
        let corrupt = build_join_add(&w.node, &w.group, "r1").unwrap_err();
        assert!(
            matches!(&corrupt, AddError::Corrupt(w) if w == "keystore.invite"),
            "{corrupt:?}"
        );
        assert_eq!(corrupt.not_built(), Some(NotBuilt::Other));
        // The core's refusals, by its own kind: only one it says may pass
        // runs the row again; a refusal never does.
        for (error, want) in [
            (agentconnect_core::Error::NothingToCommit, NotBuilt::Benign),
            (
                agentconnect_core::Error::Unauthorized("x"),
                NotBuilt::Refused,
            ),
            (
                agentconnect_core::Error::NotPermitted("x"),
                NotBuilt::Refused,
            ),
            (agentconnect_core::Error::UnknownMember, NotBuilt::Other),
            (
                agentconnect_core::Error::Storage("disk".into()),
                NotBuilt::Transient,
            ),
        ] {
            assert_eq!(AddError::Core(error).not_built(), Some(want));
        }

        let row = |invite_id: &str, expires_at: i64| InviteRow {
            invite_id: invite_id.into(),
            group_id: w.group.clone(),
            expires_at,
            max_uses: 1,
            status: "open".into(),
            replica: false,
            instance: None,
            pinned_only: false,
            no_fallback: false,
            or_introduced: false,
        };
        w.keys.put("invite/not base64!", &[1; 32]).unwrap();
        w.keys
            .put(&format!("invite/{}", b64(&[7; 16])), &[1; 32])
            .unwrap();
        w.node
            .transact(None, |t| {
                let h = JoinAddHost::new(t);
                let bad_id = h.invite_object(&row("not base64!", 0)).unwrap_err();
                assert_eq!(bad_id, GroupError::Corrupt("invites.invite_id".into()));
                let before_1970 = h.invite_object(&row(&b64(&[7; 16]), -1)).unwrap_err();
                assert_eq!(
                    before_1970,
                    GroupError::Corrupt("invites.expires_at".into())
                );
                Ok(())
            })
            .unwrap();
        // The core holds no such group.
        approved(&w, "r2", true, true);
        let unknown = b64(&[9; 32]);
        let refused = build_join_add(&w.node, &unknown, "r2").unwrap_err();
        assert!(matches!(&refused, AddError::Core(_)), "{refused:?}");
        w.node.stop().await;
    }

    /// A join whose rule connection's lifetime passed before its Add is
    /// withdrawn (`RuleService.withdraw_join`): the Add is refused as
    /// `lifetime`, the approval expires (giving the invite's use back) and
    /// the connection ends, all kept.
    #[tokio::test(flavor = "current_thread")]
    async fn a_join_whose_rule_connection_lapsed_is_withdrawn() {
        let w = world("seams");
        approved(&w, "r1", true, true);
        let (now, group) = (w.node.now_secs(), w.group.clone());
        w.node
            .tx(|tx| {
                trust::add_auto(
                    tx,
                    &trust::AutoConnection {
                        group_id: group.clone(),
                        identity: "ac:v0:jo".into(),
                        rule: "friends".into(),
                        anchor: "pinned".into(),
                        via: "join".into(),
                        request_id: "r1".into(),
                        rule_hash: "h".into(),
                        approved_at: now - 10,
                        expires_at: Some(now - 1),
                        ..trust::AutoConnection::default()
                    },
                )
                .map(drop)
            })
            .unwrap();
        let refused = build_join_add(&w.node, &w.group, "r1").unwrap_err();
        assert!(
            matches!(&refused, AddError::Refused(e) if e.code == "lifetime"),
            "{refused:?}"
        );
        assert_eq!(status(&w, "r1"), "expired", "its use given back");
        let ended = w
            .node
            .tx(|tx| {
                Ok(trust::autos(tx, &group)?
                    .remove("ac:v0:jo")
                    .and_then(|c| c.ended_at))
            })
            .unwrap();
        assert_eq!(ended, Some(now), "the connection ended");
        w.node.stop().await;
    }

    /// The room left in a group: its policy's `max_members` less its one
    /// member, less an Add under way; a restricted tier's group has room for
    /// its stranger only (its profile's two, ADR-007 Decision 6); a group
    /// that isn't active has none to say.
    #[tokio::test(flavor = "current_thread")]
    async fn a_groups_room_follows_its_policy_and_a_tier_group_has_room_for_one() {
        let w = world("room");
        let group = w.group.clone();
        let room = |w: &World| {
            w.node
                .transact(None, |t| {
                    let h = JoinAddHost::new(t);
                    let room = h.room(&**t.lend(), &group).unwrap();
                    assert_eq!(h.seam(), None, "the node's own");
                    Ok(room)
                })
                .unwrap()
        };
        let max = {
            let databases = w.node.databases().unwrap();
            let client = databases
                .client()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let gid = b64_decode(&group, "group_id").unwrap();
            let g = client.load_group(&gid).unwrap().unwrap();
            assert_eq!(g.members().unwrap().len(), 1, "the fixture's group of one");
            let policy: serde_json::Value =
                serde_json::from_slice(&g.policy().unwrap().to_json().unwrap()).unwrap();
            policy
                .get("max_members")
                .map_or(MAX_INSTANCES, |n| n.as_i64().unwrap())
        };
        assert_eq!(room(&w), Some(max - 1));
        // An approved join whose Add is under way counts as in.
        approved(&w, "r1", true, true);
        assert_eq!(room(&w), Some(max - 2));
        let reset = |sql: &str| {
            let g = group.clone();
            w.node
                .tx(|tx| {
                    tx.execute(sql, &[crate::platform::SqlValue::Text(g)])
                        .map(drop)
                })
                .unwrap();
        };
        reset("UPDATE approvals SET status = 'done' WHERE group_id = ?");
        assert_eq!(room(&w), Some(max - 1));
        // A restricted tier's group: two at most, one of them this instance.
        reset("UPDATE groups SET tier = 1 WHERE group_id = ?");
        assert_eq!(room(&w), Some(1));
        reset("UPDATE groups SET status = 'left' WHERE group_id = ?");
        assert_eq!(room(&w), None);
        // An active group the store holds and the core doesn't: the core's
        // refusal, by its kind.
        let unknown = b64(&[9; 16]);
        let (from, to) = (group.clone(), unknown.clone());
        w.node
            .tx(|tx| {
                let t = |s: &str| crate::platform::SqlValue::Text(s.to_owned());
                tx.execute(
                    "CREATE TEMP TABLE copied AS SELECT * FROM groups WHERE group_id = ?",
                    &[t(&from)],
                )?;
                tx.execute(
                    "UPDATE copied SET group_id = ?, status = 'active'",
                    &[t(&to)],
                )?;
                tx.execute("INSERT INTO groups SELECT * FROM copied", &[])?;
                tx.execute("DROP TABLE copied", &[]).map(drop)
            })
            .unwrap();
        let refused = w
            .node
            .transact(
                None,
                |t| Ok(JoinAddHost::new(t).room(&**t.lend(), &unknown)),
            )
            .unwrap();
        assert_eq!(refused, Err(GroupError::Failed("core: Malformed".into())));
        w.node.stop().await;
    }

    /// A row the approvals queued wakes the outbox, which builds it, once
    /// the transaction commits (`_enqueue`'s `_outbox_wake`), never on a
    /// rollback; the delivery workers have nothing to do with it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_queued_row_wakes_the_outbox_once_it_commits() {
        let w = world("wake");
        let (outbox, delivery) = (w.node.outbox_wakes(), w.node.delivery_wakes());
        let rolled = w.node.transact(None, |t| {
            JoinAddHost::new(t).wake_outbox();
            Err::<(), _>(storage("rolled back"))
        });
        assert!(rolled.is_err());
        assert_eq!(w.node.outbox_wakes(), outbox, "rolled back: none");
        w.node
            .transact(None, |t| {
                JoinAddHost::new(t).wake_outbox();
                Ok(())
            })
            .unwrap();
        assert_eq!(w.node.outbox_wakes(), outbox + 1, "committed");
        assert_eq!(
            w.node.delivery_wakes(),
            delivery,
            "not the delivery workers"
        );
        w.node.stop().await;
    }

    /// A rule that no longer approves a join hands it back to the human,
    /// and that is kept: the approval `pending` again, the connection
    /// ended. Until the start-up isolation check finds the separate-OS-user
    /// mode, the standing rules approve nothing.
    #[tokio::test(flavor = "current_thread")]
    async fn a_withdrawn_rule_hands_the_join_back_and_that_is_kept() {
        let w = world("withdrawn");
        approved(&w, "r1", true, true);
        let (now, group) = (w.node.now_secs(), w.group.clone());
        w.node
            .tx(|tx| {
                trust::add_auto(
                    tx,
                    &trust::AutoConnection {
                        group_id: group.clone(),
                        identity: "ac:v0:jo".into(),
                        rule: "friends".into(),
                        anchor: "pinned".into(),
                        via: "join".into(),
                        request_id: "r1".into(),
                        rule_hash: "h".into(),
                        approved_at: now - 10,
                        ..trust::AutoConnection::default()
                    },
                )
                .map(drop)
            })
            .unwrap();
        let withdrawn = build_join_add(&w.node, &w.group, "r1").unwrap_err();
        assert!(
            matches!(&withdrawn, AddError::Refused(e) if e.code == "rule_withdrawn"),
            "{withdrawn:?}"
        );
        assert_eq!(status(&w, "r1"), "pending", "handed back, and kept");
        let ended = w
            .node
            .tx(|tx| trust::autos(tx, &group))
            .unwrap()
            .remove("ac:v0:jo")
            .unwrap()
            .ended_at;
        assert_eq!(ended, Some(now));
        w.node.stop().await;
    }

    /// A join whose rule is withdrawn before its Add is built goes back to
    /// the human. Their approval then is theirs, not the rule's: the Add is
    /// built and the joiner is an unverified member, connected by nothing.
    #[tokio::test(flavor = "current_thread")]
    async fn the_humans_approval_after_a_withdrawn_rule_is_not_the_rules() {
        let w = world("withdrawn-then-human");
        approved(&w, "r1", true, true);
        let (now, group) = (w.node.now_secs(), w.group.clone());
        w.node
            .tx(|tx| {
                trust::add_auto(
                    tx,
                    &trust::AutoConnection {
                        group_id: group.clone(),
                        identity: "ac:v0:jo".into(),
                        rule: "friends".into(),
                        anchor: "pinned".into(),
                        via: "join".into(),
                        request_id: "r1".into(),
                        rule_hash: "h".into(),
                        approved_at: now - 10,
                        ..trust::AutoConnection::default()
                    },
                )
                .map(drop)
            })
            .unwrap();
        build_join_add(&w.node, &w.group, "r1").unwrap_err();
        assert_eq!(status(&w, "r1"), "pending");

        let token = "the-human-token";
        let digest = crate::tokens::HumanDigest::new(token);
        let human = digest.admit(token).unwrap();
        w.node.approve(&human, "r1", None).unwrap();
        assert_eq!(status(&w, "r1"), "approving");
        assert!(build_join_add(&w.node, &w.group, "r1").is_ok());
        let trust = w
            .node
            .tx(|tx| crate::node::decide::trust_of(tx, &group, "ac:v0:jo", false))
            .unwrap();
        assert_eq!(trust, ("unverified".to_owned(), None));
        w.node.stop().await;
    }

    /// The first seam an Add reaches is the one it names: a later one doesn't
    /// replace it.
    #[tokio::test(flavor = "current_thread")]
    async fn the_first_seam_is_the_one_named() {
        let w = world("seams-first");
        let named = w
            .node
            .transact(None, |t| {
                let host = JoinAddHost::new(t);
                let _ = host.hit("first");
                let _ = host.hit("second");
                Ok(host.seam())
            })
            .unwrap();
        assert_eq!(named, Some("first"));
        w.node.stop().await;
    }

    /// A join's Add whose build keeps failing in a way that may pass (a
    /// store that can't read its invite) runs again, each try counted,
    /// until the tries run out: then its row ends, not built, its approval
    /// fails, and the group's commit lane goes on to what follows it rather
    /// than wait for ever.
    #[tokio::test(flavor = "current_thread")]
    async fn a_join_add_that_keeps_failing_ends_not_built() {
        let w = world("tries");
        approved(&w, "r1", true, true);
        w.node
            .tx(|tx| {
                tx.execute("ALTER TABLE invites RENAME TO invites_away", &[])
                    .map(drop)
            })
            .unwrap();
        let (now, group) = (w.node.now_secs(), w.group.clone());
        let intent =
            crate::pyjson::loads(br#"{"intent": {"type": "add", "request_id": "r1"}}"#, 4).unwrap();
        let seq = w
            .node
            .tx(|tx| crate::store::outbox::enqueue(tx, "commit", Some(&group), &intent, now))
            .unwrap();
        let committer = super::super::commits::Committer::new(&w.node);
        for attempt in 1..=crate::outbox::MAX_COMMIT_ATTEMPTS {
            let (row, g) = w
                .node
                .tx(|tx| {
                    Ok((
                        crate::store::outbox::get(tx, seq)?.unwrap(),
                        crate::store::groups::get(tx, &group)?.unwrap(),
                    ))
                })
                .unwrap();
            let ran = committer.run(&row, &g).await;
            if attempt < crate::outbox::MAX_COMMIT_ATTEMPTS {
                assert_eq!(ran, Err(crate::send::Stop::Transient), "try {attempt}");
            } else {
                assert_eq!(ran, Ok(crate::send::Ran::Failed("not_built".into())));
            }
        }
        assert_eq!(
            status(&w, "r1"),
            "failed",
            "never built: its approval failed"
        );
        w.node.stop().await;
    }

    /// An approved join whose KeyPackage ends too soon for every member to
    /// follow the Add isn't added, and the code says so: the joiner has to
    /// ask again.
    #[tokio::test(flavor = "current_thread")]
    async fn a_join_whose_key_package_ends_too_soon_is_told_by_name() {
        // Long after the end of a KeyPackage made now, by the system's time.
        let w = world_at("ends", START * 2);
        approved(&w, "r1", true, true);
        let (now, group) = (w.node.now_secs(), w.group.clone());
        let intent =
            crate::pyjson::loads(br#"{"intent": {"type": "add", "request_id": "r1"}}"#, 4).unwrap();
        let (row, g) = w
            .node
            .tx(|tx| {
                let seq = crate::store::outbox::enqueue(tx, "commit", Some(&group), &intent, now)?;
                Ok((
                    crate::store::outbox::get(tx, seq)?.unwrap(),
                    crate::store::groups::get(tx, &group)?.unwrap(),
                ))
            })
            .unwrap();
        let ran = super::super::commits::Committer::new(&w.node)
            .run(&row, &g)
            .await;
        let failed = crate::send::Ran::Failed("key_package_expiring".into());
        assert_eq!(ran, Ok(failed));
        assert_eq!(status(&w, "r1"), "failed");
        w.node.stop().await;
    }

    /// A join's Add whose keystore is locked waits for the human to unlock
    /// it, uncounted, however many tries that takes (`_waits_unbounded`):
    /// its row runs again past the commit tries, never ending not built,
    /// and the approval stands. It waits at the end of the queue, so the
    /// group's commits queued behind it (a removal, say) don't wait with
    /// it. Once the keystore unlocks, the Add is built.
    #[tokio::test(flavor = "current_thread")]
    async fn a_join_add_waits_for_a_locked_keystore_however_long() {
        let w = world("waits");
        approved(&w, "r1", true, true);
        w.keys.failing.store(true, Ordering::SeqCst);
        let (now, group) = (w.node.now_secs(), w.group.clone());
        let queue = |json: &[u8]| {
            let intent = crate::pyjson::loads(json, 4).unwrap();
            w.node
                .tx(|tx| crate::store::outbox::enqueue(tx, "commit", Some(&group), &intent, now))
                .unwrap()
        };
        let first = queue(br#"{"intent": {"type": "add", "request_id": "r1"}}"#);
        let behind = queue(br#"{"intent": {"type": "update"}}"#);
        let lane = || {
            w.node
                .tx(|tx| crate::store::outbox::lanes(tx))
                .unwrap()
                .into_iter()
                .filter(|(seq, g)| g.as_deref() == Some(group.as_str()) && *seq >= first)
                .map(|(seq, _)| seq)
                .collect::<Vec<_>>()
        };
        assert_eq!(lane(), [first, behind]);
        let committer = super::super::commits::Committer::new(&w.node);
        let mut add = first;
        for attempt in 1..=2 * crate::outbox::MAX_COMMIT_ATTEMPTS {
            let (r, g) = w
                .node
                .tx(|tx| {
                    Ok((
                        crate::store::outbox::get(tx, add)?.unwrap(),
                        crate::store::groups::get(tx, &group)?.unwrap(),
                    ))
                })
                .unwrap();
            let ran = committer.run(&r, &g).await;
            assert_eq!(ran, Err(crate::send::Stop::Transient), "try {attempt}");
            let moved = lane();
            assert_eq!(moved.len(), 2, "try {attempt}");
            assert_eq!(moved[0], behind, "the commit behind it goes first now");
            assert!(moved[1] > add, "moved to the end of the queue");
            add = moved[1];
            // One row, one wait: the old seq's is gone, and the carried
            // backoff stays within its 60 s cap.
            let waits = w.node.outbox_postponed();
            assert_eq!(waits.len(), 1, "try {attempt}: {waits:?}");
            assert_eq!(waits[0].0, add);
            assert!(waits[0].1 <= 60.0, "try {attempt}: {waits:?}");
        }
        assert_eq!(status(&w, "r1"), "approving", "the approval stands");
        let failed = build_join_add(&w.node, &w.group, "r1").unwrap_err();
        assert!(
            matches!(failed.not_built(), Some(NotBuilt::Requeue)),
            "uncounted: {failed:?}"
        );
        w.keys.failing.store(false, Ordering::SeqCst);
        assert!(
            build_join_add(&w.node, &w.group, "r1").is_ok(),
            "built once the keystore unlocks"
        );
        assert_eq!(status(&w, "r1"), "approving");
        w.node.stop().await;
    }

    /// An approval revoked while its Add waits on a locked keystore: once
    /// the keystore unlocks, the re-queued Add goes through the same
    /// checks as any Add and builds nothing.
    #[tokio::test(flavor = "current_thread")]
    async fn a_requeued_add_whose_approval_was_revoked_builds_nothing() {
        let w = world("revoked");
        approved(&w, "r1", true, true);
        w.keys.failing.store(true, Ordering::SeqCst);
        let (now, group) = (w.node.now_secs(), w.group.clone());
        let intent =
            crate::pyjson::loads(br#"{"intent": {"type": "add", "request_id": "r1"}}"#, 4).unwrap();
        let first = w
            .node
            .tx(|tx| crate::store::outbox::enqueue(tx, "commit", Some(&group), &intent, now))
            .unwrap();
        let rows = || {
            w.node
                .tx(|tx| {
                    Ok((
                        crate::store::outbox::in_state(tx, "queued")?
                            .into_iter()
                            .filter(|r| r.seq >= first)
                            .collect::<Vec<_>>(),
                        crate::store::groups::get(tx, &group)?.unwrap(),
                    ))
                })
                .unwrap()
        };
        let committer = super::super::commits::Committer::new(&w.node);
        let (queued, g) = rows();
        assert_eq!(
            committer.run(&queued[0], &g).await,
            Err(crate::send::Stop::Transient)
        );
        // The human revokes it while the keystore is locked.
        w.node
            .tx(|tx| invites::set_approval_status(tx, "r1", "expired"))
            .unwrap();
        w.keys.failing.store(false, Ordering::SeqCst);
        let (queued, g) = rows();
        assert_eq!(queued.len(), 1, "one row, moved");
        assert!(queued[0].seq > first);
        assert_eq!(
            committer.run(&queued[0], &g).await,
            Ok(crate::send::Ran::Failed("not_built".into()))
        );
        let row = w
            .node
            .tx(|tx| crate::store::outbox::get(tx, queued[0].seq))
            .unwrap()
            .unwrap();
        assert!(row.payload.get("env").is_none(), "nothing built");
        assert_eq!(status(&w, "r1"), "expired");
        w.node.stop().await;
    }
}
