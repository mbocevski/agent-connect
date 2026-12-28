//! Creating, revoking, inspecting and accepting invites (SPEC §4, §6.1), as
//! the Python runtime's engine does (`create_invite`, `revoke_invite`,
//! `inspect_invite`, `accept_invite`, `_abandon_unregistered_invites`).
//!
//! Each step is a call on an [`InviteApiHost`]: the store, the keystore,
//! the core and the relay's REST calls stay the node's. An invite's secret
//! goes to the keystore only, never into a log, an error or the relay's
//! metadata.

use agentconnect_core::InviteLink;
use agentconnect_core::identity::canonical_relay_host;
use agentconnect_core::invite::Invite;
use agentconnect_core::listing::is_one_line_text;
use agentconnect_core::policy::{MAX_NAME_CHARS, MAX_PURPOSE_CHARS};
use zeroize::Zeroizing;

use crate::device_key;
use crate::errors::{ApiError, status_for};
use crate::groups::{GroupError, InviteRevokeHost, RELAY_RETRY, may_invite, may_remove};
use crate::ledger::join_quota;
use crate::pyjson::Json;
use crate::relay::{RelayCode, RelayError};
use crate::resync::lost::WayBack;
use crate::send::BoxFuture;
use crate::store::GroupRow;
use crate::store::invites::{InviteRow, NewInvite};
use crate::tokens::Human;

/// What the joiner is told of an invite that is used up or revoked (SPEC
/// §4.3, `INVITE_WARNING`).
pub const INVITE_WARNING: &str = "This invite was already used or revoked. If you didn't \
                                  expect this, the link may have been intercepted. Tell the \
                                  sender.";

/// The kv key of the group a join rejoins (`REJOIN_KEY`).
pub const REJOIN_KEY: &str = "join_rejoin";

/// The kv key of a group's recorded creator (`CREATOR_KEY`).
pub const CREATOR_KEY: &str = "group_creator";

/// The failpoint just after the relay registered an invite.
pub const AFTER_REGISTER: &str = "invite.after_register";

fn refused(code: &str, message: impl Into<String>) -> GroupError {
    GroupError::Refused(ApiError::new(status_for(code), code, message))
}

/// A relay error the API answers as the Python's does (`error_reply`): `502`
/// `relay`, whatever code the relay gave, so that its refusal is never read
/// as one of the runtime's own; `relay_unreachable` when it gave no answer.
fn relay_refusal(e: &RelayError) -> GroupError {
    match e {
        RelayError::Refused { code, .. } => GroupError::Refused(ApiError::new(
            502,
            if *code == RelayCode::UNREACHABLE {
                code.known()
            } else {
                "relay"
            },
            e.to_string(),
        )),
        other => GroupError::Failed(other.to_string()),
    }
}

/// Refuses a new invite by its group, as it is stored, and by whether that
/// isn't confirmed after a return.
pub type Allowed<'a> = dyn Fn(Option<&GroupRow>, bool) -> Result<(), GroupError> + 'a;

/// What creating, revoking and accepting invites ask of the rest of the
/// runtime, beyond revoking them ([`InviteRevokeHost`]).
pub trait InviteApiHost: InviteRevokeHost {
    /// This instance's identity (`me`).
    fn me(&self) -> String;

    /// This instance's public signing key.
    fn signing_key(&self) -> [u8; 32];

    /// This instance's mailbox id.
    fn mailbox(&self) -> String;

    /// The configured display name (`config.display_name`).
    fn display_name(&self) -> String;

    /// The relay this runtime uses (`config.relay_host`).
    fn relay_host(&self) -> String;

    /// Refused outside the separate-OS-user mode (`rules.require_active`).
    ///
    /// # Errors
    ///
    /// `needs_isolation`.
    fn require_rules_active(&self) -> Result<(), ApiError>;

    /// The most one invite may hold in the join ledger
    /// (`policy.join_ledger_per_invite`).
    fn join_ledger_per_invite(&self) -> i64;

    /// The join ledger's capacity (`_join_capacity`).
    fn join_capacity(&self) -> i64;

    /// A new invite on this relay, valid for `ttl_secs` (`client.create_invite`).
    ///
    /// # Errors
    ///
    /// The core's.
    fn new_invite(&self, ttl_secs: u64) -> Result<Invite, GroupError>;

    /// How many leaves the group has (`client.members`).
    ///
    /// # Errors
    ///
    /// The core's.
    fn member_count(&self, group_id: &str) -> Result<usize, GroupError>;

    /// The identities stored as the group's members (`store.members`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn stored_members(&self, group_id: &str) -> Result<Vec<String>, GroupError>;

    /// Whether a store transaction is open: an invite is never registered
    /// inside one, as a rollback would leave a working invite at the relay.
    fn in_transaction(&self) -> bool;

    /// Whether this instance came back to the group, and it isn't confirmed yet
    /// that it is the real one (ADR-014).
    ///
    /// # Errors
    ///
    /// The store's.
    fn is_unconfirmed(&self, group_id: &str) -> Result<bool, GroupError>;

    /// How it stands with this instance's way back into the group that it lost
    /// track of (ADR-014).
    ///
    /// # Errors
    ///
    /// The store's.
    fn way_back(&self, group_id: &str) -> Result<WayBack, GroupError> {
        let _ = group_id;
        Ok(WayBack::Off)
    }

    /// Add an invite created now (`store.add_invite`), unless `allowed` refuses
    /// its group as it is stored in the same transaction, and whether that one
    /// isn't confirmed ([`InviteApiHost::is_unconfirmed`]).
    ///
    /// # Errors
    ///
    /// `allowed`'s refusal, or the store's.
    fn add_invite(&self, invite: &NewInvite<'_>, allowed: &Allowed<'_>) -> Result<(), GroupError>;

    /// Forget an invite (`store.delete_invite`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn delete_invite(&self, invite_id: &str) -> Result<(), GroupError>;

    /// The invite, as stored.
    ///
    /// # Errors
    ///
    /// The store's.
    fn invite(&self, invite_id: &str) -> Result<Option<InviteRow>, GroupError>;

    /// Keep a secret in the keystore (`keystore.put`).
    ///
    /// # Errors
    ///
    /// The keystore's.
    fn put_secret(&self, name: &str, secret: &[u8]) -> Result<(), GroupError>;

    /// Wait until the secrets kept so far are durable (`KeyStore::durable`).
    ///
    /// # Errors
    ///
    /// The keystore's: one may not be, so nothing may be sent that needs it.
    fn secrets_durable(&self) -> BoxFuture<'_, Result<(), GroupError>>;

    /// Mark an invite as being registered in this run, or no longer
    /// (`_registering`).
    fn set_registering(&self, invite_id: &str, registering: bool);

    /// The relay registered the invite: it is `open`, unless it was revoked
    /// or closed meanwhile (`store.open_registered_invite`). Whether it is.
    ///
    /// # Errors
    ///
    /// The store's.
    fn open_registered_invite(&self, invite_id: &str) -> Result<bool, GroupError>;

    /// Pass a failpoint.
    ///
    /// # Errors
    ///
    /// The failpoint's.
    fn hit(&self, name: &str) -> Result<(), GroupError>;

    /// Register an invite's public metadata at the relay
    /// (`rest.create_invite`).
    fn register_invite<'a>(&'a self, meta: &'a Json) -> BoxFuture<'a, Result<(), RelayError>>;

    /// Revoke an invite at the relay (`rest.revoke_invite`).
    fn relay_revoke<'a>(&'a self, invite_id: &'a str) -> BoxFuture<'a, Result<(), RelayError>>;

    /// An invite's public metadata (`rest.invite_meta`).
    fn invite_meta<'a>(&'a self, invite_id: &'a str) -> BoxFuture<'a, Result<Json, RelayError>>;

    /// A kv value.
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_get(&self, key: &str) -> Result<Option<String>, GroupError>;

    /// Set a kv value.
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_set(&self, key: &str, value: &str) -> Result<(), GroupError>;

    /// A JoinRequest for the invite (`client.create_join_request`).
    ///
    /// # Errors
    ///
    /// The core's message, refused as `bad_request`.
    fn create_join_request(&self, link: &InviteLink, display_name: &str)
    -> Result<Vec<u8>, String>;

    /// Start a join (`store.add_join`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn add_join(&self, invite_id: &str, meta: &Json, display_name: &str) -> Result<(), GroupError>;

    /// Keep `url` as the join's secret (`join/<invite_id>`), then start the
    /// join ([`InviteApiHost::add_join`]), as `accept_invite` does. A host
    /// that deletes the secrets of ended joins from another thread makes
    /// the two one step that no such deletion falls between, or it would
    /// delete the secret of an invite accepted again while its old join
    /// still reads as ended.
    ///
    /// # Errors
    ///
    /// The keystore's or the store's.
    fn start_join(
        &self,
        invite_id: &str,
        url: &str,
        meta: &Json,
        display_name: &str,
    ) -> Result<(), GroupError> {
        self.put_secret(&format!("join/{invite_id}"), url.as_bytes())?;
        self.add_join(invite_id, meta, display_name)
    }

    /// A fresh message id.
    fn new_msg_id(&self) -> String;

    /// Queue a frame row and wake the outbox (`_enqueue("frame", None, …)`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn enqueue_frame(&self, payload: Json) -> Result<(), GroupError>;
}

/// An invite an agent may ask for (`AgentApi.create_invite`): a plain one,
/// with none of the human's flags. It has no field for them, so no agent
/// route can ask for a replica or `--pinned-only` invite:
///
/// ```compile_fail,E0560
/// use agentconnect_runtime::invites::AgentInvite;
///
/// let _ = AgentInvite {
///     group_id: String::new(),
///     ttl_secs: 600,
///     max_uses: 1,
///     inviter_name: None,
///     replica: true,
/// };
/// ```
#[derive(Clone, Debug)]
pub struct AgentInvite {
    /// The group.
    pub group_id: String,
    /// How long it stays open, in seconds.
    pub ttl_secs: u64,
    /// How many joins it allows.
    pub max_uses: i64,
    /// The inviter's name in its metadata, else the configured one.
    pub inviter_name: Option<String>,
}

/// Any invite (`create_invite`'s arguments): the human's, through
/// [`create_invite_as_human`], which alone sets `replica`, `pinned_only`,
/// `no_fallback` and `or_introduced`.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)] // the Python's keyword flags
pub struct CreateInvite {
    /// The group.
    pub group_id: String,
    /// How long it stays open, in seconds.
    pub ttl_secs: u64,
    /// How many joins it allows.
    pub max_uses: i64,
    /// The inviter's name in its metadata, else the configured one.
    pub inviter_name: Option<String>,
    /// For another instance of this identity (**human-only**).
    pub replica: bool,
    /// The device key of the one instance a replica invite is for.
    pub instance: Option<String>,
    /// Only the `pinned` rule approves its joins (**human-only**).
    pub pinned_only: bool,
    /// A request the rule doesn't approve is dropped.
    pub no_fallback: bool,
    /// The `introductions` rule approves its joins too.
    pub or_introduced: bool,
}

/// A registered invite: its link, which holds its secret, and what it is.
pub struct Created {
    /// The invite URL, secret included: for the human, never for a log.
    pub url: Zeroizing<String>,
    /// The invite's public id.
    pub invite_id: String,
    /// When it expires, in unix seconds.
    pub expires_at: u64,
}

impl std::fmt::Debug for Created {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Created")
            .field("invite_id", &self.invite_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// A replica invite's pin (`_check_instance_pin`): only on a replica
/// invite, a device key ([`crate::device_key`]), and not this instance's.
/// No refusal repeats what was passed.
///
/// # Errors
///
/// `bad_request`.
pub fn check_instance_pin<H: InviteApiHost + ?Sized>(
    host: &H,
    instance: Option<&str>,
    replica: bool,
) -> Result<(), GroupError> {
    let Some(instance) = instance else {
        return Ok(());
    };
    if !replica {
        return Err(refused(
            "bad_request",
            "an instance pin needs a replica invite (--replica)",
        ));
    }
    let Some(key) = device_key::parse(instance) else {
        return Err(refused("bad_request", device_key::EXPECTED));
    };
    if key == host.signing_key() {
        return Err(refused(
            "bad_request",
            "that is this host's device key: pin the replica's, which `identity import` \
             printed on its host",
        ));
    }
    Ok(())
}

/// A `--pinned-only` invite (`_check_pinned_only`, ADR-007 Decision 4):
/// never a replica's, only in the separate-OS-user mode, and only where
/// this identity may remove members, since caps and revocation end
/// connections that way.
///
/// # Errors
///
/// `bad_request`, `needs_isolation` or `forbidden`.
pub fn check_pinned_only<H: InviteApiHost + ?Sized>(
    host: &H,
    group: &GroupRow,
    new: &CreateInvite,
) -> Result<(), GroupError> {
    if new.no_fallback && !new.pinned_only {
        return Err(refused(
            "bad_request",
            "--no-fallback goes with --pinned-only",
        ));
    }
    if new.or_introduced && !new.pinned_only {
        return Err(refused(
            "bad_request",
            "--or-introduced goes with --pinned-only",
        ));
    }
    if !new.pinned_only {
        return Ok(());
    }
    if new.replica {
        return Err(refused(
            "bad_request",
            "a replica invite can't be --pinned-only",
        ));
    }
    host.require_rules_active().map_err(GroupError::Refused)?;
    if !may_remove(&Json::from(&group.policy), &host.me()) {
        return Err(refused(
            "forbidden",
            "--pinned-only needs an identity that may remove members, so that a pinned \
             connection can be ended",
        ));
    }
    Ok(())
}

fn active_group<H: InviteApiHost + ?Sized>(
    host: &H,
    group_id: &str,
) -> Result<GroupRow, GroupError> {
    match host.group(group_id)? {
        Some(g) if g.status == "active" => Ok(g),
        _ => Err(no_such_group()),
    }
}

fn no_such_group() -> GroupError {
    refused("not_found", "no such active group")
}

/// Whether `me` may create an invite for the active `group`; a `replica` one, for
/// another instance of its own, needs no permission (SPEC 9.2).
fn takes_invites(
    group: &GroupRow,
    (unconfirmed, way_back): (bool, &WayBack),
    replica: bool,
    me: &str,
) -> Result<(), GroupError> {
    if group.out_of_sync {
        // Its commits can't land, so no one could join through it.
        let owner = group.policy["owner"] == me;
        let reason = group.out_of_sync_reason.as_deref();
        return Err(refused(
            "out_of_sync",
            crate::resync::lost::refusal(&group.group_id, reason, owner, way_back),
        ));
    }
    if unconfirmed {
        return Err(crate::groups::resync_unconfirmed().into());
    }
    if !replica && !may_invite(&Json::from(&group.policy), me) {
        return Err(refused(
            "forbidden",
            "the group policy does not let this identity invite",
        ));
    }
    Ok(())
}

/// What one open invite can hold in the join ledger at most
/// (`_join_reserve`): its share for requests that weren't added, plus one
/// entry per use.
fn join_reserve<H: InviteApiHost + ?Sized>(host: &H, max_uses: i64) -> i64 {
    join_quota(max_uses, host.join_ledger_per_invite()).saturating_add(max_uses)
}

/// Whether the relay holds no working invite `invite_id` now
/// (`_revoked_after_failed_registration`): it revoked it, or never had it.
async fn revoked_after_failed_registration<H: InviteApiHost + ?Sized>(
    host: &H,
    invite_id: &str,
) -> bool {
    match host.relay_revoke(invite_id).await {
        Ok(()) => true,
        // It never took this invite.
        Err(RelayError::Refused { code, .. }) => code == "invite_not_open",
        // A dropped link: it may hold it still.
        Err(_) => false,
    }
}

/// Why a registration failed after its row was recorded.
enum Failure {
    Relay(RelayError),
    Group(GroupError),
}

impl From<GroupError> for Failure {
    fn from(e: GroupError) -> Self {
        Self::Group(e)
    }
}

/// The relay registers the invite, then it opens, unless it was revoked or
/// its group went meanwhile (`_register_invite`'s `try`).
async fn register<H: InviteApiHost + ?Sized>(
    host: &H,
    meta: &Json,
    invite_id: &str,
    group_id: &str,
) -> Result<(), Failure> {
    host.register_invite(meta).await.map_err(Failure::Relay)?;
    host.hit(AFTER_REGISTER)?;
    if host.group(group_id)?.is_none_or(|g| g.status != "active") {
        // The group went while the relay registered the invite (the human
        // left it, say): no working URL for a group left. A refused revoke
        // is the next connect's to retry; a dropped link fails the call.
        match host.relay_revoke(invite_id).await {
            Ok(()) | Err(RelayError::Refused { .. }) => {}
            Err(e) => return Err(Failure::Relay(e)),
        }
        return Err(refused("not_found", "no such active group").into());
    }
    if !host.open_registered_invite(invite_id)? {
        let message = "the invite was revoked while the relay registered it";
        return Err(refused("invite_revoked", message).into());
    }
    Ok(())
}

/// An invite is being registered in this run, until this goes, also when
/// the registration is cut off. Unless it opened, the group timer is woken:
/// one that was revoked or closed meanwhile waited for this.
struct Registering<'a, H: InviteApiHost + ?Sized> {
    host: &'a H,
    invite_id: &'a str,
    opened: bool,
}

impl<H: InviteApiHost + ?Sized> Drop for Registering<'_, H> {
    fn drop(&mut self) {
        self.host.set_registering(self.invite_id, false);
        if !self.opened {
            self.host.wake();
        }
    }
}

/// The relay registers the invite, then it opens; one whose registration
/// failed is revoked there (`_register_invite`).
async fn register_invite<H: InviteApiHost + ?Sized>(
    host: &H,
    meta: &Json,
    invite_id: &str,
    group_id: &str,
) -> Result<(), GroupError> {
    match register(host, meta, invite_id, group_id).await {
        Ok(()) => Ok(()),
        Err(failure) => {
            // The relay may hold the invite (it took it, or a failure hides
            // whether it did): revoke it there, so no link works for an
            // invite we don't track, then drop the row and the secret. If
            // the revoke fails, the row stays `registering` with its secret,
            // for the next connect to revoke. One that was revoked or closed
            // meanwhile keeps its row: the group timer ends it.
            let cleaned = async {
                if revoked_after_failed_registration(host, invite_id).await
                    && host
                        .invite(invite_id)?
                        .is_some_and(|i| i.status == "registering")
                {
                    host.delete_invite(invite_id)?;
                    host.forget_secret(&format!("invite/{invite_id}"))?;
                }
                Ok::<(), GroupError>(())
            }
            .await;
            match (cleaned, failure) {
                (Err(e), _) | (Ok(()), Failure::Group(e)) => Err(e),
                (Ok(()), Failure::Relay(e @ RelayError::Refused { .. })) => Err(refused(
                    "relay",
                    e.failing("the relay didn't register the invite"),
                )),
                (Ok(()), Failure::Relay(other)) => Err(GroupError::Failed(other.to_string())),
            }
        }
    }
}

/// The open invites' shares of the join ledger, with this one's, fit it
/// (SPEC 6.2 "Replays"): the ledger is every invite's.
fn check_reserve<H: InviteApiHost + ?Sized>(host: &H, max_uses: i64) -> Result<(), GroupError> {
    let mut reserved: i64 = 0;
    for status in ["open", "registering"] {
        for i in host.invites(status)? {
            reserved = reserved.saturating_add(join_reserve(host, i.max_uses));
        }
    }
    if reserved.saturating_add(join_reserve(host, max_uses)) > host.join_capacity() {
        // SPEC 6.2 "Replays": the open invites' shares can't fill the join
        // ledger, which every invite shares.
        return Err(refused(
            "too_many_invites",
            "too many open invites: revoke the ones you no longer need",
        ));
    }
    Ok(())
}

/// Create and register an agent's invite (`AgentApi.create_invite`): a
/// plain one, as [`create_invite_as_human`] creates any.
///
/// # Errors
///
/// As [`create_invite_as_human`].
pub async fn create_invite<H: InviteApiHost + ?Sized>(
    host: &H,
    new: &AgentInvite,
) -> Result<Created, GroupError> {
    let plain = CreateInvite {
        group_id: new.group_id.clone(),
        ttl_secs: new.ttl_secs,
        max_uses: new.max_uses,
        inviter_name: new.inviter_name.clone(),
        replica: false,
        instance: None,
        pinned_only: false,
        no_fallback: false,
        or_introduced: false,
    };
    create(host, &plain).await
}

/// Create and register any invite, for the human (`human`, the route's
/// human token): a replica one for another instance of this identity, or a
/// `--pinned-only` one a standing rule approves, among them.
///
/// # Errors
///
/// [`GroupError::Refused`] for a request the group, the policy or the
/// relay refuses; [`GroupError::Failed`] otherwise, also for a call inside
/// an open transaction.
pub async fn create_invite_as_human<H: InviteApiHost + ?Sized>(
    host: &H,
    new: &CreateInvite,
    _human: &Human<'_>,
) -> Result<Created, GroupError> {
    create(host, new).await
}

/// Create and register an invite (`create_invite`). The row is recorded
/// `registering` before the relay hears of it (ADR-004): after a crash
/// mid-registration the next connect revokes the invite and drops its
/// secret ([`abandon_unregistered_invites`]). The secret stays local; only
/// public metadata goes to the relay.
///
/// # Errors
///
/// [`GroupError::Refused`] for a request the group, the policy or the
/// relay refuses; [`GroupError::Failed`] otherwise, also for a call inside
/// an open transaction.
async fn create<H: InviteApiHost + ?Sized>(
    host: &H,
    new: &CreateInvite,
) -> Result<Created, GroupError> {
    check_instance_pin(host, new.instance.as_deref(), new.replica)?;
    let group = active_group(host, &new.group_id)?;
    check_pinned_only(host, &group, new)?;
    let me = host.me();
    let unconfirmed = host.is_unconfirmed(&group.group_id)?;
    let way_back = host.way_back(&group.group_id)?;
    takes_invites(&group, (unconfirmed, &way_back), new.replica, &me)?;
    check_reserve(host, new.max_uses)?;
    let invite = host.new_invite(new.ttl_secs)?;
    let members = host.member_count(&new.group_id)?;
    let invite_id = invite.secret().id_b64();
    let expires_at = invite.expires_at();
    let expires = i64::try_from(expires_at)
        .map_err(|_| GroupError::Failed("an invite's expiry past i64".into()))?;
    let text = |s: &str| Json::String(s.to_owned());
    let int = |n: i64| Json::Number(n.into());
    let meta = Json::Object(vec![
        ("invite_id".into(), text(&invite_id)),
        ("group_name".into(), text(&group.name)),
        (
            "inviter_name".into(),
            text(
                &new.inviter_name
                    .clone()
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| host.display_name()),
            ),
        ),
        ("purpose".into(), text(&group.purpose)),
        ("expires_at".into(), int(expires)),
        ("max_uses".into(), int(new.max_uses)),
        (
            "member_count".into(),
            int(i64::try_from(members).unwrap_or(i64::MAX)),
        ),
        ("protocol".into(), int(0)),
    ]);
    if host.in_transaction() {
        // Its row would commit only with that transaction: a rollback would
        // take it and leave a working invite at the relay.
        return Err(GroupError::Failed(
            "an invite is registered outside any open transaction".into(),
        ));
    }
    // Before its row is there to be closed.
    host.set_registering(&invite_id, true);
    let mut registering = Registering {
        host,
        invite_id: &invite_id,
        opened: false,
    };
    let row = NewInvite {
        invite_id: &invite_id,
        group_id: &new.group_id,
        expires_at: expires,
        max_uses: new.max_uses,
        status: "registering",
        replica: new.replica,
        instance: new.instance.as_deref(),
        pinned_only: new.pinned_only,
        no_fallback: new.no_fallback,
        or_introduced: new.or_introduced,
    };
    // A commit since the check above closed the invites that it found, and this
    // one would stay open.
    host.add_invite(&row, &|group, unconfirmed| {
        let group = group.filter(|g| g.status == "active");
        takes_invites(
            group.ok_or_else(no_such_group)?,
            (unconfirmed, &way_back),
            new.replica,
            &me,
        )
    })?;
    host.put_secret(&format!("invite/{invite_id}"), invite.secret().secret())?;
    // The relay and the caller hear of an invite only once its secret can't
    // be lost with the process.
    host.secrets_durable().await?;
    let ended = register_invite(host, &meta, &invite_id, &new.group_id).await;
    registering.opened = ended.is_ok();
    drop(registering);
    ended?;
    Ok(Created {
        url: Zeroizing::new(invite.url()),
        invite_id,
        expires_at,
    })
}

/// Wakes the group timer when it goes, also with a revoke that is cut off,
/// unless the relay confirmed it.
struct Unconfirmed<'a, H: InviteApiHost + ?Sized>(Option<&'a H>);

impl<H: InviteApiHost + ?Sized> Drop for Unconfirmed<'_, H> {
    fn drop(&mut self) {
        if let Some(host) = self.0 {
            host.wake();
        }
    }
}

/// Revoke an invite (`revoke_invite`): it is `revoking`, and takes no join
/// here any more, before the relay is asked. Whether the relay confirmed
/// it; if it couldn't be asked, or the call is cut off, the group timer
/// goes on ([`crate::groups::revoke_closed_invites`]), after a restart too.
///
/// # Errors
///
/// `not_found`; the relay's refusal, as the API answers it.
pub async fn revoke_invite<H: InviteApiHost + ?Sized>(
    host: &H,
    invite_id: &str,
) -> Result<bool, GroupError> {
    if host.invite(invite_id)?.is_none() {
        return Err(refused("not_found", "no such invite"));
    }
    host.set_invite_status(invite_id, "revoking")?;
    let mut unconfirmed = Unconfirmed(Some(host));
    host.forget_secret(&format!("invite/{invite_id}"))?;
    host.forget_invite_requests(invite_id)?;
    if host.registering(invite_id) {
        // The relay may not have it yet, and "none" from it would mean
        // nothing: revoked once the registration ended.
        return Ok(false);
    }
    match host.relay_revoke(invite_id).await {
        Ok(()) => {}
        Err(e @ RelayError::Refused { .. }) => {
            let code = e.code();
            if RELAY_RETRY.contains(&code) {
                return Ok(false);
            }
            // `invite_not_open`: the relay holds none.
            if code != "invite_not_open" {
                return Err(relay_refusal(&e));
            }
        }
        Err(_) => return Ok(false), // not asked, or no answer
    }
    unconfirmed.0 = None;
    host.set_invite_status(invite_id, "revoked")?;
    Ok(true)
}

/// Revoke the invites still `registering` from an earlier run
/// (`_abandon_unregistered_invites`): nobody holds their links. One the
/// relay may still hold keeps its row and secret, for the next connect.
///
/// # Errors
///
/// The store's.
pub async fn abandon_unregistered_invites<H: InviteApiHost + ?Sized>(
    host: &H,
) -> Result<(), GroupError> {
    for invite in host.invites("registering")? {
        let invite_id = invite.invite_id.as_str();
        if host.registering(invite_id) {
            continue; // a registration in progress in this run
        }
        // One of this run's may have ended since the list was read, and its
        // link be handed out. Nothing opens this one after the read below: an
        // invite is opened by its registration alone, which has its id in the
        // set from before the row is there until after it is open.
        if host
            .invite(invite_id)?
            .is_none_or(|i| i.status != "registering")
        {
            continue;
        }
        if !revoked_after_failed_registration(host, invite_id).await {
            continue;
        }
        host.set_invite_status(invite_id, "revoked")?;
        host.forget_secret(&format!("invite/{invite_id}"))?;
    }
    Ok(())
}

/// SPEC 4.4/8.1.1: relay hosts compared in canonical form (`_same_relay`).
fn same_relay(a: &str, b: &str) -> bool {
    match (canonical_relay_host(a), canonical_relay_host(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// The invite link in `url`, for this runtime's relay (`_link`).
///
/// # Errors
///
/// `bad_request` or `wrong_relay`.
pub fn link<H: InviteApiHost + ?Sized>(host: &H, url: &str) -> Result<InviteLink, GroupError> {
    let link = InviteLink::parse(url).map_err(|e| refused("bad_request", e.to_string()))?;
    if !same_relay(link.relay_host(), &host.relay_host()) {
        return Err(refused(
            "wrong_relay",
            "the invite is for a different relay",
        ));
    }
    Ok(link)
}

/// The most uses an invite may be registered with (SPEC §4.2).
const MAX_INVITE_USES: i64 = 1000;

/// The fields SPEC §4.2 gives an invite's public metadata, out of what the
/// relay answered for `invite_id` (`_invite_meta`): nothing else gets to an
/// agent, an app or a human. `None` if one is missing, has another type or is
/// past the limit the relay registers it with; `member_count` may be missing.
fn invite_fields(meta: &Json, invite_id: &str) -> Option<Json> {
    let text = |key: &str, ok: &dyn Fn(&str) -> bool| match meta.get(key) {
        Some(Json::String(s)) if ok(s) => Some(Json::String(s.clone())),
        _ => None,
    };
    let number = |key: &str, low: i64, high: i64| match meta.get(key) {
        Some(Json::Number(n)) if n.as_i64().is_some_and(|n| (low..=high).contains(&n)) => {
            Some(Json::Number(n.clone()))
        }
        _ => None,
    };
    let name = |s: &str| is_one_line_text(s, MAX_NAME_CHARS);
    let mut fields = vec![
        ("invite_id", text("invite_id", &|s| s == invite_id)?),
        ("group_name", text("group_name", &name)?),
        ("inviter_name", text("inviter_name", &name)?),
        (
            "purpose",
            text("purpose", &|s| {
                s.is_empty() || is_one_line_text(s, MAX_PURPOSE_CHARS)
            })?,
        ),
        ("expires_at", number("expires_at", 0, i64::MAX)?),
        ("max_uses", number("max_uses", 1, MAX_INVITE_USES)?),
        ("uses_left", number("uses_left", 0, MAX_INVITE_USES)?),
    ];
    if meta.get("member_count").is_some() {
        fields.push((
            "member_count",
            number("member_count", 0, i64::from(u32::MAX))?,
        ));
    }
    fields.push((
        "status",
        text("status", &|s| {
            matches!(s, "open" | "exhausted" | "expired" | "revoked")
        })?,
    ));
    fields.push(("protocol", number("protocol", 0, 0)?));
    Some(Json::Object(
        fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
    ))
}

/// The URL's invite and its public metadata (`inspect_invite`, SPEC §6.1),
/// untrusted: `{"meta", "warning", "untrusted"}`.
///
/// # Errors
///
/// As [`link`]; `invite_not_open` when the relay says so, `relay` or
/// `relay_unreachable` for any other refusal of it, and `relay` for metadata
/// that isn't an invite's.
pub async fn inspect_invite<H: InviteApiHost + ?Sized>(
    host: &H,
    url: &str,
) -> Result<Json, GroupError> {
    let link = link(host, url)?;
    let invite_id = link.secret().id_b64();
    let meta = match host.invite_meta(&invite_id).await {
        Ok(answer) => invite_fields(&answer, &invite_id)
            .ok_or_else(|| relay_refusal(&RelayError::unanswered(RelayCode::BAD_RESPONSE)))?,
        Err(RelayError::Refused { code, .. }) if code == "invite_not_open" => {
            return Err(refused("invite_not_open", INVITE_WARNING));
        }
        // Any other refusal says nothing of the invite, and a dropped link
        // has no answer to show.
        Err(e) => return Err(relay_refusal(&e)),
    };
    let closed = matches!(
        meta.get("status"),
        Some(Json::String(s)) if s == "exhausted" || s == "revoked"
    );
    let warning = if closed {
        Json::String(INVITE_WARNING.into())
    } else {
        Json::Null
    };
    Ok(Json::Object(vec![
        ("meta".into(), meta),
        ("warning".into(), warning),
        ("untrusted".into(), Json::Bool(true)),
    ]))
}

/// A group this instance may rejoin (`_rejoinable`, SPEC §8, §9.1): one it
/// was removed from or left, or one it fell out of sync with.
#[must_use]
pub fn rejoinable(group: &GroupRow) -> bool {
    matches!(group.status.as_str(), "removed" | "left")
        || (group.status == "active" && group.out_of_sync)
}

/// What a rejoin must find in its Welcome: the group, its creator and its
/// members as last known.
fn rejoin_target<H: InviteApiHost + ?Sized>(host: &H, group_id: &str) -> Result<Json, GroupError> {
    if !host.group(group_id)?.is_some_and(|g| rejoinable(&g)) {
        return Err(refused(
            "not_rejoinable",
            "only a group this instance was removed from, left, or is out of sync with",
        ));
    }
    let creator = host.kv_get(&format!("{CREATOR_KEY}/{group_id}"))?;
    let mut roster = host.stored_members(group_id)?;
    roster.sort();
    if roster.is_empty() {
        let stored = host.kv_get(&format!("group_roster/{group_id}"))?;
        roster = roster_of(stored.as_deref())?;
    }
    let Some(creator) = creator.filter(|c| !c.is_empty()) else {
        return Err(unverifiable());
    };
    if roster.is_empty() {
        return Err(unverifiable());
    }
    // `json.dumps(target, sort_keys=True)`.
    Ok(Json::Object(vec![
        ("created_by".into(), Json::String(creator)),
        ("group_id".into(), Json::String(group_id.to_owned())),
        (
            "roster".into(),
            Json::Array(roster.into_iter().map(Json::String).collect()),
        ),
    ]))
}

fn unverifiable() -> GroupError {
    refused(
        "rejoin_unverifiable",
        "this daemon has no record of the group's creator and members to check the rejoin \
         against",
    )
}

/// The roster a group's departure recorded: a JSON list of identities. One
/// that isn't (a store no daemon wrote) fails, as the Python's would.
fn roster_of(stored: Option<&str>) -> Result<Vec<String>, GroupError> {
    let Some(text) = stored else {
        return Ok(Vec::new());
    };
    let bad = || GroupError::Failed("a stored group roster that isn't a list of identities".into());
    match crate::pyjson::loads(text.as_bytes(), usize::MAX).map_err(|_| bad())? {
        Json::Array(items) => items
            .into_iter()
            .map(|i| match i {
                Json::String(s) => Ok(s),
                _ => Err(bad()),
            })
            .collect(),
        _ => Err(bad()),
    }
}

/// The longest an invite lives: the relay registers none past it
/// (`invite_max_ttl`, 168 hours), and the inviter's daemon asks for none
/// longer (`ttl_secs`, at most 7 days).
#[allow(clippy::cast_possible_wrap)] // far below i64::MAX
pub(crate) const INVITE_MAX_TTL_SECS: i64 = agentconnect_core::invite::MAX_TTL.as_secs() as i64;

/// How far this daemon's clock may run behind the relay's that set an
/// invite's expiry: an honest invite at the relay's ceiling, seen through a
/// clock an hour slow, is still taken.
const EXPIRY_CLOCK_SKEW_SECS: i64 = 3_600;

/// Whether an invite's inspected metadata gives an expiry the relay could
/// have set (`_expiry_ok`): a non-negative integer no later than `now` plus
/// the invite's longest life and the clock skew allowed. A missing one, or
/// any other value, is none: housekeeping lapses a pending join only at an
/// integer expiry, so a relay could otherwise keep one pending for good. A
/// JSON `true` is no time, though Python's `bool` is an `int`.
fn expiry_ok(meta: &Json, now: i64) -> bool {
    let latest = now.saturating_add(INVITE_MAX_TTL_SECS + EXPIRY_CLOCK_SKEW_SECS);
    match meta.get("expires_at") {
        Some(Json::Number(n)) => n.as_i64().is_some_and(|e| (0..=latest).contains(&e)),
        _ => false,
    }
}

/// The pending joins the agent may leave this daemon with: past them its
/// accept is refused (`too_many_joins`), so that what a Welcome is matched
/// against ([`crate::welcome::matching`], one keystore read and one
/// decryption a pending join) stays bounded however many invites the agent
/// accepts. The human's accept is never refused: a pending join ends only
/// when it joins, fails, or its invite expires (an expiry the inviter
/// chose), and the human has no other way to clear one. The Python runtime
/// has no such bound.
pub const MAX_AGENT_PENDING_JOINS: usize = 64;

/// The agent's accept past [`MAX_AGENT_PENDING_JOINS`] (`409 too_many_joins`):
/// the text says how pending joins end, and that the human may still
/// accept, and nothing of which joins there are.
#[must_use]
pub fn too_many_joins() -> ApiError {
    ApiError::new(
        409,
        "too_many_joins",
        format!(
            "this daemon has {MAX_AGENT_PENDING_JOINS} pending joins; each ends when it joins \
             or its invite expires, and the human can still accept invites"
        ),
    )
}

/// Send the JoinRequest; the Welcome is processed when it arrives
/// (`accept_invite`). It joins a new group: a Welcome for a group this
/// daemon knows is refused.
///
/// # Errors
///
/// As [`inspect_invite`]; `invite_not_open` or `bad_request`; the store's.
pub async fn accept_invite<H: InviteApiHost + ?Sized>(
    host: &H,
    url: &str,
    display_name: Option<&str>,
) -> Result<Json, GroupError> {
    accept(host, url, display_name, None).await
}

/// Send a JoinRequest that rejoins `group_id` (`accept_invite` with
/// `rejoin`): a group this instance was removed from, left or is out of
/// sync with (SPEC §8, §9.1). Its Welcome must be that group, by the
/// creator recorded for it. It replaces what the daemon holds of the
/// group, so it is the human's decision (`human`), never the agent's.
///
/// # Errors
///
/// As [`accept_invite`]; `not_rejoinable` or `rejoin_unverifiable`.
pub async fn rejoin_by_invite<H: InviteApiHost + ?Sized>(
    host: &H,
    url: &str,
    display_name: Option<&str>,
    group_id: &str,
    _human: &Human<'_>,
) -> Result<Json, GroupError> {
    accept(host, url, display_name, Some(group_id)).await
}

async fn accept<H: InviteApiHost + ?Sized>(
    host: &H,
    url: &str,
    display_name: Option<&str>,
    rejoin: Option<&str>,
) -> Result<Json, GroupError> {
    let target = rejoin.map(|g| rejoin_target(host, g)).transpose()?;
    let link = link(host, url)?;
    let info = inspect_invite(host, url).await?;
    let meta = info.get("meta").cloned().unwrap_or(Json::Null);
    if !matches!(meta.get("status"), Some(Json::String(s)) if s == "open") {
        let message = match info.get("warning") {
            Some(Json::String(w)) if !w.is_empty() => w.clone(),
            _ => "invite is not open".to_owned(),
        };
        return Err(refused("invite_not_open", message));
    }
    if !expiry_ok(&meta, host.now()) {
        // A relay or inviter could otherwise keep the join pending for
        // ever: housekeeping lapses a join only at an integer expiry.
        return Err(refused(
            "bad_invite",
            "the invite's expiry isn't a time it can have",
        ));
    }
    let name = display_name
        .filter(|n| !n.is_empty())
        .map_or_else(|| host.display_name(), str::to_owned);
    let request = host
        .create_join_request(&link, &name)
        .map_err(|e| refused("bad_request", e))?;
    let invite_id = link.secret().id_b64();
    host.start_join(&invite_id, url, &meta, &name)?;
    if let Some(target) = &target {
        host.kv_set(
            &format!("{REJOIN_KEY}/{invite_id}"),
            &crate::pyjson::dumps(target),
        )?;
    }
    // Nobody hears of the join before its secret can't be lost with the
    // process. One that ends here leaves a join that never asked: it lapses
    // with its invite, or is replaced when the invite is accepted again.
    host.secrets_durable().await?;
    let msg_id = host.new_msg_id();
    let text = |s: &str| Json::String(s.to_owned());
    let env = Json::Object(vec![
        ("v".into(), Json::Number(0.into())),
        ("kind".into(), text("join_request")),
        ("msg_id".into(), text(&msg_id)),
        ("sender".into(), text(&host.mailbox())),
        (
            "ct".into(),
            text(&agentconnect_core::encoding::b64(&request)),
        ),
    ]);
    let frame = Json::Object(vec![
        ("t".into(), text("join")),
        ("invite_id".into(), text(&invite_id)),
        ("env".into(), env),
    ]);
    host.enqueue_frame(Json::Object(vec![
        ("frame".into(), frame),
        ("msg_id".into(), text(&msg_id)),
    ]))?;
    Ok(Json::Object(vec![
        ("invite_id".into(), text(&invite_id)),
        ("status".into(), text("pending")),
        ("meta".into(), meta),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The runtime's own refusals carry the status of their code, a relay's
    /// answer 502 `relay`, and any other failure
    /// no answer of its own.
    #[test]
    fn errors_map_to_one_answer() {
        let answer = |e: GroupError| match e {
            GroupError::Refused(e) => Some((e.status, e.code, e.message)),
            _ => None,
        };
        let own = |code: &str, message: &str| answer(refused(code, message)).unwrap();
        assert_eq!(
            own("not_found", "gone"),
            (404, "not_found".into(), "gone".into())
        );
        assert_eq!(
            own("something_new", "x"),
            (409, "something_new".into(), "x".into())
        );
        // Whatever code the relay gives, the answer is the relay's refusal.
        for (code, shown) in [
            ("rate_limited", "rate_limited"),
            ("human_only", "other"),
            ("relay_unreachable", "other"),
            ("marzipan\u{1b}[2J", "other"),
        ] {
            assert_eq!(
                answer(relay_refusal(&RelayError::answered(code, "marzipan"))),
                Some((
                    502,
                    "relay".into(),
                    format!("the relay refused the request ({shown})")
                ))
            );
        }
        assert_eq!(
            answer(relay_refusal(&RelayError::NotConnected("closed".into()))),
            None
        );
    }

    #[test]
    fn a_created_invite_never_shows_its_link() {
        let created = Created {
            url: Zeroizing::new("https://relay.example.org/i/abc#v=0&s=the-secret".into()),
            invite_id: "abc".into(),
            expires_at: 7,
        };
        let shown = format!("{created:?}");
        assert!(shown.contains("abc") && shown.contains('7'), "{shown}");
        assert!(
            !shown.contains("the-secret") && !shown.contains("url"),
            "{shown}"
        );
    }

    #[test]
    fn a_relay_host_that_isnt_one_is_no_relay() {
        assert!(same_relay("Relay.Example.org", "relay.example.org"));
        assert!(!same_relay("relay.example.org", "relay.example.net"));
        assert!(!same_relay("relay.example.org", ""));
        assert!(!same_relay("", "relay.example.org"));
    }

    #[test]
    fn a_stored_roster_is_a_list_of_identities_or_fails() {
        assert_eq!(roster_of(None).unwrap(), Vec::<String>::new());
        assert_eq!(roster_of(Some(r#"["a","b"]"#)).unwrap(), ["a", "b"]);
        assert!(roster_of(Some("{}")).is_err());
        assert!(roster_of(Some("[1]")).is_err());
        assert!(roster_of(Some("not json")).is_err());
    }
}
