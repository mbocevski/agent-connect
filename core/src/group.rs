//! MLS groups: creation, joining, membership changes, policy enforcement and
//! application messages (SPEC §5–§9, §11).

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use openmls::group::{
    JoinBuilder, LeafNodeLifetimePolicy, MlsGroup, ProcessedWelcome, QueuedProposal, StagedCommit,
};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    BasicCredential, Capabilities, ContentType, CredentialWithKey, GroupEpoch, GroupId, KeyPackage,
    LeafNodeIndex, LeafNodeParameters, MlsGroupStateError, MlsMessageBodyIn, MlsMessageIn,
    MlsMessageOut, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, ProcessMessageError,
    ProcessedMessageContent, Proposal, ProtocolMessage, Sender, ValidationError, WireFormat,
};
use openmls_traits::OpenMlsProvider as _;
use openmls_traits::crypto::OpenMlsCrypto as _;
use openmls_traits::types::HpkeCiphertext;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::encoding::{b64, b64_decode, hex};
use crate::error::{Error, Result, mls, storage};
use crate::failpoint::Failpoints;
use crate::identity::Instance;
use crate::invite::{Invite, InviteLink, InviteMeta, InviteSecret};
use crate::join::{JoinRequest, check_display_name, join_request_mac};
use crate::journal::{
    self, JournalEntry, Journaled, Refusal, RefusedJoin, Stored, Tx, WELCOME_SCOPE, keeps_state,
};
use crate::knock::{KNOCK_FUTURE_SECS, Knock, KnockExpectation, KnockSecret, VerifiedKnock};
use crate::leaf_keys::{self, ChangesUnseen, KeptKeys};
use crate::ledger::{LEDGER_GRACE_SECS, ReplayLedger, remember_once};
use crate::mls::{
    CS, CommitAad, EXT_BROWSER, EXT_RESYNC, EXT_SEALED_VOTES, GroupContextInfo, InstanceSigner,
    KEM_CIPHERTEXT_LEN, KEPT_CAPABILITIES, LeafInfo, MAX_PAST_EPOCHS, capabilities,
    capabilities_in_a_browser, check_group_context, check_group_info_extensions, check_tree_keys,
    check_welcome_kem_outputs, commit_aad, group_context_extensions, guard, instance_cert_bytes,
    join_config, join_config_with_padding, leaf_extensions, leaf_mailbox, lists, names,
    parse_commit_aad, parse_resync_aad, validate_key_package, validate_leaf,
};
use crate::padding::bucket_for;
use crate::policy::{
    CommitFacts, Floor, GroupMeta, GroupPolicy, OWNER_MUST_TRANSFER, Removal, Role,
    SuccessionFacts, authorize, check_anchor,
};
use crate::provider::{Provider, Store, StoreFaults};
use crate::records::{self, OwnCommits, PendingRecord, PreviousMembers, wire_hash};
use crate::resync::seal::{ResyncKey, epochs_to_name};
use crate::resync::{ResyncRequest, keys};
use crate::rng::Rng;
use crate::sas::{self, Participant, Sas, SasNonce};
use crate::sealed::EpochKey;
use crate::succession::{SuccessionVote, SuccessionVotes, VOTES_LABEL, open_votes, seal_votes};

/// Why an instance whose own leave is pending may not commit: the commit
/// would carry its own removal.
pub(crate) const OWN_LEAVE_PENDING: &str = "this instance's own leave is pending";
/// A JoinRequest from a mailbox other than the one it names (SPEC §6.2 step 3).
pub(crate) const SENDER_MISMATCH: &str = "sender is not the request's mailbox_id";

/// The MLS exporter label of an epoch's re-sync key (SPEC §9.6).
const RESYNC_LABEL: &str = "agentconnect/v0/resync";

/// How many other identities have to be heard before an old leaf key goes,
/// if the policy sets no number (`freshness.identities`).
const FOLLOWERS: u32 = 2;

/// One instance's MLS state: storage, randomness, its signing key and a
/// clock. Groups are loaded from and written through to its store.
pub struct Client<S: Store> {
    provider: Provider<S>,
    instance: Instance,
    clock: Arc<dyn Clock>,
    failpoints: Failpoints,
    /// Whether old leaf keys are kept. Off, since nothing can use them before
    /// leaves list the capability to re-sync (ADR-014).
    keeps_leaf_keys: bool,
    /// Whether the re-sync key of each epoch is kept. Off until an instance can
    /// come back with them (ADR-014). It doesn't depend on what other leaves
    /// list, unlike the one above.
    keeps_epoch_keys: bool,
    /// What this instance's leaves list.
    capabilities: Capabilities,
    /// When the KeyPackage of a request to come back ends, instead of by the
    /// clock: OpenMLS checks it against the machine's as it is added.
    #[cfg(any(test, feature = "test-hooks"))]
    resync_ends: Option<u64>,
}

impl<S: Store> fmt::Debug for Client<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("instance", &self.instance)
            .finish_non_exhaustive()
    }
}

/// A member instance, as seen in the group's ratchet tree.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MemberInfo {
    /// MLS leaf index.
    pub leaf_index: u32,
    /// `ac:v0:…` identity.
    pub identity: String,
    /// Instance id from the instance certificate.
    pub instance_id: u64,
    /// Relay mailbox id derived from the leaf signature key.
    pub mailbox_id: String,
    /// The leaf's Ed25519 signature key (`SK`'s public half): what an
    /// introduction this instance sent is checked against (ADR-007
    /// Decision 5). Empty in a record written before it was kept.
    #[serde(default, with = "crate::encoding::b64_serde")]
    pub signature_key: Vec<u8>,
}

impl MemberInfo {
    fn from_leaf(leaf_index: u32, info: &LeafInfo) -> Self {
        Self {
            leaf_index,
            identity: info.identity.clone(),
            instance_id: info.instance_id,
            mailbox_id: leaf_mailbox(info),
            signature_key: info.sig_key.clone(),
        }
    }

    /// The instance id as 16 lowercase hex characters, as in inner messages.
    #[must_use]
    pub fn instance_id_hex(&self) -> String {
        hex(&self.instance_id.to_be_bytes())
    }
}

/// Relay fan-out hints for a commit (SPEC §7.1 `routing`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Routing {
    /// Mailboxes added by the commit.
    pub add: Vec<String>,
    /// Mailboxes removed by the commit.
    pub remove: Vec<String>,
}

/// A commit created by this instance. It stays **pending** until the relay
/// confirms it (SPEC §8.3): call [`Group::confirm_pending_commit`] with the
/// `msg_id` of the relay's `accepted` frame, or let [`Group::process`]
/// confirm it when the fan-out delivers these exact bytes back. Call
/// [`Group::discard_pending_commit`] only when the relay rejected the send
/// (`epoch_conflict` or another error frame for this `msg_id`); after a
/// timeout, resend the same bytes under the same `msg_id` instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitOut {
    /// The serialised MLS commit (`kind: commit`).
    pub commit: Vec<u8>,
    /// The envelope `msg_id` to send the commit under (base64url of 16
    /// random bytes). Only an `accepted` for this id confirms the commit.
    pub msg_id: String,
    /// The epoch the commit was built in (`env.epoch`).
    pub epoch: u64,
    /// Routing hints for the envelope.
    pub routing: Routing,
    /// The `WrappedWelcome` for an added member. Send it only after the
    /// commit is confirmed: a Welcome for a rejected commit is useless.
    pub welcome: Option<Vec<u8>>,
}

/// What a merged commit changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitSummary {
    /// The new epoch.
    pub epoch: u64,
    /// Who committed.
    pub committer: MemberInfo,
    /// Added instances.
    pub added: Vec<MemberInfo>,
    /// Removed instances.
    pub removed: Vec<MemberInfo>,
    /// The removed instances that left: the commit carried their own leave
    /// proposals (SPEC §9.2). The rest of `removed` were removed by the
    /// committer. Empty in summaries journalled before it existed.
    #[serde(default)]
    pub left: Vec<MemberInfo>,
    /// Whether `ac_group_policy` changed.
    pub policy_changed: bool,
    /// The policy before the commit, when `policy_changed`.
    #[serde(default)]
    pub previous_policy: Option<GroupPolicy>,
    /// The policy the commit ended with, when `policy_changed`. With
    /// `previous_policy` it gives role changes from the summary alone, the
    /// same on a journal replay as the first time (ADR-004). A summary
    /// journalled before these fields existed reads back with
    /// `policy_changed` true and both `None`: the change happened, but
    /// what it was isn't known.
    #[serde(default)]
    pub policy: Option<GroupPolicy>,
    /// For a succession commit (SPEC §9.2), the identities whose votes it
    /// carried, sorted; empty for any other commit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub voters: Vec<String>,
    /// For a commit that let an instance back in (SPEC §9.6), who came back.
    /// `added` and `removed` are empty then: the members are the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resynced: Option<ResyncedMember>,
    /// Whether the committer's leaf is the same as before: the commit had no
    /// update path, which MLS allows for one that only adds members.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub leaf_kept: bool,
    /// Whether this commit (another member's, at the epoch of this
    /// instance's own pending commit) won the epoch: the pending commit was
    /// discarded and should be rebuilt if still needed (SPEC §8.3).
    pub discarded_own_pending: bool,
}

impl CommitSummary {
    /// The routing hints this commit should have carried, to compare with
    /// the envelope's `routing` (SPEC §7.1, `relay_misbehaviour`).
    #[must_use]
    pub fn routing(&self) -> Routing {
        let back = self.resynced.as_ref().map(|r| &r.member);
        let mailboxes = |of: &[MemberInfo]| {
            let all = of.iter().chain(back);
            all.map(|m| m.mailbox_id.clone()).collect()
        };
        Routing {
            add: mailboxes(&self.added),
            remove: mailboxes(&self.removed),
        }
    }
}

/// A decrypted application message.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationMessage {
    /// The sending instance, authenticated by MLS.
    pub sender: MemberInfo,
    /// The epoch it was sent in.
    pub epoch: u64,
    /// The inner message (SPEC §7.2), UTF-8 JSON.
    #[serde(with = "crate::encoding::b64_serde")]
    pub plaintext: Vec<u8>,
}

impl fmt::Debug for ApplicationMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print message bodies (AGENTS.md).
        f.debug_struct("ApplicationMessage")
            .field("sender", &self.sender)
            .field("epoch", &self.epoch)
            .field("len", &self.plaintext.len())
            .finish()
    }
}

/// The outcome of processing one message from the relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Event {
    /// An application message.
    Application(ApplicationMessage),
    /// Another member's commit, checked against the policy and merged.
    Commit(CommitSummary),
    /// This instance's pending commit came back from the relay byte for
    /// byte and is merged.
    OwnCommitConfirmed(CommitSummary),
    /// A commit removed this instance. The group is now inactive; delete it.
    Removed(CommitSummary),
    /// A member proposed its own removal (a leave). The proposal is stored;
    /// some other member should commit it with
    /// [`Group::commit_pending_proposals`].
    LeaveProposed(MemberInfo),
    /// One of this instance's own messages from an earlier epoch (e.g. a
    /// commit already confirmed by `accepted`), with nothing to do.
    OwnEcho,
}

impl Event {
    /// The variant name, for logs and error messages. Unlike `Debug`, it
    /// carries no message content at all.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Event::Application(_) => "application",
            Event::Commit(_) => "commit",
            Event::OwnCommitConfirmed(_) => "own_commit_confirmed",
            Event::Removed(_) => "removed",
            Event::LeaveProposed(_) => "leave_proposed",
            Event::OwnEcho => "own_echo",
        }
    }
}

/// A JoinRequest that passed every check of SPEC §6.2 steps 1–3.
#[derive(Debug)]
pub struct VerifiedJoinRequest {
    invite_id: [u8; 16],
    display_name: String,
    mailbox_id: String,
    key_package: KeyPackage,
    key_package_ref: Vec<u8>,
    forget_after: u64,
    info: LeafInfo,
    sig_key: [u8; 32],
}

impl VerifiedJoinRequest {
    /// The `KeyPackageRef` (RFC 9420 §5.2) of the joiner's KeyPackage: the
    /// same request replayed under another `msg_id` has the same ref.
    #[must_use]
    pub fn key_package_ref(&self) -> &[u8] {
        &self.key_package_ref
    }

    /// The joiner's identity.
    #[must_use]
    pub fn identity(&self) -> &str {
        &self.info.identity
    }

    /// The joiner's instance id.
    #[must_use]
    pub fn instance_id(&self) -> u64 {
        self.info.instance_id
    }

    /// The joiner's signing key: its instance certificate names it and the
    /// request is signed with it.
    #[must_use]
    pub fn signing_key(&self) -> [u8; 32] {
        self.sig_key
    }

    /// The (unauthenticated) display name.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// The joiner's mailbox, where the wrapped Welcome goes.
    #[must_use]
    pub fn mailbox_id(&self) -> &str {
        &self.mailbox_id
    }

    /// Until when the inviter must remember this request: its invite's
    /// `expires_at` plus [`LEDGER_GRACE_SECS`]. The approval timeout
    /// (SPEC §6.2 step 4) runs from receipt, so a replay would restart it;
    /// the invite's expiry is the one deadline no copy can pass.
    #[must_use]
    pub fn forget_after(&self) -> u64 {
        self.forget_after
    }

    /// SPEC §6.2, "Replays": if `ledger` has seen `request_id` (the id
    /// of the approval this request would wait in) or this request's
    /// `KeyPackageRef`, the request is a replay; otherwise both are
    /// recorded until [`VerifiedJoinRequest::forget_after`]. Call it for
    /// every request that passed steps 1–3, before anything else happens to
    /// it (held for the human, approved, rejected, dropped, lapsed), so a
    /// request the human rejected can't be put in front of them again.
    ///
    /// # Errors
    ///
    /// [`Error::Replayed`] (kind `replay`): drop it silently.
    /// [`Error::LedgerFull`] (kind `busy`): drop it too. A ledger error.
    pub fn remember_in(&self, ledger: &mut impl ReplayLedger, request_id: &[u8]) -> Result<()> {
        remember_once(ledger, request_id, &self.key_package_ref, self.forget_after)
    }
}

/// The mailbox of the member whose leaf sent the message behind `event`:
/// the sender of an application message or a leave, the committer of a
/// commit, and this instance for its own messages.
fn sent_by<'e, S: Store>(client: &'e Client<S>, event: &'e Event) -> std::borrow::Cow<'e, str> {
    match event {
        Event::Application(m) => (&m.sender.mailbox_id).into(),
        Event::Commit(s) | Event::OwnCommitConfirmed(s) | Event::Removed(s) => {
            (&s.committer.mailbox_id).into()
        }
        Event::LeaveProposed(m) => (&m.mailbox_id).into(),
        Event::OwnEcho => client.instance().mailbox_id().into(),
    }
}

#[cfg(all(feature = "sqlite", unix))]
impl Client<crate::provider::SqliteStore> {
    /// Opens the store's database again if its connection has broken
    /// ([`SqliteStore::reopen_if_broken`](crate::provider::SqliteStore::reopen_if_broken)).
    /// A [`Group`] in memory is as it was after its last step: one that failed
    /// was undone in it, too.
    ///
    /// # Errors
    ///
    /// If it can't be opened: try again.
    pub fn reopen_if_broken(&mut self) -> Result<bool> {
        self.provider.store_mut().reopen_if_broken()
    }
}

#[cfg(feature = "sqlite")]
impl Client<crate::provider::SqliteStore> {
    /// Writes to the store, and leaves nothing behind: whether it can be
    /// written again, which [`StoreFaults::trouble`] then tells. Needed only
    /// after a failure, as every step that is saved says the same.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn try_a_write(&self) -> Result<()> {
        use crate::provider::sealed::Backend;

        const KEY: &[u8] = b"ac/try-a-write";
        let tx = Tx::begin(self.store())?;
        Backend::put_record(self.store(), KEY, Some(b"1"))?;
        Backend::put_record(self.store(), KEY, None)?;
        tx.commit()
    }
}

impl<S: Store> Client<S> {
    /// A client for `instance` over `store`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the crypto provider can't be seeded.
    pub fn new(store: S, rng: Rng, instance: Instance, clock: Arc<dyn Clock>) -> Result<Self> {
        Ok(Self {
            provider: Provider::new(store, rng)?,
            instance,
            clock,
            failpoints: Failpoints::default(),
            keeps_leaf_keys: false,
            keeps_epoch_keys: false,
            capabilities: capabilities(),
            #[cfg(any(test, feature = "test-hooks"))]
            resync_ends: None,
        })
    }

    /// The same client for an instance that runs in a browser: its leaves say
    /// so (`ac_browser`, SPEC §3.2). Part of making it, so that no key package
    /// or group of its goes out without.
    #[must_use]
    pub fn in_a_browser(mut self) -> Self {
        self.capabilities = capabilities_in_a_browser();
        self
    }

    /// From now on this instance's leaves list what 0.2.0 lists.
    /// **Tests only**: only with the `test-hooks` feature.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn list_as_0_2_0_for_testing(&mut self) {
        self.capabilities = crate::mls::capabilities_of_0_2_0();
    }

    /// Requests to come back from now on have a KeyPackage that ends then.
    /// **Tests only**: only with the `test-hooks` feature.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn end_resync_at_for_testing(&mut self, end: u64) {
        self.resync_ends = Some(end);
    }

    /// From now on this instance's leaves list `ac_resync` too.
    /// **Tests only**: only with the `test-hooks` feature.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn list_resync_for_testing(&mut self) {
        self.capabilities = crate::mls::capabilities_with_resync(&self.capabilities);
    }

    /// From now on this instance's leaves list what this version lists, as after
    /// an upgrade. **Tests only**: only with the `test-hooks` feature.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn list_as_now_for_testing(&mut self) {
        self.capabilities = capabilities();
    }

    /// From now on this instance's leaves say that it runs in a browser.
    /// **Tests only**: a client says it when it is made
    /// ([`Client::in_a_browser`]).
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn move_to_a_browser_for_testing(&mut self) {
        self.capabilities = capabilities_in_a_browser();
    }

    /// This instance's leaf with a new key. A leaf keeps what it lists, so one
    /// from before an upgrade gets the current list here.
    fn renewed_leaf(&self) -> LeafNodeParameters {
        LeafNodeParameters::builder()
            .with_capabilities(self.capabilities.clone())
            .build()
    }

    /// Switches the keeping of old leaf keys.
    /// **Tests only**: only with the `test-hooks` feature.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn keep_leaf_keys_for_testing(&mut self, on: bool) {
        self.keeps_leaf_keys = on;
    }

    /// Switches the keeping of each epoch's re-sync key.
    /// **Tests only**: only with the `test-hooks` feature.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn keep_epoch_keys_for_testing(&mut self, on: bool) {
        self.keeps_epoch_keys = on;
    }

    /// Whether this client keeps what [`Group::note_removal`] is told. While
    /// it doesn't, that call stores nothing.
    #[must_use]
    pub fn keeps_removals(&self) -> bool {
        self.keeps_epoch_keys
    }

    /// This client's failpoints. **Tests only** (see [`crate::failpoint`]).
    #[doc(hidden)]
    #[must_use]
    pub fn failpoints(&self) -> &Failpoints {
        &self.failpoints
    }

    fn fail(&self, point: &'static str) -> Result<()> {
        self.failpoints.hit(point)
    }

    fn store(&self) -> &S {
        self.provider.records()
    }

    /// The failures of this client's store, counted as they happen
    /// ([`StoreFaults::outages`]). A store in memory has none.
    #[must_use]
    pub fn store_faults(&self) -> StoreFaults {
        self.store().faults().cloned().unwrap_or_default()
    }

    /// A new step over the store: what failed before isn't this step's.
    fn begin_step(&self) {
        if let Some(faults) = self.store().faults() {
            faults.begin();
        }
    }

    /// What a step over incoming data came to, given what the store noted
    /// meanwhile: [`Error::Storage`] if it failed, whatever `out` says.
    /// OpenMLS gives some of the store's failures as an error of the
    /// message, and takes others for a missing key, so its answer then says
    /// nothing about the message.
    fn settled<T>(&self, out: Result<T>) -> Result<T> {
        if !self.store().faults().is_some_and(StoreFaults::failed) {
            return out;
        }
        match out {
            Err(e @ (Error::Storage(_) | Error::OutcomeUnknown | Error::StorageKey)) => Err(e),
            _ => Err(Error::Storage(
                "the store failed while the message was processed".into(),
            )),
        }
    }

    /// Every journal entry not consumed yet, oldest first (ADR-004): the
    /// results a caller may not have recorded before a crash. Each must be
    /// finished and then consumed with [`Client::journal_consume`]. One that
    /// doesn't decode is among them ([`JournalEntry::is_damaged`]).
    ///
    /// # Errors
    ///
    /// [`Error::Storage`].
    pub fn journal_pending(&self) -> Result<Vec<JournalEntry>> {
        let rows = self.store().journal_pending()?;
        Ok(rows.into_iter().filter_map(journal::entry).collect())
    }

    /// Consumes a journal entry once the caller has durably recorded its
    /// result: the result (plaintext) and context are deleted, the key and
    /// hash stay so a redelivery fails with [`Error::Duplicate`]. `group_id`
    /// is `None` for a Welcome entry. Returns whether the entry exists.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`].
    pub fn journal_consume(&self, group_id: Option<&[u8]>, key: &str) -> Result<bool> {
        let scope = group_id.unwrap_or(WELCOME_SCOPE);
        let tx = Tx::begin(self.store())?;
        let Some(mut row) = self.store().journal_get(scope, key)? else {
            return Ok(false);
        };
        if row.result.is_some() {
            row.result = None;
            row.context = None;
            self.store().journal_put(&row)?;
        }
        self.fail("consume.before_commit")?;
        tx.commit()?;
        Ok(true)
    }

    /// Deletes consumed entries older than `before` (Unix seconds), e.g.
    /// the relay's message TTL ago, after which no redelivery can come.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`].
    pub fn journal_purge(&self, before: u64) -> Result<u64> {
        self.store().journal_purge(before)
    }

    /// This client's instance.
    #[must_use]
    pub fn instance(&self) -> &Instance {
        &self.instance
    }

    /// This client's randomness source.
    #[must_use]
    pub fn rng(&self) -> &Rng {
        self.provider.rng()
    }

    /// This client's clock.
    #[must_use]
    pub fn clock(&self) -> &dyn Clock {
        &*self.clock
    }

    fn signer(&self) -> InstanceSigner<'_> {
        InstanceSigner(&self.instance)
    }

    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.instance.identity().as_bytes().to_vec()).into(),
            signature_key: self.instance.public_key().to_vec().into(),
        }
    }

    fn now(&self) -> u64 {
        self.clock.unix_millis() / 1000
    }

    /// Creates a group with this instance as owner (SPEC §5).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidGroupContext`] for an over-long name or purpose, or
    /// an MLS/storage error.
    pub fn create_group(&self, name: &str, purpose: &str) -> Result<Group> {
        self.create_group_with_policy(
            name,
            purpose,
            &GroupPolicy::default_for(self.instance.identity()),
        )
    }

    /// [`Client::create_group`] with `policy` in force from epoch 0, so no
    /// policy commit (and no new epoch) follows the creation. The policy
    /// must be valid and name this identity as `owner`; it may list roles
    /// for identities that aren't members yet.
    ///
    /// # Errors
    ///
    /// As [`Client::create_group`]; a policy validation error, or
    /// [`Error::NotPermitted`] for another owner.
    pub fn create_group_with_policy(
        &self,
        name: &str,
        purpose: &str,
        policy: &GroupPolicy,
    ) -> Result<Group> {
        policy.validate_to_write()?;
        if policy.owner != self.instance.identity() {
            return Err(Error::NotPermitted("the creator must be the owner"));
        }
        let meta = GroupMeta {
            v: 0,
            name: name.to_owned(),
            purpose: purpose.to_owned(),
            created_at: self.now(),
            created_by: self.instance.identity().to_owned(),
        };
        meta.validate()?;
        let group_id: [u8; 16] = self.rng().array()?;
        self.create_group_inner(&meta, policy, &group_id)
    }

    /// **Tests only**: [`Client::create_group`] with a group id the caller
    /// chooses: another group given an existing group's id, as a peer who
    /// knows the id (or a relay) could make (SPEC §9.1, "Rejoining").
    ///
    /// # Errors
    ///
    /// As [`Client::create_group`].
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn create_group_with_id_for_testing(
        &self,
        name: &str,
        purpose: &str,
        group_id: &[u8],
    ) -> Result<Group> {
        let policy = GroupPolicy::default_for(self.instance.identity());
        let meta = GroupMeta {
            v: 0,
            name: name.to_owned(),
            purpose: purpose.to_owned(),
            created_at: self.now(),
            created_by: self.instance.identity().to_owned(),
        };
        meta.validate()?;
        self.create_group_inner(&meta, &policy, group_id)
    }

    fn create_group_inner(
        &self,
        meta: &GroupMeta,
        policy: &GroupPolicy,
        group_id: &[u8],
    ) -> Result<Group> {
        let extensions = group_context_extensions(&meta.to_json()?, &policy.to_json()?)?;
        let tx = Tx::begin(self.store())?;
        let mls = MlsGroup::builder()
            .with_group_id(GroupId::from_slice(group_id))
            .ciphersuite(CS)
            .with_wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .max_past_epochs(MAX_PAST_EPOCHS)
            .with_capabilities(self.capabilities.clone())
            .with_leaf_node_extensions(leaf_extensions(self.instance.cert())?)
            .map_err(mls)?
            .with_group_context_extensions(extensions)
            .build(&self.provider, &self.signer(), self.credential())
            .map_err(mls)?;
        let group = Group::of(mls);
        group.enter_epoch(self)?;
        tx.commit()?;
        Ok(group)
    }

    /// Loads a group from storage.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`].
    pub fn load_group(&self, group_id: &[u8]) -> Result<Option<Group>> {
        Ok(
            MlsGroup::load(self.provider.storage(), &GroupId::from_slice(group_id))
                .map_err(storage)?
                .map(Group::of),
        )
    }

    /// A fresh KeyPackage (TLS bytes) for this instance; its private keys
    /// go to this client's store.
    pub(crate) fn new_key_package(&self) -> Result<Vec<u8>> {
        let tx = Tx::begin(self.store())?;
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(self.capabilities.clone())
            .leaf_node_extensions(leaf_extensions(self.instance.cert())?)
            .build(CS, &self.provider, &self.signer(), self.credential())
            .map_err(mls)?;
        tx.commit()?;
        bundle.key_package().tls_serialize_detached().map_err(mls)
    }

    /// SPEC §6.2 step 3 on a peer's KeyPackage, before the MLS group sees
    /// it: everything [`validate_key_package`] checks, the mailbox id is
    /// the one derived from its leaf signature key, and it is unused and
    /// lasts long enough ([`MIN_KEY_PACKAGE_SECS_LEFT`]).
    /// Returns the KeyPackage, its `KeyPackageRef` and the leaf.
    pub(crate) fn check_peer_key_package(
        &self,
        bytes: &[u8],
        mailbox_id: &str,
    ) -> Result<(KeyPackage, Vec<u8>, LeafInfo)> {
        let (key_package, info) = validate_key_package(self.provider.crypto(), bytes)?;
        if leaf_mailbox(&info) != mailbox_id {
            return Err(Error::CredentialMismatch(
                "mailbox_id != key package signature key",
            ));
        }
        self.check_lasts(&key_package)?;
        let kp_ref = key_package_ref(self, &key_package)?;
        if records::key_package_used(self.provider.records(), &kp_ref)? {
            return Err(Error::KeyPackageReused);
        }
        Ok((key_package, kp_ref, info))
    }

    /// The peer chose the lifetime. A member that is away handles the Add
    /// later than the others, by its own clock: if the lifetime is over by
    /// then, that member refuses the commit and is out of sync.
    fn check_lasts(&self, key_package: &KeyPackage) -> Result<()> {
        let needed = self.now().saturating_add(MIN_KEY_PACKAGE_SECS_LEFT);
        if key_package.life_time().not_after() < needed {
            return Err(Error::InvalidKeyPackage(KEY_PACKAGE_ENDS_TOO_SOON));
        }
        Ok(())
    }

    /// Deletes the private keys of a KeyPackage this instance made, given
    /// its TLS bytes: for a knock that lapsed (SPEC §6.6.6) or any other
    /// KeyPackage that will never be used. Deleting one that isn't stored
    /// is not an error.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`], or an MLS error computing its reference.
    pub fn delete_key_package(&self, key_package: &[u8]) -> Result<()> {
        use openmls_traits::storage::StorageProvider as _;
        let kp_ref = openmls::ciphersuite::hash_ref::make_key_package_ref(
            key_package,
            CS,
            self.provider.crypto(),
        )
        .map_err(mls)?;
        let tx = Tx::begin(self.store())?;
        self.provider
            .storage()
            .delete_key_package(&kp_ref)
            .map_err(storage)?;
        tx.commit()
    }

    /// The memory store, for tests that count what it holds.
    #[cfg(test)]
    pub(crate) fn store_for_testing(&self) -> &S {
        self.store()
    }

    /// Records `kp_ref` as used, as merging an Add of it would. **Tests
    /// only** (a binding's reused-KeyPackage case); it can only refuse more.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`].
    #[doc(hidden)]
    pub fn mark_key_package_used_for_testing(&self, kp_ref: &[u8]) -> Result<()> {
        records::mark_key_packages_used(self.provider.records(), &[kp_ref.to_vec()])
    }

    /// Creates a JoinRequest for an invite (SPEC §6.1). The KeyPackage's
    /// private keys go to this client's store.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for a display name that is too long or has control
    /// characters, or an MLS error.
    pub fn create_join_request(
        &self,
        invite: &InviteSecret,
        display_name: &str,
    ) -> Result<JoinRequest> {
        check_display_name(display_name)?;
        let key_package = self.new_key_package()?;
        let mailbox_id = self.instance.mailbox_id();
        let mut request = JoinRequest {
            invite_id: *invite.id(),
            display_name: display_name.to_owned(),
            key_package,
            mailbox_id,
            mac: [0; 32],
            sig: None,
        };
        request.mac = join_request_mac(&invite.join_key(), &request.mac_input());
        request.sig = Some(self.instance.sign(&request.signing_input()));
        Ok(request)
    }

    /// The bytes of a JoinRequest for `link`, in the form the link asks for:
    /// sealed for a link with `j=1`, whatever happens (SPEC §6.1).
    ///
    /// # Errors
    ///
    /// As [`Client::create_join_request`], and [`Error::Malformed`] for a
    /// request that is too long to seal.
    pub fn join_request_for(&self, link: &InviteLink, display_name: &str) -> Result<Vec<u8>> {
        let request = self
            .create_join_request(link.secret(), display_name)?
            .to_json()?;
        if link.seals() {
            crate::join::seal_request(self.rng(), link.secret(), &request)
        } else {
            Ok(request)
        }
    }

    /// Inviter side, SPEC §6.2 steps 1–3: the invite is ours and not
    /// expired, the MAC verifies, the request came from the mailbox it
    /// names, and the KeyPackage passes every check (ciphersuite, HPKE key
    /// lengths, signature, instance certificate, capabilities, mailbox id)
    /// before it reaches the MLS group.
    ///
    /// `sender` is the envelope's relay-authenticated sender. Anyone with
    /// the link can MAC any KeyPackage, so without it a link holder could
    /// present someone else's unused KeyPackage and have that identity
    /// added as a leaf nobody controls.
    ///
    /// Use limits are the daemon's: a failed MAC must not consume a use.
    ///
    /// # Errors
    ///
    /// [`Error::InviteMismatch`], [`Error::InviteExpired`], [`Error::BadMac`],
    /// [`Error::CredentialMismatch`] (another sender, or a mailbox id that
    /// isn't the KeyPackage's), a KeyPackage validation error, or
    /// [`Error::BadJoinSignature`] for a `sig` that is missing or doesn't
    /// verify (SPEC §6.1: it is mandatory).
    pub fn verify_join_request(
        &self,
        request: &JoinRequest,
        invite: &Invite,
        sender: &str,
    ) -> Result<VerifiedJoinRequest> {
        if request.invite_id != *invite.secret().id() {
            return Err(Error::InviteMismatch);
        }
        if invite.is_expired(self.clock()) {
            return Err(Error::InviteExpired);
        }
        if !request.mac_ok(&invite.secret().join_key()) {
            return Err(Error::BadMac);
        }
        if request.mailbox_id != sender {
            return Err(Error::CredentialMismatch(SENDER_MISMATCH));
        }
        let (key_package, kp_ref, info) =
            self.check_peer_key_package(&request.key_package, &request.mailbox_id)?;
        let sig_key: [u8; 32] = info
            .sig_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::BadJoinSignature)?;
        request.verify_signature(&sig_key)?;
        Ok(VerifiedJoinRequest {
            invite_id: request.invite_id,
            display_name: request.display_name.clone(),
            mailbox_id: request.mailbox_id.clone(),
            key_package,
            key_package_ref: kp_ref,
            forget_after: invite.expires_at().saturating_add(LEDGER_GRACE_SECS),
            info,
            sig_key,
        })
    }

    /// Joiner side, SPEC §6.3: unwrap with `welcome_key`, check the
    /// ciphersuite and the KEM ciphertext lengths before OpenMLS touches the
    /// Welcome, allow no `GroupInfo` extension but `ratchet_tree`, check
    /// every HPKE key before MLS processes the tree, check that the policy
    /// is well-formed and in range, check
    /// that `ac_group_meta` matches the `InviteMeta` shown to the human, and
    /// verify every leaf's instance certificate. On any failure after MLS
    /// has started, the KeyPackage is spent and no group is kept.
    ///
    /// The caller deletes the invite secret after success (dropping the
    /// [`InviteSecret`] zeroizes it).
    ///
    /// It has no record of the caller's groups, so it can't refuse a Welcome
    /// for a group id the caller knows (SPEC §9.1, "Rejoining"): a caller
    /// that keeps records of its groups, as the daemon does, joins with
    /// [`Client::join_checked`] or [`Client::join_journaled_rejoining`].
    ///
    /// # Errors
    ///
    /// [`Error::WelcomeAuth`], [`Error::WrongCiphersuite`],
    /// [`Error::KemOutputLength`], [`Error::HpkeKeyLength`],
    /// [`Error::InvalidGroupContext`], [`Error::MetaMismatch`], certificate
    /// errors, or an MLS error.
    pub fn join_from_wrapped_welcome(
        &self,
        invite: &InviteSecret,
        expected: &InviteMeta,
        wrapped: &[u8],
    ) -> Result<Group> {
        self.join_tx(
            &Joining::Invite {
                invite,
                expected,
                known: &[],
                rejoin: None,
            },
            wrapped,
            None,
        )
        .map(|j| j.value)
    }

    /// [`Client::join_journaled_rejoining`] without a journal entry: a
    /// Welcome for a group id in `known` is refused unless it is `rejoin`.
    ///
    /// # Errors
    ///
    /// As [`Client::join_journaled_rejoining`], but no journal errors.
    pub fn join_checked(
        &self,
        invite: &InviteSecret,
        expected: &InviteMeta,
        wrapped: &[u8],
        known: &[Vec<u8>],
        rejoin: Option<&Rejoin>,
    ) -> Result<Group> {
        self.join_tx(
            &Joining::Invite {
                invite,
                expected,
                known,
                rejoin,
            },
            wrapped,
            None,
        )
        .map(|j| j.value)
    }

    /// [`Client::join_from_wrapped_welcome`], journalled under `key` (e.g.
    /// the invite id) with the caller's `context` (ADR-004). Joining again
    /// with the same key and Welcome before the entry is consumed returns
    /// the joined group with `replayed` set instead of failing on the spent
    /// KeyPackage.
    ///
    /// It has no record of the caller's groups, so it can't refuse a Welcome
    /// for a group id the caller knows (SPEC §9.1, "Rejoining"): a caller
    /// that keeps records of its groups, as the daemon does, joins with
    /// [`Client::join_checked`] or [`Client::join_journaled_rejoining`].
    ///
    /// # Errors
    ///
    /// As [`Client::join_from_wrapped_welcome`]; [`Error::Duplicate`] if
    /// the entry was consumed, [`Error::JournalConflict`] for another
    /// Welcome under the same key.
    pub fn join_journaled(
        &self,
        invite: &InviteSecret,
        expected: &InviteMeta,
        wrapped: &[u8],
        key: &str,
        context: &[u8],
    ) -> Result<Journaled<Group>> {
        self.join_tx(
            &Joining::Invite {
                invite,
                expected,
                known: &[],
                rejoin: None,
            },
            wrapped,
            Some((key, context)),
        )
    }

    /// [`Client::join_journaled`], guarded against a Welcome taking over a
    /// group the caller already has a record of (SPEC §9.1, "Rejoining").
    /// `known` lists every group id the caller knows: a Welcome for one of
    /// them is refused ([`Error::GroupIdInUse`]), since another group may
    /// reuse the id, unless it is `rejoin`. With `rejoin`, the Welcome must
    /// be for that group and that creator ([`Error::RejoinMismatch`]), be
    /// newer than [`Rejoin::joined_at`] and than a join of the group whose
    /// journal entry is still pending ([`Error::GroupIdInUse`]); any state
    /// held for the group is deleted and replaced in the join's own
    /// transaction (restored if the join fails). Nothing is created or
    /// replaced by a refused Welcome.
    ///
    /// # Errors
    ///
    /// As [`Client::join_journaled`], [`Error::GroupIdInUse`] and
    /// [`Error::RejoinMismatch`].
    #[allow(clippy::too_many_arguments)]
    pub fn join_journaled_rejoining(
        &self,
        invite: &InviteSecret,
        expected: &InviteMeta,
        wrapped: &[u8],
        key: &str,
        context: &[u8],
        known: &[Vec<u8>],
        rejoin: Option<&Rejoin>,
    ) -> Result<Journaled<Group>> {
        self.join_tx(
            &Joining::Invite {
                invite,
                expected,
                known,
                rejoin,
            },
            wrapped,
            Some((key, context)),
        )
    }

    /// [`Client::join_journaled_rejoining`] that leaves the group of a
    /// Welcome it refuses (SPEC §9.1, "Rejoining"): the inviter has
    /// committed the Add already, and would list this instance for good.
    ///
    /// For a Welcome refused with [`Error::GroupIdInUse`] or
    /// [`Error::RejoinMismatch`] (but for `"epoch"`: that leave could end a
    /// newer membership), the leave proposal of the entry it gave
    /// this instance is journalled under `key`, in the transaction that uses
    /// up the KeyPackage, and the refusal is returned.
    /// [`Client::refused_joins`] gives the leave until the entry is consumed;
    /// a repeat under the same key gives the refusal again.
    ///
    /// Three transactions, none inside another: the join is tried and, if
    /// refused, rolled back; the group is opened, with every check of a first
    /// join, for the leave, and always rolled back, so that what the store
    /// holds for the same group id stays as it was; the join is refused
    /// again, for the same reason, which is what is committed, with the
    /// leave. After a rollback that failed nothing more runs.
    ///
    /// No leave is made for a group in `in_use` (those this instance is an
    /// active member of, in sync), or one it joined by a Welcome whose journal
    /// entry is still pending, by the id in the Welcome; nor for a
    /// Welcome that fails another check, nor where this instance may not
    /// leave (the owner's last one). A crash before the last commit leaves the
    /// store as it was, and the leave of the next try is sealed under the same
    /// key and nonce sequence: so a leave is given only from the journal, never
    /// from a try that didn't commit.
    ///
    /// # Errors
    ///
    /// As [`Client::join_journaled_rejoining`].
    #[allow(clippy::too_many_arguments)]
    pub fn join_journaled_or_leave(
        &self,
        invite: &InviteSecret,
        expected: &InviteMeta,
        wrapped: &[u8],
        key: &str,
        context: &[u8],
        known: &[Vec<u8>],
        rejoin: Option<&Rejoin>,
        in_use: &[Vec<u8>],
    ) -> Result<Journaled<Group>> {
        let joining = Joining::Invite {
            invite,
            expected,
            known,
            rejoin,
        };
        let refused = Joining::Refused {
            invite,
            expected,
            in_use,
        };
        let journal_as = Some((key, context));
        // A repeat only gives its result again.
        if let Some(repeat) = self.join_repeat(&joining, wrapped, journal_as)? {
            return Ok(repeat);
        }
        let tx = Tx::begin(self.store())?;
        let e = match self.join_once(&joining, wrapped, journal_as) {
            Ok(joined) => {
                tx.commit()?;
                return Ok(joined);
            }
            Err(e) => e,
        };
        let Some(why) = Refusal::of(&e) else {
            if keeps_state(&e) {
                tx.commit()?;
            }
            return Err(e);
        };
        tx.rollback()?;
        let leave = self.leave_refused(&refused, wrapped)?;
        self.fail("refused_join.opened")?;
        let tx = Tx::begin(self.store())?;
        let e = refused_again(self.join_once(&joining, wrapped, journal_as), why)?;
        if let Some(leave) = leave {
            let msg_id = b64(&self.rng().array::<16>()?);
            journal::record(
                self.store(),
                WELCOME_SCOPE,
                // Of no group: deleting the one on record, which has the same
                // id, must not take the leave with it.
                &[],
                key,
                &joining.journal_hash(wrapped),
                context,
                &Stored::Refused { why, leave, msg_id },
                self.now(),
            )?;
        }
        self.fail("refused_join.before_commit")?;
        tx.commit()?;
        Err(e)
    }

    /// The leave proposal of the entry a refused Welcome gave this instance,
    /// from the group it opens, of which nothing is kept; `None` if it
    /// doesn't open, is in use, or can't be left. Only a store that couldn't
    /// work ([`StoreFaults::outages`]) or roll back is an error: any other, a
    /// panic in the MLS library or a group on record that doesn't read
    /// included, would come again on every try, and hold the Welcome up for
    /// nothing.
    fn leave_refused(&self, refused: &Joining<'_>, wrapped: &[u8]) -> Result<Option<Vec<u8>>> {
        let opening = Tx::begin(self.store())?;
        let faults = self.store_faults();
        let outages = faults.outages();
        let leave = self.join_inner(refused, wrapped).and_then(|mut group| {
            // Not `propose_leave`: it would open a transaction in this one.
            guard(|| group.propose_leave_inner(self))
        });
        // As `join_inner` settles it: a store that failed under the proposal
        // must not cost the leave.
        let leave = self.settled(leave);
        // Not left to the drop, which can't tell of a failure.
        opening.rollback()?;
        match leave {
            Ok(leave) => Ok(Some(leave)),
            Err(e) if faults.outages() != outages => Err(e),
            Err(_) => Ok(None),
        }
    }

    /// The Welcomes [`Client::join_journaled_or_leave`] refused whose leave
    /// the caller hasn't recorded yet, oldest first. Each is consumed with
    /// [`Client::journal_consume`] (no group id) once it has.
    /// [`Client::journal_pending`] leaves them out: they joined nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`].
    pub fn refused_joins(&self) -> Result<Vec<RefusedJoin>> {
        let rows = self.store().journal_pending()?;
        Ok(rows.into_iter().filter_map(journal::refused).collect())
    }

    /// Knocker side, SPEC §6.6.5: joins the group an approved knock created
    /// from its wrapped Welcome. Every check of §6.3 runs except the
    /// comparison with an `InviteMeta`, which these replace:
    ///
    /// - the Welcome unwraps under the knock's `welcome_key`;
    /// - `ac_group_meta.name` is `expected.name`;
    /// - `ac_group_meta.created_by` and `ac_group_policy.owner` are both
    ///   `expected.identity`, which is not this instance's own identity;
    /// - the group has exactly two leaves: this instance's own, and one of
    ///   `expected.identity` whose instance certificate verifies.
    ///
    /// The knocker stops waiting at [`Knock::gives_up_at`] (SPEC §6.6.6),
    /// on this client's clock: after it, a Welcome is refused before the
    /// unwrap. A failure after the unwrap spends the KeyPackage and keeps no
    /// group (SPEC §6.3), so the knock is over; [`Error::KnockWelcome`] (kind
    /// `welcome_mismatch`) should raise `relay_misbehaviour`. The caller
    /// deletes its stored knock after success (dropping the [`Knock`]
    /// zeroizes the `welcome_secret`).
    ///
    /// It has no record of the caller's groups, so it can't refuse a Welcome
    /// for a group id the caller knows (SPEC §9.1, "Rejoining"): a caller
    /// that keeps records of its groups, as the daemon does, joins with
    /// [`Client::join_knock_checked`] or
    /// [`Client::join_knock_journaled_checked`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKnock`] `"lapsed"` (kind `expired`) after
    /// `gives_up_at`, [`Error::WelcomeAuth`] if it doesn't unwrap under this
    /// knock (try the next pending one), [`Error::NotPermitted`] if
    /// `expected` names this
    /// identity, [`Error::KnockWelcome`], or any error of
    /// [`Client::join_from_wrapped_welcome`] but [`Error::MetaMismatch`].
    pub fn join_from_knock_welcome(
        &self,
        knock: &Knock,
        expected: &KnockExpectation,
        wrapped: &[u8],
    ) -> Result<Group> {
        self.join_tx(
            &Joining::Knock {
                secret: knock.secret(),
                expected,
                gives_up_at: knock.gives_up_at(),
                known: &[],
            },
            wrapped,
            None,
        )
        .map(|j| j.value)
    }

    /// [`Client::join_from_knock_welcome`], refusing a Welcome for a group
    /// id in `known` (a knock makes a new group; SPEC §9.1, "Rejoining").
    ///
    /// # Errors
    ///
    /// As [`Client::join_from_knock_welcome`], and [`Error::GroupIdInUse`].
    pub fn join_knock_checked(
        &self,
        knock: &Knock,
        expected: &KnockExpectation,
        wrapped: &[u8],
        known: &[Vec<u8>],
    ) -> Result<Group> {
        self.join_tx(
            &Joining::Knock {
                secret: knock.secret(),
                expected,
                gives_up_at: knock.gives_up_at(),
                known,
            },
            wrapped,
            None,
        )
        .map(|j| j.value)
    }

    /// [`Client::join_from_knock_welcome`], journalled under `key` with the
    /// caller's `context` (ADR-004), as [`Client::join_journaled`] is.
    ///
    /// It has no record of the caller's groups, so it can't refuse a Welcome
    /// for a group id the caller knows (SPEC §9.1, "Rejoining"): a caller
    /// that keeps records of its groups, as the daemon does, joins with
    /// [`Client::join_knock_checked`] or
    /// [`Client::join_knock_journaled_checked`].
    ///
    /// # Errors
    ///
    /// As [`Client::join_from_knock_welcome`]; [`Error::Duplicate`] if the
    /// entry was consumed, [`Error::JournalConflict`] for another Welcome
    /// under the same key.
    pub fn join_knock_journaled(
        &self,
        knock: &Knock,
        expected: &KnockExpectation,
        wrapped: &[u8],
        key: &str,
        context: &[u8],
    ) -> Result<Journaled<Group>> {
        self.join_tx(
            &Joining::Knock {
                secret: knock.secret(),
                expected,
                gives_up_at: knock.gives_up_at(),
                known: &[],
            },
            wrapped,
            Some((key, context)),
        )
    }

    /// [`Client::join_knock_journaled`], refusing a Welcome for a group id
    /// the knocker already knows ([`Error::GroupIdInUse`]): a knock makes a
    /// new group, so one with a known id is another group reusing it (SPEC
    /// §9.1, "Rejoining").
    ///
    /// # Errors
    ///
    /// As [`Client::join_knock_journaled`], and [`Error::GroupIdInUse`].
    pub fn join_knock_journaled_checked(
        &self,
        knock: &Knock,
        expected: &KnockExpectation,
        wrapped: &[u8],
        key: &str,
        context: &[u8],
        known: &[Vec<u8>],
    ) -> Result<Journaled<Group>> {
        self.join_tx(
            &Joining::Knock {
                secret: knock.secret(),
                expected,
                gives_up_at: knock.gives_up_at(),
                known,
            },
            wrapped,
            Some((key, context)),
        )
    }

    fn join_tx(
        &self,
        joining: &Joining<'_>,
        wrapped: &[u8],
        journal_as: Option<(&str, &[u8])>,
    ) -> Result<Journaled<Group>> {
        if let Some(repeat) = self.join_repeat(joining, wrapped, journal_as)? {
            return Ok(repeat);
        }
        let tx = Tx::begin(self.store())?;
        let joined = self.join_once(joining, wrapped, journal_as);
        // SPEC §6.3: a failed Welcome consumes the KeyPackage, so keep what
        // OpenMLS did (unless the store itself failed).
        if joined.as_ref().err().is_none_or(keeps_state) {
            tx.commit()?;
        }
        joined
    }

    /// What the journal holds of this Welcome: the group it joined, or the
    /// error it was refused with.
    fn join_repeat(
        &self,
        joining: &Joining<'_>,
        wrapped: &[u8],
        journal_as: Option<(&str, &[u8])>,
    ) -> Result<Option<Journaled<Group>>> {
        let Some((key, _)) = journal_as else {
            return Ok(None);
        };
        let hash = joining.journal_hash(wrapped);
        let Some((row, stored)) = journal::lookup(self.store(), WELCOME_SCOPE, key, Some(&hash))?
        else {
            return Ok(None);
        };
        if let Stored::Refused { why, .. } = stored {
            return Err(why.error());
        }
        let group = self
            .load_group(&row.group_id)?
            .ok_or(Error::Internal("journalled group missing"))?;
        if let Joining::Knock { expected, .. } = joining {
            group.check_knock_replay(expected)?;
        }
        Ok(Some(Journaled {
            value: group,
            replayed: true,
        }))
    }

    /// A first join and its journal entry, in the caller's transaction.
    fn join_once(
        &self,
        joining: &Joining<'_>,
        wrapped: &[u8],
        journal_as: Option<(&str, &[u8])>,
    ) -> Result<Journaled<Group>> {
        let group = self.join_inner(joining, wrapped)?;
        if let Some((key, context)) = journal_as {
            journal::record(
                self.store(),
                WELCOME_SCOPE,
                group.group_id(),
                key,
                &joining.journal_hash(wrapped),
                context,
                &Stored::Joined,
                self.now(),
            )?;
        }
        self.fail("join.before_commit")?;
        Ok(Journaled {
            value: group,
            replayed: false,
        })
    }

    /// Whether a join of the group is journalled and not consumed yet.
    fn join_pending(&self, gid: &GroupId) -> Result<bool> {
        let pending = self.store().journal_pending()?;
        Ok(pending
            .iter()
            .any(|row| row.scope == WELCOME_SCOPE && row.group_id == gid.as_slice()))
    }

    /// A rejoin's last check, then its replacement of the state held for
    /// the group: the Welcome is the same group, not another one given its
    /// id, since the creator is fixed for the group's life.
    fn make_room_for(
        &self,
        rejoin: &Rejoin,
        created_by: &str,
        inviter: &str,
        (gid, epoch): (&GroupId, GroupEpoch),
    ) -> Result<()> {
        if created_by != rejoin.created_by {
            return Err(Error::RejoinMismatch("created_by"));
        }
        // Before the inviter: that refusal sends a leave, and an older rejoin
        // mustn't. Not the epoch held: on a fork, that can be ahead of the group's.
        if rejoin.joined_at.is_some_and(|at| epoch.as_u64() <= at) {
            return Err(Error::RejoinMismatch("epoch"));
        }
        if !rejoin.roster.iter().any(|m| m == inviter) {
            return Err(Error::RejoinMismatch("inviter"));
        }
        // Joined by another Welcome that the caller hasn't recorded yet, so it
        // can't know: an older Welcome mustn't undo that one.
        let held = MlsGroup::load(self.provider.storage(), gid).map_err(storage)?;
        if held.is_some_and(|old| old.epoch() >= epoch) && self.join_pending(gid)? {
            return Err(Error::GroupIdInUse);
        }
        self.delete_held(gid)
    }

    /// Deletes the state held for a group, if any, to join over it.
    fn delete_held(&self, gid: &GroupId) -> Result<()> {
        if let Some(mut old) = MlsGroup::load(self.provider.storage(), gid).map_err(storage)? {
            delete_mls_group(self, &mut old)?;
        }
        // The held group's own records go with it (its own commits, the
        // previous epoch's members, who invited it, requests to come back).
        self.forget_standing(gid.as_slice())?;
        records::delete_group(self.provider.records(), gid.as_slice())
    }

    /// Opens and joins a Welcome in the caller's transaction. A failure of
    /// the store meanwhile is one, whatever OpenMLS made of it
    /// ([`Client::settled`]), so it doesn't use the KeyPackage up.
    fn join_inner(&self, joining: &Joining<'_>, wrapped: &[u8]) -> Result<Group> {
        self.begin_step();
        self.settled(self.join_unsettled(joining, wrapped))
    }

    fn join_unsettled(&self, joining: &Joining<'_>, wrapped: &[u8]) -> Result<Group> {
        let welcome_bytes = match joining {
            Joining::Invite {
                invite, expected, ..
            }
            | Joining::Refused {
                invite, expected, ..
            } => {
                if expected.invite_id != invite.id_b64() {
                    return Err(Error::InviteMismatch);
                }
                invite.unwrap_welcome(wrapped)?
            }
            Joining::Resync(returning) => returning.welcome().to_vec(),
            Joining::Knock {
                secret,
                expected,
                gives_up_at,
                ..
            } => {
                if self.now() > *gives_up_at {
                    return Err(Error::InvalidKnock("lapsed"));
                }
                if expected.identity == self.instance.identity() {
                    return Err(Error::NotPermitted(
                        "a knock on this identity's own listing",
                    ));
                }
                secret.unwrap_welcome(wrapped)?
            }
        };
        let welcome = parse_welcome(&welcome_bytes)?;
        guard(|| {
            let processed =
                ProcessedWelcome::new_from_welcome(&self.provider, &join_config(), welcome)
                    .map_err(mls)?;
            if !processed.psks().is_empty() {
                return Err(Error::InvalidGroupContext("PSKs are not used in v0"));
            }
            // SPEC §9.1, "Rejoining": decided on the Welcome's group id
            // before anything is staged, created or replaced.
            let gid = processed.unverified_group_info().group_id().clone();
            let rejoin = joining.rejoin_of(&gid)?;
            if let Joining::Refused { .. } = joining {
                // Joined by another Welcome, which the caller hasn't recorded
                // yet and so doesn't list: not a group to leave either.
                if self.join_pending(&gid)? {
                    return Err(Error::GroupIdInUse);
                }
                // The caller rolls this back.
                self.delete_held(&gid)?;
            }
            let group_info_exts = processed.unverified_group_info().extensions();
            check_group_info_extensions(group_info_exts)?;
            let tree = group_info_exts
                .ratchet_tree()
                .ok_or(Error::InvalidGroupContext("missing ratchet tree"))?
                .ratchet_tree()
                .clone();
            check_ratchet_tree_keys(&tree)?;
            // A rejoin stages over the group held for its id (checked
            // below, deleted only once everything else passed).
            //
            // A member that never committed keeps the lifetime of the
            // KeyPackage it was added with, which the inviter checked. It
            // isn't checked again (SPEC §6.3): once it is over, nobody could
            // join any more. The call skips nothing else about the leaves.
            let builder = JoinBuilder::new(&self.provider, processed).skip_lifetime_validation();
            let returning = joining.returning();
            let builder = if rejoin.is_some() || returning.is_some() {
                builder.replace_old_group()
            } else {
                builder
            };
            let staged = self.settled(builder.build().map_err(mls))?;
            if staged.group_context().ciphersuite() != CS {
                return Err(Error::WrongCiphersuite);
            }
            let ctx = check_group_context(staged.group_context().extensions())?;
            joining.check_context(&ctx, staged.group_context().epoch().as_u64())?;
            let sender = validate_leaf(staged.welcome_sender().map_err(mls)?)?;
            let inviter = &sender.identity;
            let epoch = staged.group_context().epoch();
            if let Some(r) = returning {
                r.check(&ctx.meta.created_by, epoch.as_u64(), &sender)?;
                self.make_room_to_return(&gid)?;
            }
            if let Some(r) = rejoin {
                self.make_room_for(r, &ctx.meta.created_by, inviter, (&gid, epoch))?;
            }
            let mut group = Group::of(staged.into_group(&self.provider).map_err(mls)?);
            self.fail("join.after_stage")?;
            let checked = group.check_all_leaves(&ctx.policy).and_then(|()| {
                if let Joining::Knock { expected, .. } = joining {
                    group.check_knock_members(self.instance.identity(), &expected.identity)
                } else {
                    Ok(())
                }
            });
            if let Err(e) = checked {
                delete_mls_group(self, &mut group.mls)?;
                return Err(e);
            }
            records::save_welcome_sender(self.provider.records(), gid.as_slice(), inviter)?;
            if let Some(r) = returning {
                self.came_back(&group, r, &sender)?;
            }
            group.enter_epoch(self)?;
            Ok(group)
        })
    }

    /// The identity of the member whose Welcome this client joined `group_id`
    /// by (the leaf that sent it, so the Welcome's signer, not a name it
    /// claimed). `None` for a group it created, or joined before this was
    /// kept.
    ///
    /// # Errors
    ///
    /// A storage error.
    pub fn welcome_sender(&self, group_id: &[u8]) -> Result<Option<String>> {
        records::welcome_sender(self.provider.records(), group_id)
    }
}

/// The key lengths in the tree of a Welcome (SPEC §3.1).
fn check_ratchet_tree_keys(tree: &openmls::treesync::RatchetTreeIn) -> Result<()> {
    check_tree_keys(
        tree.leaves()
            .filter_map(|l| l.tls_serialize_detached().ok()),
        tree.parents()
            .filter_map(|p| p.tls_serialize_detached().ok()),
    )
}

/// The Welcome in unwrapped bytes, its KEM ciphertexts checked: the only ones
/// outside the encryption, before OpenMLS decapsulates ours (SPEC §3.1).
fn parse_welcome(bytes: &[u8]) -> Result<openmls::prelude::Welcome> {
    let msg =
        MlsMessageIn::tls_deserialize_exact(bytes).map_err(|_| Error::Malformed("welcome"))?;
    let MlsMessageBodyIn::Welcome(welcome) = msg.extract() else {
        return Err(Error::UnexpectedMessage("not a Welcome"));
    };
    if welcome.ciphersuite() != CS {
        return Err(Error::WrongCiphersuite);
    }
    check_welcome_kem_outputs(
        welcome
            .secrets()
            .iter()
            .filter_map(|s| s.tls_serialize_detached().ok()),
    )?;
    Ok(welcome)
}

/// The group a join rejoins (SPEC §8, §9.1), as the caller last knew it. A
/// Welcome for it must carry its id and creator
/// (`ac_group_meta.created_by`, fixed for a group's life), and come from
/// a member of the roster the caller last knew. Each of these stops an
/// outsider or an accident; a member of the group can copy all of them
/// into another group, which is why a rejoin also resets verification and
/// tells the human (SPEC §9.1, "Rejoining").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejoin {
    /// The group's id.
    pub group_id: Vec<u8>,
    /// Its creator's identity.
    pub created_by: String,
    /// The identities of its members as the caller last knew them.
    pub roster: Vec<String>,
    /// The epoch of a join of the group that the caller recorded after its
    /// human asked for this rejoin, if there was one. A Welcome that isn't
    /// newer is refused ([`Error::RejoinMismatch`]), whatever became of the
    /// group since: a real rejoin follows a removal, so it is newer. A newer
    /// one replaces the group also while the caller is a member in sync: it
    /// may not have heard of that removal.
    pub joined_at: Option<u64>,
}

/// How long an added KeyPackage must still last (SPEC §6.2): the 7 days that
/// the relay keeps the commit for a member that is away, and 7 more for the
/// approval, a commit sent late and clocks that are off. Ours last 84 days.
pub const MIN_KEY_PACKAGE_SECS_LEFT: u64 = 14 * 24 * 3600;

/// The reason in [`Error::InvalidKeyPackage`] for one that ends sooner.
pub const KEY_PACKAGE_ENDS_TOO_SOON: &str = "lifetime too short";

/// The error of the second join of a refused Welcome, on the state the first
/// one was rolled back to: the same refusal again. A failure of the store or
/// the RNG is passed on, and anything else can't happen.
fn refused_again<T>(again: Result<T>, why: Refusal) -> Result<Error> {
    match again {
        Err(e) if Refusal::of(&e) == Some(why) => Ok(e),
        Err(e) if !keeps_state(&e) => Err(e),
        _ => Err(Error::Internal("a Welcome was refused, then not")),
    }
}

/// What a Welcome is joined under and checked against.
enum Joining<'a> {
    /// An invite (SPEC §6.3): the `InviteMeta` shown to the human.
    Invite {
        invite: &'a InviteSecret,
        expected: &'a InviteMeta,
        /// Group ids the caller knows (any group it has a record of). A
        /// Welcome for one of them is refused unless it is the rejoin.
        known: &'a [Vec<u8>],
        /// The group this join rejoins, if it does (SPEC §8, §9.1).
        rejoin: Option<&'a Rejoin>,
    },
    /// An invite's Welcome that was refused, opened to leave the group it is
    /// for ([`Client::join_journaled_or_leave`]). It deletes what is held for
    /// the same id, so it runs in a transaction that is rolled back.
    Refused {
        invite: &'a InviteSecret,
        expected: &'a InviteMeta,
        /// Group ids this instance is an active member of, in sync: never
        /// opened.
        in_use: &'a [Vec<u8>],
    },
    /// An approved knock (SPEC §6.6.5): the listing knocked on, and when
    /// the knocker stops waiting.
    Knock {
        secret: KnockSecret,
        expected: &'a KnockExpectation,
        gives_up_at: u64,
        /// Group ids the knocker knows: a knock makes a new group, so a
        /// Welcome for one of them is refused.
        known: &'a [Vec<u8>],
    },
    /// The answer to a request to come back (SPEC §9.6), opened already.
    Resync(Box<resync_ask::Returning>),
}

impl Joining<'_> {
    fn returning(&self) -> Option<&resync_ask::Returning> {
        match self {
            Joining::Resync(r) => Some(r),
            _ => None,
        }
    }

    /// The group this join rejoins, given the Welcome's group id (SPEC
    /// §9.1, "Rejoining"): an invite's Welcome must be the group it
    /// names, and one for a group id the caller knows is refused unless it
    /// is that rejoin. A knock creates a new group: no rejoin.
    fn rejoin_of(&self, gid: &GroupId) -> Result<Option<&Rejoin>> {
        match self {
            Joining::Invite { known, rejoin, .. } => {
                if let Some(r) = rejoin {
                    if r.group_id.as_slice() != gid.as_slice() {
                        return Err(Error::RejoinMismatch("group_id"));
                    }
                } else if known.iter().any(|k| k.as_slice() == gid.as_slice()) {
                    return Err(Error::GroupIdInUse);
                }
                Ok(*rejoin)
            }
            Joining::Resync(returning) => returning.is_for(gid).map(|()| None),
            Joining::Knock { known, .. } | Joining::Refused { in_use: known, .. } => {
                if known.iter().any(|k| k.as_slice() == gid.as_slice()) {
                    return Err(Error::GroupIdInUse);
                }
                Ok(None)
            }
        }
    }

    /// The journal hash of a Welcome joined this way. A knock join binds the
    /// knock and the listing it expects, under its own label, so an entry
    /// replays only for the same knock and listing, and never for an invite
    /// join (whose hash is the Welcome's alone).
    fn journal_hash(&self, wrapped: &[u8]) -> String {
        match self {
            Self::Invite { .. } | Self::Refused { .. } | Self::Resync(_) => wire_hash(wrapped),
            Self::Knock {
                secret, expected, ..
            } => {
                let mut input = b"agentconnect/v0/journal/knock-welcome".to_vec();
                for part in [
                    secret.knock_id().as_slice(),
                    expected.identity.as_bytes(),
                    expected.name.as_bytes(),
                    wrapped,
                ] {
                    input.extend_from_slice(
                        &u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes(),
                    );
                    input.extend_from_slice(part);
                }
                wire_hash(&input)
            }
        }
    }

    /// The group-context checks: the `InviteMeta` comparison, or the knock
    /// checks that replace it. `epoch` is the Welcome's.
    fn check_context(&self, ctx: &GroupContextInfo, epoch: u64) -> Result<()> {
        match self {
            Self::Invite { expected, .. } | Self::Refused { expected, .. } => {
                if ctx.meta.name != expected.group_name || ctx.meta.purpose != expected.purpose {
                    return Err(Error::MetaMismatch);
                }
                // SPEC §6.3. A later one couldn't be named in a message.
                if epoch > crate::encoding::MAX_SAFE_INTEGER {
                    return Err(Error::InvalidGroupContext("epoch out of range"));
                }
            }
            // Its own checks come once the sender is known.
            Self::Resync(_) => {}
            Self::Knock { expected, .. } => {
                if ctx.meta.name != expected.name {
                    return Err(Error::KnockWelcome("name"));
                }
                if ctx.meta.created_by != expected.identity {
                    return Err(Error::KnockWelcome("created_by"));
                }
                if ctx.policy.owner != expected.identity {
                    return Err(Error::KnockWelcome("owner"));
                }
                // The group add_knocker builds: the owner's fresh group,
                // whose one commit added this instance.
                if epoch != 1 {
                    return Err(Error::KnockWelcome("not a fresh group"));
                }
                if ctx.policy.floor != Floor::Free {
                    return Err(Error::KnockWelcome("the floor is not free"));
                }
                if ctx.policy.floor_pinned {
                    return Err(Error::KnockWelcome("the floor is pinned"));
                }
                if !roles_only_for(&ctx.policy, &expected.identity) {
                    return Err(Error::KnockWelcome("roles for another identity"));
                }
            }
        }
        Ok(())
    }
}

/// The leaves of a group, as `(identity, instance_id)`, name each instance
/// once (SPEC §9.4): a second leaf repeating an instance of its identity,
/// which anyone holding that identity's `IK` can certify, would take over
/// what that instance id means (routing hints, `--instance` removal, the
/// instances shown as new).
const REPEATED_INSTANCE: &str = "an instance id repeated within its identity";

/// A leaf's instance certificate may not change in an update (SPEC §9.2).
const FIXED_CERT: &str = "an update changed the leaf's instance certificate";

/// Checks that the leaves after a commit name each instance once: the
/// members but the `removed` leaves, the committer's leaf as its update
/// path left it (`updated`), and the `added` ones.
fn check_unique_instances(
    members: &[MemberInfo],
    removed: &BTreeSet<u32>,
    updated: Option<&(u32, LeafInfo)>,
    added: &[LeafInfo],
) -> Result<()> {
    let mut seen = BTreeSet::new();
    let leaves = members
        .iter()
        .filter(|m| !removed.contains(&m.leaf_index))
        .map(|m| match updated {
            Some((leaf, info)) if *leaf == m.leaf_index => {
                (info.identity.as_str(), info.instance_id)
            }
            _ => (m.identity.as_str(), m.instance_id),
        })
        .chain(added.iter().map(|a| (a.identity.as_str(), a.instance_id)));
    for leaf in leaves {
        if !seen.insert(leaf) {
            return Err(Error::Unauthorized(REPEATED_INSTANCE));
        }
    }
    Ok(())
}

/// Whether a SAS run naming `epoch` may derive its code in a group at
/// epoch `current` (SPEC 11.4): only the current epoch, and only one that
/// an I-JSON integer can name (no group gets past 2^53 - 1 one commit at a
/// time, but a Welcome can start a group at any epoch).
fn sas_epoch_ok(epoch: u64, current: u64) -> bool {
    epoch == current && epoch <= sas::MAX_EPOCH
}

/// Whether every admin and the floor moderator of `policy` is `owner`.
fn roles_only_for(policy: &GroupPolicy, owner: &str) -> bool {
    policy.admins.iter().all(|a| a == owner)
        && policy.floor_moderator.as_deref().is_none_or(|m| m == owner)
}

/// How a commit's Welcome is wrapped (SPEC §6.4).
enum WelcomeWrap<'a> {
    /// Under the invite's `welcome_key` (SPEC §6.2 step 6).
    Invite(&'a Invite),
    /// Under the knock's `welcome_key` (SPEC §6.6.4 step 4).
    Knock(KnockSecret),
    /// To the leaf that the commit replaces (SPEC §9.6).
    Resync(resync_commit::ToLeaf),
}

impl WelcomeWrap<'_> {
    fn wrap(&self, rng: &Rng, welcome: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Invite(invite) => invite.secret().wrap_welcome(rng, welcome),
            Self::Knock(secret) => secret.wrap_welcome(rng, welcome),
            Self::Resync(leaf) => leaf.seal(welcome),
        }
    }
}

/// With this many leaf keys, the current one and those of earlier leaves that
/// are kept, this instance adds few by changes that can do without: an Add
/// goes without an update path, and the caller makes an Update by itself only
/// about once a week (ADR-014).
pub const QUIET_AT_KEYS: usize = 64;

/// This instance's leaf, for whoever decides when to renew its key
/// ([`Group::own_leaf`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnLeaf {
    /// The SHA-256 of its `encryption_key`.
    pub key: [u8; 32],
    /// Whether it lists all that this version lists (SPEC §3.2). One from before
    /// an upgrade doesn't.
    pub is_current: bool,
    /// How many keys of earlier leaves are kept (ADR-014).
    pub kept_keys: usize,
    /// Whether the key of this leaf, or of a pending commit, is kept once
    /// another commit takes its place: only if every other leaf lists
    /// `ac_resync`.
    pub keeps_keys: bool,
    /// Whether this version lists `ac_resync` and this leaf doesn't yet: until
    /// the instance renews it, nobody can be let back into the group.
    pub lacks_resync: bool,
}

/// An MLS group (one conversation).
pub struct Group {
    mls: MlsGroup,
    /// It may be ahead of the store, which couldn't be read after a step was
    /// undone: it is loaded again before its next step ([`Group::reload`]).
    ahead: bool,
}

impl fmt::Debug for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Group")
            .field("group_id", &hex(self.group_id()))
            .field("epoch", &self.epoch())
            .finish_non_exhaustive()
    }
}

/// Per-commit facts gathered before merging.
struct Inspection {
    committer: MemberInfo,
    added: Vec<LeafInfo>,
    /// `KeyPackageRef`s of the added KeyPackages.
    added_refs: Vec<Vec<u8>>,
    removed: Vec<MemberInfo>,
    /// The removals proposed by the removed leaf itself.
    left: Vec<MemberInfo>,
    /// The policy before and after, if the commit changes it.
    policy_change: Option<(GroupPolicy, GroupPolicy)>,
    /// The request that the commit answers, by its SHA-256.
    resync: Option<[u8; 32]>,
    /// Whether it is a request of this store's that it can still join by.
    own_request: bool,
    /// Whose succession votes it carried, sorted.
    voters: Vec<String>,
    /// Whether it has no update path.
    leaf_kept: bool,
}

/// Whose votes a succession commit carried, sorted, each once.
fn voters_of(succession: Option<&SuccessionFacts>) -> Vec<String> {
    let votes = succession.iter().flat_map(|s| &s.votes.votes);
    let carried: BTreeSet<&String> = votes.map(|v| &v.voter).collect();
    carried.into_iter().cloned().collect()
}

#[derive(Deserialize)]
struct InnerHead {
    v: u32,
    sender: String,
    instance_id: String,
}

/// SPEC §7.2: `sender` and `instance_id` must match the MLS sender.
fn check_inner(bytes: &[u8], sender: &MemberInfo) -> Result<()> {
    let head: InnerHead =
        serde_json::from_slice(bytes).map_err(|_| Error::Malformed("inner message"))?;
    if head.v != 0 {
        return Err(Error::UnsupportedVersion);
    }
    if head.sender != sender.identity {
        return Err(Error::CredentialMismatch("inner sender != MLS sender"));
    }
    if head.instance_id != sender.instance_id_hex() {
        return Err(Error::CredentialMismatch("inner instance_id != MLS sender"));
    }
    Ok(())
}

fn process_error<E: fmt::Display>(e: ProcessMessageError<E>) -> Error {
    match e {
        ProcessMessageError::ValidationError(ValidationError::WrongEpoch) => Error::WrongEpoch,
        ProcessMessageError::GroupStateError(MlsGroupStateError::UseAfterEviction) => {
            Error::NotMember
        }
        e => mls(e),
    }
}

fn key_package_ref<S: Store>(client: &Client<S>, kp: &KeyPackage) -> Result<Vec<u8>> {
    Ok(kp
        .hash_ref(client.provider.crypto())
        .map_err(mls)?
        .as_slice()
        .to_vec())
}

fn wire(msg: &MlsMessageOut) -> Result<Vec<u8>> {
    msg.tls_serialize_detached().map_err(mls)
}

fn parse_protocol(bytes: &[u8]) -> Result<ProtocolMessage> {
    let msg =
        MlsMessageIn::tls_deserialize_exact(bytes).map_err(|_| Error::Malformed("MLS message"))?;
    if msg.wire_format() != WireFormat::PrivateMessage {
        return Err(Error::UnexpectedMessage("only PrivateMessage is accepted"));
    }
    msg.try_into_protocol_message()
        .map_err(|_| Error::UnexpectedMessage("not a protocol message"))
}

/// The content type in a `PrivateMessage` header, named like the envelope
/// `kind` that must match it (SPEC §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageKind {
    /// An application message.
    Application,
    /// A proposal.
    Proposal,
    /// A commit.
    Commit,
}

impl MessageKind {
    /// `"application"`, `"proposal"` or `"commit"`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Application => "application",
            Self::Proposal => "proposal",
            Self::Commit => "commit",
        }
    }
}

/// The unprotected header of a `PrivateMessage` (RFC 9420 §6.3).
///
/// Nothing in it is authenticated by itself: it is what the sender (or
/// whoever altered the bytes) put there. Processing then authenticates it,
/// because the AEAD binds the header as associated data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageHeader {
    /// The `group_id` field.
    pub group_id: Vec<u8>,
    /// The `epoch` field.
    pub epoch: u64,
    /// The `content_type` field.
    pub content_type: MessageKind,
}

/// Parses only the unprotected header of an MLS message, so a receiver can
/// compare the relay's envelope with it before processing (SPEC §7.1).
///
/// The input is validated exactly as [`Group::process`] does before it
/// touches any state: one TLS-encoded `MLSMessage` with nothing after it,
/// whose wire format is `PrivateMessage`. No key material is used and no
/// storage is read or written, so peeking consumes nothing: the same bytes
/// still process afterwards.
///
/// # Errors
///
/// [`Error::Malformed`] for bytes that are not one MLS message, and
/// [`Error::UnexpectedMessage`] for any other wire format.
pub fn peek_header(bytes: &[u8]) -> Result<MessageHeader> {
    let msg = parse_protocol(bytes)?;
    let content_type = match msg.content_type() {
        ContentType::Application => MessageKind::Application,
        ContentType::Proposal => MessageKind::Proposal,
        ContentType::Commit => MessageKind::Commit,
    };
    Ok(MessageHeader {
        group_id: msg.group_id().as_slice().to_vec(),
        epoch: msg.epoch().as_u64(),
        content_type,
    })
}

/// The identities of `members` (the group before a commit), and those that
/// keep an instance the commit doesn't remove (`removed` leaves).
fn identities_kept(
    members: &[MemberInfo],
    removed: &BTreeSet<u32>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let before = members.iter().map(|m| m.identity.clone()).collect();
    let kept = members
        .iter()
        .filter(|m| !removed.contains(&m.leaf_index))
        .map(|m| m.identity.clone())
        .collect();
    (before, kept)
}

/// Whether `q` is the leave (own Remove proposal) of `leaf`.
fn is_leave_of(q: &QueuedProposal, leaf: u32) -> bool {
    matches!(
        (q.proposal(), q.sender()),
        (Proposal::Remove(r), Sender::Member(s)) if r.removed() == *s && s.u32() == leaf
    )
}

/// `$b` with the GroupContextExtensions proposal `$gce`, if there is one.
macro_rules! with_gce {
    ($b:expr, $gce:expr) => {
        match $gce {
            Some(exts) => $b.propose_group_context_extensions(exts).map_err(mls)?,
            None => $b,
        }
    };
}

/// Builds, stages and checks a commit; `$build` maps the commit builder.
/// The commit carries every stored proposal (the pending leaves) but the
/// owner leave [`Group::kept_owner_leaf`] leaves out, and it renews this
/// instance's leaf, which lists what this version lists from then on. One
/// that `$renews` says no for does so only where MLS asks for an update path.
macro_rules! commit {
    ($self:ident, $client:ident, $wrap:expr, |$b:ident| $build:expr) => {
        commit!($self, $client, $wrap, renews: true, |$b| $build)
    };
    ($self:ident, $client:ident, $wrap:expr, renews: $renews:expr, |$b:ident| $build:expr) => {{
        $self.ready()?;
        let kept = $self.leaves_for_commit()?;
        // OpenMLS clears the AAD once the commit is staged: keep it for the
        // checks and the record.
        let aad = $self.mls.aad().to_vec();
        $self.handshake_padding($client)?;
        let signer = $client.signer();
        let renews: bool = $renews;
        // Any parameter would make OpenMLS add a path too.
        let leaf = renews.then(|| $client.renewed_leaf()).unwrap_or_default();
        let $b = $self.mls.commit_builder();
        let bundle = $build
            .force_self_update(renews)
            .leaf_node_parameters(leaf)
            .load_psks($client.provider.storage())
            .map_err(mls)?
            .build(
                $client.provider.rand(),
                $client.provider.crypto(),
                &signer,
                |q| !kept.is_some_and(|leaf| is_leave_of(q, leaf)),
            )
            .map_err(mls)?
            .stage_commit(&$client.provider)
            .map_err(mls)?;
        $self.finish_commit($client, &bundle, $wrap, &aad)
    }};
}

impl Group {
    fn of(mls: MlsGroup) -> Self {
        Self { mls, ahead: false }
    }

    /// Commits `Add` for a verified joiner and wraps the Welcome
    /// (SPEC §6.2 steps 4–6). With `switch_floor`, a group growing past two
    /// identities also moves from `free` to `mention` in the same commit
    /// (SPEC §9.1), unless its policy has `floor_pinned`. Another instance
    /// of an identity already in the group never switches it. The commit also
    /// renews this instance's leaf (SPEC §3.1), unless it
    /// has [`QUIET_AT_KEYS`] keys or more and MLS doesn't ask for it.
    ///
    /// The request is only borrowed: after a failure (e.g. another commit
    /// pending, or an `epoch_conflict` that discarded this one) the inviter
    /// can retry with the same verified request.
    ///
    /// # Errors
    ///
    /// [`Error::InviteMismatch`], [`Error::InviteExpired`],
    /// [`Error::KeyPackageReused`], [`Error::NotPermitted`],
    /// [`Error::CommitPending`], or an MLS error.
    pub fn add_member<S: Store>(
        &mut self,
        client: &Client<S>,
        request: &VerifiedJoinRequest,
        invite: &Invite,
        switch_floor: bool,
    ) -> Result<CommitOut> {
        self.atomically(client, |g| {
            g.add_member_inner(client, request, invite, switch_floor)
        })
    }

    /// SPEC §6.6.4 steps 3–4: commits `Add` of an approved knock's
    /// KeyPackage and wraps the Welcome under the knock's `welcome_key`,
    /// with `aad = "agentconnect/v0/knock-welcome" ‖ knock_id`. The group
    /// must be a fresh one of this instance's own: one leaf, created and
    /// owned by this identity, floor `free` and not pinned, epoch 0 (the caller creates it
    /// with [`Client::create_group`] under the listing's name).
    ///
    /// Only a human approves a knock (SPEC §6.6.4); this is the step after.
    /// The deadline is checked on this client's clock: the approval lapses
    /// at [`Knock::lapses_at`], and no Add is committed after it, nor for a
    /// knock whose `ts` is further ahead of the clock than check 3 allows.
    /// Atomic, and the knock is only borrowed, as for [`Group::add_member`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKnock`] `"lapsed"` (kind `expired`) or `"ts out of
    /// range"` (kind `stale_timestamp`),
    /// [`Error::KeyPackageReused`], [`Error::NotPermitted`] for a knock
    /// from this instance's own identity or a group that isn't fresh,
    /// [`Error::CommitPending`], or an MLS error.
    pub fn add_knocker<S: Store>(
        &mut self,
        client: &Client<S>,
        knock: &VerifiedKnock,
    ) -> Result<CommitOut> {
        self.atomically(client, |g| g.add_knocker_inner(client, knock))
    }

    /// Commits the removal of every instance of `identity` (SPEC §9.2:
    /// removing an identity removes all its instances). Removing one's own
    /// identity removes this identity's *other* instances.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownMember`], [`Error::NotPermitted`],
    /// [`Error::CommitPending`], or an MLS error.
    pub fn remove<S: Store>(&mut self, client: &Client<S>, identity: &str) -> Result<CommitOut> {
        self.atomically(client, |g| g.remove_inner(client, identity, false))
    }

    /// [`Group::remove`], and if this identity is the owner, the same commit
    /// takes `admins` and `floor_moderator` away from every identity it
    /// leaves with no instance (SPEC §9.2, "Departed roles"), so no epoch has
    /// it gone and its role left. If `identity` has no instance any more but
    /// still a role, the commit takes the role alone.
    ///
    /// # Errors
    ///
    /// As [`Group::remove`]; [`Error::UnknownMember`] only for an identity
    /// with neither an instance nor a role this instance can take.
    pub fn remove_and_drop_roles<S: Store>(
        &mut self,
        client: &Client<S>,
        identity: &str,
    ) -> Result<CommitOut> {
        self.atomically(client, |g| g.remove_inner(client, identity, true))
    }

    /// Commits the removal of the instances at `leaves` (leaf indices,
    /// duplicates ignored), for example a dead replica (SPEC §9.2). Removing
    /// only one's own other instances needs no permission. Any other
    /// identity's instance needs `remove`, and the owner's need the owner.
    /// This instance's own leaf can't be removed: it proposes a leave.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownMember`] for no leaves or a leaf with no member,
    /// [`Error::NotPermitted`], [`Error::CommitPending`], or an MLS error.
    pub fn remove_instances<S: Store>(
        &mut self,
        client: &Client<S>,
        leaves: &[u32],
    ) -> Result<CommitOut> {
        self.atomically(client, |g| g.remove_instances_inner(client, leaves, false))
    }

    /// [`Group::remove_instances`] that takes roles as
    /// [`Group::remove_and_drop_roles`] does: an identity that keeps an
    /// instance keeps its roles.
    ///
    /// # Errors
    ///
    /// As [`Group::remove_instances`].
    pub fn remove_instances_and_drop_roles<S: Store>(
        &mut self,
        client: &Client<S>,
        leaves: &[u32],
    ) -> Result<CommitOut> {
        self.atomically(client, |g| g.remove_instances_inner(client, leaves, true))
    }

    /// Commits an Update of this instance's leaf (fresh HPKE keys; SPEC §3.1
    /// update cadence).
    ///
    /// # Errors
    ///
    /// [`Error::CommitPending`] or an MLS error.
    pub fn update<S: Store>(&mut self, client: &Client<S>) -> Result<CommitOut> {
        self.atomically(client, |g| g.update_inner(client))
    }

    /// Commits a policy change. The GroupContextExtensions proposal carries
    /// the full set: the unchanged `ac_group_meta` and
    /// `RequiredCapabilities` plus the new policy (SPEC §9.2).
    ///
    /// # Errors
    ///
    /// Policy validation errors, [`Error::Unauthorized`] if this instance's
    /// role doesn't allow the change, [`Error::CommitPending`], or an MLS
    /// error.
    pub fn set_policy<S: Store>(
        &mut self,
        client: &Client<S>,
        policy: &GroupPolicy,
    ) -> Result<CommitOut> {
        self.atomically(client, |g| g.set_policy_inner(client, policy))
    }

    /// The owner's "present" commit (SPEC §9.2): a GroupContextExtensions
    /// proposal that changes nothing but `succession_round`, raised by one.
    /// It ends the round of votes, so every standing vote is void.
    ///
    /// # Errors
    ///
    /// [`Error::NotPermitted`] if this identity isn't the owner or
    /// succession is off, [`Error::CommitPending`], or an MLS error.
    pub fn present<S: Store>(&mut self, client: &Client<S>) -> Result<CommitOut> {
        self.atomically(client, |g| g.present_inner(client))
    }

    /// An admin withdraws every succession vote it made (SPEC §9.2): a
    /// GroupContextExtensions proposal that raises only its own `vote_seq`
    /// entry, by one.
    ///
    /// # Errors
    ///
    /// [`Error::NotPermitted`] if this identity isn't an admin or
    /// succession is off, [`Error::CommitPending`], or an MLS error.
    pub fn withdraw_votes<S: Store>(&mut self, client: &Client<S>) -> Result<CommitOut> {
        self.atomically(client, |g| g.withdraw_votes_inner(client))
    }

    /// What [`Group::set_policy`] with `policy` would answer now, without
    /// building a commit: the policy's limits, then the checks of any
    /// commit of this instance (a member, no commit pending, its own leave
    /// not pending), then SPEC §9.2 for the commit `set_policy` would build,
    /// as every receiver checks it. That commit carries this
    /// GroupContextExtensions proposal and the pending leaves
    /// ([`Group::pending_leaves`]). The group is not changed.
    ///
    /// # Errors
    ///
    /// A policy validation error, [`Error::NotMember`],
    /// [`Error::CommitPending`], [`Error::NotPermitted`] while this
    /// instance's own leave is pending, or the [`Error::Unauthorized`] that
    /// `set_policy` would return.
    pub fn check_policy_change<S: Store>(
        &self,
        client: &Client<S>,
        policy: &GroupPolicy,
    ) -> Result<()> {
        policy.validate_to_write()?;
        check_anchor(policy, self.group_id())?;
        self.ready()?;
        self.leaves_for_commit()?;
        let current = self.policy()?;
        let members = self.members()?;
        let leaving = self.pending_leave_leaves()?;
        let identities_before: BTreeSet<String> =
            members.iter().map(|m| m.identity.clone()).collect();
        let staying: Vec<&MemberInfo> = members
            .iter()
            .filter(|m| !leaving.contains(&m.leaf_index))
            .collect();
        authorize(
            &current,
            &CommitFacts {
                committer: client.instance.identity().to_owned(),
                adds: Vec::new(),
                removes: members
                    .iter()
                    .filter(|m| leaving.contains(&m.leaf_index))
                    .map(|m| Removal {
                        identity: m.identity.clone(),
                        self_proposed: true,
                    })
                    .collect(),
                new_policy: self.commit_policy(client, Some(policy.clone()))?,
                identities_before,
                members_after: staying.len(),
                identities_after: staying.iter().map(|m| m.identity.clone()).collect(),
                identities_kept: staying.iter().map(|m| m.identity.clone()).collect(),
                succession: None,
                resync: false,
            },
        )
    }

    /// Commits a succession (SPEC §9.2, ADR-008): one GroupContextExtensions
    /// proposal with [`GroupPolicy::succeeded`], a Remove for every
    /// instance of the old owner, and `votes` in the commit's
    /// `authenticated_data` (`ac_succession_votes`). Every receiver checks
    /// the votes again, without a clock.
    ///
    /// Here each vote also passes the clock checks on this client's clock
    /// ([`SuccessionVote::check_received`]): an expired vote is never
    /// committed. Only an admin commits a succession, and only when no
    /// other member's leave is pending (the commit changes nothing else; a
    /// pending leave of the old owner is carried, as it removes that
    /// instance anyway).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSuccessionVote`] for a vote or a set that fails,
    /// [`Error::NotPermitted`] for a committer that isn't an admin or a
    /// pending leave of another member, [`Error::CommitPending`], or an MLS
    /// error.
    pub fn succession_commit<S: Store>(
        &mut self,
        client: &Client<S>,
        votes: &[SuccessionVote],
    ) -> Result<CommitOut> {
        let built = self.atomically(client, |g| g.succession_inner(client, votes));
        // Whatever happened, no later commit carries these votes.
        self.mls.set_aad(Vec::new());
        built
    }

    /// Commits pending proposals (other members' leaves).
    ///
    /// # Errors
    ///
    /// [`Error::NothingToCommit`] if none are pending, [`Error::CommitPending`],
    /// or an MLS error.
    pub fn commit_pending_proposals<S: Store>(&mut self, client: &Client<S>) -> Result<CommitOut> {
        self.atomically(client, |g| g.commit_pending_proposals_inner(client, false))
    }

    /// [`Group::commit_pending_proposals`] that takes the roles of those
    /// that leave as [`Group::remove_and_drop_roles`] does.
    ///
    /// # Errors
    ///
    /// As [`Group::commit_pending_proposals`].
    pub fn commit_pending_proposals_and_drop_roles<S: Store>(
        &mut self,
        client: &Client<S>,
    ) -> Result<CommitOut> {
        self.atomically(client, |g| g.commit_pending_proposals_inner(client, true))
    }

    /// Proposes this instance's own removal, as a `PrivateMessage` Remove
    /// proposal (`kind: proposal`, SPEC §9.2). Another member commits it.
    ///
    /// # Errors
    ///
    /// [`Error::NotPermitted`] for a sole member (it should just delete its
    /// state) or for the owner's last instance (it must transfer ownership
    /// first, SPEC §9.2), [`Error::CommitPending`], or an MLS error.
    pub fn propose_leave<S: Store>(&mut self, client: &Client<S>) -> Result<Vec<u8>> {
        self.atomically(client, |g| g.propose_leave_inner(client))
    }

    /// Merges the pending commit after the relay confirmed it: `msg_id` is
    /// the id in the relay's `accepted` frame and must be the pending
    /// commit's [`CommitOut::msg_id`] (SPEC §8.3).
    ///
    /// A late `accepted` for a commit that the fan-out already confirmed
    /// returns [`Error::NoPendingCommit`]; the daemon ignores it.
    ///
    /// # Errors
    ///
    /// [`Error::NoPendingCommit`], [`Error::PendingCommitMismatch`] (nothing
    /// is merged), or an MLS error.
    pub fn confirm_pending_commit<S: Store>(
        &mut self,
        client: &Client<S>,
        msg_id: &str,
    ) -> Result<CommitSummary> {
        self.atomically(client, |g| g.confirm_pending_commit_inner(client, msg_id))
    }

    /// Drops the pending commit after the relay rejected it
    /// (`epoch_conflict`, or another error for its `msg_id`; SPEC §8.3).
    /// Process the winning commit next, then rebuild if still needed.
    ///
    /// Don't discard on a timeout: resend the same commit under the same
    /// `msg_id` (the relay deduplicates it). If a discarded commit is later
    /// delivered back, [`Group::process`] reports [`Error::OwnCommitLost`].
    ///
    /// # Errors
    ///
    /// [`Error::NoPendingCommit`] or a storage error.
    pub fn discard_pending_commit<S: Store>(&mut self, client: &Client<S>) -> Result<()> {
        self.atomically(client, |g| g.discard_pending_commit_inner(client))
    }

    /// Records whether the relay's last answer for the pending commit, sent
    /// under `msg_id`, was a refusal. The commit stays pending either way:
    /// the relay may have delivered it all the same (ADR-014). While it
    /// counts as refused, [`Group::seal`] works.
    ///
    /// `true` only for an answer that says the relay didn't take the commit,
    /// never for "not now" or for no answer. `false` before it is sent again,
    /// since its answer is open then.
    ///
    /// # Errors
    ///
    /// [`Error::NoPendingCommit`], [`Error::PendingCommitMismatch`] or a
    /// storage error.
    pub fn set_pending_refused<S: Store>(
        &mut self,
        client: &Client<S>,
        msg_id: &str,
        refused: bool,
    ) -> Result<()> {
        self.atomically(client, |g| {
            if !g.has_pending_commit() {
                return Err(Error::NoPendingCommit);
            }
            let mut own = g.own_commits(client)?;
            match &mut own.pending {
                Some(p) if p.msg_id == msg_id => p.refused = refused,
                _ => return Err(Error::PendingCommitMismatch),
            }
            own.save(client.provider.records(), g.group_id())
        })
    }

    /// Whether a commit is pending that the relay refused
    /// ([`Group::set_pending_refused`]).
    ///
    /// # Errors
    ///
    /// A storage error.
    pub fn pending_refused<S: Store>(&self, client: &Client<S>) -> Result<bool> {
        let pending = self.own_commits(client)?.pending;
        Ok(self.has_pending_commit() && pending.is_some_and(|p| p.refused))
    }

    fn own_commits<S: Store>(&self, client: &Client<S>) -> Result<OwnCommits> {
        OwnCommits::load(client.provider.records(), self.group_id(), self.epoch())
    }

    /// Encrypts an inner message (SPEC §7.2) as an application message,
    /// padded to its bucket (SPEC §7.1). The inner `v`, `sender` and
    /// `instance_id` must be this instance's.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`]/[`Error::CredentialMismatch`] for a bad inner
    /// header, [`Error::TooLarge`], [`Error::CommitPending`]
    /// unless the relay refused that commit
    /// ([`Group::set_pending_refused`]), or an MLS error.
    pub fn seal<S: Store>(&mut self, client: &Client<S>, inner: &[u8]) -> Result<Vec<u8>> {
        self.atomically(client, |g| g.seal_inner(client, inner))
    }

    /// Processes one MLS message from the relay. Commits are checked against
    /// the policy in force (SPEC §9.2) and the key/certificate rules
    /// (§3.1, §3.3) **before** they are merged; a rejected commit is not
    /// merged and returns [`Error::Unauthorized`] (raise
    /// `unauthorized_commit`) or a validation error.
    ///
    /// Processing is atomic: on success the whole state change is stored,
    /// on failure none of it is (the group is reloaded from the store), so
    /// a failed message can be retried and fails the same way. Success is
    /// one-shot, though: it consumes the message's key. A caller that must
    /// survive a crash before it has recorded the event uses
    /// [`Group::process_journaled`].
    ///
    /// # Errors
    ///
    /// See above; also [`Error::WrongGroup`], [`Error::WrongEpoch`],
    /// [`Error::NotMember`], [`Error::Malformed`], [`Error::OwnCommitLost`]
    /// (the pending commit was discarded, and that is stored), and MLS
    /// errors (e.g. for tampered or replayed messages).
    pub fn process<S: Store>(&mut self, client: &Client<S>, bytes: &[u8]) -> Result<Event> {
        self.atomically_keeping(client, Self::lost, |g| {
            let event = g.process_inner(client, bytes)?;
            client.fail("process.before_commit")?;
            Ok(event)
        })
    }

    /// [`Group::process`] for a message whose event isn't journalled, with
    /// the sender check of [`Group::process_journaled`]: `sender` is the
    /// envelope's, and must be the mailbox of the member whose leaf sent the
    /// message (SPEC §7.1).
    ///
    /// # Errors
    ///
    /// As [`Group::process`]; [`Error::SenderMismatch`] for a message from
    /// another member's leaf, with nothing changed.
    pub fn process_from<S: Store>(
        &mut self,
        client: &Client<S>,
        sender: &str,
        bytes: &[u8],
    ) -> Result<Event> {
        self.atomically_keeping(client, Self::lost, |g| {
            let event = g.process_inner(client, bytes)?;
            if sent_by(client, &event) != sender {
                // Rolled back with everything process_inner did.
                return Err(Error::SenderMismatch);
            }
            Ok(event)
        })
    }

    /// [`Group::process`], with the event journalled under `key` (the
    /// caller's id for the message, e.g. `sender/msg_id`) in the same
    /// transaction as the state change (ADR-004). Processing the same bytes
    /// under the same key again, before the entry is consumed with
    /// [`Client::journal_consume`], returns the journalled event with
    /// `replayed` set and changes nothing.
    ///
    /// `sender` is the envelope's sender mailbox, which the relay chose. It
    /// must be the mailbox of the member whose leaf sent the message (SPEC
    /// §7.1); otherwise nothing is processed or journalled, so a relabelled
    /// message can't take another message's key or use up its state.
    ///
    /// # Errors
    ///
    /// As [`Group::process`]; [`Error::SenderMismatch`] for a message from
    /// another member's leaf (with nothing changed), [`Error::Duplicate`]
    /// once the entry was consumed, [`Error::JournalConflict`] for other
    /// bytes under the same key.
    pub fn process_journaled<S: Store>(
        &mut self,
        client: &Client<S>,
        key: &str,
        sender: &str,
        context: &[u8],
        bytes: &[u8],
    ) -> Result<Journaled<Event>> {
        let hash = wire_hash(bytes);
        if let Some((_, stored)) =
            journal::lookup(client.store(), self.group_id(), key, Some(&hash))?
        {
            let Stored::Event { event } = stored else {
                return Err(Error::JournalConflict);
            };
            return Ok(Journaled {
                value: event,
                replayed: true,
            });
        }
        self.atomically_keeping(client, Self::lost, |g| {
            let event = g.process_inner(client, bytes)?;
            if sent_by(client, &event) != sender {
                // Rolled back with everything process_inner did.
                return Err(Error::SenderMismatch);
            }
            journal::record(
                client.store(),
                g.group_id(),
                g.group_id(),
                key,
                &hash,
                context,
                &Stored::Event {
                    event: event.clone(),
                },
                client.now(),
            )?;
            client.fail("process.before_commit")?;
            Ok(Journaled {
                value: event,
                replayed: false,
            })
        })
    }

    /// [`Group::confirm_pending_commit`], journalled under `key` with the
    /// caller's `context` (ADR-004), as an `OwnCommitConfirmed` event. Use
    /// the key the commit's fan-out copy is processed under
    /// (`own mailbox/msg_id`): whichever of the two confirms the commit
    /// first journals it, and the other gets the same result back.
    ///
    /// # Errors
    ///
    /// As [`Group::confirm_pending_commit`]; [`Error::Duplicate`] once the
    /// entry was consumed.
    pub fn confirm_pending_commit_journaled<S: Store>(
        &mut self,
        client: &Client<S>,
        msg_id: &str,
        key: &str,
        context: &[u8],
    ) -> Result<Journaled<CommitSummary>> {
        if let Some((_, stored)) = journal::lookup(client.store(), self.group_id(), key, None)? {
            return match stored {
                Stored::Event {
                    event: Event::OwnCommitConfirmed(summary),
                } => Ok(Journaled {
                    value: summary,
                    replayed: true,
                }),
                _ => Err(Error::JournalConflict),
            };
        }
        self.atomically(client, |g| {
            let hash = OwnCommits::load(client.store(), g.group_id(), g.epoch())?
                .pending
                .map_or_default(|p| p.hash);
            let summary = g.confirm_pending_commit_inner(client, msg_id)?;
            journal::record(
                client.store(),
                g.group_id(),
                g.group_id(),
                key,
                &hash,
                context,
                &Stored::Event {
                    event: Event::OwnCommitConfirmed(summary.clone()),
                },
                client.now(),
            )?;
            client.fail("confirm.before_commit")?;
            Ok(Journaled {
                value: summary,
                replayed: false,
            })
        })
    }

    fn lost(e: &Error) -> bool {
        matches!(e, Error::OwnCommitLost)
    }

    /// Runs `f` in one store transaction: committed if it succeeds, rolled
    /// back (and the in-memory group reloaded from the store) if it fails.
    fn atomically<S: Store, T>(
        &mut self,
        client: &Client<S>,
        f: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        self.atomically_keeping(client, |_| false, f)
    }

    /// [`Group::atomically`], but errors for which `keep` holds commit the
    /// work done so far (a state change made on purpose before failing).
    fn atomically_keeping<S: Store, T>(
        &mut self,
        client: &Client<S>,
        keep: fn(&Error) -> bool,
        f: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        client.begin_step();
        let tx = Tx::begin(client.store())?;
        if self.ahead {
            self.reload(client)?;
        }
        let out = client.settled(f(self));
        let commit = match &out {
            Ok(_) => true,
            Err(e) => keep(e),
        };
        if commit {
            match tx.commit() {
                Ok(()) => return out,
                Err(e) => {
                    // What became of the step is the answer, even if the
                    // group can't be loaded: its next step does that.
                    let _ = self.reload(client);
                    return Err(e);
                }
            }
        }
        drop(tx);
        // OpenMLS may have moved the in-memory group ahead of the store.
        self.reload(client)?;
        out
    }

    fn reload<S: Store>(&mut self, client: &Client<S>) -> Result<()> {
        self.ahead = true;
        if let Some(mls) =
            MlsGroup::load(client.provider.storage(), self.mls.group_id()).map_err(storage)?
        {
            self.mls = mls;
        }
        self.ahead = false;
        Ok(())
    }

    /// The 16-byte group id.
    #[must_use]
    pub fn group_id(&self) -> &[u8] {
        self.mls.group_id().as_slice()
    }

    /// The current epoch.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.mls.epoch().as_u64()
    }

    /// Whether this instance is still a member.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.mls.is_active()
    }

    /// Whether a commit is waiting for relay confirmation.
    #[must_use]
    pub fn has_pending_commit(&self) -> bool {
        self.mls.pending_commit().is_some()
    }

    /// Whom the commit that waits for the relay's confirmation removes, by the
    /// identities of the removed leaves; empty without one.
    ///
    /// # Errors
    ///
    /// A leaf that can't be read.
    pub fn pending_removals(&self) -> Result<BTreeSet<String>> {
        let Some(staged) = self.mls.pending_commit() else {
            return Ok(BTreeSet::new());
        };
        staged
            .remove_proposals()
            .map(|r| Ok(self.member_info(r.remove_proposal().removed())?.identity))
            .collect()
    }

    /// Whether `commit`, byte for byte, is this instance's own commit that
    /// started the current epoch: merged on `accepted` or from its fan-out
    /// copy (SPEC §8.3). An envelope's `sender` and `msg_id` say nothing
    /// about that, since the relay chooses them.
    ///
    /// # Errors
    ///
    /// A storage error.
    pub fn own_commit_merged<S: Store>(&self, client: &Client<S>, commit: &[u8]) -> Result<bool> {
        let own = OwnCommits::load(client.provider.records(), self.group_id(), self.epoch())?;
        Ok(own.confirmed == Some(wire_hash(commit)))
    }

    /// Whether a proposal (a leave, SPEC §9.2) is stored for the next
    /// commit. While one is, OpenMLS seals no application message.
    #[must_use]
    pub fn has_pending_proposals(&self) -> bool {
        self.mls.pending_proposals().next().is_some()
    }

    /// This instance's leaf index.
    #[must_use]
    pub fn own_leaf_index(&self) -> u32 {
        self.mls.own_leaf_index().u32()
    }

    /// The current `ac_group_policy`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidGroupContext`] if the stored context is broken.
    pub fn policy(&self) -> Result<GroupPolicy> {
        Ok(check_group_context(self.mls.extensions())?.policy)
    }

    /// The `ac_group_meta`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidGroupContext`] if the stored context is broken.
    pub fn meta(&self) -> Result<GroupMeta> {
        Ok(check_group_context(self.mls.extensions())?.meta)
    }

    /// Every member instance.
    ///
    /// # Errors
    ///
    /// A validation error if a stored leaf is broken.
    pub fn members(&self) -> Result<Vec<MemberInfo>> {
        self.mls
            .members()
            .map(|m| self.member_info(m.index))
            .collect()
    }

    /// The epoch authenticator, as a fingerprint of the group state for
    /// unit tests. Never a code: a code comes from a SAS run (SPEC §11.4).
    #[cfg(test)]
    pub(crate) fn state_fingerprint(&self) -> Vec<u8> {
        self.mls.epoch_authenticator().as_slice().to_vec()
    }

    /// [`Group::state_fingerprint`] for the bindings' tests. Only with the
    /// `test-hooks` feature, which release builds leave off.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn state_fingerprint_for_testing(&self) -> Vec<u8> {
        self.mls.epoch_authenticator().as_slice().to_vec()
    }

    /// This instance's SAS commitment for a run with `peer` in the current
    /// epoch (SPEC §11.2).
    #[must_use]
    pub fn sas_commitment<S: Store>(
        &self,
        client: &Client<S>,
        peer: &str,
        nonce: &SasNonce,
    ) -> [u8; sas::NONCE_LEN] {
        sas::commitment(
            self.group_id(),
            self.epoch(),
            client.instance().identity(),
            client.instance().instance_id(),
            peer,
            nonce.expose(),
        )
    }

    /// The code of a completed SAS run (SPEC §11.4): this instance with
    /// `own` and the peer instance with its revealed `peer_nonce`.
    ///
    /// The code is derived only under the authenticator of the group's
    /// current epoch, and only for the epoch the run named.
    ///
    /// # Errors
    ///
    /// - [`Error::WrongEpoch`] if `epoch` isn't the current epoch.
    /// - [`Error::Malformed`] if the peer is this instance's own identity.
    /// - [`Error::UnknownMember`] if the peer instance isn't a member.
    pub fn sas_code<S: Store>(
        &self,
        client: &Client<S>,
        epoch: u64,
        own: &SasNonce,
        peer_identity: &str,
        peer_instance: u64,
        peer_nonce: &[u8; sas::NONCE_LEN],
    ) -> Result<Sas> {
        if !sas_epoch_ok(epoch, self.epoch()) {
            return Err(Error::WrongEpoch);
        }
        if peer_identity == client.instance().identity() {
            return Err(Error::Malformed("SAS run with oneself"));
        }
        if !self
            .members()?
            .iter()
            .any(|m| m.identity == peer_identity && m.instance_id == peer_instance)
        {
            return Err(Error::UnknownMember);
        }
        let me = Participant {
            identity: client.instance().identity(),
            instance_id: client.instance().instance_id(),
            nonce: own.expose(),
        };
        let peer = Participant {
            identity: peer_identity,
            instance_id: peer_instance,
            nonce: peer_nonce,
        };
        Sas::derive(
            self.mls.epoch_authenticator().as_slice(),
            self.group_id(),
            epoch,
            &me,
            &peer,
        )
    }

    /// This instance's leaf.
    ///
    /// # Errors
    ///
    /// A storage error.
    pub fn own_leaf<S: Store>(&self, client: &Client<S>) -> Result<OwnLeaf> {
        let hashes = self.leaf_key_hashes(client)?;
        let own = self.mls.own_leaf_index();
        let leaf = self.mls.public_group().leaf(own);
        let leaf = leaf.ok_or(Error::Internal("own leaf"))?;
        let listed = leaf.capabilities().extensions();
        Ok(OwnLeaf {
            key: hashes[0],
            is_current: (client.capabilities.extensions().iter()).all(|e| listed.contains(e)),
            kept_keys: hashes.len() - 1,
            keeps_keys: client.keeps_leaf_keys && self.others_take_a_resync(client)?,
            lacks_resync: names(&client.capabilities, EXT_RESYNC) && !lists(leaf, EXT_RESYNC),
        })
    }

    /// Whether this instance has [`QUIET_AT_KEYS`] leaf keys or more. Never
    /// while keeping is switched off.
    fn keeps_many_keys<S: Store>(&self, client: &Client<S>) -> Result<bool> {
        let kept = self.kept_leaf_keys(client)?;
        Ok(kept.is_some_and(|k| k.len() + 1 >= QUIET_AT_KEYS))
    }

    /// The SHA-256 of the `encryption_key` of each leaf this instance has the
    /// private key of: first the one it has now, then, oldest first, those the
    /// group may have instead, because the relay said something else about an
    /// own commit than it did (ADR-014). None of those are kept yet.
    ///
    /// # Errors
    ///
    /// A storage error.
    pub fn leaf_key_hashes<S: Store>(&self, client: &Client<S>) -> Result<Vec<[u8; 32]>> {
        Ok(self.leaf_keys(client)?.map(|k| k.hash).collect())
    }

    /// This instance's own changes that the others haven't been seen to
    /// follow: too few of them have sent anything since. `None` if there is
    /// none, and also while this client keeps no old leaf keys, which it
    /// counts them by.
    ///
    /// # Errors
    ///
    /// A storage error.
    pub fn changes_unseen<S: Store>(&self, client: &Client<S>) -> Result<Option<ChangesUnseen>> {
        let Some(kept) = self.kept_leaf_keys(client)? else {
            return Ok(None);
        };
        let me = self.member_info(self.mls.own_leaf_index())?;
        Ok(kept.unseen(&me, &self.members()?))
    }

    /// Opens an HPKE box sealed to one of the leaves of
    /// [`Group::leaf_key_hashes`], whichever it is.
    ///
    /// # Errors
    ///
    /// [`Error::KemOutputLength`]; [`Error::WelcomeAuth`] if no key opens
    /// it; a storage error.
    pub fn open_sealed_to_leaf<S: Store>(
        &self,
        client: &Client<S>,
        info: &[u8],
        kem_output: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if kem_output.len() != KEM_CIPHERTEXT_LEN {
            return Err(Error::KemOutputLength);
        }
        let sealed = HpkeCiphertext {
            kem_output: kem_output.to_vec().into(),
            ciphertext: ciphertext.to_vec().into(),
        };
        let crypto = client.provider.crypto();
        self.leaf_keys(client)?
            .find_map(|k| {
                guard(|| {
                    crypto
                        .hpke_open(CS.hpke_config(), &sealed, &k.private, info, b"")
                        .map_err(mls)
                })
                .ok()
            })
            .map(Zeroizing::new)
            .ok_or(Error::WelcomeAuth)
    }

    fn leaf_keys<S: Store>(
        &self,
        client: &Client<S>,
    ) -> Result<impl Iterator<Item = leaf_keys::LeafKey> + use<S>> {
        // A removed instance has none, but may wait for a Welcome.
        let now = (self.mls.is_active())
            .then(|| leaf_keys::current(&client.provider, &self.mls))
            .transpose()?;
        let kept = records::kept_leaf_keys(client.provider.records(), self.group_id())?;
        Ok(now.into_iter().chain(kept.into_keys()))
    }

    /// The kept keys, or `None` if this client keeps none: then they are not
    /// even read, so that they can't stop a merge.
    fn kept_leaf_keys<S: Store>(&self, client: &Client<S>) -> Result<Option<KeptKeys>> {
        client
            .keeps_leaf_keys
            .then(|| records::kept_leaf_keys(client.provider.records(), self.group_id()))
            .transpose()
    }

    /// Whether every other leaf lists `ac_resync` in one of the views that a
    /// request may go by: that before the pending commit, the one after it, or
    /// one kept of an earlier epoch. Otherwise this instance couldn't ask for its
    /// way back, and an old key would be of no use. One is enough: the commit may
    /// reach nobody, and a request goes by the last epoch in which another member
    /// was heard. The own leaf doesn't count: the commit that the relay lies
    /// about may be the one that adds it there.
    fn others_take_a_resync<S: Store>(&self, client: &Client<S>) -> Result<bool> {
        let me = client.instance.mailbox_id();
        if let Some(standing) = self.standing(client)? {
            let mut earlier = standing.views_kept();
            if earlier.any(|v| v.without_resync.iter().all(|m| m.mailbox_id == me)) {
                return Ok(true);
            }
        }
        let mut without: BTreeSet<u32> = (self.members_without_resync()?.iter())
            .map(|m| m.leaf_index)
            .collect();
        without.remove(&self.own_leaf_index());
        if without.is_empty() {
            return Ok(true);
        }
        let Some(staged) = self.mls.pending_commit() else {
            return Ok(false);
        };
        for queued in staged.queued_proposals() {
            match queued.proposal() {
                Proposal::Remove(r) => {
                    without.remove(&r.removed().u32());
                }
                Proposal::Add(a) if !lists(a.key_package().leaf_node(), EXT_RESYNC) => {
                    return Ok(false);
                }
                _ => {}
            }
        }
        Ok(without.is_empty())
    }

    /// Keeps the new leaf key of the pending commit, which is about to be
    /// dropped: the relay may have delivered it.
    fn keep_pending_leaf_key<S: Store>(
        &self,
        client: &Client<S>,
        kept: &mut KeptKeys,
    ) -> Result<()> {
        let staged = self.mls.pending_commit().ok_or(Error::NoPendingCommit)?;
        if !self.others_take_a_resync(client)? {
            return Ok(());
        }
        if let Some(key) = leaf_keys::of_commit(staged)? {
            kept.keep(key, self.epoch() + 1, None);
        }
        Ok(())
    }

    /// The keys to keep once `committer`'s commit of `epoch` is merged, which
    /// drops an own one still pending.
    fn leaf_keys_after<S: Store>(
        &self,
        client: &Client<S>,
        committer: &MemberInfo,
        epoch: u64,
    ) -> Result<Option<KeptKeys>> {
        let mut kept = self.kept_leaf_keys(client)?;
        if let Some(kept) = &mut kept {
            if self.has_pending_commit() {
                self.keep_pending_leaf_key(client, kept)?;
            }
            kept.hear(committer, epoch);
        }
        Ok(kept)
    }

    /// Erases the kept keys the group is seen not to need, or all of them if
    /// this instance is no longer a member, and stores the rest. With them go
    /// the requests that nobody can answer any more. In an unconfirmed group
    /// no key goes: whoever is heard there proves nothing.
    /// `added` are those the commit that made this epoch added.
    fn settle_leaf_keys<S: Store>(
        &self,
        client: &Client<S>,
        kept: Option<KeptKeys>,
        added: &[LeafInfo],
    ) -> Result<()> {
        let mut kept = match kept {
            _ if !self.mls.is_active() => KeptKeys::default(),
            Some(kept) => kept,
            None => return Ok(()),
        };
        let standing = self.standing(client)?;
        let unconfirmed = standing.is_some_and(|s| s.before.is_some());
        // Noted in an unconfirmed group too: it counts once that is confirmed.
        let members = self.members()?;
        for m in &members {
            let is_m = |a: &LeafInfo| a.identity == m.identity && a.instance_id == m.instance_id;
            if added.iter().any(is_m) {
                kept.join(m, self.epoch());
            }
        }
        if unconfirmed {
            kept.forget_gone(&members);
        } else if !kept.is_empty() {
            let k = self
                .policy()?
                .freshness
                .filter(|f| f.interval.is_some())
                .map_or(FOLLOWERS, |f| f.identities);
            let me = self.member_info(self.mls.own_leaf_index())?;
            let k = usize::try_from(k).map_err(|_| Error::Internal("freshness identities"))?;
            kept.erase_followed(&me, &members, k);
        }
        if self.mls.is_active() {
            // As no key goes in an unconfirmed group, neither does a request.
            self.settle_requests(client, &kept)?;
        }
        records::save_kept_leaf_keys(client.provider.records(), self.group_id(), &kept)
    }

    /// `sender` sealed something in `epoch`: it is in this instance's view of
    /// the group, not on a branch of an own commit.
    fn heard<S: Store>(&self, client: &Client<S>, sender: &MemberInfo, epoch: u64) -> Result<()> {
        self.shared(client, epoch)?;
        if let Some(mut kept) = self.kept_leaf_keys(client)?
            && kept.hear(sender, epoch)
        {
            self.settle_leaf_keys(client, Some(kept), &[])?;
        }
        Ok(())
    }

    fn member_info(&self, index: LeafNodeIndex) -> Result<MemberInfo> {
        let leaf = self
            .mls
            .public_group()
            .leaf(index)
            .ok_or(Error::UnknownMember)?;
        Ok(MemberInfo::from_leaf(index.u32(), &validate_leaf(leaf)?))
    }

    /// Whether the leave of `leaving`, together with the leaves already
    /// pending in this epoch, would remove the owner's last instance
    /// (SPEC §9.2). Pending proposals don't outlive their epoch, so these
    /// are all the removals the next commit can carry.
    fn owner_left_without(&self, leaving: LeafNodeIndex) -> Result<bool> {
        let owner = self.policy()?.owner;
        if self.member_info(leaving)?.identity != owner {
            return Ok(false);
        }
        let mut gone = self.stored_leave_leaves();
        gone.insert(leaving.u32());
        Ok(!self
            .members()?
            .iter()
            .any(|m| m.identity == owner && !gone.contains(&m.leaf_index)))
    }

    /// Whether `leaving` is the owner's only instance in the group (pending
    /// leaves not counted): the receiver's check on a leave proposal
    /// (SPEC §9.2). It depends on the membership alone, never on which
    /// other leaves arrived first, so every member decides the same way.
    fn owner_sole_instance(&self, leaving: LeafNodeIndex) -> Result<bool> {
        let owner = self.policy()?.owner;
        let leaving = self.member_info(leaving)?;
        Ok(leaving.identity == owner
            && self
                .members()?
                .iter()
                .all(|m| m.identity != owner || m.leaf_index == leaving.leaf_index))
    }

    /// The leaves whose own Remove proposal (a leave) is stored in this
    /// epoch.
    fn stored_leave_leaves(&self) -> BTreeSet<u32> {
        self.mls
            .pending_proposals()
            .filter_map(|q| match (q.proposal(), q.sender()) {
                (Proposal::Remove(r), Sender::Member(s)) if r.removed() == *s => Some(s.u32()),
                _ => None,
            })
            .collect()
    }

    /// The owner instance whose stored leave the next commit leaves out:
    /// when every instance of the owner has a leave stored (instances that
    /// proposed at once, each before seeing the other's), the one with the
    /// lowest leaf index stays, so the owner keeps an instance (SPEC §9.2).
    /// Every member that stored the same proposals picks the same one,
    /// whatever order they arrived in.
    fn kept_owner_leaf(&self, stored: &BTreeSet<u32>) -> Result<Option<u32>> {
        let owner = self.policy()?.owner;
        let owner_leaves: Vec<u32> = self
            .members()?
            .iter()
            .filter(|m| m.identity == owner)
            .map(|m| m.leaf_index)
            .collect();
        Ok(
            if !owner_leaves.is_empty() && owner_leaves.iter().all(|l| stored.contains(l)) {
                owner_leaves.into_iter().min()
            } else {
                None
            },
        )
    }

    /// The leaves whose stored leave the next commit carries: every stored
    /// leave but the one [`Group::kept_owner_leaf`] leaves out.
    fn pending_leave_leaves(&self) -> Result<BTreeSet<u32>> {
        let mut leaving = self.stored_leave_leaves();
        if let Some(kept) = self.kept_owner_leaf(&leaving)? {
            leaving.remove(&kept);
        }
        Ok(leaving)
    }

    /// Before any commit of this instance: which stored leave to leave out
    /// of it, and a refusal if the commit would carry this instance's own
    /// leave (no member commits its own removal).
    fn leaves_for_commit(&self) -> Result<Option<u32>> {
        let stored = self.stored_leave_leaves();
        let kept = self.kept_owner_leaf(&stored)?;
        let own = self.own_leaf_index();
        if stored.contains(&own) && kept != Some(own) {
            return Err(Error::NotPermitted(OWN_LEAVE_PENDING));
        }
        Ok(kept)
    }

    /// The members whose leave is pending in this epoch (SPEC §9.2), in
    /// leaf order: the leaves the next commit of any member carries, this
    /// instance's own included. That is every stored leave proposal, except
    /// that when every instance of the owner has proposed a leave (at once,
    /// each before seeing the others'), the instance with the lowest leaf
    /// index stays and its leave is left out. Members that stored the same
    /// proposals get the same list, in whatever order they arrived.
    /// Proposals don't outlive their epoch: a commit that doesn't carry a
    /// leave drops it, and that member proposes again if it still means to
    /// leave.
    ///
    /// # Errors
    ///
    /// A validation error if a stored leaf is broken.
    pub fn pending_leaves(&self) -> Result<Vec<MemberInfo>> {
        self.pending_leave_leaves()?
            .into_iter()
            .map(|leaf| self.member_info(LeafNodeIndex::new(leaf)))
            .collect()
    }

    fn check_all_leaves(&self, policy: &GroupPolicy) -> Result<()> {
        let members = self.members()?;
        if members.len() > usize::try_from(policy.max_members).unwrap_or(usize::MAX) {
            return Err(Error::InvalidGroupContext("group exceeds max_members"));
        }
        check_unique_instances(&members, &BTreeSet::new(), None, &[])
            .map_err(|_| Error::InvalidGroupContext(REPEATED_INSTANCE))
    }

    /// A replayed knock join (a journal entry not consumed yet): the
    /// group's name and creator are the listing's, and the listed identity
    /// is a member. Later commits may have changed the rest.
    fn check_knock_replay(&self, expected: &KnockExpectation) -> Result<()> {
        let meta = self.meta()?;
        if meta.name != expected.name {
            return Err(Error::KnockWelcome("name"));
        }
        if meta.created_by != expected.identity {
            return Err(Error::KnockWelcome("created_by"));
        }
        if !self
            .members()?
            .iter()
            .any(|m| m.identity == expected.identity)
        {
            return Err(Error::KnockWelcome(
                "the other member is not the listed identity",
            ));
        }
        Ok(())
    }

    /// SPEC §6.6.5: exactly two leaves, this instance's own and one of
    /// `listed` (each validated by [`Group::members`], certificate
    /// included).
    fn check_knock_members(&self, me: &str, listed: &str) -> Result<()> {
        let members = self.members()?;
        let own = self.own_leaf_index();
        if members.len() != 2 {
            return Err(Error::KnockWelcome("not exactly two members"));
        }
        let ok = members.iter().all(|m| {
            if m.leaf_index == own {
                m.identity == me
            } else {
                m.identity == listed
            }
        });
        if !ok {
            return Err(Error::KnockWelcome(
                "the other member is not the listed identity",
            ));
        }
        Ok(())
    }

    fn ready(&self) -> Result<()> {
        if !self.mls.is_active() {
            return Err(Error::NotMember);
        }
        if self.has_pending_commit() {
            return Err(Error::CommitPending);
        }
        Ok(())
    }

    fn set_padding<S: Store>(&mut self, client: &Client<S>, padding: usize) -> Result<()> {
        if self.mls.configuration().padding_size() != padding {
            self.mls
                .set_configuration(
                    client.provider.storage(),
                    &join_config_with_padding(padding),
                )
                .map_err(storage)?;
        }
        Ok(())
    }

    /// Handshake messages are not bucketed; reset any application padding.
    fn handshake_padding<S: Store>(&mut self, client: &Client<S>) -> Result<()> {
        self.set_padding(client, 0)
    }

    /// Checks a staged commit against SPEC §3.1/§3.3 and the policy in force
    /// (§9.2) before it is merged.
    /// The committer's leaf as the commit's update path leaves it, checked:
    /// the same identity and the same instance certificate, which is fixed
    /// for a leaf's life (SPEC §9.2), so an update can't take another
    /// instance's id.
    fn updated_leaf(
        &self,
        staged: &StagedCommit,
        committer: &MemberInfo,
    ) -> Result<Option<(u32, LeafInfo)>> {
        let Some(leaf) = staged.update_path_leaf_node() else {
            return Ok(None);
        };
        let info = validate_leaf(leaf)?;
        if info.identity != committer.identity {
            return Err(Error::CredentialMismatch("committer changed its identity"));
        }
        let current = self
            .mls
            .public_group()
            .leaf(LeafNodeIndex::new(committer.leaf_index))
            .ok_or(Error::UnknownMember)?;
        if instance_cert_bytes(leaf) != instance_cert_bytes(current) {
            return Err(Error::Unauthorized(FIXED_CERT));
        }
        // Otherwise one member could turn off for all what every one can do.
        for ext in KEPT_CAPABILITIES {
            if !lists(leaf, ext) && self.without_capability(ext)?.is_empty() {
                return Err(Error::Unauthorized("an update drops a capability"));
            }
        }
        Ok(Some((committer.leaf_index, info)))
    }

    /// The members whose leaves don't list the extension type `ext`.
    fn without_capability(&self, ext: u16) -> Result<Vec<MemberInfo>> {
        let tree = self.mls.public_group();
        let mut members = self.members()?;
        members.retain(|m| {
            tree.leaf(LeafNodeIndex::new(m.leaf_index))
                .is_none_or(|leaf| !lists(leaf, ext))
        });
        Ok(members)
    }

    /// The members that can't open sealed succession votes. While there is
    /// one, a succession commit carries them readable, and the relay can read
    /// them (SPEC §9.2).
    ///
    /// # Errors
    ///
    /// As [`Group::members`].
    pub fn members_without_sealed_votes(&self) -> Result<Vec<MemberInfo>> {
        self.without_capability(EXT_SEALED_VOTES)
    }

    /// Whether `identity` is a member, and each of its instances here says
    /// that it runs in a browser. Such a member can't do what an owner has to
    /// (ADR-011 §7). It is the member's own claim, and no commit is refused
    /// for it.
    ///
    /// # Errors
    ///
    /// As [`Group::members`].
    pub fn only_in_browsers(&self, identity: &str) -> Result<bool> {
        let its = |members: Vec<MemberInfo>| members.iter().any(|m| m.identity == identity);
        Ok(its(self.members()?) && !its(self.without_capability(EXT_BROWSER)?))
    }

    /// `MLS-Exporter(label, group_id, 32)` of the current epoch.
    fn epoch_key<S: Store>(&self, client: &Client<S>, label: &str) -> Result<EpochKey> {
        let secret = self
            .mls
            .export_secret(client.provider.crypto(), label, self.group_id(), 32)
            .map_err(mls)?;
        let bytes = secret
            .as_slice()
            .try_into()
            .map_err(|_| Error::Internal("exported secret"))?;
        Ok(EpochKey::new(bytes))
    }

    fn group_id_16(&self) -> Result<&[u8; 16]> {
        self.group_id()
            .try_into()
            .map_err(|_| Error::Internal("group id"))
    }

    /// The `authenticated_data` of a succession commit made in this epoch:
    /// `votes` sealed if every leaf lists that it can open them, else
    /// readable.
    fn votes_aad<S: Store>(&self, client: &Client<S>, votes: &[u8]) -> Result<Vec<u8>> {
        if !self.members_without_sealed_votes()?.is_empty() {
            return commit_aad(&CommitAad::Votes(votes.to_vec()));
        }
        let key = self.epoch_key(client, VOTES_LABEL)?;
        let sealed = seal_votes(client.rng(), &key, self.group_id_16()?, self.epoch(), votes)?;
        commit_aad(&CommitAad::SealedVotes(sealed))
    }

    /// The votes in a succession commit's `authenticated_data` (SPEC §9.2). Which of the two forms they must have follows from
    /// the leaves of the epoch the commit is made in, so every member decides
    /// alike, and nobody can choose the readable one.
    fn succession_facts<S: Store>(
        &self,
        client: &Client<S>,
        carried: CommitAad,
    ) -> Result<SuccessionFacts> {
        let must_seal = self.members_without_sealed_votes()?.is_empty();
        let json = match carried {
            CommitAad::Votes(json) if !must_seal => Zeroizing::new(json),
            CommitAad::SealedVotes(sealed) if must_seal => {
                let key = self.epoch_key(client, VOTES_LABEL)?;
                open_votes(&key, self.group_id_16()?, self.epoch(), &sealed)?
            }
            _ => return Err(Error::Unauthorized("form of the succession votes")),
        };
        let votes = SuccessionVotes::from_json(&json)
            .map_err(|_| Error::Unauthorized("succession votes"))?;
        Ok(SuccessionFacts {
            votes,
            group_id: self.group_id().to_vec(),
        })
    }

    /// What a commit carries in its `authenticated_data`: the request to come
    /// back that it answers (SPEC §9.6), or succession votes (§9.2).
    fn carried<S: Store>(
        &self,
        client: &Client<S>,
        aad: &[u8],
    ) -> Result<(Option<ResyncRequest>, Option<SuccessionFacts>)> {
        if let Some(sealed) = parse_resync_aad(aad)? {
            return Ok((Some(self.open_answered(client, &sealed)?), None));
        }
        let votes = parse_commit_aad(aad)?;
        let succession = votes.map(|v| self.succession_facts(client, v));
        Ok((None, succession.transpose()?))
    }

    fn inspect_commit<S: Store>(
        &self,
        client: &Client<S>,
        staged: &StagedCommit,
        committer: LeafNodeIndex,
        aad: &[u8],
    ) -> Result<Inspection> {
        let current = check_group_context(self.mls.extensions())?;
        let (request, succession) = self.carried(client, aad)?;
        let committer = self.member_info(committer)?;
        let mut added = Vec::new();
        let mut added_refs = Vec::new();
        let mut removals = Vec::new();
        let mut removed = Vec::new();
        let mut left = Vec::new();
        let mut new_ctx = None;
        for queued in staged.queued_proposals() {
            match queued.proposal() {
                Proposal::Add(add) => {
                    let kp = add.key_package();
                    if kp.hpke_init_key().as_slice().len() != crate::mls::HPKE_PUBLIC_KEY_LEN {
                        return Err(Error::HpkeKeyLength);
                    }
                    added.push(validate_leaf(kp.leaf_node())?);
                    let kp_ref = key_package_ref(client, kp)?;
                    if records::key_package_used(client.provider.records(), &kp_ref)? {
                        return Err(Error::Unauthorized("key package already used"));
                    }
                    added_refs.push(kp_ref);
                }
                Proposal::Remove(remove) => {
                    let index = remove.removed();
                    let member = self.member_info(index)?;
                    let self_proposed = matches!(queued.sender(), Sender::Member(s) if *s == index);
                    removals.push(Removal {
                        identity: member.identity.clone(),
                        self_proposed,
                    });
                    if self_proposed {
                        left.push(member.clone());
                    }
                    removed.push(member);
                }
                Proposal::GroupContextExtensions(gce) => {
                    if new_ctx.is_some() {
                        return Err(Error::Unauthorized("duplicate GroupContextExtensions"));
                    }
                    let ctx = check_group_context(gce.extensions())?;
                    if ctx.meta_bytes != current.meta_bytes {
                        return Err(Error::Unauthorized("ac_group_meta is immutable"));
                    }
                    // One accepted encoding per policy in a commit. Older
                    // encodings (no `floor_pinned`) are only read where they
                    // already are: a stored context or a Welcome.
                    if ctx.policy.to_json()? != ctx.policy_bytes {
                        return Err(Error::InvalidGroupContext("policy not in canonical form"));
                    }
                    new_ctx = Some(ctx);
                }
                _ => return Err(Error::Unauthorized("proposal type not allowed in v0")),
            }
        }
        let updated = self.updated_leaf(staged, &committer)?;
        self.check_new_tree(client, staged)?;
        let removed_leaves: BTreeSet<u32> = removed.iter().map(|m| m.leaf_index).collect();
        let members = self.members()?;
        check_unique_instances(&members, &removed_leaves, updated.as_ref(), &added)?;
        let (identities_before, identities_kept) = identities_kept(&members, &removed_leaves);
        let mut identities_after = identities_kept.clone();
        identities_after.extend(added.iter().map(|a| a.identity.clone()));
        let new_policy = new_ctx.map(|c| c.policy);
        let voters = voters_of(succession.as_ref());
        let policy_change = new_policy
            .as_ref()
            .filter(|p| **p != current.policy)
            .map(|p| (current.policy.clone(), p.clone()));
        let facts = CommitFacts {
            committer: committer.identity.clone(),
            adds: added.iter().map(|a| a.identity.clone()).collect(),
            removes: removals,
            new_policy,
            identities_before,
            members_after: members.len() + added.len() - removed_leaves.len(),
            identities_after,
            identities_kept,
            succession,
            resync: request.is_some(),
        };
        authorize(&current.policy, &facts)?;
        if let Some(request) = &request {
            self.check_answer(staged, &committer, request)?;
        }
        if let Some(p) = &facts.new_policy {
            check_anchor(p, self.group_id())?;
        }
        let resync = request.map(|r| r.digest());
        let own_request = self.made_request(client, resync.as_ref())?;
        Ok(Inspection {
            committer,
            added,
            added_refs,
            removed,
            left,
            policy_change,
            resync,
            own_request,
            voters,
            leaf_kept: staged.update_path_leaf_node().is_none(),
        })
    }

    /// The key lengths in the tree that a commit leads to (SPEC §3.1).
    fn check_new_tree<S: Store>(&self, client: &Client<S>, staged: &StagedCommit) -> Result<()> {
        let tree = staged
            .export_ratchet_tree(client.provider.crypto(), self.mls.export_ratchet_tree())
            .map_err(mls)?;
        let Some(tree) = tree else { return Ok(()) };
        check_tree_keys(
            tree.leaves()
                .filter_map(|l| l.tls_serialize_detached().ok()),
            tree.parents()
                .filter_map(|p| p.tls_serialize_detached().ok()),
        )
    }

    fn summary(
        &self,
        inspection: Inspection,
        discarded_own_pending: bool,
    ) -> Result<CommitSummary> {
        let members = self.members().unwrap_or_default();
        let (mut inspected_added, mut removed) = (inspection.added, inspection.removed);
        let resynced = match inspection.resync {
            Some(request) => {
                inspected_added.clear();
                let member = removed.pop().ok_or(Error::Internal("nobody came back"))?;
                let new = (members.iter()).find(|m| m.mailbox_id == member.mailbox_id);
                let new_leaf_index = new.filter(|_| self.is_active()).map(|m| m.leaf_index);
                Some(ResyncedMember {
                    member,
                    new_leaf_index,
                    request: request.to_vec(),
                    own_request: inspection.own_request,
                })
            }
            None => None,
        };
        let added = inspected_added
            .iter()
            .map(|a| {
                members
                    .iter()
                    .find(|m| leaf_mailbox(a) == m.mailbox_id)
                    .cloned()
                    .ok_or(Error::Internal("added member missing after merge"))
            })
            .collect::<Result<_>>()?;
        let (previous_policy, policy) = inspection.policy_change.unzip();
        Ok(CommitSummary {
            epoch: self.epoch(),
            committer: inspection.committer,
            added,
            removed,
            left: inspection.left,
            policy_changed: policy.is_some(),
            previous_policy,
            policy,
            voters: inspection.voters,
            resynced,
            leaf_kept: inspection.leaf_kept,
            discarded_own_pending,
        })
    }

    fn finish_commit<S: Store>(
        &mut self,
        client: &Client<S>,
        bundle: &openmls::prelude::CommitMessageBundle,
        wrap: Option<WelcomeWrap<'_>>,
        aad: &[u8],
    ) -> Result<CommitOut> {
        let epoch = self.epoch();
        let staged = self
            .mls
            .pending_commit()
            .ok_or(Error::Internal("staged commit missing"))?;
        let inspection = match self
            .inspect_commit(client, staged, self.mls.own_leaf_index(), aad)
            .and_then(|i| self.check_not_reserved(client, &i).map(|()| i))
        {
            Ok(i) => i,
            Err(e) => {
                self.mls
                    .clear_pending_commit(client.provider.storage())
                    .map_err(storage)?;
                return Err(e);
            }
        };
        let built = (|| {
            let welcome = match (wrap, bundle.to_welcome_msg()) {
                (Some(wrap), Some(w)) => Some(wrap.wrap(client.rng(), &wire(&w)?)?),
                _ => None,
            };
            let commit = wire(bundle.commit())?;
            let msg_id = b64(&client.rng().array::<16>()?);
            let mut own = OwnCommits::load(client.provider.records(), self.group_id(), epoch)?;
            let hash = wire_hash(&commit);
            own.pending = Some(PendingRecord {
                msg_id: msg_id.clone(),
                hash: hash.clone(),
                aad: b64(aad),
                refused: false,
            });
            own.save(client.provider.records(), self.group_id())?;
            self.stand(client, |s| s.last_sent = s.last_sent.max(epoch))?;
            records::reserve_key_packages(
                client.provider.records(),
                &inspection.added_refs,
                &records::Reservation {
                    group_id: self.group_id().to_vec(),
                    hash,
                },
            )?;
            Ok((welcome, commit, msg_id))
        })();
        let (welcome, commit, msg_id) = match built {
            Ok(b) => b,
            Err(e) => {
                self.mls
                    .clear_pending_commit(client.provider.storage())
                    .map_err(storage)?;
                return Err(e);
            }
        };
        Ok(CommitOut {
            commit,
            msg_id,
            epoch,
            routing: Routing {
                add: inspection.added.iter().map(leaf_mailbox).collect(),
                remove: inspection
                    .removed
                    .iter()
                    .map(|m| m.mailbox_id.clone())
                    .collect(),
            },
            welcome,
        })
    }

    /// SPEC §6.2 "KeyPackage reuse": a KeyPackage that another group's
    /// pending own commit Adds can't be Added here until that commit merges
    /// (it is then used) or is dropped. A reservation counts only while its
    /// commit is still that group's pending one.
    fn check_not_reserved<S: Store>(&self, client: &Client<S>, i: &Inspection) -> Result<()> {
        for kp_ref in &i.added_refs {
            let Some(r) = records::key_package_reservation(client.provider.records(), kp_ref)?
            else {
                continue;
            };
            if r.group_id == self.group_id() {
                continue;
            }
            let Some(other) =
                MlsGroup::load(client.provider.storage(), &GroupId::from_slice(&r.group_id))
                    .map_err(storage)?
            else {
                continue;
            };
            if other.pending_commit().is_none() {
                continue;
            }
            let own = OwnCommits::load(
                client.provider.records(),
                &r.group_id,
                other.epoch().as_u64(),
            )?;
            if own.pending.is_some_and(|p| p.hash == r.hash) {
                return Err(Error::KeyPackageReused);
            }
        }
        Ok(())
    }

    fn add_member_inner<S: Store>(
        &mut self,
        client: &Client<S>,
        request: &VerifiedJoinRequest,
        invite: &Invite,
        switch_floor: bool,
    ) -> Result<CommitOut> {
        if request.invite_id != *invite.secret().id() {
            return Err(Error::InviteMismatch);
        }
        if invite.is_expired(client.clock()) {
            return Err(Error::InviteExpired);
        }
        if records::key_package_used(
            client.provider.records(),
            &key_package_ref(client, &request.key_package)?,
        )? {
            return Err(Error::KeyPackageReused);
        }
        client.check_lasts(&request.key_package)?;
        let ctx = check_group_context(self.mls.extensions())?;
        let me = client.instance.identity();
        if request.info.identity != me && !ctx.policy.may_invite(me) {
            return Err(Error::NotPermitted("this identity may not invite"));
        }
        // SPEC §9.1 counts identities, before the commit and after it; the
        // commit also carries the leaves pending in this epoch.
        let members = self.members()?;
        let leaving = self.pending_leave_leaves()?;
        let before: BTreeSet<&str> = members.iter().map(|m| m.identity.as_str()).collect();
        let mut after: BTreeSet<&str> = members
            .iter()
            .filter(|m| !leaving.contains(&m.leaf_index))
            .map(|m| m.identity.as_str())
            .collect();
        after.insert(request.info.identity.as_str());
        let switched = (switch_floor
            && ctx.policy.floor == Floor::Free
            && !ctx.policy.floor_pinned
            && before.len() <= 2
            && after.len() > 2)
            .then(|| GroupPolicy {
                floor: Floor::Mention,
                ..ctx.policy.clone()
            });
        let gce = self.commit_gce(client, switched)?;
        let key_package = request.key_package.clone();
        let renews = !self.keeps_many_keys(client)?;
        guard(|| {
            commit!(
                self,
                client,
                Some(WelcomeWrap::Invite(invite)),
                renews: renews,
                |b| with_gce!(b.propose_adds([key_package]), gce)
            )
        })
    }

    fn add_knocker_inner<S: Store>(
        &mut self,
        client: &Client<S>,
        knock: &VerifiedKnock,
    ) -> Result<CommitOut> {
        let now = client.now();
        if now > knock.knock().lapses_at() {
            return Err(Error::InvalidKnock("lapsed"));
        }
        if knock.knock().ts > now.saturating_add(KNOCK_FUTURE_SECS) {
            return Err(Error::InvalidKnock("ts out of range"));
        }
        let me = client.instance.identity();
        if knock.identity() == me {
            return Err(Error::NotPermitted("a knock from this identity"));
        }
        if records::key_package_used(client.provider.records(), knock.key_package_ref())? {
            return Err(Error::KeyPackageReused);
        }
        client.check_lasts(knock.key_package())?;
        let ctx = check_group_context(self.mls.extensions())?;
        if ctx.policy.owner != me || ctx.meta.created_by != me {
            return Err(Error::NotPermitted(
                "not a group this identity created and owns",
            ));
        }
        if ctx.policy.floor != Floor::Free {
            return Err(Error::NotPermitted("the floor is not free"));
        }
        if ctx.policy.floor_pinned {
            return Err(Error::NotPermitted("the floor is pinned"));
        }
        if !roles_only_for(&ctx.policy, me) {
            return Err(Error::NotPermitted("roles for another identity"));
        }
        if ctx.policy.succession.is_some() {
            return Err(Error::NotPermitted("succession is set"));
        }
        if self.mls.members().count() != 1 || self.epoch() != 0 {
            return Err(Error::NotPermitted("not a fresh group"));
        }
        let key_package = knock.key_package().clone();
        guard(|| {
            commit!(
                self,
                client,
                Some(WelcomeWrap::Knock(knock.secret())),
                |b| b.propose_adds([key_package])
            )
        })
    }

    /// [`Group::add_knocker`] without its checks, adding the KeyPackages of
    /// `extra` knocks too: the Welcomes a broken (or malicious) owner could
    /// send, which a knocker must refuse (SPEC §6.6.5). **Tests only**: it
    /// changes nothing a knocker accepts, since a knocker checks every
    /// Welcome whoever built it. Only with the `test-hooks` feature, which
    /// release builds leave off.
    ///
    /// # Errors
    ///
    /// [`Error::CommitPending`], or an MLS error.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn add_knocker_unchecked<S: Store>(
        &mut self,
        client: &Client<S>,
        knock: &VerifiedKnock,
        extra: &[&VerifiedKnock],
    ) -> Result<CommitOut> {
        let adds: Vec<KeyPackage> = std::iter::once(knock)
            .chain(extra.iter().copied())
            .map(|k| k.key_package().clone())
            .collect();
        commit!(
            self,
            client,
            Some(WelcomeWrap::Knock(knock.secret())),
            |b| b.propose_adds(adds)
        )
    }

    /// The policy without the roles of `gone`, if it has no instance, and of
    /// every identity that loses its last one with the leaves in `removed`
    /// and the pending leaves; `None` if there are none, or this instance
    /// isn't the owner's, who alone may change them. Any other identity
    /// without an instance keeps its role: the owner may name a moderator
    /// that hasn't joined yet.
    fn roles_dropped<S: Store>(
        &self,
        client: &Client<S>,
        removed: &BTreeSet<u32>,
        gone: Option<&str>,
    ) -> Result<Option<GroupPolicy>> {
        let current = self.policy()?;
        if current.role_of(client.instance.identity()) != Role::Owner {
            return Ok(None);
        }
        let leaving = self.pending_leave_leaves()?;
        let (go, stay): (Vec<MemberInfo>, Vec<MemberInfo>) = self
            .members()?
            .into_iter()
            .partition(|m| removed.contains(&m.leaf_index) || leaving.contains(&m.leaf_index));
        let keeps = |identity: &str| {
            stay.iter().any(|m| m.identity == identity)
                || !(gone == Some(identity) || go.iter().any(|m| m.identity == identity))
        };
        let mut new = current.clone();
        new.admins.retain(|a| keeps(a));
        new.floor_moderator = new.floor_moderator.filter(|m| keeps(m));
        Ok((new != current).then_some(new))
    }

    fn remove_inner<S: Store>(
        &mut self,
        client: &Client<S>,
        identity: &str,
        drop_roles: bool,
    ) -> Result<CommitOut> {
        let own = self.mls.own_leaf_index();
        let leaves: Vec<LeafNodeIndex> = self
            .members()?
            .into_iter()
            .filter(|m| m.identity == identity && m.leaf_index != own.u32())
            .map(|m| LeafNodeIndex::new(m.leaf_index))
            .collect();
        let policy = self.policy()?;
        let me = client.instance.identity();
        if leaves.is_empty() {
            // Gone already, by another commit: its role may be left.
            let holds = policy.admins.iter().any(|a| a == identity)
                || policy.floor_moderator.as_deref() == Some(identity);
            if !(drop_roles && holds && policy.role_of(me) == Role::Owner) || identity == me {
                return Err(Error::UnknownMember);
            }
        }
        let new = if drop_roles {
            self.roles_dropped(
                client,
                &leaves.iter().map(LeafNodeIndex::u32).collect(),
                Some(identity),
            )?
        } else {
            None
        };
        // A leaf whose leave is pending goes by that proposal, which the
        // commit carries anyway, so every member reports it as a leave.
        let leaving = self.pending_leave_leaves()?;
        let leaves: Vec<LeafNodeIndex> = leaves
            .into_iter()
            .filter(|l| !leaving.contains(&l.u32()))
            .collect();
        if identity != me && !leaves.is_empty() && !policy.may_remove(me) {
            return Err(Error::NotPermitted("this identity may not remove members"));
        }
        let gce = self.commit_gce(client, new)?;
        let out = commit!(self, client, None, |b| with_gce!(
            b.propose_removals(leaves),
            gce
        ))?;
        self.note_inner(client, identity, None)?;
        Ok(out)
    }

    fn remove_instances_inner<S: Store>(
        &mut self,
        client: &Client<S>,
        leaves: &[u32],
        drop_roles: bool,
    ) -> Result<CommitOut> {
        let wanted: BTreeSet<u32> = leaves.iter().copied().collect();
        if wanted.is_empty() {
            return Err(Error::UnknownMember);
        }
        if wanted.contains(&self.own_leaf_index()) {
            return Err(Error::NotPermitted(
                "this instance's own leaf: propose a leave instead",
            ));
        }
        let members = self.members()?;
        let targets = wanted
            .iter()
            .map(|l| {
                members
                    .iter()
                    .find(|m| m.leaf_index == *l)
                    .ok_or(Error::UnknownMember)
            })
            .collect::<Result<Vec<_>>>()?;
        // A leaf whose leave is pending goes by that proposal (see
        // `remove_inner`); only the others need the permission.
        let leaving = self.pending_leave_leaves()?;
        let targets: Vec<&MemberInfo> = targets
            .into_iter()
            .filter(|m| !leaving.contains(&m.leaf_index))
            .collect();
        let policy = self.policy()?;
        let me = client.instance.identity();
        if targets.iter().any(|m| m.identity != me) {
            if !policy.may_remove(me) {
                return Err(Error::NotPermitted("this identity may not remove members"));
            }
            if me != policy.owner && targets.iter().any(|m| m.identity == policy.owner) {
                return Err(Error::NotPermitted("only the owner may remove the owner"));
            }
        }
        let by_value: Vec<LeafNodeIndex> = targets
            .iter()
            .map(|m| LeafNodeIndex::new(m.leaf_index))
            .collect();
        let new = if drop_roles {
            self.roles_dropped(client, &wanted, None)?
        } else {
            None
        };
        let gce = self.commit_gce(client, new)?;
        let out = commit!(self, client, None, |b| with_gce!(
            b.propose_removals(by_value),
            gce
        ))?;
        for m in members.iter().filter(|m| wanted.contains(&m.leaf_index)) {
            let one = std::slice::from_ref(&m.mailbox_id);
            self.note_inner(client, &m.identity, Some(one))?;
        }
        Ok(out)
    }

    /// Builds, sends and merges a commit with these proposals, skipping
    /// every check of this crate: what a broken or malicious member could
    /// commit, which every other member must reject (SPEC §9.2). `adds` are
    /// KeyPackages (TLS bytes), checked only by OpenMLS; `remove_leaves` are
    /// leaf indices; with `meta` or `policy` (raw bytes, not checked), the
    /// commit carries a GroupContextExtensions proposal with them, and the
    /// current values for the one not given. There is no Welcome.
    ///
    /// The commit is merged at once, as if the relay had accepted it, so
    /// this instance moves to the next epoch alone when the others reject
    /// it; its fan-out copy is then an echo, and a later `accepted` finds
    /// no pending commit. **Tests only**: only with the `test-hooks`
    /// feature, which release builds leave off.
    ///
    /// # Errors
    ///
    /// [`Error::CommitPending`], [`Error::InvalidKeyPackage`], or an MLS
    /// error.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn commit_unchecked<S: Store>(
        &mut self,
        client: &Client<S>,
        adds: &[Vec<u8>],
        remove_leaves: &[u32],
        meta: Option<&[u8]>,
        policy: Option<&[u8]>,
    ) -> Result<CommitOut> {
        self.atomically(client, |g| {
            g.commit_unchecked_inner(client, adds, remove_leaves, meta, policy)
        })
    }

    /// [`Group::commit_unchecked`] with `votes_json` as the commit's
    /// `ac_succession_votes` (a succession commit no core check stood
    /// behind). **Tests only**: only with the `test-hooks` feature.
    ///
    /// # Errors
    ///
    /// As [`Group::commit_unchecked`].
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn commit_unchecked_with_votes<S: Store>(
        &mut self,
        client: &Client<S>,
        votes_json: &[u8],
        remove_leaves: &[u32],
        policy: Option<&[u8]>,
    ) -> Result<CommitOut> {
        let aad = self.votes_aad(client, votes_json)?;
        self.mls.set_aad(aad);
        let out = self.commit_unchecked(client, &[], remove_leaves, None, policy);
        self.mls.set_aad(Vec::new());
        out
    }

    #[cfg(any(test, feature = "test-hooks"))]
    fn commit_unchecked_inner<S: Store>(
        &mut self,
        client: &Client<S>,
        adds: &[Vec<u8>],
        remove_leaves: &[u32],
        meta: Option<&[u8]>,
        policy: Option<&[u8]>,
    ) -> Result<CommitOut> {
        use openmls::prelude::{KeyPackageIn, ProtocolVersion};
        self.ready()?;
        self.handshake_padding(client)?;
        let key_packages = adds
            .iter()
            .map(|bytes| {
                KeyPackageIn::tls_deserialize_exact(bytes.as_slice())
                    .map_err(|_| Error::InvalidKeyPackage("encoding"))?
                    .validate(client.provider.crypto(), ProtocolVersion::Mls10)
                    .map_err(|_| Error::InvalidKeyPackage("signature or lifetime"))
            })
            .collect::<Result<Vec<_>>>()?;
        let gce = if meta.is_some() || policy.is_some() {
            let ctx = check_group_context(self.mls.extensions())?;
            let current = ctx.policy.to_json()?;
            Some(group_context_extensions(
                meta.unwrap_or(&ctx.meta_bytes),
                policy.unwrap_or(&current),
            )?)
        } else {
            None
        };
        let routing = Routing {
            add: key_packages
                .iter()
                .map(|kp| crate::identity::mailbox_id(kp.leaf_node().signature_key().as_slice()))
                .collect(),
            remove: remove_leaves
                .iter()
                .filter_map(|l| self.member_info(LeafNodeIndex::new(*l)).ok())
                .map(|m| m.mailbox_id)
                .collect(),
        };
        let epoch = self.epoch();
        let previous = self.before_merge(client)?;
        let signer = client.signer();
        let b = self
            .mls
            .commit_builder()
            .propose_adds(key_packages)
            .propose_removals(remove_leaves.iter().map(|l| LeafNodeIndex::new(*l)));
        let b = match gce {
            Some(exts) => b.propose_group_context_extensions(exts).map_err(mls)?,
            None => b,
        };
        let bundle = guard(|| {
            b.load_psks(client.provider.storage())
                .map_err(mls)?
                .build(
                    client.provider.rand(),
                    client.provider.crypto(),
                    &signer,
                    |_| true,
                )
                .map_err(mls)?
                .stage_commit(&client.provider)
                .map_err(mls)
        })?;
        let commit = wire(bundle.commit())?;
        self.mls
            .merge_pending_commit(&client.provider)
            .map_err(mls)?;
        previous.save(client.provider.records(), self.group_id())?;
        OwnCommits {
            epoch: self.epoch(),
            confirmed: Some(wire_hash(&commit)),
            ..OwnCommits::default()
        }
        .save(client.provider.records(), self.group_id())?;
        Ok(CommitOut {
            commit,
            msg_id: b64(&client.rng().array::<16>()?),
            epoch,
            routing,
            welcome: None,
        })
    }

    fn update_inner<S: Store>(&mut self, client: &Client<S>) -> Result<CommitOut> {
        let gce = self.commit_gce(client, None)?;
        commit!(self, client, None, |b| with_gce!(b, gce))
    }

    fn set_policy_inner<S: Store>(
        &mut self,
        client: &Client<S>,
        policy: &GroupPolicy,
    ) -> Result<CommitOut> {
        policy.validate_to_write()?;
        let gce = self.commit_gce(client, Some(policy.clone()))?;
        commit!(self, client, None, |b| with_gce!(b, gce))
    }

    fn present_inner<S: Store>(&mut self, client: &Client<S>) -> Result<CommitOut> {
        let policy = self.policy()?;
        if policy.role_of(client.instance.identity()) != Role::Owner {
            return Err(Error::NotPermitted(
                "only the owner commits a present commit",
            ));
        }
        if policy.succession.is_none() {
            return Err(Error::NotPermitted("succession is off"));
        }
        let gce = self.commit_gce(client, None)?;
        commit!(self, client, None, |b| with_gce!(b, gce))
    }

    fn withdraw_votes_inner<S: Store>(&mut self, client: &Client<S>) -> Result<CommitOut> {
        let policy = self.policy()?;
        let me = client.instance.identity();
        if policy.role_of(me) != Role::Admin {
            return Err(Error::NotPermitted("only an admin withdraws votes"));
        }
        if policy.succession.is_none() {
            return Err(Error::NotPermitted("succession is off"));
        }
        let withdrawn = policy.withdrawn(me);
        let gce = Some(self.context_extensions(&withdrawn)?);
        commit!(self, client, None, |b| with_gce!(b, gce))
    }

    /// The policy a commit of this instance sets, given the change `new` it
    /// makes (if any): an owner commit raises `succession_round` by one
    /// whenever succession is set in the policy in force or in `new`
    /// (SPEC §9.2), so it always sets one then, and leaves `vote_seq` as it is
    /// (SPEC §9.1). Any other commit sets `new`.
    fn commit_policy<S: Store>(
        &self,
        client: &Client<S>,
        new: Option<GroupPolicy>,
    ) -> Result<Option<GroupPolicy>> {
        let current = self.policy()?;
        let owner = current.role_of(client.instance.identity()) == Role::Owner;
        let on =
            current.succession.is_some() || new.as_ref().is_some_and(|p| p.succession.is_some());
        if !(owner && on) {
            return Ok(new);
        }
        let round = current.succession_round + 1;
        Ok(Some(GroupPolicy {
            succession_round: round,
            ..new.unwrap_or(current)
        }))
    }

    /// [`Self::commit_policy`] as the GroupContextExtensions proposal's
    /// extensions.
    fn commit_gce<S: Store>(
        &self,
        client: &Client<S>,
        new: Option<GroupPolicy>,
    ) -> Result<Option<openmls::prelude::Extensions<openmls::prelude::GroupContext>>> {
        self.commit_policy(client, new)?
            .map(|p| self.context_extensions(&p))
            .transpose()
    }

    /// The group context's extensions with `policy`: the unchanged
    /// `ac_group_meta` and `RequiredCapabilities` (SPEC §9.2).
    fn context_extensions(
        &self,
        policy: &GroupPolicy,
    ) -> Result<openmls::prelude::Extensions<openmls::prelude::GroupContext>> {
        let ctx = check_group_context(self.mls.extensions())?;
        group_context_extensions(&ctx.meta_bytes, &policy.to_json()?)
    }

    fn succession_inner<S: Store>(
        &mut self,
        client: &Client<S>,
        votes: &[SuccessionVote],
    ) -> Result<CommitOut> {
        let policy = self.policy()?;
        if policy.role_of(client.instance.identity()) != Role::Admin {
            return Err(Error::NotPermitted("only an admin commits a succession"));
        }
        let now = client.now();
        for vote in votes {
            vote.check_received(&policy, self.group_id(), now)?;
        }
        let set = SuccessionVotes {
            votes: votes.to_vec(),
        };
        let (old_owner, new_owner) = set.check(&policy, self.group_id())?;
        let members = self.members()?;
        let leaving = self.pending_leave_leaves()?;
        if members
            .iter()
            .any(|m| leaving.contains(&m.leaf_index) && m.identity != old_owner)
        {
            return Err(Error::NotPermitted(
                "another member's leave is pending: commit it first",
            ));
        }
        let removals: Vec<LeafNodeIndex> = members
            .iter()
            .filter(|m| m.identity == old_owner && !leaving.contains(&m.leaf_index))
            .map(|m| LeafNodeIndex::new(m.leaf_index))
            .collect();
        let ctx = check_group_context(self.mls.extensions())?;
        let succeeded = policy.succeeded(&new_owner);
        let exts = group_context_extensions(&ctx.meta_bytes, &succeeded.to_json()?)?;
        let aad = self.votes_aad(client, &set.to_json())?;
        self.mls.set_aad(aad);
        let out = commit!(self, client, None, |b| b
            .propose_group_context_extensions(exts)
            .map_err(mls)?
            .propose_removals(removals))?;
        self.note_inner(client, &old_owner, None)?;
        Ok(out)
    }

    fn commit_pending_proposals_inner<S: Store>(
        &mut self,
        client: &Client<S>,
        drop_roles: bool,
    ) -> Result<CommitOut> {
        if self.pending_leave_leaves()?.is_empty() {
            return Err(Error::NothingToCommit);
        }
        let new = if drop_roles {
            self.roles_dropped(client, &BTreeSet::new(), None)?
        } else {
            None
        };
        let gce = self.commit_gce(client, new)?;
        commit!(self, client, None, |b| with_gce!(b, gce))
    }

    fn propose_leave_inner<S: Store>(&mut self, client: &Client<S>) -> Result<Vec<u8>> {
        self.ready()?;
        if self.mls.members().count() < 2 {
            return Err(Error::NotPermitted(
                "sole member: delete the local state instead",
            ));
        }
        if self.owner_left_without(self.mls.own_leaf_index())? {
            return Err(Error::NotPermitted(OWNER_MUST_TRANSFER));
        }
        self.handshake_padding(client)?;
        let msg = self
            .mls
            .leave_group(&client.provider, &client.signer())
            .map_err(mls)?;
        self.stand(client, |s| s.last_sent = s.last_sent.max(self.epoch()))?;
        wire(&msg)
    }

    fn confirm_pending_commit_inner<S: Store>(
        &mut self,
        client: &Client<S>,
        msg_id: &str,
    ) -> Result<CommitSummary> {
        if !self.has_pending_commit() {
            return Err(Error::NoPendingCommit);
        }
        let own = OwnCommits::load(client.provider.records(), self.group_id(), self.epoch())?;
        match own.pending {
            Some(p) if p.msg_id == msg_id => {
                let summary = self.merge_own(client)?;
                client.fail("confirm.after_merge")?;
                Ok(summary)
            }
            _ => Err(Error::PendingCommitMismatch),
        }
    }

    /// What has to be taken before a merge ends the epoch: the epoch's
    /// members. Its re-sync key is kept here if it isn't yet: a group stored
    /// without these keys begins with the epoch it is in.
    fn before_merge<S: Store>(&self, client: &Client<S>) -> Result<PreviousMembers> {
        if !keys::holds(client.provider.records(), self.group_id(), self.epoch())? {
            self.enter_epoch(client)?;
        }
        Ok(PreviousMembers {
            epoch: self.epoch(),
            members: self.members()?,
        })
    }

    /// Records kept after every merged commit: the members of the epoch
    /// that just ended (for its grace window) and the KeyPackages it used.
    fn after_merge<S: Store>(
        &self,
        client: &Client<S>,
        previous: &PreviousMembers,
        inspection: &Inspection,
    ) -> Result<()> {
        previous.save(client.provider.records(), self.group_id())?;
        records::mark_key_packages_used(client.provider.records(), &inspection.added_refs)?;
        self.enter_epoch(client)
    }

    /// The re-sync key of the current epoch, from the group itself.
    fn derive_resync_key<S: Store>(&self, client: &Client<S>) -> Result<ResyncKey> {
        self.epoch_key(client, RESYNC_LABEL).map(ResyncKey::of)
    }

    /// Keeps the current epoch's re-sync key, if they are kept. Deletes all of
    /// them once this instance is no longer a member, kept or not.
    fn enter_epoch<S: Store>(&self, client: &Client<S>) -> Result<()> {
        let store = client.provider.records();
        if !self.mls.is_active() {
            client.forget_standing(self.group_id())?;
            return keys::delete(store, self.group_id());
        }
        let Some(standing) = self.standing(client)? else {
            return Ok(());
        };
        let confirmed = standing.before.map(|b| b.view.epoch);
        let key = self.derive_resync_key(client)?;
        keys::enter(store, self.group_id(), self.epoch(), &key, confirmed)
    }

    /// The re-sync key of `epoch` (SPEC §9.6): that of the current epoch is
    /// derived from the group, an earlier one is there if it is kept.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`]; [`Error::NotMember`] for the current epoch once this
    /// instance is no member.
    pub fn resync_key<S: Store>(
        &self,
        client: &Client<S>,
        epoch: u64,
    ) -> Result<Option<ResyncKey>> {
        if epoch == self.epoch() && self.is_active() {
            return self.derive_resync_key(client).map(Some);
        }
        let kept = keys::get(client.provider.records(), self.group_id(), epoch)?;
        if kept.is_none() && epoch == self.epoch() {
            return Err(Error::NotMember);
        }
        Ok(kept)
    }

    /// The epochs to seal a request to come back for, newest first
    /// ([`epochs_to_name`]): from the last one that another member shared, or
    /// in an unconfirmed group from the last confirmed one.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`].
    pub fn resync_epochs<S: Store>(&self, client: &Client<S>) -> Result<Vec<u64>> {
        let store = client.provider.records();
        // The newest that another member shared for sure.
        let standing = self.standing(client)?;
        let epoch = standing.map_or(self.epoch(), |s| s.confirmed_epoch());
        let first = keys::first(store, self.group_id())?.unwrap_or(epoch);
        let held = keys::epochs(store, self.group_id())?;
        Ok(epochs_to_name(first, epoch, |e| {
            e == self.epoch() && self.is_active() || held.contains(&e)
        }))
    }

    /// The sender of an application message, resolved in the epoch the
    /// message was sent in (SPEC §8.3 grace window): a member removed by the
    /// commit that ended that epoch is still its sender.
    fn sender_in_epoch<S: Store>(
        &self,
        client: &Client<S>,
        index: LeafNodeIndex,
        epoch: u64,
    ) -> Result<MemberInfo> {
        if epoch == self.epoch() {
            return self.member_info(index);
        }
        PreviousMembers::load(client.provider.records(), self.group_id())?
            .filter(|p| p.epoch == epoch)
            .and_then(|p| p.members.into_iter().find(|m| m.leaf_index == index.u32()))
            .ok_or(Error::UnknownMember)
    }

    fn merge_own<S: Store>(&mut self, client: &Client<S>) -> Result<CommitSummary> {
        let staged = self.mls.pending_commit().ok_or(Error::NoPendingCommit)?;
        let pending =
            OwnCommits::load(client.provider.records(), self.group_id(), self.epoch())?.pending;
        // An empty `aad` decodes to no bytes.
        let aad = match &pending {
            Some(p) => b64_decode(&p.aad, "aad")?,
            None => Vec::new(),
        };
        let inspection = self.inspect_commit(client, staged, self.mls.own_leaf_index(), &aad)?;
        let sent = pending.map(|p| p.hash);
        let previous = self.before_merge(client)?;
        let view = self.view()?;
        self.stand(client, |s| s.went_on_alone(view))?;
        let keeps = client.keeps_leaf_keys
            && staged.update_path_leaf_node().is_some()
            && self.others_take_a_resync(client)?;
        let replaced = keeps
            .then(|| leaf_keys::current(&client.provider, &self.mls))
            .transpose()?;
        self.mls
            .merge_pending_commit(&client.provider)
            .map_err(mls)?;
        self.after_merge(client, &previous, &inspection)?;
        let mut kept = self.kept_leaf_keys(client)?;
        if let (Some(kept), Some(key)) = (&mut kept, replaced) {
            kept.keep(key, self.epoch(), Some(client.now()));
        }
        self.settle_leaf_keys(client, kept, &inspection.added)?;
        OwnCommits {
            epoch: self.epoch(),
            confirmed: sent,
            ..OwnCommits::default()
        }
        .save(client.provider.records(), self.group_id())?;
        let summary = self.summary(inspection, false)?;
        self.stand(client, |s| {
            for member in &summary.added {
                s.added_again(member);
            }
        })?;
        Ok(summary)
    }

    /// Drops the pending commit, and keeps its leaf key.
    fn discard_pending_commit_inner<S: Store>(&mut self, client: &Client<S>) -> Result<()> {
        if !self.has_pending_commit() {
            return Err(Error::NoPendingCommit);
        }
        let mut kept = self.kept_leaf_keys(client)?;
        if let Some(kept) = &mut kept {
            self.keep_pending_leaf_key(client, kept)?;
        }
        self.settle_leaf_keys(client, kept, &[])?;
        let mut own = OwnCommits::load(client.provider.records(), self.group_id(), self.epoch())?;
        own.discard_pending();
        own.save(client.provider.records(), self.group_id())?;
        self.mls
            .clear_pending_commit(client.provider.storage())
            .map_err(storage)
    }

    /// An MLS commit whose sender data names this instance's own leaf.
    /// OpenMLS can't decrypt or authenticate it (the sender data is
    /// encrypted under a key every member knows), so only an exact byte
    /// match with what this instance sent confirms anything (SPEC §8.3).
    fn own_commit<S: Store>(&mut self, client: &Client<S>, bytes: &[u8]) -> Result<Event> {
        let own = OwnCommits::load(client.provider.records(), self.group_id(), self.epoch())?;
        let hash = wire_hash(bytes);
        if self.has_pending_commit() && own.pending.as_ref().is_some_and(|p| p.hash == hash) {
            return Ok(Event::OwnCommitConfirmed(self.merge_own(client)?));
        }
        if own.discarded.contains(&hash) {
            // The relay accepted a commit we no longer hold: the group has
            // moved to an epoch this instance can't enter.
            if self.has_pending_commit() {
                self.discard_pending_commit_inner(client)?;
            }
            return Err(Error::OwnCommitLost);
        }
        // Not something this instance sent: forged (any member can write
        // sender data naming our leaf) or corrupted. Ignore it and keep the
        // pending commit, which only authenticated evidence may settle.
        Err(Error::Unauthorized(
            "commit claims this instance as sender but was not sent by it",
        ))
    }

    fn seal_inner<S: Store>(&mut self, client: &Client<S>, inner: &[u8]) -> Result<Vec<u8>> {
        // A refused commit may stay pending for good, and the epoch goes on.
        let refused = self.pending_refused(client)?;
        match self.ready() {
            Err(Error::CommitPending) if refused => {}
            ready => ready?,
        }
        let bucket = bucket_for(inner.len()).ok_or(Error::TooLarge)?;
        let me = self.member_info(self.mls.own_leaf_index())?;
        check_inner(inner, &me)?;
        self.set_padding(client, bucket)?;
        let msg = self
            .mls
            .create_message(&client.provider, &client.signer(), inner)
            .map_err(mls)?;
        self.stand(client, |s| s.last_sent = s.last_sent.max(self.epoch()))?;
        wire(&msg)
    }

    /// Decrypts an application message.
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedMessage`] if `ct` is not an application message,
    /// or any [`Group::process`] error.
    pub fn open<S: Store>(&mut self, client: &Client<S>, ct: &[u8]) -> Result<ApplicationMessage> {
        let msg = parse_protocol(ct)?;
        if msg.content_type() != ContentType::Application {
            return Err(Error::UnexpectedMessage("not an application message"));
        }
        match self.process(client, ct)? {
            Event::Application(m) => Ok(m),
            _ => Err(Error::UnexpectedMessage("not an application message")),
        }
    }

    /// Whether `commit`, made in `epoch`, is the fan-out copy of our own,
    /// already merged on `accepted`.
    fn is_own_echo<S: Store>(&self, client: &Client<S>, epoch: u64, commit: &[u8]) -> Result<bool> {
        if epoch.checked_add(1) != Some(self.epoch()) {
            return Ok(false);
        }
        let own = OwnCommits::load(client.provider.records(), self.group_id(), self.epoch())?;
        Ok(own.confirmed == Some(wire_hash(commit)))
    }

    /// Checks and merges another member's commit of the current epoch.
    fn merge_theirs<S: Store>(
        &mut self,
        client: &Client<S>,
        staged: StagedCommit,
        sender: &Sender,
        aad: &[u8],
    ) -> Result<Event> {
        let Sender::Member(committer) = *sender else {
            return Err(Error::Unauthorized("commit from a non-member"));
        };
        let had_pending = self.has_pending_commit();
        let inspection = self.inspect_commit(client, &staged, committer, aad)?;
        let self_removed = staged.self_removed();
        let previous = self.before_merge(client)?;
        let kept = self.leaf_keys_after(client, &inspection.committer, self.epoch())?;
        // Out, but only until the Welcome comes that answers it.
        let returns = self_removed && inspection.own_request;
        if returns {
            self.prepare_return(client, kept.clone())?;
        }
        self.mls
            .merge_staged_commit(&client.provider, staged)
            .map_err(mls)?;
        client.fail("process.after_merge")?;
        if !returns {
            self.after_merge(client, &previous, &inspection)?;
            if !self_removed {
                self.shared(client, self.epoch())?;
            }
            self.settle_leaf_keys(client, kept, &inspection.added)?;
        }
        let summary = self.summary(inspection, had_pending)?;
        Ok(if self_removed {
            Event::Removed(summary)
        } else {
            Event::Commit(summary)
        })
    }

    /// The body of [`Group::process`], inside its transaction.
    fn process_inner<S: Store>(&mut self, client: &Client<S>, bytes: &[u8]) -> Result<Event> {
        client.fail("process.before_mls")?;
        if !self.mls.is_active() {
            return Err(Error::NotMember);
        }
        let msg = parse_protocol(bytes)?;
        if msg.group_id().as_slice() != self.group_id() {
            return Err(Error::WrongGroup);
        }
        let (content_type, epoch) = (msg.content_type(), msg.epoch().as_u64());
        if content_type == ContentType::Commit && self.is_own_echo(client, epoch, bytes)? {
            return Ok(Event::OwnEcho);
        }
        // A commit's UpdatePath KEM ciphertexts are only readable once
        // OpenMLS has decrypted the commit, and it decapsulates ours in the
        // same call; the provider rejects any `kem_output` that isn't
        // KEM_CIPHERTEXT_LEN bytes (SPEC §3.1).
        // The lifetime of an added KeyPackage isn't checked: the answer would
        // depend on when this member handles the commit, and on its clock,
        // and one that differs from the others' is out of sync (SPEC §9.2).
        // The policy reaches nothing else.
        // Settled before anything is merged on the strength of it.
        let processed = client.settled(guard(|| {
            self.mls
                .process_message_with_lifetime_policy(
                    &client.provider,
                    msg,
                    LeafNodeLifetimePolicy::Skip,
                )
                .map_err(process_error)
        }))?;
        client.fail("process.after_mls")?;
        let sender = processed.sender().clone();
        let msg_epoch = processed.epoch().as_u64();
        let credential = processed.credential().clone();
        let aad = processed.aad().to_vec();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => {
                let Sender::Member(index) = sender else {
                    return Err(Error::UnexpectedMessage(
                        "application message from non-member",
                    ));
                };
                let sender = self.sender_in_epoch(client, index, msg_epoch)?;
                // OpenMLS verified the message against the leaf of its own
                // epoch; the attribution must name the same credential.
                let identity = BasicCredential::try_from(credential)
                    .map_err(|_| Error::CredentialMismatch("not a basic credential"))?;
                if identity.identity() != sender.identity.as_bytes() {
                    return Err(Error::CredentialMismatch("sender != epoch member"));
                }
                let plaintext = m.into_bytes();
                check_inner(&plaintext, &sender)?;
                self.heard(client, &sender, msg_epoch)?;
                Ok(Event::Application(ApplicationMessage {
                    sender,
                    epoch: msg_epoch,
                    plaintext,
                }))
            }
            ProcessedMessageContent::ProposalMessage(queued) => {
                let leave = match (queued.proposal(), queued.sender()) {
                    (Proposal::Remove(r), Sender::Member(s)) if r.removed() == *s => Some(*s),
                    _ => None,
                };
                let Some(index) = leave else {
                    return Err(Error::Unauthorized("only leave proposals are accepted"));
                };
                let member = self.member_info(index)?;
                if self.owner_sole_instance(index)? {
                    return Err(Error::Unauthorized(OWNER_MUST_TRANSFER));
                }
                self.mls
                    .store_pending_proposal(client.provider.storage(), *queued)
                    .map_err(storage)?;
                self.heard(client, &member, msg_epoch)?;
                Ok(Event::LeaveProposed(member))
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                self.merge_theirs(client, *staged, &sender, &aad)
            }
            ProcessedMessageContent::OwnPendingCommit
            | ProcessedMessageContent::OwnPrivateMessage => {
                if content_type == ContentType::Commit && epoch == self.epoch() {
                    self.own_commit(client, bytes)
                } else {
                    Ok(Event::OwnEcho)
                }
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                Err(Error::Unauthorized("external proposals are not accepted"))
            }
        }
    }

    /// Deletes the group's state from the store (after leaving or being
    /// removed).
    ///
    /// # Errors
    ///
    /// [`Error::Storage`].
    pub fn delete<S: Store>(mut self, client: &Client<S>) -> Result<()> {
        let tx = Tx::begin(client.store())?;
        client.forget_standing(self.group_id())?;
        records::delete_group(client.store(), self.group_id())?;
        client.store().journal_delete_group(self.group_id())?;
        delete_mls_group(client, &mut self.mls)?;
        tx.commit()
    }

    /// [`Group::delete`] as it was before SR-61: OpenMLS's delete alone,
    /// which leaves a removed member's previous-epoch key pairs. **Tests
    /// only**, to build a store the old way.
    #[cfg(test)]
    pub(crate) fn delete_before_sr61_for_testing<S: Store>(
        mut self,
        client: &Client<S>,
    ) -> Result<()> {
        let tx = Tx::begin(client.store())?;
        records::delete_group(client.store(), self.group_id())?;
        client.store().journal_delete_group(self.group_id())?;
        self.mls
            .delete(client.provider.storage())
            .map_err(storage)?;
        tx.commit()
    }
}

/// Deletes an MLS group's state from the store: OpenMLS's delete, then
/// every row it leaves keyed by the group. OpenMLS deletes the HPKE key
/// pairs of the current epoch only, and a member that merged its own
/// removal still holds the previous epoch's (SR-61).
fn delete_mls_group<S: Store>(client: &Client<S>, mls: &mut MlsGroup) -> Result<()> {
    let group_id = mls.group_id().as_slice().to_vec();
    mls.delete(client.provider.storage()).map_err(storage)?;
    client.store().delete_group_mls_rows(&group_id)
}

mod resync_ask;
mod resync_commit;
#[cfg(test)]
#[cfg(feature = "sqlite")]
mod resync_commit_tests;
pub use resync_ask::{LastConfirmed, LastKnown, NotedRemoval, ResyncOut, Resynced};
pub use resync_commit::{OpenedResync, ResyncedMember};
#[cfg(test)]
pub(crate) use resync_commit::{open_welcome, seal_welcome, split_welcome, welcome_info};

#[cfg(test)]
mod add_lifetime_tests;
#[cfg(test)]
#[cfg(feature = "sqlite")]
mod commit_check_tests;
#[cfg(test)]
mod group_mode_tests;
#[cfg(test)]
mod knock_tests;
#[cfg(test)]
#[cfg(feature = "sqlite")]
mod leaf_key_tests;
#[cfg(test)]
mod leaf_lifetime_tests;
#[cfg(test)]
#[cfg(feature = "sqlite")]
mod listing_tests;
#[cfg(test)]
#[cfg(feature = "sqlite")]
mod refused_commit_tests;
#[cfg(test)]
mod refused_join_tests;
#[cfg(test)]
mod rejoin_tests;
#[cfg(test)]
#[cfg(all(feature = "sqlite", unix))]
mod reopen_tests;
#[cfg(test)]
mod resync_key_tests;
#[cfg(test)]
mod sas_grind_tests;
#[cfg(test)]
#[cfg(feature = "sqlite")]
mod store_refusal_tests;
#[cfg(test)]
mod tests;
