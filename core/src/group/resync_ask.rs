//! Asking to be let back into a group and joining by the answer (ADR-014,
//! SPEC §9.6): the side of the instance that fell out of sync.
//!
//! What it needs is in the core's own records: where it stood
//! ([`Standing`]), its unanswered requests, and through them the KeyPackages
//! it offered. A request can be committed for as long as the group may hold a
//! leaf it names, whether or not it has expired, since members use no clock.
//! So it is kept that long, and its KeyPackage with it.

use openmls::prelude::KeyPackageRef;
use openmls_traits::types::HpkePrivateKey;

use super::*;
use crate::encoding::MAX_SAFE_INTEGER;
use crate::mls::{leaf_key_hash, validate_key_package_with};
use crate::records::group_key;
use crate::resync::seal::{Outer, seal_request};
use crate::resync::standing::{Before, Return, Standing, View};
use crate::resync::{MAX_LEAVES, RequestFields};

/// How long before the request its KeyPackage's lifetime starts: the
/// committer's clock may be behind.
const STARTS_BEFORE: u64 = 3600;
/// How long after the request it ends, as that of any KeyPackage.
const ENDS_AFTER: u64 = 84 * 24 * 3600;

const JOURNAL_LABEL: &[u8] = b"agentconnect/v0/journal/resync-welcome";

/// A request to come back, ready to send ([`Group::request_resync`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResyncOut {
    /// The envelope's `epoch`.
    pub epoch: u64,
    /// The envelope's `ct`.
    pub ct: Vec<u8>,
    /// When the request expires, Unix seconds.
    pub expires_at: u64,
    /// The SHA-256 of the request, which every member knows it by.
    pub digest: [u8; 32],
}

/// A group this instance came back to ([`Client::join_resynced`]).
#[derive(Debug)]
pub struct Resynced {
    /// The group, which is unconfirmed until [`Group::confirm_resync`].
    pub group: Group,
    /// Who let it back in, as the last confirmed epoch had it.
    pub answered_by: MemberInfo,
    /// As [`LastConfirmed::request`].
    pub request: [u8; 32],
}

/// A removal this instance asked for and hasn't seen to land
/// ([`Group::noted_removals`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotedRemoval {
    /// Whose.
    pub identity: String,
    /// The one instance to go; `None` for all of them.
    pub mailbox: Option<String>,
}

/// A member of the last confirmed epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastKnown {
    /// The member.
    pub member: MemberInfo,
    /// Whether this instance tried to remove it, without having seen that
    /// land. Then it can't confirm the group.
    pub barred: bool,
}

/// What this instance last knew for sure of a group it came back to and that
/// isn't confirmed ([`Group::unconfirmed`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastConfirmed {
    /// The last epoch it shared with another member.
    pub epoch: u64,
    /// That epoch's members. Nobody else can confirm the group, a new
    /// instance of one of them neither. Compare them by `signature_key`.
    pub roster: Vec<LastKnown>,
    /// That epoch's policy.
    pub policy: GroupPolicy,
    /// The policy of the newest epoch in this instance's own view: with own
    /// changes that maybe nobody else saw.
    pub own_policy: GroupPolicy,
    /// The SHA-256 of the request that the Welcome it came back by answers.
    /// Each return has another one, but maybe not another epoch. So count what
    /// speaks for the group under it, and begin again when it changes.
    pub request: [u8; 32],
    /// The epoch of that Welcome.
    pub returned_at: u64,
    /// Who let it back in.
    pub answered_by: MemberInfo,
}

/// The record of the `n`th request in `group_id`. The number comes last, so a
/// group's requests are one range, oldest first.
fn request_key(group_id: &[u8], n: u64) -> Vec<u8> {
    let mut key = group_key("resync-request", group_id);
    key.extend(n.to_be_bytes());
    key
}

/// A request that may still be answered.
struct Asked {
    n: u64,
    request: ResyncRequest,
    kp_ref: KeyPackageRef,
    /// The SHA-256 of the `encryption_key` of its KeyPackage's leaf.
    leaf: [u8; 32],
}

/// What a Welcome that answers a request is checked against, and what is kept
/// over it.
pub(super) struct Returning {
    group_id: Vec<u8>,
    created_by: String,
    /// The SHA-256 of the answered request.
    request: [u8; 32],
    /// The leaf of its KeyPackage.
    leaf: [u8; 32],
    welcome: Zeroizing<Vec<u8>>,
    standing: Standing,
    before: Before,
    kept: KeptKeys,
}

impl Returning {
    pub(super) fn welcome(&self) -> &[u8] {
        &self.welcome
    }

    pub(super) fn is_for(&self, group_id: &GroupId) -> Result<()> {
        if group_id.as_slice() != self.group_id {
            return Err(Error::RejoinMismatch("group_id"));
        }
        Ok(())
    }

    /// The group's creator is the one on record, the Welcome is newer than
    /// what was confirmed, in an epoch that a request can name, and `sender`
    /// was in the last confirmed epoch and isn't one this instance tried to
    /// remove.
    pub(super) fn check(&self, created_by: &str, epoch: u64, sender: &LeafInfo) -> Result<()> {
        if created_by != self.created_by {
            return Err(Error::RejoinMismatch("created_by"));
        }
        if epoch <= self.standing.confirmed_epoch() || epoch > MAX_SAFE_INTEGER {
            return Err(Error::RejoinMismatch("epoch"));
        }
        self.answerer(sender).map(|_| ())
    }

    /// `sender` as the last confirmed epoch had it.
    fn answerer(&self, sender: &LeafInfo) -> Result<&MemberInfo> {
        let mut known = self.confirmed().members.iter();
        known
            .find(|m| m.identity == sender.identity && m.signature_key == sender.sig_key)
            .filter(|m| !self.standing.bars(m))
            .ok_or(Error::RejoinMismatch("answered by"))
    }

    fn confirmed(&self) -> &View {
        self.standing
            .before
            .as_ref()
            .map_or(&self.before.view, |b| &b.view)
    }
}

impl<S: Store> Client<S> {
    /// Opens the Welcome that answers a request of this instance's to come
    /// back into `group_id`, and joins the group again. `wrapped` is the `ct`
    /// of the `welcome_wrapped`. Journalled under `key`, like any join.
    ///
    /// The member that answered has to be one of the last confirmed epoch,
    /// and none that this instance tried to remove. The group stays
    /// unconfirmed: the instance skipped commits and couldn't check them.
    ///
    /// A refused Welcome changes nothing, and its KeyPackage can still be
    /// used. [`Group`] values of the group from before are out of date.
    ///
    /// # Errors
    ///
    /// [`Error::NotMember`] for a group that isn't held;
    /// [`Error::WelcomeAuth`] if no request and leaf open it;
    /// [`Error::RejoinMismatch`]: `group_id`, `created_by`, `epoch`,
    /// `answered by` or `leaf`; any error of a Welcome's own checks; the
    /// journal's, as [`Client::join_journaled`].
    pub fn join_resynced(
        &self,
        group_id: &[u8],
        wrapped: &[u8],
        key: &str,
        context: &[u8],
    ) -> Result<Journaled<Resynced>> {
        let hash = wire_hash(&[JOURNAL_LABEL, group_id, wrapped].concat());
        if let Some((row, stored)) = journal::lookup(self.store(), WELCOME_SCOPE, key, Some(&hash))?
        {
            let Stored::Joined = stored else {
                return Err(Error::JournalConflict);
            };
            return self.resynced(&row.group_id, true);
        }
        let tx = Tx::begin(self.store())?;
        self.begin_step();
        let joined = self.settled(self.returning(group_id, wrapped).and_then(|returning| {
            self.join_unsettled(&Joining::Resync(Box::new(returning)), wrapped)
        }));
        // Whatever failed: dropping the transaction rolls all of it back.
        let group = joined?;
        journal::record(
            self.store(),
            WELCOME_SCOPE,
            group.group_id(),
            key,
            &hash,
            context,
            &Stored::Joined,
            self.now(),
        )?;
        self.fail("join.before_commit")?;
        tx.commit()?;
        self.resynced(group_id, false)
    }

    fn resynced(&self, group_id: &[u8], replayed: bool) -> Result<Journaled<Resynced>> {
        let group = self.load_group(group_id)?;
        let returned = Standing::load(self.store(), group_id)?.and_then(|s| s.returned);
        let (Some(group), Some(returned)) = (group, returned) else {
            return Err(Error::Internal("journalled group missing"));
        };
        Ok(Journaled {
            value: Resynced {
                group,
                answered_by: returned.by,
                request: returned.request,
            },
            replayed,
        })
    }

    /// Opens the Welcome, and collects what has to outlast the group held.
    fn returning(&self, group_id: &[u8], wrapped: &[u8]) -> Result<Returning> {
        let held = self.load_group(group_id)?.ok_or(Error::NotMember)?;
        let (asked, welcome) = held.open_answer(self, wrapped)?;
        let standing = held.standing(self)?.ok_or(Error::NotMember)?;
        let view = held.confirmed_view(&standing)?;
        let mut kept = records::kept_leaf_keys(self.provider.records(), group_id)?;
        let own_policy = if held.is_active() {
            if held.has_pending_commit() {
                held.keep_pending_leaf_key(self, &mut kept)?;
            }
            let now = leaf_keys::current(&self.provider, &held.mls)?;
            kept.keep(now, held.epoch(), Some(self.now()));
            held.policy()?
        } else {
            view.policy.clone()
        };
        Ok(Returning {
            group_id: group_id.to_vec(),
            created_by: held.meta()?.created_by,
            request: asked.request.digest(),
            leaf: asked.leaf,
            welcome,
            standing,
            before: Before { view, own_policy },
            kept,
        })
    }

    /// Deletes the MLS state of the group held, to join over it. Its records
    /// stay but for those that end with it.
    pub(super) fn make_room_to_return(&self, gid: &GroupId) -> Result<()> {
        if let Some(mut old) = MlsGroup::load(self.provider.storage(), gid).map_err(storage)? {
            delete_mls_group(self, &mut old)?;
        }
        records::delete_ended(self.provider.records(), gid.as_slice())
    }

    /// The records of the group just joined again: `sender` answered.
    pub(super) fn came_back(
        &self,
        group: &Group,
        returning: &Returning,
        sender: &LeafInfo,
    ) -> Result<()> {
        let own = group.mls.own_leaf_node();
        let own = own.ok_or(Error::Internal("own leaf missing"))?;
        // Another of this instance's KeyPackages doesn't answer the request.
        if leaf_key_hash(own)? != returning.leaf {
            return Err(Error::RejoinMismatch("leaf"));
        }
        let by = returning.answerer(sender)?.clone();
        let (store, gid) = (self.provider.records(), group.group_id());
        let mut standing = returning.standing.clone();
        let returned = Return {
            request: returning.request,
            epoch: group.epoch(),
            by,
        };
        standing.come_back(returning.before.clone(), returned);
        standing.save(store, gid)?;
        keys::come_back(store, gid, standing.confirmed_epoch())?;
        let mut kept = returning.kept.clone();
        kept.come_back(group.epoch());
        records::save_kept_leaf_keys(store, gid, &kept)
    }

    /// Deletes everything kept for asking to come back into a group, the
    /// KeyPackages it offered included.
    pub(super) fn forget_standing(&self, group_id: &[u8]) -> Result<()> {
        for asked in self.asked(group_id)? {
            self.forget_request(group_id, &asked)?;
        }
        Standing::delete(self.provider.records(), group_id)
    }

    fn forget_request(&self, group_id: &[u8], asked: &Asked) -> Result<()> {
        use openmls_traits::storage::StorageProvider as _;
        self.provider
            .storage()
            .delete_key_package(&asked.kp_ref)
            .map_err(storage)?;
        let store = self.provider.records();
        store.put_record(&request_key(group_id, asked.n), None)
    }

    /// The requests that may still be answered, oldest first.
    fn asked(&self, group_id: &[u8]) -> Result<Vec<Asked>> {
        let store = self.provider.records();
        let (first, last) = (request_key(group_id, 0), request_key(group_id, u64::MAX));
        let mut all = Vec::new();
        for key in store.record_keys(&first, &last)? {
            // The range can hold a group's whose longer id begins with this.
            let (Some(n), true) = (key.last_chunk(), key.len() == first.len()) else {
                continue;
            };
            let Some(raw) = store.get_record(&key)? else {
                continue;
            };
            let request = ResyncRequest::from_json(&raw)
                .map_err(|_| Error::Storage("corrupt re-sync request".into()))?;
            let (key_package, _) = validate_key_package_with(
                self.provider.crypto(),
                &request.key_package,
                LeafNodeLifetimePolicy::Skip,
            )?;
            all.push(Asked {
                n: u64::from_be_bytes(*n),
                kp_ref: key_package.hash_ref(self.provider.crypto()).map_err(mls)?,
                leaf: leaf_key_hash(key_package.leaf_node())?,
                request,
            });
        }
        Ok(all)
    }

    /// A KeyPackage for a request made `now`, valid by the clock that the
    /// request goes by.
    fn resync_key_package(&self, now: u64) -> Result<KeyPackage> {
        let end = now.saturating_add(ENDS_AFTER);
        #[cfg(any(test, feature = "test-hooks"))]
        let end = self.resync_ends.unwrap_or(end);
        let start = now.saturating_sub(STARTS_BEFORE);
        let lifetime = openmls::key_packages::Lifetime::init(start, end);
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(self.capabilities.clone())
            .leaf_node_extensions(leaf_extensions(self.instance.cert())?)
            .key_package_lifetime(lifetime)
            .build(CS, &self.provider, &self.signer(), self.credential())
            .map_err(mls)?;
        Ok(bundle.key_package().clone())
    }
}

impl Group {
    /// Makes a request to be let back into the group, signed and sealed for
    /// the last epochs this instance shared, and keeps its KeyPackage until
    /// it can't be answered any more. Make one only once the group is out of
    /// sync: no member accepts it before the group has moved on.
    ///
    /// # Errors
    ///
    /// [`Error::CommitPending`]: discard that commit first, its key is kept;
    /// [`Error::ResyncUnsupported`], with the identities of the members of the
    /// last confirmed epoch whose leaf doesn't list `ac_resync`;
    /// [`Error::NotPermitted`] if this client keeps no keys for it, or if
    /// the request would name more than 256 leaves: then nothing is dropped
    /// to make room, and only an invite helps; [`Error::NotMember`] once this
    /// instance was removed; [`Error::InvalidResyncRequest`] for the lifetime.
    pub fn request_resync<S: Store>(
        &mut self,
        client: &Client<S>,
        lifetime_secs: u64,
    ) -> Result<ResyncOut> {
        self.atomically(client, |g| g.request_inner(client, lifetime_secs))
    }

    fn request_inner<S: Store>(&self, client: &Client<S>, lifetime_secs: u64) -> Result<ResyncOut> {
        if self.has_pending_commit() {
            return Err(Error::CommitPending);
        }
        if !client.keeps_leaf_keys {
            return Err(Error::NotPermitted("no keys are kept to come back with"));
        }
        let standing = self.standing(client)?.ok_or(Error::NotMember)?;
        let view = self.confirmed_view(&standing)?;
        if !view.without_resync.is_empty() {
            let who: BTreeSet<String> = (view.without_resync.into_iter())
                .map(|m| m.identity)
                .collect();
            return Err(Error::ResyncUnsupported(who.into_iter().collect()));
        }
        let gid = self.group_id_16()?;
        let asked = client.asked(gid)?;
        let mut leaves = BTreeSet::from_iter(asked.iter().map(|a| a.leaf));
        leaves.extend(self.leaf_keys(client)?.map(|k| k.hash));
        if leaves.len() > MAX_LEAVES {
            return Err(Error::NotPermitted("too many leaves to name"));
        }
        let now = client.now();
        let key_package = client.resync_key_package(now)?;
        let fields = RequestFields {
            group_id: *gid,
            epoch: view.epoch,
            // A fork can go on past the largest number there is for it.
            last_sent: standing.last_sent.min(MAX_SAFE_INTEGER),
            leaves: leaves.into_iter().collect(),
            key_package: key_package.tls_serialize_detached().map_err(mls)?,
            issued_at: now,
            lifetime_secs,
        };
        let request = ResyncRequest::sign(&client.instance, fields)?;
        let mut keys = Vec::new();
        for epoch in self.resync_epochs(client)? {
            let key = self.resync_key(client, epoch)?;
            keys.push((epoch, key.ok_or(Error::Internal("re-sync key missing"))?));
        }
        let outer = Outer {
            group_id: gid,
            epoch: view.epoch,
            sender: &crate::identity::mailbox_id(&client.instance.public_key()),
        };
        let ct = seal_request(client.rng(), &outer, &keys, &request)?;
        let n = asked.last().map_or(0, |a| a.n + 1);
        let store = client.provider.records();
        store.put_record(&request_key(gid, n), Some(&request.to_json()))?;
        Ok(ResyncOut {
            epoch: view.epoch,
            ct,
            expires_at: request.expires_at,
            digest: request.digest(),
        })
    }

    /// Notes that `identity` is to be removed, or only its instances with
    /// these mailboxes: until that has landed, they can't let this instance
    /// back in. Call it before the removal is queued. The ones built here are
    /// noted as they are built, and noting one again changes nothing.
    ///
    /// `None` is the whole identity, and an empty list nobody. An identity or a
    /// mailbox that isn't in the group is no error: its entry goes by itself.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`].
    pub fn note_removal<S: Store>(
        &mut self,
        client: &Client<S>,
        identity: &str,
        mailboxes: Option<&[String]>,
    ) -> Result<()> {
        self.atomically(client, |g| g.note_inner(client, identity, mailboxes))
    }

    pub(super) fn note_inner<S: Store>(
        &self,
        client: &Client<S>,
        identity: &str,
        mailboxes: Option<&[String]>,
    ) -> Result<()> {
        // All of the own ones never means this one.
        let own = crate::identity::mailbox_id(&client.instance.public_key());
        let except = if identity == client.instance.identity() {
            vec![own]
        } else {
            Vec::new()
        };
        self.stand(client, |s| s.note_removal(identity, mailboxes, &except))
    }

    /// The removals noted and not seen to land, whether or not the group is
    /// confirmed.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`].
    pub fn noted_removals<S: Store>(&self, client: &Client<S>) -> Result<Vec<NotedRemoval>> {
        let standing = Standing::load(client.provider.records(), self.group_id())?;
        let noted = standing.iter().flat_map(Standing::removals);
        Ok(noted
            .map(|(identity, mailbox)| NotedRemoval {
                identity: identity.to_owned(),
                mailbox: mailbox.map(str::to_owned),
            })
            .collect())
    }

    /// The removal that was noted with the same arguments isn't wanted any
    /// more. Not for one that failed: the wish is still there then. Whoever is
    /// let off can let this instance back in, so no agent may cause it.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`].
    pub fn withdraw_removal<S: Store>(
        &mut self,
        client: &Client<S>,
        identity: &str,
        mailboxes: Option<&[String]>,
    ) -> Result<()> {
        self.atomically(client, |g| {
            g.stand(client, |s| s.withdraw_removal(identity, mailboxes))
        })
    }

    /// What this instance last knew for sure, if it came back to the group
    /// and [`Group::confirm_resync`] wasn't called since. Whoever calls this
    /// decides by it who may confirm the group.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`].
    pub fn unconfirmed<S: Store>(&self, client: &Client<S>) -> Result<Option<LastConfirmed>> {
        let standing = Standing::load(client.provider.records(), self.group_id())?;
        let Some(standing) = standing else {
            return Ok(None);
        };
        let (Some(before), Some(returned)) = (&standing.before, &standing.returned) else {
            return Ok(None);
        };
        let known = before.view.members.iter().map(|m| LastKnown {
            member: m.clone(),
            barred: standing.bars(m),
        });
        Ok(Some(LastConfirmed {
            epoch: before.view.epoch,
            roster: known.collect(),
            policy: before.view.policy.clone(),
            own_policy: before.own_policy.clone(),
            request: returned.request,
            returned_at: returned.epoch,
            answered_by: returned.by.clone(),
        }))
    }

    /// The group this instance came back to by the answer to `request`
    /// ([`LastConfirmed::request`]) is confirmed: from now on it goes by this
    /// one, and old keys are erased as usual. Removals it asked for stay noted
    /// while their instance is in the group. Does nothing if that was
    /// confirmed before.
    ///
    /// # Errors
    ///
    /// [`Error::NotMember`] once this instance was removed;
    /// [`Error::RejoinMismatch`] (`request`) if it came back by another one
    /// since: what spoke for that group doesn't for this one; or a storage
    /// error.
    pub fn confirm_resync<S: Store>(
        &mut self,
        client: &Client<S>,
        request: &[u8; 32],
    ) -> Result<()> {
        self.atomically(client, |g| {
            if !g.is_active() {
                return Err(Error::NotMember);
            }
            let (store, gid) = (client.provider.records(), g.group_id());
            let mut standing = Standing::load(store, gid)?;
            let (standing, returned) = standing
                .as_mut()
                .and_then(|s| s.returned.clone().map(|r| (s, r)))
                .filter(|(_, r)| r.request == *request)
                .ok_or(Error::RejoinMismatch("request"))?;
            if !standing.confirm(&g.view()?) {
                return Ok(());
            }
            standing.save(store, gid)?;
            keys::confirm(store, gid, returned.epoch, g.epoch())?;
            g.settle_leaf_keys(client, g.kept_leaf_keys(client)?, &[])
        })
    }

    /// Whether this store made the request with the SHA-256 `digest` and still
    /// has its KeyPackage, so that it can join by the answer.
    pub(super) fn made_request<S: Store>(
        &self,
        client: &Client<S>,
        digest: Option<&[u8; 32]>,
    ) -> Result<bool> {
        let Some(digest) = digest else {
            return Ok(false);
        };
        let asked = client.asked(self.group_id())?;
        let Some(a) = asked.iter().find(|a| a.request.digest() == *digest) else {
            return Ok(false);
        };
        Ok(leaf_keys::of_key_package(&client.provider, &a.kp_ref)?.is_some())
    }

    /// The commit that is about to be merged takes this instance out, by the
    /// answer to its own request. Keeps what it needs to join by the Welcome,
    /// or to ask again: `kept` with the key of its leaf, and where it stood.
    pub(super) fn prepare_return<S: Store>(
        &self,
        client: &Client<S>,
        kept: Option<KeptKeys>,
    ) -> Result<()> {
        let epoch = self.epoch();
        if let Some(mut kept) = kept {
            let now = leaf_keys::current(&client.provider, &self.mls)?;
            // The return sets the epoch it was replaced in.
            kept.keep(now, epoch, Some(client.now()));
            records::save_kept_leaf_keys(client.provider.records(), self.group_id(), &kept)?;
        }
        // The committer was in this epoch.
        self.shared(client, epoch)?;
        let view = self.view()?;
        self.stand(client, |s| s.went_on_alone(view))
    }

    /// The current epoch as [`Standing`] keeps it.
    pub(super) fn view(&self) -> Result<View> {
        Ok(View {
            epoch: self.epoch(),
            members: self.members()?,
            policy: self.policy()?,
            without_resync: self.members_without_resync()?,
        })
    }

    fn confirmed_view(&self, standing: &Standing) -> Result<View> {
        // The view of a group that this instance is out of isn't its own.
        let now = if self.is_active() {
            Some(self.view()?)
        } else {
            None
        };
        let view = match &now {
            Some(now) => standing.confirmed_view(now),
            None => standing.confirmed_view_kept(),
        };
        view.cloned()
            .ok_or(Error::Internal("the last shared epoch's view is missing"))
    }

    /// Where this instance stands, if this client keeps that. A group without
    /// the record begins with the epoch it is in.
    pub(super) fn standing<S: Store>(&self, client: &Client<S>) -> Result<Option<Standing>> {
        if !client.keeps_epoch_keys {
            return Ok(None);
        }
        let kept = Standing::load(client.provider.records(), self.group_id())?;
        Ok(kept.or_else(|| self.is_active().then(|| Standing::begin(self.epoch()))))
    }

    /// Changes the record, if this client keeps one, and stores it if that
    /// made a difference.
    pub(super) fn stand<S: Store>(
        &self,
        client: &Client<S>,
        change: impl FnOnce(&mut Standing),
    ) -> Result<()> {
        let Some(old) = self.standing(client)? else {
            return Ok(());
        };
        let mut new = old.clone();
        change(&mut new);
        if new == old {
            return Ok(());
        }
        new.save(client.provider.records(), self.group_id())
    }

    /// Another member was in `epoch` of this instance's view.
    pub(super) fn shared<S: Store>(&self, client: &Client<S>, epoch: u64) -> Result<()> {
        match self.standing(client)? {
            Some(s) if epoch > s.shared => {
                let now = self.view()?;
                self.stand(client, |s| s.share(epoch, &now))
            }
            _ => Ok(()),
        }
    }

    /// Drops each request that can't be answered any more: the group can't
    /// hold a leaf it names, neither the current one nor one whose key is in
    /// `kept`. An older request's leaf needs no look: whoever names that one
    /// names all that the older request does.
    pub(super) fn settle_requests<S: Store>(
        &self,
        client: &Client<S>,
        kept: &KeptKeys,
    ) -> Result<()> {
        let asked = client.asked(self.group_id())?;
        if asked.is_empty() {
            return Ok(());
        }
        let mut held = BTreeSet::from_iter(kept.hashes());
        held.insert(leaf_keys::current(&client.provider, &self.mls)?.hash);
        for a in &asked {
            if !a.request.leaves.iter().any(|leaf| held.contains(leaf)) {
                client.forget_request(self.group_id(), a)?;
            }
        }
        Ok(())
    }

    /// Opens a Welcome with a request and a leaf that it names, the newest
    /// first of both.
    fn open_answer<S: Store>(
        &self,
        client: &Client<S>,
        wrapped: &[u8],
    ) -> Result<(Asked, Zeroizing<Vec<u8>>)> {
        let sealed = resync_commit::split_welcome(wrapped)?;
        let mut asked = client.asked(self.group_id())?;
        // Oldest first: the kept ones, the current one, the requests' own.
        let mut keys: Vec<([u8; 32], HpkePrivateKey)> = Vec::new();
        let mut own: Vec<_> = self.leaf_keys(client)?.collect();
        if self.is_active() {
            own.rotate_left(1);
        }
        keys.extend(own.into_iter().map(|k| (k.hash, k.private)));
        for a in &asked {
            if let Some(key) = leaf_keys::of_key_package(&client.provider, &a.kp_ref)? {
                keys.push((a.leaf, key));
            }
        }
        while let Some(a) = asked.pop() {
            let info = resync_commit::welcome_info(self.group_id(), &a.request);
            for (hash, key) in keys.iter().rev() {
                if a.request.leaves.binary_search(hash).is_err() {
                    continue;
                }
                if let Ok(welcome) = resync_commit::open_welcome(key, &info, &sealed) {
                    return Ok((a, welcome));
                }
            }
        }
        Err(Error::WelcomeAuth)
    }
}

#[cfg(test)]
#[cfg(feature = "sqlite")]
#[path = "resync_ask_tests.rs"]
pub(super) mod tests;
