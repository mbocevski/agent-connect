//! The commit that lets an instance back into its group, and the Welcome for
//! it (SPEC §9.6, ADR-014). The instance asked with a signed request; any
//! member may answer by replacing its leaf, and every member checks the
//! answer from the group's state and the commit alone.

use super::*;
use crate::leaf_keys::public_of;
use crate::mls::{leaf_key_hash, resync_aad, validate_key_package_with};
use crate::resync::ReplacedLeaf;
use crate::resync::seal::{Outer, open_from_commit, open_request, seal_for_commit};

/// The HPKE label of the Welcome that answers a request.
const WELCOME_LABEL: &[u8] = b"agentconnect/v0/resync-welcome";

/// How far a request's clock may be ahead of the member's that answers it.
const FUTURE_SECS: u64 = 300;

/// Why a commit that answers a request is refused, whatever it is about the
/// request, the leaf or the KeyPackage: no honest member makes one.
const REFUSED: Error = Error::Unauthorized("re-sync commit");

/// Who a commit let back in (SPEC §9.6). Its new leaf usually has the index
/// of the old one, and always its mailbox, certificate and signature key:
/// nothing but this tells the two apart.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResyncedMember {
    /// The member, with the leaf that the commit replaced.
    pub member: MemberInfo,
    /// The index of its new leaf. `None` for this instance's own leaf: it is
    /// no member until it joins by the Welcome.
    pub new_leaf_index: Option<u32>,
    /// The SHA-256 of the request, which every member knows it by.
    #[serde(with = "crate::encoding::b64_serde")]
    pub request: Vec<u8>,
    /// Whether this store made the request and has its KeyPackage, expired
    /// or not. For this instance's own leaf that means it can join by the
    /// Welcome that follows: keep the group until then. If not, somebody else
    /// has the instance's key.
    pub own_request: bool,
}

/// A request to come back that a member of the group made, opened and checked
/// against the group's current epoch ([`Group::open_resync`]).
#[derive(Clone, Debug)]
pub struct OpenedResync {
    request: ResyncRequest,
    member: MemberInfo,
}

impl OpenedResync {
    /// The member that asks, with the leaf it has in the group.
    #[must_use]
    pub fn member(&self) -> &MemberInfo {
        &self.member
    }

    /// The signed request.
    #[must_use]
    pub fn request(&self) -> &ResyncRequest {
        &self.request
    }
}

/// The leaf that a Welcome is sealed to, so that only the instance that holds
/// its key can open it.
pub(super) struct ToLeaf {
    public: Vec<u8>,
    info: Vec<u8>,
}

impl ToLeaf {
    /// `enc ‖ ct` of the HPKE seal.
    pub(super) fn seal(&self, welcome: &[u8]) -> Result<Vec<u8>> {
        seal_welcome(&self.public, &self.info, welcome)
    }
}

pub(crate) fn seal_welcome(public: &[u8], info: &[u8], welcome: &[u8]) -> Result<Vec<u8>> {
    let crypto = openmls_libcrux_crypto::CryptoProvider::new().map_err(|_| Error::Rng)?;
    let sealed = guard(|| {
        crypto
            .hpke_seal(CS.hpke_config(), public, info, b"", welcome)
            .map_err(mls)
    })?;
    Ok([sealed.kem_output.as_slice(), sealed.ciphertext.as_slice()].concat())
}

/// The two parts of what [`seal_welcome`] made.
pub(crate) fn split_welcome(wrapped: &[u8]) -> Result<HpkeCiphertext> {
    let Some((enc, ct)) = wrapped.split_at_checked(KEM_CIPHERTEXT_LEN) else {
        return Err(Error::Malformed("wrapped welcome"));
    };
    Ok(HpkeCiphertext {
        kem_output: enc.to_vec().into(),
        ciphertext: ct.to_vec().into(),
    })
}

/// Opens it with the private key of the leaf it was sealed to.
pub(crate) fn open_welcome(
    private: &[u8],
    info: &[u8],
    sealed: &HpkeCiphertext,
) -> Result<Zeroizing<Vec<u8>>> {
    let crypto = openmls_libcrux_crypto::CryptoProvider::new().map_err(|_| Error::Rng)?;
    let opened = guard(|| {
        crypto
            .hpke_open(CS.hpke_config(), sealed, private, info, b"")
            .map_err(mls)
    });
    opened.map(Zeroizing::new).map_err(|_| Error::WelcomeAuth)
}

/// What the Welcome's seal is bound to.
pub(crate) fn welcome_info(group_id: &[u8], request: &ResyncRequest) -> Vec<u8> {
    [WELCOME_LABEL, group_id, &request.digest()].concat()
}

impl Group {
    /// The members whose leaves don't list `ac_resync`. While there is one,
    /// nobody can be let back in: it would refuse the commit.
    ///
    /// # Errors
    ///
    /// As [`Group::members`].
    pub fn members_without_resync(&self) -> Result<Vec<MemberInfo>> {
        self.without_capability(EXT_RESYNC)
    }

    /// Opens the `ct` of a `resync_request` that `sender` sent for `epoch`,
    /// and checks it as a commit made now would be, but for the clock. `None`
    /// if this instance has none of the keys it is sealed under, which is no
    /// fault of the sender.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownMember`] for a sender that is no member, or as
    /// [`open_request`] and [`ResyncRequest::check`].
    pub fn open_resync<S: Store>(
        &self,
        client: &Client<S>,
        sender: &str,
        epoch: u64,
        ct: &[u8],
    ) -> Result<Option<OpenedResync>> {
        let members = self.members()?;
        let member = members.into_iter().find(|m| m.mailbox_id == sender);
        let member = member.ok_or(Error::UnknownMember)?;
        let outer = Outer {
            group_id: self.group_id_16()?,
            epoch,
            sender,
        };
        // A key that can't be read is a failure of the store, not a request
        // that nobody can open.
        let failed = std::cell::Cell::new(None);
        let key_of = |epoch| {
            self.resync_key(client, epoch).unwrap_or_else(|e| {
                failed.set(Some(e));
                None
            })
        };
        let opened = open_request(&outer, key_of, ct);
        if let Some(e) = failed.take() {
            return Err(e);
        }
        let Some(request) = opened? else {
            return Ok(None);
        };
        self.check_request(&request, &member)?;
        Ok(Some(OpenedResync { request, member }))
    }

    /// Commits the answer to a request: the member's old leaf goes, and the
    /// leaf of the request's KeyPackage comes. The `welcome` is for the
    /// member's mailbox, once the commit is confirmed.
    ///
    /// Whether this instance should answer isn't checked: whether it heard
    /// the member since, and how often it came back.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidResyncRequest`]: `expired`, `issued in the future`, or
    /// as [`Group::open_resync`] in the group's epoch now;
    /// [`Error::UnknownMember`] if the member is gone;
    /// [`Error::NotPermitted`] for this instance's own request, while a leave
    /// is pending, or while a member doesn't take such a commit;
    /// [`Error::KeyPackageReused`]; [`Error::CommitPending`], or an MLS error.
    pub fn answer_resync<S: Store>(
        &mut self,
        client: &Client<S>,
        opened: &OpenedResync,
    ) -> Result<CommitOut> {
        let built = self.atomically(client, |g| g.answer_inner(client, opened));
        // Whatever happened, no later commit carries this request.
        self.mls.set_aad(Vec::new());
        built
    }

    fn answer_inner<S: Store>(
        &mut self,
        client: &Client<S>,
        opened: &OpenedResync,
    ) -> Result<CommitOut> {
        let request = &opened.request;
        let now = client.now();
        if now >= request.expires_at {
            return Err(Error::InvalidResyncRequest("expired"));
        }
        if request.issued_at > now.saturating_add(FUTURE_SECS) {
            return Err(Error::InvalidResyncRequest("issued in the future"));
        }
        let mut members = self.members()?.into_iter();
        let member = members
            .find(|m| m.mailbox_id == opened.member.mailbox_id)
            .ok_or(Error::UnknownMember)?;
        if member.leaf_index == self.own_leaf_index() {
            return Err(Error::NotPermitted("this instance's own request"));
        }
        self.check_request(request, &member)?;
        if !self.pending_leave_leaves()?.is_empty() {
            return Err(Error::NotPermitted("a leave is pending: commit it first"));
        }
        if !self.members_without_resync()?.is_empty() {
            return Err(Error::NotPermitted("a member can't take a re-sync"));
        }
        let (key_package, _) = validate_key_package_with(
            client.provider.crypto(),
            &request.key_package,
            LeafNodeLifetimePolicy::Skip,
        )?;
        let kp_ref = key_package_ref(client, &key_package)?;
        if records::key_package_used(client.provider.records(), &kp_ref)? {
            return Err(Error::KeyPackageReused);
        }
        let index = LeafNodeIndex::new(member.leaf_index);
        let leaf = self.mls.public_group().leaf(index);
        let to = ToLeaf {
            public: public_of(leaf.ok_or(Error::UnknownMember)?)?,
            info: welcome_info(self.group_id(), request),
        };
        let key = self.derive_resync_key(client)?;
        let sealed = seal_for_commit(
            client.rng(),
            self.group_id_16()?,
            self.epoch(),
            &key,
            request,
        )?;
        self.mls.set_aad(resync_aad(&sealed)?);
        let gce = self.commit_gce(client, None)?;
        guard(|| {
            commit!(self, client, Some(WelcomeWrap::Resync(to)), |b| with_gce!(
                b.propose_removals([index]).propose_adds([key_package]),
                gce
            ))
        })
    }

    /// [`ResyncRequest::check`] against the leaf `member` has now.
    fn check_request(&self, request: &ResyncRequest, member: &MemberInfo) -> Result<()> {
        let leaf = self
            .mls
            .public_group()
            .leaf(LeafNodeIndex::new(member.leaf_index))
            .ok_or(Error::UnknownMember)?;
        let sig_key = leaf.signature_key().as_slice();
        let replaced = ReplacedLeaf {
            cert: instance_cert_bytes(leaf).ok_or(Error::Internal("leaf certificate"))?,
            sig_key: sig_key
                .try_into()
                .map_err(|_| Error::Internal("leaf signature key"))?,
            key_hash: &leaf_key_hash(leaf)?,
        };
        request.check(self.group_id(), self.epoch(), &replaced)
    }

    /// The request in the `authenticated_data` of a commit of this epoch. Its
    /// key is derived here and not looked up: every member has it so.
    pub(super) fn open_answered<S: Store>(
        &self,
        client: &Client<S>,
        sealed: &[u8],
    ) -> Result<ResyncRequest> {
        let key = self.derive_resync_key(client)?;
        open_from_commit(self.group_id_16()?, self.epoch(), &key, sealed).map_err(|_| REFUSED)
    }

    /// Checks a commit that answers `request` (SPEC §9.6): that it replaces
    /// the leaf that asked by the one in the request, and that every member
    /// after it takes such a commit. [`authorize`] checked before that it
    /// removes one leaf, adds one, and does nothing else. No clock is used,
    /// so every member decides alike.
    pub(super) fn check_answer(
        &self,
        staged: &StagedCommit,
        committer: &MemberInfo,
        request: &ResyncRequest,
    ) -> Result<()> {
        let removed = staged.remove_proposals().next().ok_or(REFUSED)?;
        let removed = removed.remove_proposal().removed();
        if removed.u32() == committer.leaf_index {
            return Err(REFUSED);
        }
        let member = self.member_info(removed)?;
        self.check_request(request, &member).map_err(|_| REFUSED)?;
        let added = staged.add_proposals().next().ok_or(REFUSED)?;
        let added = added.add_proposal().key_package();
        if added.tls_serialize_detached().map_err(mls)? != request.key_package {
            return Err(REFUSED);
        }
        let renewed = staged.update_path_leaf_node().ok_or(REFUSED)?;
        let changed = [removed.u32(), committer.leaf_index];
        let without = self.members_without_resync()?;
        let others = without.iter().any(|m| !changed.contains(&m.leaf_index));
        if others || !lists(renewed, EXT_RESYNC) || !lists(added.leaf_node(), EXT_RESYNC) {
            return Err(Error::Unauthorized("a member can't take a re-sync"));
        }
        Ok(())
    }
}
