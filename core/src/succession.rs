//! Owner succession votes (ADR-008, SPEC §7.3 and §9.2): an admin's signed
//! statement that the owner should be replaced, and the set of them a
//! succession commit carries, sealed (`ac_sealed_votes`) or readable
//! (`ac_succession_votes`).
//!
//! A vote is signed with the voter's identity key `IK`, never an instance's
//! `SK`: identities vote, not instances, and every instance of an identity
//! holds `IK` (SPEC §9.4). The checks here are the ones the policy alone
//! decides. [`SuccessionVote::check`] uses no clock and is what a receiver
//! of a succession commit runs; [`SuccessionVote::check_received`] adds the
//! clock checks a daemon makes before it keeps a vote it received.

use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::encoding::{MAX_SAFE_INTEGER, b64, b64_decode_array, jcs, jcs_string};
use crate::error::{Error, Result};
use crate::identity::{Identity, parse_identity};
use crate::policy::GroupPolicy;
use crate::rng::Rng;
use crate::sealed::{self, EpochKey, Place, SealError};

const VOTE_LABEL: &[u8] = b"agentconnect/v0/succession-vote";

/// The longest a vote may be valid: `expires_at − issued_at`, 7 days.
pub const MAX_VOTE_SECS: u64 = 7 * 24 * 3600;
/// How far ahead of the receiver's clock `issued_at` may be.
pub const VOTE_FUTURE_SECS: u64 = 300;

const fn bad(what: &'static str) -> Error {
    Error::InvalidSuccessionVote(what)
}

/// A signed succession vote.
#[derive(Clone, PartialEq, Eq)]
pub struct SuccessionVote {
    /// The group the vote is for.
    pub group_id: [u8; 16],
    /// The identity that votes, and whose `IK` signs.
    pub voter: String,
    /// The owner to replace.
    pub old_owner: String,
    /// The admin to make owner.
    pub new_owner: String,
    /// The group's `succession_round` when the vote was made.
    pub round: u64,
    /// The voter's `vote_seq` when the vote was made.
    pub seq: u64,
    /// The voter's clock, Unix seconds.
    pub issued_at: u64,
    /// At most [`MAX_VOTE_SECS`] after `issued_at`.
    pub expires_at: u64,
    /// Ed25519 by the voter's `IK`.
    pub sig: [u8; 64],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VoteIn<'a> {
    v: u64,
    group_id: &'a str,
    voter: &'a str,
    old_owner: &'a str,
    new_owner: &'a str,
    round: u64,
    seq: u64,
    issued_at: u64,
    expires_at: u64,
    sig: &'a str,
}

fn check_identity(id: &str, what: &'static str) -> Result<()> {
    parse_identity(id).map(|_| ()).map_err(|_| bad(what))
}

/// Every integer in range, and a lifetime of 1 s to 7 days.
fn check_numbers(round: u64, seq: u64, issued_at: u64, expires_at: u64) -> Result<()> {
    if [round, seq, issued_at, expires_at]
        .iter()
        .any(|&n| n > MAX_SAFE_INTEGER)
    {
        return Err(bad("number out of range"));
    }
    if expires_at <= issued_at || expires_at - issued_at > MAX_VOTE_SECS {
        return Err(bad("lifetime"));
    }
    Ok(())
}

impl SuccessionVote {
    /// A vote by `voter` (its `IK`) to replace the owner of `policy` with
    /// `new_owner`, in the policy's round and at the voter's counter there,
    /// valid from `issued_at` for `lifetime_secs` (1 s to 7 days). Makes
    /// no other policy check: [`Self::check`] does.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSuccessionVote`] for a bad identity, number or
    /// lifetime.
    pub fn sign(
        voter: &Identity,
        policy: &GroupPolicy,
        group_id: &[u8; 16],
        new_owner: &str,
        issued_at: u64,
        lifetime_secs: u64,
    ) -> Result<Self> {
        let voter_id = voter.id();
        let (old_owner, round, seq) = (
            policy.owner.as_str(),
            policy.succession_round,
            policy.vote_seq_of(&voter_id),
        );
        check_identity(old_owner, "old_owner")?;
        check_identity(new_owner, "new_owner")?;
        let expires_at = issued_at.saturating_add(lifetime_secs);
        check_numbers(round, seq, issued_at, expires_at)?;
        let mut vote = Self {
            group_id: *group_id,
            voter: voter_id,
            old_owner: old_owner.to_owned(),
            new_owner: new_owner.to_owned(),
            round,
            seq,
            issued_at,
            expires_at,
            sig: [0; 64],
        };
        vote.sig = voter.sign(&vote.signing_input());
        Ok(vote)
    }

    /// The JCS form, with or without `sig`. The keys are ASCII, so their
    /// sort order is the RFC 8785 order.
    fn write(&self, with_sig: bool) -> Vec<u8> {
        let sig = if with_sig {
            format!("\"sig\":\"{}\",", b64(&self.sig))
        } else {
            String::new()
        };
        format!(
            "{{\"expires_at\":{},\"group_id\":\"{}\",\"issued_at\":{},\"new_owner\":{},\
             \"old_owner\":{},\"round\":{},\"seq\":{},{sig}\"v\":0,\"voter\":{}}}",
            self.expires_at,
            b64(&self.group_id),
            self.issued_at,
            jcs_string(&self.new_owner),
            jcs_string(&self.old_owner),
            self.round,
            self.seq,
            jcs_string(&self.voter),
        )
        .into_bytes()
    }

    /// The canonical JCS form, the `vote` member of the
    /// `control.succession_vote` body.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        self.write(true)
    }

    /// `"agentconnect/v0/succession-vote" ‖ JCS(vote without "sig")`.
    #[must_use]
    pub fn signing_input(&self) -> Vec<u8> {
        [VOTE_LABEL, &self.write(false)].concat()
    }

    /// Parses a vote: canonical JCS with exactly its fields, each in its
    /// form. Checks neither the signature nor the policy.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSuccessionVote`] or [`Error::UnsupportedVersion`].
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let raw: VoteIn<'_> = serde_json::from_slice(bytes).map_err(|_| bad("fields"))?;
        if raw.v != 0 {
            return Err(Error::UnsupportedVersion);
        }
        check_identity(raw.voter, "voter")?;
        check_identity(raw.old_owner, "old_owner")?;
        check_identity(raw.new_owner, "new_owner")?;
        check_numbers(raw.round, raw.seq, raw.issued_at, raw.expires_at)?;
        let vote = Self {
            group_id: b64_decode_array(raw.group_id, "group_id").map_err(|_| bad("group_id"))?,
            voter: raw.voter.to_owned(),
            old_owner: raw.old_owner.to_owned(),
            new_owner: raw.new_owner.to_owned(),
            round: raw.round,
            seq: raw.seq,
            issued_at: raw.issued_at,
            expires_at: raw.expires_at,
            sig: b64_decode_array(raw.sig, "sig").map_err(|_| bad("sig"))?,
        };
        if vote.write(true) != bytes {
            return Err(bad("not canonical"));
        }
        Ok(vote)
    }

    /// Strict Ed25519 verification of `sig` under the voter's `IK` (the
    /// key its identity names).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSuccessionVote`] if it doesn't verify.
    pub fn verify_signature(&self) -> Result<()> {
        let ik = parse_identity(&self.voter).map_err(|_| bad("voter"))?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&ik).map_err(|_| bad("signature"))?;
        key.verify_strict(
            &self.signing_input(),
            &ed25519_dalek::Signature::from_bytes(&self.sig),
        )
        .map_err(|_| bad("signature"))
    }

    /// The checks that use no clock (ADR-008 step 4), in order, under
    /// `policy` (the one in force) for the group `group_id`: succession is
    /// on, the group, the voter (an admin, not `old_owner`), the pair
    /// (`old_owner` the owner, `new_owner` another admin), the round, the
    /// voter's counter, and the signature. The first failure is the error.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSuccessionVote`]: `succession is off`, `group_id`,
    /// `voter`, `old_owner`, `new_owner`, `stale round`, `stale seq` or
    /// `signature`.
    pub fn check(&self, policy: &GroupPolicy, group_id: &[u8]) -> Result<()> {
        if policy.succession.is_none() {
            return Err(bad("succession is off"));
        }
        if self.group_id.as_slice() != group_id {
            return Err(bad("group_id"));
        }
        let is_admin = |id: &str| policy.admins.iter().any(|a| a == id);
        if !is_admin(&self.voter) || self.voter == self.old_owner {
            return Err(bad("voter"));
        }
        if self.old_owner != policy.owner {
            return Err(bad("old_owner"));
        }
        if !is_admin(&self.new_owner) || self.new_owner == self.old_owner {
            return Err(bad("new_owner"));
        }
        if self.round != policy.succession_round {
            return Err(bad("stale round"));
        }
        if self.seq != policy.vote_seq_of(&self.voter) {
            return Err(bad("stale seq"));
        }
        self.verify_signature()
    }

    /// [`Self::check`], then the clock checks a daemon makes before it
    /// keeps a vote it received (ADR-008 step 2): `issued_at` at most
    /// [`VOTE_FUTURE_SECS`] ahead of `now`, and `expires_at` after it.
    ///
    /// # Errors
    ///
    /// As [`Self::check`], or [`Error::InvalidSuccessionVote`]:
    /// `issued_at is in the future` or `expired`.
    pub fn check_received(&self, policy: &GroupPolicy, group_id: &[u8], now: u64) -> Result<()> {
        self.check(policy, group_id)?;
        if self.issued_at > now.saturating_add(VOTE_FUTURE_SECS) {
            return Err(bad("issued_at is in the future"));
        }
        if self.expires_at <= now {
            return Err(bad("expired"));
        }
        Ok(())
    }
}

impl fmt::Debug for SuccessionVote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SuccessionVote")
            .field("voter", &self.voter)
            .field("old_owner", &self.old_owner)
            .field("new_owner", &self.new_owner)
            .field("round", &self.round)
            .field("seq", &self.seq)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VotesIn {
    votes: Vec<serde_json::Value>,
}

/// The `ac_succession_votes` extension of a succession commit's
/// `authenticated_data`: `{"votes": [SuccessionVote, …]}`, JCS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccessionVotes {
    /// The votes, in the order they were written.
    pub votes: Vec<SuccessionVote>,
}

impl SuccessionVotes {
    /// The canonical JCS form.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        let mut out = b"{\"votes\":[".to_vec();
        for (i, vote) in self.votes.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            out.extend(vote.to_json());
        }
        out.extend(b"]}");
        out
    }

    /// Parses the extension: canonical JCS, each vote as
    /// [`SuccessionVote::from_json`] parses it.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSuccessionVote`] or [`Error::UnsupportedVersion`].
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let raw: VotesIn = serde_json::from_slice(bytes).map_err(|_| bad("fields"))?;
        // Each vote as JCS writes it; the whole is compared byte for byte
        // below, so a vote written any other way fails there.
        let votes = raw
            .votes
            .iter()
            .map(|v| SuccessionVote::from_json(&jcs(v).map_err(|_| bad("fields"))?))
            .collect::<Result<Vec<_>>>()?;
        let parsed = Self { votes };
        if parsed.to_json() != bytes {
            return Err(bad("not canonical"));
        }
        Ok(parsed)
    }

    /// The commit check (ADR-008 step 4, SPEC §9.2 "Succession"), with no
    /// clock: every vote passes [`SuccessionVote::check`] under `policy`,
    /// all name the same `old_owner` and `new_owner`, no identity votes
    /// twice, and at least `quorum` identities vote. Returns the pair.
    ///
    /// # Errors
    ///
    /// The first vote's [`SuccessionVote::check`] error, or
    /// [`Error::InvalidSuccessionVote`]: `too many votes` (more than
    /// there are admins), `pair`, `duplicate voter` or `below quorum`.
    pub fn check(&self, policy: &GroupPolicy, group_id: &[u8]) -> Result<(String, String)> {
        let quorum = policy
            .succession
            .ok_or_else(|| bad("succession is off"))?
            .quorum;
        // More votes than admins can't all be distinct admins: refused
        // before any signature is checked.
        if self.votes.len() > policy.admins.len() {
            return Err(bad("too many votes"));
        }
        let Some(first) = self.votes.first() else {
            return Err(bad("below quorum"));
        };
        let mut voters = BTreeSet::new();
        for vote in &self.votes {
            vote.check(policy, group_id)?;
            if vote.old_owner != first.old_owner || vote.new_owner != first.new_owner {
                return Err(bad("pair"));
            }
            if !voters.insert(vote.voter.as_str()) {
                return Err(bad("duplicate voter"));
            }
        }
        if voters.len() < usize::try_from(quorum).unwrap_or(usize::MAX) {
            return Err(bad("below quorum"));
        }
        Ok((first.old_owner.clone(), first.new_owner.clone()))
    }
}

/// What a succession commit's votes are sealed under, and the label of the
/// key: `MLS-Exporter(label, group_id, 32)` (SPEC §9.2).
pub(crate) const VOTES_LABEL: &str = "agentconnect/v0/succession";
/// The sizes of sealed votes: nine fit in the first, a whole group's in the
/// second.
const SEALED_SIZES: [usize; 2] = [4096, 24576];

fn sealed_place(group_id: &[u8; 16], epoch: u64) -> Place<'_> {
    Place {
        label: VOTES_LABEL.as_bytes(),
        group_id,
        epoch,
        sizes: &SEALED_SIZES,
    }
}

/// The data of `ac_sealed_votes`: the votes' JCS, sealed for the commit made
/// in `epoch`.
pub(crate) fn seal_votes(
    rng: &Rng,
    key: &EpochKey,
    group_id: &[u8; 16],
    epoch: u64,
    json: &[u8],
) -> Result<Vec<u8>> {
    sealed::seal(rng, key, &sealed_place(group_id, epoch), json).map_err(|e| match e {
        SealError::Internal(e) => e,
        _ => Error::InvalidSuccessionVote("too many votes"),
    })
}

/// Opens what [`seal_votes`] made.
pub(crate) fn open_votes(
    key: &EpochKey,
    group_id: &[u8; 16],
    epoch: u64,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    sealed::open(key, &sealed_place(group_id, epoch), sealed).map_err(|e| match e {
        SealError::Internal(e) => e,
        _ => Error::Unauthorized("sealed succession votes"),
    })
}

#[cfg(test)]
mod tests;
