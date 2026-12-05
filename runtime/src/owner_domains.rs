//! The door owner's checks of an owner-domain claim (ADR-007 Decision 3,
//! SPEC §6.6.4, §13.2.4), ported from the Python runtime's
//! `agentconnect.runtime.owner_domains`: what a fetch of a domain's owner
//! file says about an identity in one listing, folded into that listing's
//! history as the core's [`OwnerChecks`] folds it, and what that history
//! decides.
//!
//! A knock that claims an owner domain waits until its domain has a fresh
//! fetch ([`check`]); a decision not yet carried out is checked again
//! against the latest fetch ([`standing`]); a live connection loses its
//! anchor once the file stops vouching or no fetch has vouched for
//! [`FAILURE_GRACE_SECS`] ([`revoked`]). Which domains are fetched, and when,
//! comes with the knocks.

use agentconnect_core::listing::{FetchResult, LatestFetch, OwnerChecks, OwnerFile, Vouch};

use crate::platform::{StorageError, Tx};
use crate::store::owner_domains::{self as table, Key, OwnerDomainFetch, OwnerDomainHistory};

/// A fetch is fresh this long: at most one per domain in this window, and
/// the longest a new revocation can go unseen when a knock is decided.
pub const CHECK_TTL_SECS: i64 = 300;
/// Domains with live connections are read again this often.
pub const RECHECK_SECS: i64 = 6 * 3600;
/// With no fetch vouching for this long, a connection counts as revoked.
pub const FAILURE_GRACE_SECS: i64 = 7 * 86_400;
/// Fetches in flight at once.
pub const MAX_FETCHES: usize = 4;
/// A domain's failed check is told to the human at most this often.
pub const FAILURE_NOTICE_SECS: i64 = 86_400;

/// The verdicts that count against an identity.
pub const NEGATIVES: [&str; 2] = ["does_not_vouch", "revoked"];

fn unreadable() -> StorageError {
    StorageError::Backend("unreadable row: owner_domain_history".into())
}

/// A fetch result by its name, as the Python runtime passes it to the core:
/// a revocation without its time or reason.
fn fetch_result(name: &str) -> Result<FetchResult, StorageError> {
    Ok(match name {
        "vouches" => FetchResult::Fetched(Vouch::Vouches),
        "does_not_vouch" => FetchResult::Fetched(Vouch::DoesNotVouch),
        "revoked" => FetchResult::Fetched(Vouch::Revoked {
            revoked_at: None,
            reason: None,
        }),
        "failed" => FetchResult::Failed,
        _ => return Err(unreadable()),
    })
}

fn result_name(result: FetchResult) -> &'static str {
    match result {
        FetchResult::Fetched(v) => v.as_str(),
        FetchResult::Failed => "failed",
    }
}

fn seconds(at: i64) -> u64 {
    u64::try_from(at).unwrap_or(0)
}

fn stored(at: u64) -> i64 {
    i64::try_from(at).unwrap_or(i64::MAX)
}

/// The history of `key`, empty when there is none.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn history(tx: &dyn Tx, key: Key<'_>) -> Result<OwnerDomainHistory, StorageError> {
    Ok(table::history(tx, key)?.unwrap_or_default())
}

/// What `fetch` says about `identity` in the listing `name` at
/// `directory` (`vouches`, `does_not_vouch`, `revoked` or `failed`), folded
/// into that listing's history unless this fetch already was.
///
/// # Errors
///
/// [`StorageError::Backend`], also for a history the Python store wouldn't
/// write.
pub fn judge(
    tx: &mut dyn Tx,
    fetch: &OwnerDomainFetch,
    identity: &str,
    directory: &str,
    name: &str,
) -> Result<&'static str, StorageError> {
    let result = match &fetch.data {
        None => "failed",
        Some(data) => result_name(OwnerFile::fetch_result(data, identity, directory, name)),
    };
    let key = (fetch.domain.as_str(), identity, directory, name);
    let seen = history(tx, key)?;
    if seen.latest_at != Some(fetch.fetched_at) {
        let negative = match (seen.last_negative_at, &seen.last_negative) {
            (None, _) => None,
            (Some(at), Some(verdict)) => {
                let v = match verdict.as_str() {
                    "does_not_vouch" => Vouch::DoesNotVouch,
                    "revoked" => Vouch::Revoked {
                        revoked_at: None,
                        reason: None,
                    },
                    _ => return Err(unreadable()),
                };
                Some((seconds(at), v))
            }
            (Some(_), None) => return Err(unreadable()),
        };
        let latest = match (seen.latest_at, &seen.latest) {
            (None, _) => None,
            (Some(at), Some(r)) => Some(LatestFetch {
                at: seconds(at),
                result: fetch_result(r)?,
            }),
            (Some(_), None) => return Err(unreadable()),
        };
        let mut checks = OwnerChecks {
            last_vouched_at: seen.last_vouched_at.map(seconds),
            last_negative: negative,
            latest,
            skipped: false,
        };
        checks.record(seconds(fetch.fetched_at), fetch_result(result)?);
        let folded = OwnerDomainHistory {
            last_vouched_at: checks.last_vouched_at.map(stored),
            last_negative_at: checks.last_negative.map(|(at, _)| stored(at)),
            last_negative: checks.last_negative.map(|(_, v)| v.as_str().to_owned()),
            latest_at: checks.latest.map(|l| stored(l.at)),
            latest: checks.latest.map(|l| result_name(l.result).to_owned()),
            revoked_told_at: seen.revoked_told_at,
        };
        table::put_history(tx, key, &folded)?;
    }
    Ok(result)
}

/// What a fresh fetch of `domain`'s file says about `identity` in the
/// listing knocked on, folded into that listing's history; `None` when no
/// fetch is fresh yet (none, or one [`CHECK_TTL_SECS`] old or more).
///
/// # Errors
///
/// As [`judge`].
pub fn check(
    tx: &mut dyn Tx,
    domain: &str,
    identity: &str,
    directory: &str,
    name: &str,
    now: i64,
) -> Result<Option<&'static str>, StorageError> {
    match table::fetch(tx, domain)? {
        Some(fetch) if now - fetch.fetched_at < CHECK_TTL_SECS => {
            judge(tx, &fetch, identity, directory, name).map(Some)
        }
        _ => Ok(None),
    }
}

/// What the latest fetch, fresh or not, says about `identity`: for the
/// re-checks of a decision not yet carried out, so a revocation seen since
/// stops it. A negative verdict stays decisive through failed fetches until
/// a later one vouches; otherwise a failed fetch doesn't stop it within the
/// grace after the last one that vouched.
///
/// # Errors
///
/// As [`judge`].
pub fn standing(
    tx: &mut dyn Tx,
    domain: &str,
    identity: &str,
    directory: &str,
    name: &str,
    now: i64,
) -> Result<Option<String>, StorageError> {
    let Some(fetch) = table::fetch(tx, domain)? else {
        return Ok(None);
    };
    let result = judge(tx, &fetch, identity, directory, name)?;
    if result != "failed" {
        return Ok(Some(result.to_owned()));
    }
    let key = (domain, identity, directory, name);
    let seen = history(tx, key)?;
    if let Some(negative) = negative(&seen) {
        return Ok(Some(negative));
    }
    let lapsed = seen.last_vouched_at.is_none() || revoked(tx, key, now)?;
    Ok(Some(if lapsed { "failed" } else { "vouches" }.to_owned()))
}

/// The negative verdict a listing's history stands on, or `None`. A
/// negative is sticky, as in the core: a failed fetch doesn't clear it,
/// only a later fetch that vouches does.
#[must_use]
pub fn negative(history: &OwnerDomainHistory) -> Option<String> {
    let negative = |v: &Option<String>| v.clone().filter(|v| NEGATIVES.contains(&v.as_str()));
    match history.latest.as_deref() {
        Some("vouches") => None,
        _ => negative(&history.latest).or_else(|| negative(&history.last_negative)),
    }
}

/// When the human heard that the file stopped vouching for this identity
/// in this listing (`None` once it vouches again), so they hear it once.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn mark_told(tx: &mut dyn Tx, key: Key<'_>, at: Option<i64>) -> Result<(), StorageError> {
    let mut seen = history(tx, key)?;
    seen.revoked_told_at = at;
    table::put_history(tx, key, &seen)
}

/// After a fetch: whether a connection made on this listing lost its
/// anchor: the history stands on a negative verdict, or the latest fetch
/// failed and none has vouched for [`FAILURE_GRACE_SECS`].
///
/// # Errors
///
/// [`StorageError::Backend`], also when no fetch has made a history for
/// `key`: the Python runtime raises then too (it reads the history's
/// `last_vouched_at` without a default), and an answer of `false` would
/// read as still vouched.
pub fn revoked(tx: &dyn Tx, key: Key<'_>, now: i64) -> Result<bool, StorageError> {
    let Some(seen) = table::history(tx, key)? else {
        return Err(StorageError::Backend(
            "no owner-domain history for this listing".into(),
        ));
    };
    if negative(&seen).is_some() {
        return Ok(true);
    }
    let lapsed = seen
        .last_vouched_at
        .is_none_or(|vouched| now - vouched >= FAILURE_GRACE_SECS);
    Ok(seen.latest.as_deref() == Some("failed") && lapsed)
}
