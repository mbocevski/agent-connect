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
//! [`FAILURE_GRACE_SECS`] ([`revoked`]).
//!
//! Which domains are fetched, and when: a domain a knock waits on (one an
//! enabled owner-domain rule allows) once its fetch is no longer fresh, and
//! one a live connection rests on every [`RECHECK_SECS`] ([`due`],
//! [`next_due`], [`fetch_due`]). The rules, the open connections and the
//! waiting knocks are read by their own modules and passed in ([`Rule`],
//! [`OpenAuto`]).
//!
//! A fetch stored in the future is due again at once, and until then it doesn't
//! count for the identity of a new knock; what it held against one stays. A few
//! minutes ahead ([`CLOCK_STEP_SECS`]) isn't the future: time synchronisation
//! sets a clock back by that much. A connection keeps its anchor meanwhile: the
//! clock may have been ahead then or be behind now, so its week without a vouch
//! is counted ([`running`]).

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

use agentconnect_core::listing::{FetchResult, LatestFetch, OwnerChecks, OwnerFile, Vouch};
use agentconnect_core::rng::Rng;

use crate::emit::{self, Causes, Recording};
use crate::inbound::Failure;
use crate::ownerfile::OwnerFetch;
use crate::platform::{Storage, StorageError, Tx};
use crate::pyjson::Json;
use crate::store::Store;
use crate::store::owner_domains::{self as table, Key, OwnerDomainFetch, OwnerDomainHistory};
use crate::store::running;

/// A fetch is fresh this long: at most one per domain in this window, and
/// the longest a new revocation can go unseen when a knock is decided.
pub const CHECK_TTL_SECS: i64 = 300;
/// Domains with live connections are read again this often.
pub const RECHECK_SECS: i64 = 6 * 3600;
/// With no fetch vouching for this long, a connection counts as revoked.
pub const FAILURE_GRACE_SECS: i64 = 7 * 86_400;
/// How long a domain's history outlives its last activity
/// (`HISTORY_RETENTION_SECS`).
pub const HISTORY_RETENTION_SECS: i64 = FAILURE_GRACE_SECS + 86_400;
/// Fetches in flight at once.
pub const MAX_FETCHES: usize = 4;
/// A domain's failed check is told to the human at most this often.
pub const FAILURE_NOTICE_SECS: i64 = 86_400;
/// How far ahead of the clock a fetch or a vouch may lie and still count.
pub const CLOCK_STEP_SECS: i64 = 300;

/// The verdicts that count against an identity.
pub const NEGATIVES: [&str; 2] = ["does_not_vouch", "revoked"];

fn unreadable() -> StorageError {
    StorageError::Corrupt("owner_domain_history".into())
}

/// A fetch result by its name, as the Python runtime passes it to the core:
/// a revocation without its time or reason.
pub(crate) fn fetch_result(name: &str) -> Result<FetchResult, StorageError> {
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

pub(crate) fn result_name(result: FetchResult) -> &'static str {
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

/// Whether `at` lies in the future at `now`, by more than the
/// [`CLOCK_STEP_SECS`] a clock may be set back by.
fn ahead(at: i64, now: i64) -> bool {
    at > now.saturating_add(CLOCK_STEP_SECS)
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
    now: i64,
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
                // The core raises a fetch to the time of the last: not to one
                // from the future, or this fetch would lose its own time.
                at: seconds(if ahead(at, now) { fetch.fetched_at } else { at }),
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
        if result == "vouches" {
            // The week begins again, also with a stored time that stays.
            running::restart(tx, &running::vouch(key))?;
        }
        let folded = OwnerDomainHistory {
            // Never earlier than it was: the clock may be behind now, and the
            // vouch would look old once it is right.
            last_vouched_at: checks.last_vouched_at.map(stored).max(seen.last_vouched_at),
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
/// fetch is fresh yet (none, one [`CHECK_TTL_SECS`] old or more, or one from
/// the future).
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
        Some(fetch) if !ahead(fetch.fetched_at, now) && now - fetch.fetched_at < CHECK_TTL_SECS => {
            judge(tx, &fetch, identity, directory, name, now).map(Some)
        }
        _ => Ok(None),
    }
}

/// What the latest fetch, fresh or not, says about `identity`: for the
/// re-checks of a decision not yet carried out, so a revocation seen since
/// stops it. A negative verdict stays decisive through failed fetches until
/// a later one vouches; otherwise a failed fetch doesn't stop it within the
/// grace after the last one that vouched. A fetch from the future only
/// counts if it is negative (`None` otherwise, as before any fetch), and a
/// vouch from the future has no grace.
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
    let result = judge(tx, &fetch, identity, directory, name, now)?;
    if result != "failed" && !ahead(fetch.fetched_at, now) {
        return Ok(Some(result.to_owned()));
    }
    let key = (domain, identity, directory, name);
    let seen = history(tx, key)?;
    if let Some(negative) = negative(&seen) {
        return Ok(Some(negative));
    }
    if ahead(fetch.fetched_at, now) {
        return Ok(None);
    }
    let vouched = seen.last_vouched_at.is_some_and(|at| !ahead(at, now));
    let lapsed = !vouched || revoked(tx, key, now)?;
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
/// failed and none has vouched for [`FAILURE_GRACE_SECS`]. For a vouch from
/// the future that is counted ([`running::age`]).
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
    let lapsed = match seen.last_vouched_at {
        None => true,
        Some(at) => running::age(tx, &running::vouch(key), at, now)? >= FAILURE_GRACE_SECS,
    };
    Ok(seen.latest.as_deref() == Some("failed") && lapsed)
}

// -- which domains are fetched, and when --------------------------------------

/// The kind of standing rule that names owner domains (`trust.OWNER_DOMAIN`).
pub const OWNER_DOMAIN: &str = "owner_domain";

/// A standing rule, with what these checks read of it: its `name`, `kind`,
/// whether it is `enabled`, and for an owner-domain rule, the `domains` its
/// fields allow (empty for any other kind).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The rule's name.
    pub name: String,
    /// Its kind (`owner_domain`, ...).
    pub kind: String,
    /// Whether it is enabled.
    pub enabled: bool,
    /// The domains an owner-domain rule allows (`fields.domains`).
    pub domains: Vec<String>,
}

/// An open automatic connection: the `rule` it was made under, and the
/// `owner_domain` it rests on, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenAuto {
    /// The rule's name.
    pub rule: String,
    /// The owner domain the connection rests on.
    pub owner_domain: Option<String>,
}

/// The enabled owner-domain rules, none while the rules are off (`_rules`).
fn owner_domain_rules(active: bool, rules: &[Rule]) -> impl Iterator<Item = &Rule> {
    rules
        .iter()
        .filter(move |r| active && r.kind == OWNER_DOMAIN && r.enabled)
}

/// Whether an enabled rule allows `domain`: only then is it fetched
/// (`allowed`).
#[must_use]
pub fn allowed(active: bool, rules: &[Rule], domain: Option<&str>) -> bool {
    domain.is_some_and(|d| {
        owner_domain_rules(active, rules).any(|r| r.domains.iter().any(|x| x == d))
    })
}

/// The domains the knocks still being decided (`checking`) claim
/// (`_waiting_domains`).
#[must_use]
pub fn waiting_domains(checking: &[Option<String>]) -> BTreeSet<String> {
    checking.iter().flatten().cloned().collect()
}

/// The domains an owner-domain rule's live connections rest on
/// (`_connected_domains`): whatever the rule's state now.
#[must_use]
pub fn connected_domains(rules: &[Rule], autos: &[OpenAuto]) -> BTreeSet<String> {
    let kind = |name: &str| {
        rules
            .iter()
            .find(|r| r.name == name)
            .map(|r| r.kind.as_str())
    };
    autos
        .iter()
        .filter(|c| kind(&c.rule) == Some(OWNER_DOMAIN))
        .filter_map(|c| c.owner_domain.clone())
        .collect()
}

/// When `domain` is next due: `every` after its last fetch, or at once
/// (`_due_at`), also when that fetch is from the future.
fn due_at(fetched_at: &impl Fn(&str) -> Option<i64>, domain: &str, every: i64, now: i64) -> i64 {
    fetched_at(domain)
        .filter(|at| !ahead(*at, now))
        .map_or(0, |at| at + every)
}

/// When the next fetch is due, for the knock timer (`next_due`).
/// `fetched_at` is when a domain was last fetched.
#[must_use]
pub fn next_due(
    waiting: &BTreeSet<String>,
    connected: &BTreeSet<String>,
    fetched_at: impl Fn(&str) -> Option<i64>,
    now: i64,
) -> Option<i64> {
    let waits = waiting
        .iter()
        .map(|d| due_at(&fetched_at, d, CHECK_TTL_SECS, now));
    let rests = connected
        .iter()
        .map(|d| due_at(&fetched_at, d, RECHECK_SECS, now));
    waits.chain(rests).min()
}

/// The domains to fetch now, sorted (`due`): one a knock waits on whose
/// fetch is no longer fresh, or one a live connection rests on that wasn't
/// read for [`RECHECK_SECS`]; of those, the ones an enabled rule allows,
/// and any whose connection's recheck is due.
#[must_use]
pub fn due(
    active: bool,
    rules: &[Rule],
    waiting: &BTreeSet<String>,
    connected: &BTreeSet<String>,
    fetched_at: impl Fn(&str) -> Option<i64>,
    now: i64,
) -> Vec<String> {
    let waits = waiting
        .iter()
        .filter(|d| due_at(&fetched_at, d, CHECK_TTL_SECS, now) <= now);
    let rests: BTreeSet<&String> = connected
        .iter()
        .filter(|d| due_at(&fetched_at, d, RECHECK_SECS, now) <= now)
        .collect();
    let all: BTreeSet<&String> = waits.chain(rests.iter().copied()).collect();
    all.into_iter()
        // A domain only a connection allows is fetched when its recheck is
        // due, not because a knock waits on it (the Python's `connected`
        // there is the due ones).
        .filter(|d| allowed(active, rules, Some(d)) || rests.contains(*d))
        .cloned()
        .collect()
}

/// Whether the human is told that `domain`'s fetch failed: at most once a
/// day per domain (`_tell_failed`), `told_at` being when they last were.
#[must_use]
pub fn tell_failure(told_at: Option<i64>, now: i64) -> bool {
    told_at.is_none_or(|told| now - told >= FAILURE_NOTICE_SECS)
}

/// The `owner_domain_check_failed` event: its cause, one a day per domain,
/// and its data.
#[must_use]
pub fn failure_event(domain: &str, failure: &str, now: i64) -> (String, Json) {
    let cause = format!(
        "owner_domain/{domain}/failed/{}",
        now.div_euclid(FAILURE_NOTICE_SECS)
    );
    let data = Json::Object(
        [
            ("domain".to_owned(), Json::String(domain.to_owned())),
            ("reason".to_owned(), Json::String(failure.to_owned())),
        ]
        .into_iter()
        .collect(),
    );
    (cause, data)
}

/// What fetching owner files needs from the runtime.
pub trait DomainHost: Send + Sync {
    /// The daemon database's storage.
    type Storage: Storage;
    /// The daemon database.
    fn store(&self) -> &Store<Self::Storage>;
    /// The time, in seconds.
    fn now(&self) -> i64;
    /// Fetch `domain`'s owner file (`OwnerFileFetcher.fetch`).
    fn fetch(&self, domain: &str) -> impl Future<Output = OwnerFetch> + Send;
    /// The engine's events.
    fn events(&self) -> &dyn Recording;
    /// The random source an event's id may need.
    fn rng(&self) -> &Rng;
}

/// Why fetching stopped.
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    /// The store's.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// Recording the failure event failed.
    #[error("event: {}", .0.reason)]
    Event(Failure),
}

/// Fetch what is [`due`], at most [`MAX_FETCHES`] at once, and store each
/// result (`fetch_due`); a failed fetch is told to the human at most once a
/// day. Returns the domains fetched.
///
/// # Errors
///
/// The store's, or the failure event's.
pub async fn fetch_due<H: DomainHost>(
    host: &H,
    active: bool,
    rules: &[Rule],
    waiting: &BTreeSet<String>,
    connected: &BTreeSet<String>,
    now: i64,
) -> Result<Vec<String>, FetchError> {
    let fetches = host.store().transaction(|tx| {
        let all: BTreeSet<&String> = waiting.union(connected).collect();
        all.into_iter()
            .map(|d| Ok((d.clone(), table::fetch(tx, d)?.map(|f| f.fetched_at))))
            .collect::<Result<Vec<_>, StorageError>>()
    })?;
    let fetched_at = |d: &str| fetches.iter().find(|(x, _)| x == d).and_then(|(_, at)| *at);
    let domains = due(active, rules, waiting, connected, fetched_at, now);
    let results = bounded(domains.iter().map(|d| host.fetch(d)).collect(), MAX_FETCHES).await;
    let at = host.now();
    for (domain, fetched) in domains.iter().zip(results) {
        let data = fetched.data.as_deref();
        host.store()
            .transaction(|tx| table::put_fetch(tx, domain, at, data, fetched.failure))?;
        if fetched.data.is_none() {
            tell_failed(host, domain, fetched.failure.unwrap_or_default(), at)?;
        }
    }
    Ok(domains)
}

/// `owner_domain_check_failed`, at most once per domain per day
/// (`_tell_failed`).
fn tell_failed<H: DomainHost>(
    host: &H,
    domain: &str,
    failure: &str,
    now: i64,
) -> Result<(), FetchError> {
    let told = host
        .store()
        .transaction(|tx| table::fetch(tx, domain))?
        .and_then(|f| f.failure_told_at);
    if !tell_failure(told, now) {
        return Ok(());
    }
    host.store()
        .transaction(|tx| table::told_failure(tx, domain, now))?;
    let (cause, data) = failure_event(domain, failure, now);
    emit::emit(
        host.events(),
        None,
        "owner_domain_check_failed",
        Some(&cause),
        &data,
        &mut Causes::default(),
        host.rng(),
        None,
    )
    .map_err(FetchError::Event)
}

/// Run `futures`, at most `limit` at once, and their outputs in order
/// (`asyncio.gather` under a semaphore).
async fn bounded<F: Future>(futures: Vec<F>, limit: usize) -> Vec<F::Output> {
    let mut futures: Vec<Option<Pin<Box<F>>>> =
        futures.into_iter().map(|f| Some(Box::pin(f))).collect();
    let mut out: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut running = 0;
        for (i, slot) in futures.iter_mut().enumerate() {
            if running == limit {
                break;
            }
            if let Some(f) = slot {
                // Only a future still running counts against the limit: one
                // that ends here frees its place for the next.
                match f.as_mut().poll(cx) {
                    Poll::Ready(v) => {
                        out[i] = Some(v);
                        *slot = None;
                    }
                    Poll::Pending => running += 1,
                }
            }
        }
        if futures.iter().all(Option::is_none) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    out.into_iter().flatten().collect()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{MAX_FETCHES, bounded};

    /// At most `MAX_FETCHES` run at once, each to its end, and the outputs
    /// come back in the order the futures were given.
    #[tokio::test]
    async fn bounded_runs_at_most_the_limit_at_once_and_keeps_the_order() {
        let (active, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let one = |i: usize| {
            let (active, most) = (&active, &most);
            async move {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                most.fetch_max(now, Ordering::SeqCst);
                tokio::task::yield_now().await;
                tokio::task::yield_now().await;
                active.fetch_sub(1, Ordering::SeqCst);
                i * 10
            }
        };
        let got = bounded((0..9).map(one).collect(), MAX_FETCHES).await;
        assert_eq!(got, (0..9).map(|i| i * 10).collect::<Vec<_>>());
        assert_eq!(most.load(Ordering::SeqCst), MAX_FETCHES);
    }
}
