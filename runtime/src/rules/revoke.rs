//! The human's revokes of the connections the standing rules made, the
//! owner-domain re-checks that end them, and the caps the human hears of
//! (ADR-007), as `agentconnect.runtime.trust`'s `RuleService` runs them:
//! `revoke` (and its `abandon`), `revoke_introduced`, `introduced_by`,
//! `_still_matching`, `recheck_owner_domains`, `relay_quota_reached` and
//! `tell_capped`.
//!
//! Ending a connection is [`super::connections`]'s; this module decides
//! which to end and answers the human.
//!
//! **Human-only.** [`revoke`] and [`revoke_introduced`] take a [`Human`]
//! proof, which only the human's token gives (`crate::tokens`), so an
//! agent's request, or a peer's message, can't end anyone's connection.

use std::collections::BTreeSet;

use serde_json::Value;

use super::connections::{self, ConnectionsHost, backend, in_tx, object, opt_text, text};
use crate::errors::ApiError;
use crate::evaluation::{DAY, HOUR, RELAY_QUOTA_KEY, RELAY_QUOTA_SECS};
use crate::owner_domains;
use crate::platform::{StorageError, Tx};
use crate::pyjson::{self, Json};
use crate::store::trust::{self as store, AutoConnection};
use crate::store::{corrupt_kv, kv, membership};
use crate::tokens::Human;
use crate::trust::{Anchor, Introduced, OWNER_DOMAIN, Request, anchor, kind};

/// A commit in the outbox that removes a peer (`Store.queued_removals`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedRemoval {
    /// Its place in the outbox.
    pub seq: i64,
    /// Built and sent (its payload has an `env`): the relay may still take
    /// it.
    pub built: bool,
}

/// What the revokes and re-checks ask of the rest of the runtime, beyond
/// what ending a connection does.
pub trait RevokeHost: ConnectionsHost {
    /// Whether the invite `invite_id` was made `--pinned-only`; `false` when
    /// there is no such invite (`Store.invite`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn pinned_only(&self, tx: &dyn Tx, invite_id: &str) -> Result<bool, StorageError>;

    /// The unused introductions of `identity` that would connect it again
    /// (`Introductions.candidates`, issued by `now`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn introduction_candidates(
        &self,
        tx: &dyn Tx,
        identity: &str,
        now: i64,
    ) -> Result<Vec<Introduced>, StorageError>;

    /// The commits queued to remove `identity` from `group_id`
    /// (`Store.queued_removals`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn queued_removals(
        &self,
        tx: &dyn Tx,
        group_id: &str,
        identity: &str,
    ) -> Result<Vec<QueuedRemoval>, StorageError>;

    /// Whether the relay refused a removal of `identity` from `group_id` whose
    /// commit may land after all.
    ///
    /// # Errors
    ///
    /// The store's.
    fn removal_may_land(
        &self,
        tx: &dyn Tx,
        group_id: &str,
        identity: &str,
    ) -> Result<bool, StorageError>;

    /// The outbox row `seq` fails: it won't be sent.
    ///
    /// # Errors
    ///
    /// The store's.
    fn fail_outbox(&self, tx: &mut dyn Tx, seq: i64) -> Result<(), StorageError>;

    /// `introducer`'s pending introductions in `group_id` are void
    /// (`Introductions.void_from`, ADR-007 Decision 5).
    ///
    /// # Errors
    ///
    /// The store's.
    fn void_from(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        introducer: &str,
    ) -> Result<(), StorageError>;

    /// Every pending introduction of `introducer`'s is void
    /// (`Store.void_introductions(introducer=…)`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn void_introductions(&self, tx: &mut dyn Tx, introducer: &str) -> Result<(), StorageError>;

    /// Tell the human now (`Engine.emit` with no group).
    ///
    /// # Errors
    ///
    /// The store's.
    fn emit(&self, kind: &str, data: &Json) -> Result<(), StorageError>;
}

/// Why a revoke stopped.
#[derive(Debug, thiserror::Error)]
pub enum RevokeError {
    /// An answer for the local API.
    #[error("{} {}: {}", .0.status, .0.code, .0.message)]
    Api(ApiError),
    /// The store's.
    #[error(transparent)]
    Storage(#[from] StorageError),
}

impl From<ApiError> for RevokeError {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

/// A listing's part of an owner-domain key, as the Python's `str()` makes
/// it of a column that may be missing.
fn part(value: Option<&str>) -> &str {
    value.unwrap_or("None")
}

/// The enabled rules whose anchor still holds for a connection's peer: they
/// may connect it again, so the human is told (`_still_matching`).
///
/// # Errors
///
/// The store's.
pub fn still_matching(
    h: &dyn RevokeHost,
    tx: &mut dyn Tx,
    c: &AutoConnection,
) -> Result<Vec<String>, StorageError> {
    let (mut invite_id, mut pinned_only) = (None, false);
    if c.via == "join"
        && let Some(approval) = h.approval(tx, &c.request_id)?
        && let Some(id) = approval.invite_id
    {
        // As the rules saw it: a join on a --pinned-only invite.
        pinned_only = h.pinned_only(tx, &id)?;
        invite_id = Some(id);
    }
    let now = h.now();
    let mut request = Request {
        via: c.via.clone(),
        identity: c.identity.clone(),
        directory: c.directory.clone(),
        name: c.name.clone(),
        invite_id,
        pinned_only,
        // An unused introduction of the peer would connect it again too.
        introductions: h.introduction_candidates(tx, &c.identity, now)?,
        ..Request::default()
    };
    if let Some(domain) = &c.owner_domain {
        // What the latest fetch says of it, as for a knock (SPEC 13.2.4).
        request.owner_check = owner_domains::standing(
            tx,
            domain,
            &c.identity,
            part(c.directory.as_deref()),
            part(c.name.as_deref()),
            now,
        )?;
        request.owner_domain = Some(domain.clone());
    }
    let mut out = Vec::new();
    for rule in store::rules(tx)? {
        let Some(spec) = kind(&rule.kind) else {
            continue;
        };
        if !rule.enabled {
            continue;
        }
        // Fields that aren't the kind's shape: the Python's `match` raises
        // on them, so the revoke fails rather than leave a rule unnamed.
        let holds = anchor(spec, &Value::from(&rule.fields), &request)
            .map_err(|_| StorageError::Corrupt("trust_rules.fields".into()))?;
        if holds == Anchor::Holds {
            out.push(rule.name);
        }
    }
    Ok(out)
}

fn names(rules: Vec<String>) -> Json {
    Json::Array(rules.into_iter().map(Json::String).collect())
}

/// **Human-only.** End one connection a rule made: delivery stops in this
/// transaction, then the peer is removed. Disables nothing: a rule that
/// still matches may connect it again, and the answer says which
/// (`revoke`).
///
/// `abandon`: give up on an ending connection whose removal can't be made:
/// it ends (`human`) with the peer still in the group, an ordinary member
/// under no rule, and sends go out again.
///
/// # Errors
///
/// [`RevokeError::Api`] for a request the Python refuses, else the store's.
pub fn revoke(
    human: &Human<'_>,
    h: &dyn RevokeHost,
    group_id: &str,
    identity: Option<&str>,
    all_instances: bool,
    abandon: bool,
) -> Result<Json, RevokeError> {
    if abandon && all_instances {
        return Err(ApiError::new(400, "bad_request", "abandon or all_instances, not both").into());
    }
    let live: Vec<AutoConnection> = in_tx(h, |tx| store::open_autos(tx))?
        .into_iter()
        .filter(|c| c.group_id == group_id)
        .collect();
    if identity.is_none() && live.len() > 1 {
        let msg = "more than one connection here: name the member";
        return Err(ApiError::new(400, "bad_request", msg).into());
    }
    let connection = match identity {
        None => live.into_iter().next(),
        Some(chosen) => live.into_iter().find(|c| c.identity == chosen),
    };
    if connection.is_none() && !abandon {
        // One that ended by the human's word alone may go on yet.
        let marked = in_tx(h, |tx| {
            let marked = membership::revoke_marked(tx, group_id, identity, all_instances)?;
            if let Some(c) = &marked {
                h.void_from(tx, group_id, &c.identity)?;
            }
            Ok(marked)
        })?;
        if let Some(c) = marked {
            return revoked(human, h, &c, "ended");
        }
    }
    let Some(connection) = connection.filter(|c| !abandon || c.ending.is_some()) else {
        let msg = "no live connection a rule made with that member";
        return Err(ApiError::new(404, "not_found", msg).into());
    };
    let chosen = connection.identity.clone();
    if abandon {
        if in_tx(h, |tx| membership::is_unconfirmed(tx, group_id))? {
            // The member stays in the real group, whatever this one shows.
            return Err(crate::groups::resync_unconfirmed().into());
        }
        let queued = in_tx(h, |tx| h.queued_removals(tx, group_id, &chosen))?;
        if queued.iter().any(|r| r.built) {
            // Built and sent: the relay may still take it.
            let msg = "a removal is in flight: wait for it to land or fail, then abandon";
            return Err(ApiError::new(409, "removal_in_flight", msg).into());
        }
        let (events, may_land) = in_tx(h, |tx| {
            // Not built yet: it mustn't land after the human gave up.
            for r in &queued {
                h.fail_outbox(tx, r.seq)?;
            }
            store::clear_ending(tx, group_id, &chosen)?;
            let events = connections::connection_ended(h, tx, group_id, &chosen, "human")?;
            Ok((events, h.removal_may_land(tx, group_id, &chosen)?))
        })?;
        h.notify_soon(events);
        let still = in_tx(h, |tx| still_matching(h, tx, &connection))?;
        let mut answer = vec![
            ("group_id", text(group_id)),
            ("identity", text(&chosen)),
            ("status", text("abandoned")),
            ("rules_still_matching", names(still)),
        ];
        if may_land {
            // Not refused for it: in a quiet group nothing may ever settle it.
            answer.push(("may_still_land", Json::Bool(true)));
        }
        return Ok(object(answer));
    }
    h.transaction(&mut |tx| {
        connections::end_now(h, tx, &connection, "revoked", all_instances)?;
        // ADR-007 Decision 5: its pending introductions here are void.
        h.void_from(tx, group_id, &chosen)
    })?;
    revoked(human, h, &connection, "ending")
}

/// The answer to the revoke of `connection`, which is `status` now.
fn revoked(
    human: &Human<'_>,
    h: &dyn RevokeHost,
    connection: &AutoConnection,
    status: &str,
) -> Result<Json, RevokeError> {
    let still = in_tx(h, |tx| still_matching(h, tx, connection))?;
    let introduced = introduced_by(human, h, &connection.identity)?;
    Ok(object(vec![
        ("group_id", text(&connection.group_id)),
        ("identity", text(&connection.identity)),
        ("status", text(status)),
        ("rules_still_matching", names(still)),
        ("introduced", Json::Array(introduced)),
    ]))
}

fn introduced(
    h: &dyn ConnectionsHost,
    introducer: &str,
) -> Result<Vec<AutoConnection>, StorageError> {
    Ok(in_tx(h, |tx| store::open_autos(tx))?
        .into_iter()
        .filter(|c| c.introducer.as_deref() == Some(introducer) && c.ending.is_none())
        .collect())
}

/// **Human-only.** End every live connection `introducer`'s introductions
/// made (`trust revoke --introduced-by`), as a revoke ends one, and void
/// its pending introductions (`revoke_introduced`). `expect` is the groups
/// the human was shown ([`introduced_by`]): a list that changed since is
/// refused, so nothing ends that the human didn't see.
///
/// # Errors
///
/// [`RevokeError::Api`] (`stale_preview`), else the store's.
pub fn revoke_introduced(
    _human: &Human<'_>,
    h: &dyn RevokeHost,
    introducer: &str,
    expect: &[String],
) -> Result<Json, RevokeError> {
    let live = introduced(h, introducer)?;
    let mut shown: Vec<&str> = live.iter().map(|c| c.group_id.as_str()).collect();
    let mut wanted: Vec<&str> = expect.iter().map(String::as_str).collect();
    shown.sort_unstable();
    wanted.sort_unstable();
    if shown != wanted {
        let msg = "the connections this peer introduced changed: list them again";
        return Err(ApiError::new(409, "stale_preview", msg).into());
    }
    h.transaction(&mut |tx| {
        for c in &live {
            connections::end_now(h, tx, c, "revoked", false)?;
        }
        membership::end_marked(tx, "revoked", &|c| {
            c.introducer.as_deref() == Some(introducer)
        })?;
        h.void_introductions(tx, introducer)
    })?;
    let ending = live
        .iter()
        .map(|c| {
            object(vec![
                ("group_id", text(&c.group_id)),
                ("identity", text(&c.identity)),
            ])
        })
        .collect();
    Ok(object(vec![
        ("introducer", text(introducer)),
        ("ending", Json::Array(ending)),
    ]))
}

/// The live connections `introducer`'s introductions made: they stay when
/// it is revoked (ADR-007 Decision 5), and the human may end them with
/// `trust revoke --introduced-by` (`introduced_by`). The human's only: an
/// agent that could list them would learn the rule set's shape.
///
/// # Errors
///
/// The store's.
pub fn introduced_by(
    _human: &Human<'_>,
    h: &dyn ConnectionsHost,
    introducer: &str,
) -> Result<Vec<Json>, StorageError> {
    Ok(introduced(h, introducer)?
        .iter()
        .map(|c| {
            object(vec![
                ("group_id", text(&c.group_id)),
                ("identity", text(&c.identity)),
                ("rule", text(&c.rule)),
            ])
        })
        .collect())
}

/// After the owner files of `fetched` were read again: each live connection
/// an owner-domain rule made on one of them whose identity the file no
/// longer vouches for (it is revoked, or the file parses and doesn't list
/// it, or no fetch vouched for 7 days) gets its rule's `on_revoke` (ADR-007
/// Decision 3): `remove` ends it, `leave` keeps it. The human hears
/// `owner_domain_revoked` either way, once (`recheck_owner_domains`).
///
/// # Errors
///
/// The store's, and a verdict that can't be read: it stops the re-check
/// with nothing told, as the Python's raise does, and never reads as
/// vouched.
pub fn recheck_owner_domains(
    h: &dyn RevokeHost,
    fetched: &BTreeSet<String>,
) -> Result<(), StorageError> {
    let now = h.now();
    let mut events = Vec::new();
    for c in in_tx(h, |tx| store::open_autos(tx))? {
        let Some(rule) = in_tx(h, |tx| store::rule(tx, &c.rule))? else {
            continue;
        };
        let Some(domain) = c.owner_domain.as_deref().filter(|d| fetched.contains(*d)) else {
            continue;
        };
        if rule.kind != OWNER_DOMAIN.name {
            continue;
        }
        // This connection's own listing, kept with it: the file vouches per
        // listing, and another listing's verdict says nothing here.
        let key = (
            domain,
            c.identity.as_str(),
            part(c.directory.as_deref()),
            part(c.name.as_deref()),
        );
        let told = in_tx(h, |tx| {
            owner_domains::check(tx, key.0, key.1, key.2, key.3, now)?;
            let history = owner_domains::history(tx, key)?;
            if !owner_domains::revoked(tx, key, now)? {
                if history.revoked_told_at.is_some() {
                    owner_domains::mark_told(tx, key, None)?;
                }
                return Ok(None);
            }
            let Some(on_revoke) = rule.fields.get("on_revoke") else {
                return Err(StorageError::Corrupt("trust_rules.fields".into()));
            };
            if matches!(on_revoke, Json::String(r) if r == "remove") && c.ending.is_none() {
                end_owner_domain(h, tx, &c)?;
            }
            if history.revoked_told_at.is_some() {
                return Ok(None);
            }
            owner_domains::mark_told(tx, key, Some(now))?;
            let data = object(vec![
                ("rule", text(&rule.name)),
                ("domain", text(domain)),
                ("group_id", text(&c.group_id)),
                ("identity", text(&c.identity)),
                ("result", opt_text(history.latest.as_deref())),
                ("on_revoke", on_revoke.clone()),
            ]);
            let cause = format!(
                "owner_domain/{domain}/{}/{}/revoked/{now}",
                c.identity, c.group_id
            );
            h.told(tx, "owner_domain_revoked", &cause, &data)
        })?;
        events.extend(told);
    }
    h.notify_soon(events);
    Ok(())
}

/// End a connection whose owner domain no longer vouches: remove the peer
/// if it is in the group, or withdraw an approval not carried out
/// (`_end_owner_domain`).
fn end_owner_domain(
    h: &dyn RevokeHost,
    tx: &mut dyn Tx,
    c: &AutoConnection,
) -> Result<(), StorageError> {
    if h.members(tx, &c.group_id)?
        .iter()
        .any(|m| m.identity == c.identity)
    {
        connections::end_now(h, tx, c, "owner_domain_revoked", false)
    } else {
        h.add_failed(tx, &c.request_id, "owner_domain_revoked")
    }
}

fn int(n: i64) -> Json {
    Json::Number(n.into())
}

/// How long a cap counts as reached once told (`CAP_WINDOWS`).
fn cap_window(cap: &str) -> Option<i64> {
    Some(match cap {
        "new_per_hour" | "open_at_once" => HOUR,
        "new_per_day" | "daily_ceiling" | "per_identity" => DAY,
        "relay_quota" => RELAY_QUOTA_SECS,
        _ => return None,
    })
}

/// The relay refused a group a rule's approval needed with
/// `quota_exceeded`: that counts as a cap reached, for every rule, for a
/// while (ADR-007 Decision 7), so the human's own approvals keep the
/// mailbox's group budget (`relay_quota_reached`).
///
/// # Errors
///
/// The store's.
pub fn relay_quota_reached(h: &dyn RevokeHost, rule: &str) -> Result<(), StorageError> {
    let until = h.now().saturating_add(RELAY_QUOTA_SECS);
    in_tx(h, |tx| kv::set(tx, RELAY_QUOTA_KEY, &until.to_string()))?;
    tell_capped(h, &[(rule.to_owned(), "relay_quota".to_owned())])
}

/// An integer as the Python's `int()` of a stored value reads one that the
/// store wrote; anything else is an unreadable `kv` value.
fn integer(value: Option<&Json>) -> Result<i64, StorageError> {
    match value {
        Some(Json::Number(n)) if n.is_i64() => Ok(n.as_i64().unwrap_or_default()),
        _ => Err(StorageError::Corrupt("kv.rules/cap_told".into())),
    }
}

/// Tell the human of rules at a cap (`rule_cap_reached`): once per rule and
/// cap per window, with how many requests met it since the last time
/// (ADR-007 Decision 7). Nothing tells the requester (`tell_capped`).
///
/// # Errors
///
/// The store's, also for a cap it doesn't know or a kept count that isn't
/// one.
pub fn tell_capped(h: &dyn RevokeHost, capped: &[(String, String)]) -> Result<(), StorageError> {
    let now = h.now();
    for (rule, cap) in capped {
        let key = format!("rules/cap_told/{rule}/{cap}");
        let raw = in_tx(h, |tx| kv::get(tx, &key))?;
        let mut seen = match raw {
            None => vec![
                ("told".to_owned(), Json::Null),
                ("dropped".to_owned(), int(0)),
            ],
            Some(raw) => match pyjson::loads(raw.as_bytes(), raw.len()) {
                Ok(Json::Object(members)) => members,
                _ => return Err(corrupt_kv(&key)),
            },
        };
        let field = |seen: &[(String, Json)], name: &str| {
            seen.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
        };
        // Only a key already read is set, so its place in the object stays.
        let set = |seen: &mut Vec<(String, Json)>, name: &str, value: Json| {
            if let Some(slot) = seen.iter_mut().find(|(k, _)| k == name) {
                slot.1 = value;
            }
        };
        let dropped = integer(field(&seen, "dropped").as_ref())?.saturating_add(1);
        set(&mut seen, "dropped", int(dropped));
        let mut told = match field(&seen, "told") {
            None => return Err(corrupt_kv(&key)),
            Some(Json::Null) => None,
            other => Some(integer(other.as_ref())?),
        };
        if told.is_some_and(|t| t > now) {
            // Stored while the clock was ahead: it counts as now, so the
            // clock put right neither repeats nor holds back the notice.
            told = Some(now);
            set(&mut seen, "told", int(now));
        }
        // The window is read only after a notice, as the Python reads it.
        let due = match told {
            None => true,
            Some(t) => {
                let window =
                    cap_window(cap).ok_or_else(|| backend(format!("no window for cap {cap}")))?;
                now >= t.saturating_add(window)
            }
        };
        if due {
            let data = object(vec![
                ("rule", text(rule)),
                ("cap", text(cap)),
                ("dropped", int(dropped)),
            ]);
            h.emit("rule_cap_reached", &data)?;
            seen = vec![
                ("told".to_owned(), int(now)),
                ("dropped".to_owned(), int(0)),
            ];
        }
        let value = pyjson::dumps(&Json::Object(seen));
        in_tx(h, |tx| kv::set(tx, &key, &value))?;
    }
    Ok(())
}
