//! Introductions (ADR-007 Decision 5, SPEC §7.3), as the Python runtime's
//! `agentconnect.runtime.introductions` runs them: a peer B tells this
//! daemon, in their group of two, that it vouches for a third identity C, so
//! that an `introductions` rule may let C in when C knocks, or joins on an
//! invite made with `--pinned-only --or-introduced`.
//!
//! The recipient keeps checked introductions in the `introductions` table
//! ([`crate::store::introductions`]), which is also the ledger of
//! `intro_id`s; each is used at most once, in the transaction of the
//! decision that used it. An introduction never connects anyone by itself:
//! it is kept only if an enabled rule lists its introducer, and a later
//! knock or join is still decided by the rules ([`crate::evaluation`]),
//! which see it through [`candidates`] with what holds of its introducer
//! then.
//!
//! The introducer side signs one and queues it, on the human's word
//! ([`Asker::Human`], which takes the human's proof) or, where the human
//! allowed it for a group ([`allow_agent`]), the agent's.
//!
//! A `control.introduction` stays in the daemon, like the SAS messages: it
//! is never delivered to an adapter and it triggers nobody.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use agentconnect_core::encoding::b64;
use agentconnect_core::identity::mailbox_id;
use agentconnect_core::introduction::{Context, Introduction, Origin};
use serde_json::Value;

use crate::admissions::Instance;
use crate::errors::ApiError;
use crate::platform::{StorageError, Tx};
use crate::pyjson::{self, Json};
use crate::store::introductions::{self as store, IntroductionRow, Void};
use crate::store::leaves::{LEAVING, agent_is_out};
use crate::store::trust as rules;
use crate::store::{knockers, kv};
use crate::tokens::Human;
use crate::trust::{
    Anchor, INTRODUCTIONS, Introduced, NOT_INTRODUCERS, Request, anchor, canonical,
    identity_fingerprint,
};

/// The inner message kind.
pub const KIND: &str = "control.introduction";
/// An introduction this daemon sends is valid this long.
#[allow(clippy::cast_possible_wrap)] // far below i64::MAX
pub const LIFETIME_SECS: i64 = agentconnect_core::introduction::MAX_INTRODUCTION_SECS as i64;
/// The ledger keeps each entry this long after it expires.
pub const LEDGER_GRACE_SECS: i64 = 300;
/// A knock may be this much older than the introduction that matches it.
pub const KNOCK_SLACK_SECS: i64 = 300;
/// Unused introductions waiting per introducer.
pub const MAX_UNUSED_PER_INTRODUCER: i64 = 8;
/// Introductions kept at once, all introducers together.
pub const LEDGER_CAPACITY: i64 = 2048;
/// Rows one introducer may hold in the ledger, used and void ones included:
/// its share, so that it can't fill the ledger for the others.
pub const LEDGER_PER_INTRODUCER: i64 = 64;
/// `control.introduction` messages taken from one sender a minute: they
/// don't go through the safety policy's per-sender rates.
pub const INTRODUCTIONS_PER_MINUTE: usize = 10;
/// Drops of these kinds are audited once per introducer in
/// [`AUDIT_WINDOW_SECS`].
pub const QUIET_DROPS: [&str; 2] = ["rate_limited", "ledger_full"];
/// See [`QUIET_DROPS`].
pub const AUDIT_WINDOW_SECS: i64 = 3600;
/// Introductions the agent may ask for, per group and day.
pub const AGENT_PER_DAY: usize = 4;
/// SPEC §9.5: what the human is told before an introduction goes into a
/// stale group.
pub const STALE_WARNING: &str = "The group is stale: this instance hasn't heard from enough \
     of its members lately, so a relay may be holding it in a view of the group the others \
     left. An introduction sent now may reach only that view.";
const DAY: i64 = 86_400;
/// The `kv` key of the groups where the human let the agent ask for
/// introductions.
pub const AGENT_ALLOWED_KEY: &str = "introductions/agent_allowed";

/// A member of a group, as the introductions see it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Its identity.
    pub identity: String,
    /// Its instances' ids (16 lowercase hex).
    pub instances: Vec<String>,
}

/// What MLS authenticated about the sender of a `control.introduction`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sender {
    /// Its identity.
    pub identity: String,
    /// Its instance, 16 lowercase hex.
    pub instance_id_hex: String,
    /// Its leaf's signature key, if the event carries one.
    pub signature_key: Option<Vec<u8>>,
}

/// An instance removed from a group (or that left it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    /// Its identity.
    pub identity: String,
    /// Its instance, 16 lowercase hex.
    pub instance_id_hex: String,
}

/// What the introductions ask of the rest of the runtime for a request's
/// decision: reading a request's introductions and marking the one it used.
pub trait DecidingHost {
    /// The runtime's clock, Unix seconds.
    fn now(&self) -> i64;

    /// This daemon's identity.
    fn me(&self) -> String;

    /// Whether the standing rules count here (`RuleService.active`).
    fn rules_active(&self) -> bool;

    /// The members of `group_id`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn members(&self, tx: &dyn Tx, group_id: &str) -> Result<Vec<Member>, StorageError>;

    /// Whether `instance` is confirmed in `group_id` (SPEC §11.5). Another
    /// instance of its identity says nothing about it.
    ///
    /// # Errors
    ///
    /// The store's.
    fn confirmed(
        &self,
        tx: &dyn Tx,
        group_id: &str,
        instance: &Instance,
    ) -> Result<bool, StorageError>;

    /// `group_id`'s status (`active`, `left`, …), `None` for no such group.
    ///
    /// # Errors
    ///
    /// The store's.
    fn group_status(&self, tx: &dyn Tx, group_id: &str) -> Result<Option<String>, StorageError>;

    /// Record an event for the human (`Engine._record`, no group): what it
    /// recorded, or `None` for one recorded before.
    ///
    /// # Errors
    ///
    /// The store's.
    fn told(
        &self,
        tx: &mut dyn Tx,
        kind: &str,
        cause: &str,
        data: &Json,
    ) -> Result<Option<Json>, StorageError>;

    /// Hand recorded events to the events worker (`Engine._notify_soon`):
    /// after the outermost commit, dropped on a rollback.
    fn notify_soon(&self, events: Vec<Json>);
}

/// The rest of the introductions' host: sending, receiving and
/// refusing introductions, over [`DecidingHost`].
pub trait IntroductionsHost: DecidingHost {
    /// The audit row of a dropped introduction (`SafetyPolicy.audit`):
    /// group `group_id`, direction `in`, sender `sender`, no message id,
    /// kind [`KIND`], size 0, decision `drop`, reason `reason`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn audit_drop(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        sender: &str,
        reason: &str,
    ) -> Result<(), StorageError>;

    /// Refuse a group that is ending, or that the agent can't send in now,
    /// as `Engine._refuse_if_ending(held=True)` does.
    ///
    /// # Errors
    ///
    /// The refusal.
    fn refuse_if_ending(&self, group_id: &str) -> Result<(), ApiError>;

    /// Whether `group_id` is stale (SPEC §9.5, `Freshness.is_stale`).
    /// An implementation maps an `Err` from `freshness::is_stale` (a store
    /// failure, a corrupt policy) to `true`, never `false`: a group whose
    /// freshness can't be read is stale.
    fn is_stale(&self, group_id: &str) -> bool;

    /// Refuse while the rules count for nothing here
    /// (`RuleService.require_active`).
    ///
    /// # Errors
    ///
    /// The refusal.
    fn require_rules_active(&self) -> Result<(), ApiError>;

    /// Sign an introduction of `introduced` to `recipient` in the group
    /// `group_id` (`Client.create_introduction`): its canonical JSON, or why
    /// the core refused it.
    ///
    /// # Errors
    ///
    /// The core's refusal, by its kind alone (`malformed`, say): never the
    /// core's text, which may quote what it was given.
    fn create_introduction(
        &self,
        group_id: &[u8],
        recipient: &str,
        introduced: &str,
        issued_at: u64,
        lifetime_secs: u64,
        origin: Origin,
    ) -> Result<Vec<u8>, String>;

    /// The inner message of `kind` with `body` to `to` (`Engine.inner`).
    fn inner(&self, kind: &str, body: &Json, to: &[String], origin: &str, hop: i64) -> Json;

    /// A fresh message id: 16 random bytes, base64url.
    fn msg_id(&self) -> String;

    /// Queue an application message in `group_id` (`Engine._enqueue("app",
    /// …)`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn enqueue_app(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        inner: &Json,
        msg_id: &str,
    ) -> Result<(), StorageError>;

    /// Run `f` as one transaction.
    ///
    /// # Errors
    ///
    /// What `f` returned, or the store's.
    fn transaction(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), StorageError>;
}

/// Why a route stopped.
#[derive(Debug, thiserror::Error)]
pub enum IntroductionError {
    /// An answer for the local API.
    #[error("{} {}: {}", .0.status, .0.code, .0.message)]
    Api(ApiError),
    /// The store's.
    #[error(transparent)]
    Storage(#[from] StorageError),
}

impl From<ApiError> for IntroductionError {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

fn backend(e: impl std::fmt::Display) -> StorageError {
    StorageError::Backend(e.to_string())
}

fn text(s: &str) -> Json {
    Json::String(s.to_owned())
}

fn int(n: i64) -> Json {
    Json::Number(n.into())
}

fn object(members: Vec<(&str, Json)>) -> Json {
    Json::Object(
        members
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

/// The `introduction` object of a `control.introduction` inner message, or
/// `None` when its body has none (`introduction_inner`).
#[must_use]
pub fn introduction_inner(inner: &Json) -> Option<&Json> {
    match inner.get("body")?.get("introduction")? {
        obj @ Json::Object(_) => Some(obj),
        _ => None,
    }
}

/// Whether a rule with `fields` matches a knock carrying `intro` (`_holds`).
fn holds(fields: &Value, intro: &Introduced) -> bool {
    let request = Request {
        via: "knock".to_owned(),
        introductions: vec![intro.clone()],
        ..Request::default()
    };
    // Fields that aren't the kind's shape match nothing (the Python raises
    // on them): never a match a rule can't vouch for.
    anchor(&INTRODUCTIONS, fields, &request).is_ok_and(|a| a == Anchor::Holds)
}

/// The group has exactly two identities: this one and `introducer`
/// (`_two_of_us`).
fn two_of_us(
    h: &dyn DecidingHost,
    tx: &dyn Tx,
    group_id: &str,
    introducer: &str,
) -> Result<bool, StorageError> {
    let members: BTreeSet<String> = h
        .members(tx, group_id)?
        .into_iter()
        .map(|m| m.identity)
        .collect();
    let us: BTreeSet<String> = [h.me(), introducer.to_owned()].into();
    Ok(members == us)
}

/// Check 7: an enabled rule lists the introducer, verified where it says
/// so, and accepts the origin (`_listed`).
fn listed(
    h: &dyn IntroductionsHost,
    tx: &dyn Tx,
    introducer: &str,
    origin: &str,
    verified: bool,
) -> Result<bool, StorageError> {
    if !h.rules_active() {
        return Ok(false);
    }
    let probe = Introduced {
        intro_id: String::new(),
        introducer: introducer.to_owned(),
        origin: origin.to_owned(),
        verified,
        eligible: true,
    };
    Ok(rules::rules(tx)?.iter().any(|r| {
        r.kind == INTRODUCTIONS.name && r.enabled && holds(&Value::from(&r.fields), &probe)
    }))
}

/// Check 8, and the human's revoke: the introducer's connection in this
/// group wasn't made by an introduction or an open door, isn't ending, and
/// isn't one the human revoked (`_one_hop`).
fn one_hop(tx: &dyn Tx, group_id: &str, introducer: &str) -> Result<bool, StorageError> {
    let Some(auto) = rules::autos(tx, group_id)?.remove(introducer) else {
        return Ok(true);
    };
    if auto.ending.as_deref() == Some("revoked") {
        return Ok(false);
    }
    Ok(auto.ended_at.is_some()
        || (auto.ending.is_none() && !NOT_INTRODUCERS.contains(&auto.anchor.as_str())))
}

/// The instance that signed is still one of the introducer's in the group:
/// an introduction doesn't outlive the instance that made it
/// (`_signer_here`).
fn signer_here(
    h: &dyn DecidingHost,
    tx: &dyn Tx,
    group_id: &str,
    introducer: &str,
    instance_id: &str,
) -> Result<bool, StorageError> {
    Ok(h.members(tx, group_id)?
        .iter()
        .any(|m| m.identity == introducer && m.instances.iter().any(|i| i == instance_id)))
}

/// Whether the instance that signed with `sig_key` is confirmed.
fn verified(
    h: &dyn DecidingHost,
    tx: &dyn Tx,
    group_id: &str,
    (introducer, instance_id): (&str, &str),
    sig_key: &[u8],
) -> Result<bool, StorageError> {
    let instance = Instance {
        identity: introducer.to_owned(),
        instance_id: instance_id.to_owned(),
        mailbox_id: mailbox_id(sig_key),
    };
    h.confirmed(tx, group_id, &instance)
}

/// What a checked introduction carries into the ledger.
struct Checked {
    intro: Introduction,
    data: Vec<u8>,
    key: Vec<u8>,
}

/// The recipient's memory of what arrived (`IntroductionService`'s
/// `_arrivals` and `_audited`): in memory, so a restart forgets it, which
/// only resets a minute's window.
#[derive(Debug, Default)]
pub struct Introductions {
    arrivals: BTreeMap<String, VecDeque<i64>>,
    audited: BTreeMap<(String, String), i64>,
    /// What the calls since [`Introductions::taken`] counted.
    taken: Taken,
}

/// What [`Introductions::on_message`] counted: given back
/// ([`Introductions::give_back`]) if the transaction it ran in rolls back,
/// so a message tried again isn't counted twice.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Taken {
    /// Each arrival counted: its sender and time.
    arrivals: Vec<(String, i64)>,
    /// Each audit stamp written, with the one it replaced.
    audited: Vec<((String, String), Option<i64>)>,
}

impl Taken {
    /// Whether nothing was counted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many counts it holds: arrivals and audit stamps.
    #[must_use]
    pub fn len(&self) -> usize {
        self.arrivals.len() + self.audited.len()
    }
}

impl Introductions {
    /// How many of `sender`'s arrivals are counted.
    #[cfg(test)]
    pub(crate) fn arrived(&self, sender: &str) -> usize {
        self.arrivals.get(sender).map_or(0, VecDeque::len)
    }

    /// What was counted since the last call, and start again.
    pub fn taken(&mut self) -> Taken {
        std::mem::take(&mut self.taken)
    }

    /// Give back what `taken` counted: its arrivals leave their senders'
    /// windows, and its audit stamps are as they were.
    pub fn give_back(&mut self, taken: &Taken) {
        for (sender, at) in &taken.arrivals {
            if let Some(times) = self.arrivals.get_mut(sender)
                && let Some(i) = times.iter().rposition(|t| t == at)
            {
                times.remove(i);
            }
        }
        for (key, before) in taken.audited.iter().rev() {
            match before {
                Some(at) => self.audited.insert(key.clone(), *at),
                None => self.audited.remove(key),
            };
        }
    }

    /// No arrivals yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn drop_one(
        &mut self,
        h: &dyn IntroductionsHost,
        tx: &mut dyn Tx,
        group_id: &str,
        sender: &str,
        reason: &str,
    ) -> Result<(), StorageError> {
        // A flood mustn't write an audit row per message.
        if QUIET_DROPS.contains(&reason) && !self.audit_due(h.now(), sender, reason) {
            return Ok(());
        }
        h.audit_drop(tx, group_id, sender, &format!("introduction:{reason}"))
    }

    /// Whether `sender`'s last audit row for `reason` is a window old; this one
    /// is the last then.
    fn audit_due(&mut self, now: i64, sender: &str, reason: &str) -> bool {
        let key = (sender.to_owned(), reason.to_owned());
        if self.audited.get_mut(&key).is_some_and(|last| {
            *last = now.min(*last);
            now - *last < AUDIT_WINDOW_SECS
        }) {
            return false;
        }
        let before = self.audited.insert(key.clone(), now);
        self.taken.audited.push((key, before));
        true
    }

    /// Whether a sender is under [`INTRODUCTIONS_PER_MINUTE`]; counts this
    /// one if it is (`_take`).
    fn take(&mut self, now: i64, sender: &str) -> bool {
        let times = self.arrivals.entry(sender.to_owned()).or_default();
        crate::limits::none_later(times, now);
        let since = now.saturating_sub(60);
        while times.front().is_some_and(|t| *t <= since) {
            times.pop_front();
        }
        if times.len() >= INTRODUCTIONS_PER_MINUTE {
            return false;
        }
        times.push_back(now);
        self.taken.arrivals.push((sender.to_owned(), now));
        true
    }

    /// A `control.introduction` from this group, inside the event's
    /// transaction (`on_message`). Checks 1 to 10 of ADR-007 Decision 5,
    /// in order; the first failure drops it silently, with an audit row.
    /// It connects nobody: a kept introduction only counts when a later
    /// request is decided by the rules.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn on_message(
        &mut self,
        h: &dyn IntroductionsHost,
        tx: &mut dyn Tx,
        group_id: &str,
        sender: &Sender,
        inner: &Json,
    ) -> Result<(), StorageError> {
        // What this call counts, for the caller to collect
        // ([`Introductions::taken`]).
        self.taken = Taken::default();
        let introducer = sender.identity.as_str();
        if !self.take(h.now(), introducer) {
            return self.drop_one(h, tx, group_id, introducer, "rate_limited");
        }
        let checked = match verify(h, tx, group_id, sender, inner)? {
            Ok(checked) => checked,
            Err(reason) => return self.drop_one(h, tx, group_id, introducer, &reason),
        };
        if let Some(reason) = refusal(h, tx, group_id, &checked)? {
            return self.drop_one(h, tx, group_id, introducer, reason);
        }
        let intro = &checked.intro;
        let intro_id = b64(&intro.intro_id);
        let issued_at = i64::try_from(intro.issued_at).map_err(backend)?;
        let expires_at = i64::try_from(intro.expires_at).map_err(backend)?;
        store::void(
            tx,
            Void {
                introducer: Some(introducer),
                introduced: Some(&intro.introduced),
                ..Void::default()
            },
        )?;
        store::add(
            tx,
            &IntroductionRow {
                intro_id: intro_id.clone(),
                group_id: group_id.to_owned(),
                introducer: introducer.to_owned(),
                instance_id: intro.instance_id.clone(),
                introduced: intro.introduced.clone(),
                issued_at,
                expires_at,
                origin: intro.origin.as_str().to_owned(),
                object: checked.data,
                sig_key: checked.key,
                received_at: h.now(),
                status: "unused".to_owned(),
                request_id: None,
            },
        )?;
        let fingerprint = identity_fingerprint(&intro.introduced).map_err(backend)?;
        let data = object(vec![
            ("intro_id", text(&intro_id)),
            ("group_id", text(group_id)),
            ("introducer", text(introducer)),
            ("introduced", text(&intro.introduced)),
            ("fingerprint", text(&fingerprint)),
            ("origin", text(intro.origin.as_str())),
            ("expires_at", int(expires_at)),
        ]);
        let cause = format!("introduction={intro_id}/received");
        let event = h.told(tx, "introduction_received", &cause, &data)?;
        h.notify_soon(event.into_iter().collect());
        Ok(())
    }
}

/// Checks 1 to 6: the introduction, its JSON and the key it verified under,
/// or why it failed (`_verify`).
fn verify(
    h: &dyn IntroductionsHost,
    tx: &dyn Tx,
    group_id: &str,
    sender: &Sender,
    inner: &Json,
) -> Result<Result<Checked, String>, StorageError> {
    if !two_of_us(h, tx, group_id, &sender.identity)? {
        return Ok(Err("group".to_owned()));
    }
    let Some(obj) = introduction_inner(inner) else {
        return Ok(Err("fields".to_owned()));
    };
    // The object as the Python dumps it (keys sorted, no spaces); equal to
    // its `ensure_ascii=False` spelling for every object that verifies, whose
    // strings are all ASCII.
    let data = canonical(obj).into_bytes();
    let key = sender.signature_key.clone().unwrap_or_default();
    let group = agentconnect_core::encoding::b64_decode(group_id, "group id").map_err(backend)?;
    // As the Python passes `str(inner.get("origin"))`: anything but a string
    // reads as a text no origin is.
    let origin = match inner.get("origin") {
        Some(Json::String(s)) => s.clone(),
        _ => "None".to_owned(),
    };
    let checked = Origin::parse(&origin).and_then(|origin| {
        let sig_key: [u8; 32] = key
            .as_slice()
            .try_into()
            .map_err(|_| agentconnect_core::Error::Malformed("sig_key must be 32 bytes"))?;
        let me = h.me();
        Introduction::verify(
            &data,
            &Context {
                group_id: &group,
                sender: &sender.identity,
                instance_id: &sender.instance_id_hex,
                origin,
                me: &me,
                sig_key: &sig_key,
                now: u64::try_from(h.now()).unwrap_or(0),
            },
        )
    });
    Ok(match checked {
        Ok(intro) => Ok(Checked { intro, data, key }),
        Err(e) => Err(e.kind().as_str().to_owned()),
    })
}

/// Checks 7 to 10: why the daemon won't keep this introduction
/// (`_refusal`).
fn refusal(
    h: &dyn IntroductionsHost,
    tx: &dyn Tx,
    group_id: &str,
    checked: &Checked,
) -> Result<Option<&'static str>, StorageError> {
    let intro = &checked.intro;
    let now = h.now();
    let introducer = intro.introducer.as_str();
    let is_verified = verified(
        h,
        tx,
        group_id,
        (introducer, &intro.instance_id),
        &checked.key,
    )?;
    if !listed(h, tx, introducer, intro.origin.as_str(), is_verified)? {
        return Ok(Some("no_rule"));
    }
    if !one_hop(tx, group_id, introducer)? {
        return Ok(Some("one_hop"));
    }
    if store::get(tx, &b64(&intro.intro_id))?.is_some() {
        return Ok(Some("replay"));
    }
    if store::count_from(tx, introducer, now)? >= LEDGER_PER_INTRODUCER
        || store::count_kept(tx, now)? >= LEDGER_CAPACITY
    {
        return Ok(Some("ledger_full"));
    }
    // A newer introduction of the same identity replaces the older one, so
    // that one doesn't count against the limit.
    let replaced = store::unused_of(tx, &intro.introduced, now)?
        .iter()
        .filter(|r| r.introducer == introducer)
        .count();
    let replaced = i64::try_from(replaced).unwrap_or(i64::MAX);
    if store::unused_from(tx, introducer, now)?.saturating_sub(replaced)
        >= MAX_UNUSED_PER_INTRODUCER
    {
        return Ok(Some("too_many"));
    }
    Ok(None)
}

/// An introduction as the rules see it, with what holds of its introducer
/// now: listed rules aside, still a member of that active group of two,
/// one hop, its signing instance still there (`_introduced`), and not blocked by
/// the human.
///
/// # Errors
///
/// The store's.
pub fn introduced(
    h: &dyn DecidingHost,
    tx: &dyn Tx,
    row: &IntroductionRow,
) -> Result<Introduced, StorageError> {
    let (group_id, introducer) = (row.group_id.as_str(), row.introducer.as_str());
    let eligible = h.group_status(tx, group_id)?.as_deref() == Some("active")
        && two_of_us(h, tx, group_id, introducer)?
        && one_hop(tx, group_id, introducer)?
        && signer_here(h, tx, group_id, introducer, &row.instance_id)?
        && !knockers::blocked(tx, introducer)?;
    Ok(Introduced {
        intro_id: row.intro_id.clone(),
        introducer: introducer.to_owned(),
        origin: row.origin.clone(),
        verified: verified(
            h,
            tx,
            group_id,
            (introducer, &row.instance_id),
            &row.sig_key,
        )?,
        eligible,
    })
}

/// The unused introductions of `identity`, for a request made at `since` (a
/// knock's `ts`, a join's receipt): one issued more than
/// [`KNOCK_SLACK_SECS`] after it doesn't match, so a request that was
/// already waiting isn't approved after the fact (`candidates`).
///
/// # Errors
///
/// The store's.
pub fn candidates(
    h: &dyn DecidingHost,
    tx: &dyn Tx,
    identity: &str,
    now: i64,
    since: i64,
) -> Result<Vec<Introduced>, StorageError> {
    store::unused_of(tx, identity, now)?
        .iter()
        .filter(|r| r.issued_at.saturating_sub(KNOCK_SLACK_SECS) <= since)
        .map(|r| introduced(h, tx, r))
        .collect()
}

/// The introduction a decision used, for its re-checks (ADR-007 Decision
/// 1): none once its row is gone or voided (`used_by`).
///
/// # Errors
///
/// The store's.
pub fn used_by(
    h: &dyn DecidingHost,
    tx: &dyn Tx,
    intro_id: Option<&str>,
) -> Result<Vec<Introduced>, StorageError> {
    let Some(id) = intro_id else {
        return Ok(Vec::new());
    };
    match store::get(tx, id)? {
        Some(row) if row.status == "used" => Ok(vec![introduced(h, tx, &row)?]),
        _ => Ok(Vec::new()),
    }
}

/// The introduction `rule` matched, of those it was shown (`pick`).
///
/// # Errors
///
/// The store's.
pub fn pick(
    tx: &dyn Tx,
    rule: &str,
    introductions: &[Introduced],
) -> Result<Option<Introduced>, StorageError> {
    let Some(row) = rules::rule(tx, rule)? else {
        return Ok(None);
    };
    if row.kind != INTRODUCTIONS.name {
        return Ok(None);
    }
    let fields = Value::from(&row.fields);
    Ok(introductions.iter().find(|i| holds(&fields, i)).cloned())
}

/// What a connection keeps of the introduction that made it: its
/// introducer, id and group, which outlive the introduction's row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// Who introduced.
    pub introducer: String,
    /// The introduction's id.
    pub intro_id: String,
    /// The group it came in; `None` once its row is gone.
    pub intro_group: Option<String>,
}

/// Mark `intro` used by `request_id`, in the decision's transaction: a
/// failed Add doesn't give it back. Returns what the connection keeps of it
/// (`use`).
///
/// # Errors
///
/// The store's.
pub fn use_introduction(
    h: &dyn DecidingHost,
    tx: &mut dyn Tx,
    intro: &Introduced,
    request_id: &str,
) -> Result<Kept, StorageError> {
    store::set_status(tx, &intro.intro_id, "used", Some(request_id), "unused")?;
    let row = store::get(tx, &intro.intro_id)?;
    let data = object(vec![
        ("intro_id", text(&intro.intro_id)),
        ("introducer", text(&intro.introducer)),
        ("request_id", text(request_id)),
    ]);
    let cause = format!("introduction={}/used", intro.intro_id);
    let event = h.told(tx, "introduction_used", &cause, &data)?;
    h.notify_soon(event.into_iter().collect());
    Ok(Kept {
        introducer: intro.introducer.clone(),
        intro_id: intro.intro_id.clone(),
        intro_group: row.map(|r| r.group_id),
    })
}

/// What a connection keeps of the introduction `intro_id`, `None` when its
/// row is gone (`kept`).
///
/// # Errors
///
/// The store's.
pub fn kept(tx: &dyn Tx, intro_id: Option<&str>) -> Result<Option<Kept>, StorageError> {
    let Some(id) = intro_id else {
        return Ok(None);
    };
    Ok(store::get(tx, id)?.map(|r| Kept {
        introducer: r.introducer,
        intro_id: r.intro_id,
        intro_group: Some(r.group_id),
    }))
}

/// Instances removed from (or that left) the group: what each signed and
/// hasn't been used is void (`void_instances`).
///
/// # Errors
///
/// The store's.
pub fn void_instances(
    tx: &mut dyn Tx,
    group_id: &str,
    leaves: &[Leaf],
) -> Result<(), StorageError> {
    for leaf in leaves {
        store::void(
            tx,
            Void {
                group_id: Some(group_id),
                introducer: Some(&leaf.identity),
                instance_id: Some(&leaf.instance_id_hex),
                ..Void::default()
            },
        )?;
    }
    Ok(())
}

/// The introducer left, was removed or revoked here: its pending
/// introductions are void, and how many (`void_from`).
///
/// # Errors
///
/// The store's.
pub fn void_from(tx: &mut dyn Tx, group_id: &str, introducer: &str) -> Result<i64, StorageError> {
    store::void(
        tx,
        Void {
            group_id: Some(group_id),
            introducer: Some(introducer),
            ..Void::default()
        },
    )
}

/// Forget ledger entries past their grace (`purge`).
///
/// # Errors
///
/// The store's.
pub fn purge(tx: &mut dyn Tx, now: i64) -> Result<(), StorageError> {
    store::purge(tx, now.saturating_sub(LEDGER_GRACE_SECS)).map(drop)
}

/// The list a `kv` key keeps; one that isn't a list is unreadable.
fn strings(raw: &str, key: &str) -> Result<Vec<Json>, StorageError> {
    match pyjson::loads(raw.as_bytes(), raw.len()) {
        Ok(Json::Array(items)) => Ok(items),
        _ => Err(crate::store::corrupt_kv(key)),
    }
}

/// Whether the human let the agent ask for introductions in `group_id`
/// (`agent_allowed`). Only a group listed in the kept list is: a kept value
/// that isn't a list allows nothing (the Python's `in` would test an
/// object's keys, and a string's substrings).
///
/// # Errors
///
/// The store's.
pub fn agent_allowed(tx: &dyn Tx, group_id: &str) -> Result<bool, StorageError> {
    let Some(raw) = kv::get(tx, AGENT_ALLOWED_KEY)? else {
        return Ok(false);
    };
    Ok(match pyjson::loads(raw.as_bytes(), raw.len()) {
        Ok(Json::Array(groups)) => groups
            .iter()
            .any(|g| matches!(g, Json::String(s) if s == group_id)),
        _ => false,
    })
}

/// **Human-only**, in the separate-OS-user mode: let the agent ask for
/// introductions in this group (at most [`AGENT_PER_DAY`] a day), or stop
/// it (`allow_agent`).
///
/// # Errors
///
/// [`IntroductionError::Api`] while the rules count for nothing here (to
/// allow) or for no such group; else the store's.
pub fn allow_agent(
    _human: &Human<'_>,
    h: &dyn IntroductionsHost,
    group_id: &str,
    allow: bool,
) -> Result<Json, IntroductionError> {
    if allow {
        h.require_rules_active()?;
    }
    let mut refused = None;
    h.transaction(&mut |tx| {
        if h.group_status(tx, group_id)?.is_none() {
            refused = Some(ApiError::new(404, "not_found", "no such group"));
            return Ok(());
        }
        let mut groups: BTreeSet<String> = match kv::get(tx, AGENT_ALLOWED_KEY)? {
            None => BTreeSet::new(),
            Some(raw) => strings(&raw, AGENT_ALLOWED_KEY)?
                .into_iter()
                .map(|g| match g {
                    Json::String(s) => Ok(s),
                    _ => Err(crate::store::corrupt_kv(AGENT_ALLOWED_KEY)),
                })
                .collect::<Result<_, _>>()?,
        };
        if allow {
            groups.insert(group_id.to_owned());
        } else {
            groups.remove(group_id);
        }
        let list = Json::Array(groups.into_iter().map(Json::String).collect());
        kv::set(tx, AGENT_ALLOWED_KEY, &pyjson::dumps(&list))
    })?;
    if let Some(e) = refused {
        return Err(e.into());
    }
    Ok(object(vec![
        ("group_id", text(group_id)),
        ("agent_may_introduce", Json::Bool(allow)),
    ]))
}

fn sent_key(group_id: &str) -> String {
    format!("introductions/agent_sent/{group_id}")
}

/// When the agent asked for introductions here in the last day (`_sent`).
fn sent(tx: &dyn Tx, group_id: &str, now: i64) -> Result<Vec<i64>, StorageError> {
    let key = sent_key(group_id);
    let Some(raw) = kv::get(tx, &key)? else {
        return Ok(Vec::new());
    };
    let since = now.saturating_sub(DAY);
    strings(&raw, &key)?
        .iter()
        .map(|t| match t {
            Json::Number(n) => n.as_i64().ok_or_else(|| crate::store::corrupt_kv(&key)),
            _ => Err(crate::store::corrupt_kv(&key)),
        })
        .filter(|t| t.as_ref().map_or(true, |t| *t > since))
        .collect()
}

/// Who asks for an introduction: the human, by its proof, or the agent.
#[derive(Debug, Clone, Copy)]
pub enum Asker<'a, 'req> {
    /// The human's token.
    Human(&'a Human<'req>),
    /// An agent's token, where the human allowed it for the group.
    Agent,
}

impl Asker<'_, '_> {
    fn origin(self) -> Origin {
        match self {
            Asker::Human(_) => Origin::Human,
            Asker::Agent => Origin::Agent,
        }
    }
}

/// Sign and queue an introduction of `identity` to the other member of
/// this group of two (`introduce`). The agent's only where the human
/// allowed it here, and at most [`AGENT_PER_DAY`] a day. The human's goes
/// out even while the group is stale (SPEC §9.5), so in a stale group it
/// needs `confirm_stale`; the agent's waits there, held like its content.
///
/// # Errors
///
/// [`IntroductionError::Api`] for a request the Python refuses, else the
/// store's.
pub fn introduce(
    h: &dyn IntroductionsHost,
    asker: Asker<'_, '_>,
    group_id: &str,
    identity: &str,
    confirm_stale: bool,
) -> Result<Json, IntroductionError> {
    let origin = asker.origin();
    let agent = origin == Origin::Agent;
    h.refuse_if_ending(group_id)?;
    if agent && !read(h, |tx| agent_allowed(tx, group_id))? {
        let msg = "introducing needs the human token here";
        return Err(ApiError::new(403, "human_only", msg).into());
    }
    let stale = !agent && h.is_stale(group_id);
    if stale && !confirm_stale {
        let msg = format!("{STALE_WARNING} Confirm to send it anyway.");
        return Err(ApiError::new(409, "stale", msg).into());
    }
    let me = h.me();
    let others: Vec<String> = read(h, |tx| h.members(tx, group_id))?
        .into_iter()
        .map(|m| m.identity)
        .filter(|i| *i != me)
        .collect();
    let [recipient] = others.as_slice() else {
        let msg = "introductions are made in a group of exactly two identities";
        return Err(ApiError::new(409, "not_a_pair", msg).into());
    };
    let now = h.now();
    if agent && read(h, |tx| sent(tx, group_id, now))?.len() >= AGENT_PER_DAY {
        let msg = format!("at most {AGENT_PER_DAY} introductions a day");
        return Err(ApiError::new(429, "rate_limited", msg).into());
    }
    let group = agentconnect_core::encoding::b64_decode(group_id, "group id").map_err(backend)?;
    let data = h
        .create_introduction(
            &group,
            recipient,
            identity,
            u64::try_from(now).unwrap_or(0),
            u64::try_from(LIFETIME_SECS).unwrap_or(0),
            origin,
        )
        .map_err(|e| ApiError::new(400, "bad_request", format!("identity: {e}")))?;
    let obj = pyjson::loads(&data, data.len()).map_err(|_| backend("the core's introduction"))?;
    let body = object(vec![("introduction", obj.clone())]);
    let inner = h.inner(
        KIND,
        &body,
        std::slice::from_ref(recipient),
        origin.as_str(),
        0,
    );
    // The agent's leave and count are read again where the introduction is
    // queued: another request may have taken the day's last one, or the
    // human stopped the agent or left the group, while this one was signed.
    let mut refused = None;
    h.transaction(&mut |tx| {
        if agent {
            if !agent_allowed(tx, group_id)? {
                let msg = "introducing needs the human token here";
                refused = Some(ApiError::new(403, "human_only", msg));
                return Ok(());
            }
            if agent_is_out(tx, group_id)? {
                let msg = crate::send::LEAVING_MESSAGE;
                refused = Some(ApiError::new(409, LEAVING, msg));
                return Ok(());
            }
            let mut times = sent(tx, group_id, now)?;
            if times.len() >= AGENT_PER_DAY {
                let msg = format!("at most {AGENT_PER_DAY} introductions a day");
                refused = Some(ApiError::new(429, "rate_limited", msg));
                return Ok(());
            }
            times.push(now);
            let list = Json::Array(times.into_iter().map(int).collect());
            kv::set(tx, &sent_key(group_id), &pyjson::dumps(&list))?;
        }
        let msg_id = h.msg_id();
        h.enqueue_app(tx, group_id, &inner, &msg_id)
    })?;
    if let Some(e) = refused {
        return Err(e.into());
    }
    let field = |k: &str| obj.get(k).cloned().unwrap_or(Json::Null);
    let mut out = vec![
        ("intro_id", field("intro_id")),
        ("group_id", text(group_id)),
        ("recipient", text(recipient)),
        ("introduced", text(identity)),
        ("expires_at", field("expires_at")),
    ];
    if stale {
        out.push(("stale", Json::Bool(true)));
        out.push(("warning", text(STALE_WARNING)));
    }
    Ok(object(out))
}

/// `f`'s answer, read in a transaction of the host's.
fn read<R>(
    h: &dyn IntroductionsHost,
    f: impl Fn(&dyn Tx) -> Result<R, StorageError>,
) -> Result<R, StorageError> {
    let mut out = None;
    h.transaction(&mut |tx| {
        out = Some(f(tx)?);
        Ok(())
    })?;
    out.ok_or_else(|| backend("the transaction ran nothing"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// What is given back is what was taken: the arrival counted (not a
    /// later one at the same second's neighbour), and the audit stamps as
    /// they were before, the last written first.
    #[test]
    fn what_is_given_back_is_what_was_taken() {
        let mut i = Introductions::new();
        assert!(i.take(100, "a"));
        let kept = i.taken();
        assert!(i.take(100, "a"));
        assert!(i.take(101, "a"));
        let key = ("a".to_owned(), "rate_limited".to_owned());
        i.audited.insert(key.clone(), 50);
        i.taken.audited.push((key.clone(), None));
        let before = i.audited.insert(key.clone(), 60);
        i.taken.audited.push((key.clone(), before));
        let taken = i.taken();
        assert!(!taken.is_empty() && !kept.is_empty());
        assert!(i.taken().is_empty(), "collected");
        i.give_back(&taken);
        assert_eq!(i.arrived("a"), 1, "the one kept");
        assert_eq!(i.arrivals["a"], [100]);
        assert_eq!(i.audited.get(&key), None, "as before the first stamp");
        // An arrival already gone, or a sender unknown, is nothing to give.
        i.give_back(&taken);
        assert_eq!(i.arrived("a"), 0);
        i.give_back(&taken);
        assert_eq!(i.arrived("a"), 0);
        assert!(Taken::default().is_empty());
        // An arrival the window already let go of isn't given back for a
        // later one.
        let mut i = Introductions::new();
        assert!(i.take(100, "a"));
        let gone = i.taken();
        assert!(i.take(161, "a"), "100 left the window");
        let _ = i.taken();
        i.give_back(&gone);
        assert_eq!(i.arrivals["a"], [161]);
    }

    #[test]
    fn a_clock_put_back_keeps_a_full_window_for_a_minute() {
        let mut i = Introductions::new();
        assert!((0..INTRODUCTIONS_PER_MINUTE).all(|_| i.take(3_700, "a")));
        assert!(!i.take(100, "a"));
        assert!(!i.take(159, "a"));
        assert!(i.take(160, "a"));
    }

    #[test]
    fn a_clock_put_back_keeps_a_drop_unaudited_for_an_hour() {
        let mut i = Introductions::new();
        assert!(i.audit_due(10_000, "a", "rate_limited"));
        assert!(!i.audit_due(100, "a", "rate_limited"));
        assert!(!i.audit_due(99 + AUDIT_WINDOW_SECS, "a", "rate_limited"));
        assert!(i.audit_due(100 + AUDIT_WINDOW_SECS, "a", "rate_limited"));
    }

    /// The check `listed` and `pick` share: fields that aren't the
    /// introductions kind's shape list no introducer, never one a rule can't
    /// vouch for; well-formed fields do (the control).
    #[test]
    fn fields_not_of_the_kinds_shape_list_no_introducer() {
        let introducer = format!("ac:v0:{}", "B".repeat(43));
        let intro = Introduced {
            intro_id: "i1".into(),
            introducer: introducer.clone(),
            origin: "human".into(),
            verified: true,
            eligible: true,
        };
        assert!(holds(&json!({"from": [introducer]}), &intro));
        for odd in [
            json!({"from": introducer}),
            json!({"from": [introducer], "require_verified": "yes"}),
            json!({"from": [introducer], "colour": "red"}),
            json!([]),
        ] {
            assert!(!holds(&odd, &intro), "{odd}");
        }
    }
}
