//! The door owner's side of knocking (`KnockService`'s owner half, SPEC
//! 6.6.3, 6.6.4).

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::identity::parse_identity;
use agentconnect_core::knock::VerifiedKnock;
use agentconnect_core::ledger::MemoryLedger;
use agentconnect_core::rng::Rng;
use agentconnect_core::{Error as CoreError, ErrorKind};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::knock_request_id;
use crate::after_commit;
use crate::config::{MAX_KNOCK_FAILURES_PER_HOUR, MAX_KNOCKS_OPENED_PER_MINUTE};
use crate::emit::{self, Causes, Event, InTx, Recording, stored};
use crate::envelope::inbox_sender;
use crate::errors::ApiError;
use crate::evaluation;
use crate::inbound::{Failure, Kind};
use crate::ledger::{self, Ledger, LedgerError};
use crate::owner_domains::{self, Rule};
use crate::platform::{FailpointError, Storage, StorageError, Tx};
use crate::policy::{self, KnockInbound, Verdict};
use crate::pyjson::Json;
use crate::store::Store;
use crate::store::knocks::{self, KnockRequestRow};
use crate::store::{doors, inbox, knockers};
use crate::tokens::Human;
use crate::trust::{Introduced, OPEN, Request, identity_fingerprint};

pub(crate) mod add;
mod approve;
mod pass;

#[cfg(feature = "sqlite")]
pub(crate) use approve::knock_lapsed;

pub use add::{BuildError, after_add, build_add, refused_after_add};
pub use approve::{ADD_MARGIN_SECS, GIVE_UP_SECS, add_failed};
pub use pass::{RETENTION_SECS, Settled};

/// Senders and doors with a rate window, at most (`MAX_TRACKED`).
pub const MAX_TRACKED: usize = 10_000;

const MINUTE_SECS: i64 = 60;
const HOUR_SECS: i64 = 3_600;
/// The most a door's opens window keeps: the highest limit a setting may
/// give (`knock.opened_per_door_per_minute`).
#[allow(clippy::cast_possible_truncation)] // 10
const MAX_OPENED_PER_MINUTE: usize = MAX_KNOCKS_OPENED_PER_MINUTE.unsigned_abs() as usize;
/// The most a sender's failures window keeps: the highest limit a setting
/// may give (`knock.failures_per_sender_per_hour`).
#[allow(clippy::cast_possible_truncation)] // 100
const MAX_FAILURES_PER_HOUR: usize = MAX_KNOCK_FAILURES_PER_HOUR.unsigned_abs() as usize;

struct Window {
    times: VecDeque<i64>,
    stamp: u64,
}

/// Sliding windows of event times per key (`_Windows`), bounded in keys
/// (the least recently used go first) and in length: a window keeps at
/// most `cap` times, the highest limit the configuration allows it, so it
/// answers as an unbounded one would for every limit a setting can give
/// and a flood can't grow it.
pub struct Windows {
    span: i64,
    cap: usize,
    tracked: usize,
    seen: HashMap<String, Window>,
    order: BTreeMap<u64, String>,
    next: u64,
}

impl Windows {
    /// Windows `span` seconds long that keep at most `cap` times each.
    #[must_use]
    pub fn new(span: i64, cap: usize) -> Self {
        Self::bounded(span, cap, MAX_TRACKED)
    }

    fn bounded(span: i64, cap: usize, tracked: usize) -> Self {
        Self {
            span,
            cap,
            tracked,
            seen: HashMap::new(),
            order: BTreeMap::new(),
            next: 0,
        }
    }

    /// `key`'s window at `now`, last in the order (`_times`).
    fn times(&mut self, key: &str, now: i64) -> &mut VecDeque<i64> {
        let stamp = self.next;
        self.next += 1;
        if let Some(old) = self.seen.get(key).map(|w| w.stamp) {
            self.order.remove(&old);
        }
        self.order.insert(stamp, key.to_owned());
        while self.seen.len() >= self.tracked
            && !self.seen.contains_key(key)
            && let Some((_, oldest)) = self.order.pop_first()
        {
            self.seen.remove(&oldest);
        }
        let window = self.seen.entry(key.to_owned()).or_insert_with(|| Window {
            times: VecDeque::new(),
            stamp,
        });
        window.stamp = stamp;
        crate::limits::none_later(&mut window.times, now);
        while window.times.front().is_some_and(|&t| t <= now - self.span) {
            window.times.pop_front();
        }
        &mut window.times
    }

    /// The times in `key`'s window at `now`.
    pub fn count(&mut self, key: &str, now: i64) -> usize {
        self.times(key, now).len()
    }

    /// Count one more unless `limit` is reached.
    pub fn take(&mut self, key: &str, now: i64, limit: usize) -> bool {
        let cap = self.cap;
        let times = self.times(key, now);
        if times.len() >= limit.min(cap) {
            return false;
        }
        times.push_back(now);
        true
    }

    /// Count one more, up to the window's cap.
    pub fn add(&mut self, key: &str, now: i64) {
        let cap = self.cap;
        let times = self.times(key, now);
        if times.len() < cap {
            times.push_back(now);
        }
    }

    /// The keys tracked.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.seen.len()
    }
}

/// The configured limits on knocks the owner receives (`config.knock_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerLimits {
    /// Knocks from one sender mailbox that may fail a check in an hour.
    pub failures_per_hour: usize,
    /// Sealed knocks on one door opened in a minute.
    pub opened_per_minute: usize,
    /// Knocks on one door that may wait for the human at once.
    pub max_pending: u64,
    /// Knocks the replay ledger remembers at most.
    pub ledger_capacity: usize,
}

/// One metadata-only audit row for a knock (`audit_knock`): never the
/// knock's name, note or door.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnockAudit<'a> {
    /// The knocker's identity once its knock verified, else
    /// `mailbox:<id>`.
    pub sender: &'a str,
    /// The envelope's `msg_id` (empty for a decision's row).
    pub msg_id: &'a str,
    /// The sealed knock's size.
    pub size: usize,
    /// The decision.
    pub decision: &'a str,
    /// Why.
    pub reason: &'a str,
}

/// What the owner's side reads of a knock that passed the core's checks
/// (`ac.VerifiedKnock`).
pub trait Knocked: Send + Sync {
    /// The knocker's identity.
    fn identity(&self) -> &str;
    /// The knock's id.
    fn knock_id(&self) -> &[u8; 16];
    /// Its KeyPackage's ref.
    fn key_package_ref(&self) -> &[u8];
    /// Until when the replay ledger remembers it.
    fn forget_after(&self) -> u64;
    /// SPEC 6.6.3 step 6: remember it in `ledger`, unless it is a replay.
    ///
    /// # Errors
    ///
    /// A replay (kind `replay`), a full ledger (`busy`).
    fn remember_in(&self, ledger: &mut MemoryLedger) -> Result<(), CoreError>;
    /// The mailbox the knocker is answered at.
    fn mailbox_id(&self) -> &str;
    /// The name it gives itself.
    fn display_name(&self) -> &str;
    /// Its note.
    fn note(&self) -> Option<&str>;
    /// When it was sent.
    fn ts(&self) -> u64;
    /// When an approval of it lapses.
    fn lapses_at(&self) -> u64;
    /// Its owner-domain claim.
    fn owner_domain(&self) -> Option<&str>;
    /// The knocker's fingerprint.
    fn fingerprint(&self) -> String;
    /// The verified knock, as kept until a decision that doesn't need it.
    fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>>;
}

impl Knocked for VerifiedKnock {
    fn identity(&self) -> &str {
        VerifiedKnock::identity(self)
    }
    fn knock_id(&self) -> &[u8; 16] {
        &self.knock().knock_id
    }
    fn key_package_ref(&self) -> &[u8] {
        VerifiedKnock::key_package_ref(self)
    }
    fn forget_after(&self) -> u64 {
        VerifiedKnock::forget_after(self)
    }
    fn remember_in(&self, ledger: &mut MemoryLedger) -> Result<(), CoreError> {
        VerifiedKnock::remember_in(self, ledger)
    }
    fn mailbox_id(&self) -> &str {
        VerifiedKnock::mailbox_id(self)
    }
    fn display_name(&self) -> &str {
        &self.knock().display_name
    }
    fn note(&self) -> Option<&str> {
        self.knock().note.as_deref()
    }
    fn ts(&self) -> u64 {
        self.knock().ts
    }
    fn lapses_at(&self) -> u64 {
        self.knock().lapses_at()
    }
    fn owner_domain(&self) -> Option<&str> {
        self.knock().owner_domain.as_deref()
    }
    fn fingerprint(&self) -> String {
        VerifiedKnock::fingerprint(self)
    }
    fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        VerifiedKnock::to_secret_bytes(self)
    }
}

/// What the door owner's side of knocking needs from the runtime.
pub trait KnockOwnerHost: Send + Sync {
    /// The daemon database's storage.
    type Storage: Storage;
    /// A knock its door opened (`agentconnect_core::knock::OpenedKnock`).
    type Opened;
    /// A knock that passed the core's checks (`VerifiedKnock`).
    type Verified: Knocked;
    /// The daemon database.
    fn store(&self) -> &Store<Self::Storage>;
    /// The time, in seconds.
    fn now(&self) -> i64;
    /// This runtime's identity.
    fn me(&self) -> String;
    /// This instance's id, hex (`instance.instance_id_hex`).
    fn instance_id_hex(&self) -> String;
    /// The configured limits.
    fn limits(&self) -> OwnerLimits;
    /// Whether this runtime keeps door `door_id`'s key (`listings.door`).
    fn has_door(&self, door_id: &str) -> bool;
    /// Open `sealed` with the key of door `door_id`, at `now`; `None` while
    /// this runtime keeps no such door (`Door.open_knock`).
    fn open_knock(
        &self,
        door_id: &str,
        sealed: &[u8],
        now: i64,
    ) -> Option<Result<Self::Opened, CoreError>>;
    /// The core's checks of an opened knock (`client.verify_knock`).
    ///
    /// # Errors
    ///
    /// The core's.
    fn verify_knock(&self, opened: Self::Opened) -> Result<Self::Verified, CoreError>;
    /// Write a knock's audit row (`safety.audit_knock`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn audit_knock(&self, tx: &mut dyn Tx, audit: &KnockAudit<'_>) -> Result<(), StorageError>;
    /// A failpoint (`failpoints.hit`), for tests: `knock.in_tx` and
    /// `knock.after_tx` around the record of a received knock, and the
    /// approval's.
    ///
    /// # Errors
    ///
    /// The failpoint's.
    fn failpoint(&self, name: &str) -> Result<(), FailpointError>;
    /// The engine's events.
    fn events(&self) -> &dyn Recording;
    /// The random source an event's id may need.
    fn rng(&self) -> &Rng;
    /// Tell the adapters of `events` once the transaction under way
    /// commits; never on a rollback (`_notify_soon`).
    fn notify_soon(&self, events: Vec<Event>);
    /// Ack the relay's message (`_ack`).
    fn ack(&self, msg_id: &str) -> impl Future<Output = ()> + Send;
    /// Wake the knock worker.
    fn wake(&self);
    /// Tell the human of rules at a cap (`rules.tell_capped`).
    fn tell_capped(&self, capped: &[(String, &'static str)]) -> impl Future<Output = ()> + Send;
    /// Carry out a rule's approval soon, outside the caller
    /// (`_approve_soon`).
    fn approve_soon(&self, request_id: &str);
    /// Whether the standing rules are on (`rules.active`).
    fn rules_active(&self) -> bool;
    /// The rules, as the owner-domain checks see them.
    ///
    /// # Errors
    ///
    /// The store's.
    fn owner_domain_rules(&self, tx: &dyn Tx) -> Result<Vec<Rule>, StorageError>;
    /// The standing rules' decision (`evaluation.decide`, with the rules'
    /// state and the restricted tier's).
    ///
    /// # Errors
    ///
    /// The store's.
    fn decide(
        &self,
        tx: &mut dyn Tx,
        request: &Request,
        now: i64,
    ) -> Result<evaluation::Decision, StorageError>;
    /// Whether `rule` still approves `request` as it did at `digest`
    /// (`evaluation.still_approves`).
    ///
    /// # Errors
    ///
    /// The store's, also for a rule that can't be read.
    fn still_approves(
        &self,
        tx: &dyn Tx,
        request: &Request,
        rule: &str,
        digest: &str,
    ) -> Result<bool, StorageError>;
    /// Count a use of `rule` (`store.add_rule_use`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn add_rule_use(&self, tx: &mut dyn Tx, rule: &str, now: i64) -> Result<(), StorageError>;
    /// Remember `identity` as connected by the open `rule`
    /// (`store.add_open_identity`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn add_open_identity(
        &self,
        tx: &mut dyn Tx,
        rule: &str,
        identity: &str,
        now: i64,
    ) -> Result<(), StorageError>;
    /// `identity`'s unused introductions, for a request made at `since`
    /// (`introductions.candidates`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn introductions(
        &self,
        tx: &dyn Tx,
        identity: &str,
        now: i64,
        since: i64,
    ) -> Result<Vec<Introduced>, StorageError>;
    /// The introduction `rule` matched, of `introductions`
    /// (`introductions.pick`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn pick_introduction(
        &self,
        tx: &dyn Tx,
        rule: &str,
        introductions: &[Introduced],
    ) -> Result<Option<Introduced>, StorageError>;
    /// Mark `intro` used by `request_id`; its id (`introductions.use`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn use_introduction(
        &self,
        tx: &mut dyn Tx,
        intro: &Introduced,
        request_id: &str,
    ) -> Result<String, StorageError>;
    /// The introduction a decision used, while it holds
    /// (`introductions.used_by`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn introductions_used_by(
        &self,
        tx: &dyn Tx,
        intro_id: Option<&str>,
    ) -> Result<Vec<Introduced>, StorageError>;
    /// The connection a rule made for `identity` in `group_id`: when it
    /// ended, and when its lifetime ends (`auto_connections`,
    /// `rules.ends_at`); `None` without one.
    ///
    /// # Errors
    ///
    /// The store's.
    #[allow(clippy::type_complexity)]
    fn auto_connection_end(
        &self,
        tx: &dyn Tx,
        group_id: &str,
        identity: &str,
    ) -> Result<Option<(Option<i64>, Option<i64>)>, StorageError>;
    /// A new group in the core, for an approved knock: its id
    /// (`client.create_group`).
    ///
    /// # Errors
    ///
    /// The core's, for a name or purpose it refuses.
    fn create_group(&self, name: &str, purpose: &str) -> Result<Vec<u8>, CoreError>;
    /// Delete a group from the core now, a failure ignored
    /// (`client.delete_group`): its rows were never kept.
    fn delete_group(&self, group_id: &[u8]);
    /// [`Self::delete_group`] once the transaction under way commits; never
    /// on a rollback (`store.after_commit`). `tx`, that transaction, records
    /// that it has to go.
    ///
    /// # Errors
    ///
    /// The store's.
    fn delete_group_soon(&self, tx: &mut dyn Tx, group_id: &[u8]) -> Result<(), StorageError>;
    /// Re-read a new group's members, roles, policy and epoch from the core
    /// into `tx`, and keep its creator (`_refresh`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn refresh(&self, tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError>;
    /// The adapter column of a new group (`config.default_adapter`).
    fn default_adapter(&self) -> String;
    /// This runtime's display name in a new group (`config.display_name`).
    fn display_name(&self) -> String;
    /// A new message id (`new_msg_id`).
    fn new_msg_id(&self) -> String;
    /// Wake the outbox (`_outbox_wake`).
    fn wake_outbox(&self);
    /// Queue the removal in `payload` from `group_id`, and wake the outbox.
    /// `false`: nothing is queued, because the core couldn't note whom it
    /// removes; the caller's transaction goes on.
    ///
    /// # Errors
    ///
    /// The store's.
    fn enqueue_removal(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        payload: &Json,
        now: i64,
    ) -> Result<bool, StorageError>;
    /// Wake the invites' timer (`GroupService.wake`).
    fn wake_invites(&self);
    /// A rule's approval, for the human (`rules.approved`,
    /// [`crate::rules::connections::approved`]), in `tx`: the events to tell
    /// once it commits.
    ///
    /// # Errors
    ///
    /// The store's.
    fn rule_approved(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        request_id: &str,
    ) -> Result<Vec<Event>, StorageError>;
    /// Restore the stored knock `secret` and add its knocker to the fresh
    /// group `group_id`, on the runtime's clock (`client.restore_knock`,
    /// `client.add_knock`, under `_core_clock`): the commit, its Welcome
    /// wrapped under the knock's key.
    ///
    /// # Errors
    ///
    /// The core's: a `KeyPackage` used already, a knock past its deadline.
    fn add_knock(&self, group_id: &[u8], secret: &[u8]) -> Result<crate::commit::Built, CoreError>;
    /// This instance's mailbox at the relay (`Engine.mailbox`).
    fn mailbox(&self) -> String;
    /// Send `frame` and wait for the relay's answer (`Engine._request`).
    ///
    /// # Errors
    ///
    /// A [`crate::send::Stop`]: the link is down, or anything else.
    fn request<'a>(
        &'a self,
        frame: Json,
        msg_id: &'a str,
    ) -> crate::send::BoxFuture<'a, Result<Result<(), crate::commit::Refusal>, crate::send::Stop>>;
    /// The group is the agent's from now on (`reveal_to_agent`), in `tx`:
    /// its events so far that the agent may see, to tell once it commits.
    ///
    /// # Errors
    ///
    /// The store's.
    fn reveal_to_agent(&self, tx: &mut dyn Tx, group_id: &str) -> Result<Vec<Event>, StorageError>;
    /// Fetch the owner files that are due and store each result
    /// (`owner_domains.fetch_due`); the domains fetched.
    ///
    /// # Errors
    ///
    /// The store's, or the failure event's.
    fn fetch_due(&self, now: i64) -> impl Future<Output = Result<Vec<String>, Failure>> + Send;
    /// End the rules' connections that are due (`rules.end_due`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn end_due(&self) -> Result<(), StorageError>;
    /// When a rule's connection ends next (`rules.next_end`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn next_end(&self) -> Result<Option<i64>, StorageError>;
    /// Recheck the connections resting on the domains `fetched`
    /// (`rules.recheck_owner_domains`).
    ///
    /// # Errors
    ///
    /// The store's, or an event's.
    fn recheck_owner_domains(
        &self,
        fetched: &[String],
    ) -> impl Future<Output = Result<(), Failure>> + Send;
    /// How many days the audit log keeps its rows
    /// (`safety.audit_retention_days`): an ended connection stays listed as
    /// long. `None` when it can't be read (the runtime is stopping): the
    /// pass then purges nothing.
    fn audit_retention_days(&self) -> Option<i64>;
    /// The time that the purges delete by: [`Self::now`], unless the clock has
    /// just gone far ahead.
    fn retention_now(&self) -> i64 {
        self.now()
    }
    /// The knocker's knocks that got no Welcome lapse (`lapse_due`).
    ///
    /// # Errors
    ///
    /// The store's, the core's, or an event's.
    fn lapse_sent(&self) -> Result<(), Failure>;
}

/// The group is the agent's from now on (`Engine.reveal_to_agent`), in
/// `tx`: it is no longer hidden, and its events so far that the agent may
/// see (every type but the human's) get the next numbers of the agent's
/// sequence, the restricted tier's for a tier's group, in order. Returns
/// them, to tell once `tx` commits; waking delivery for the messages that
/// waited in the inbox is the caller's, after the commit.
///
/// # Errors
///
/// The store's.
pub fn reveal(tx: &mut dyn Tx, group_id: &str) -> Result<Vec<Event>, StorageError> {
    crate::store::membership::update(tx, group_id, &[("hidden", Json::Bool(false))])?;
    let tier = crate::store::groups::get(tx, group_id)?.is_some_and(|g| g.tier);
    let released = crate::store::events::release(tx, group_id, &emit::HUMAN_EVENTS, tier)?;
    Ok(released
        .into_iter()
        .map(|e| Event {
            kind: e.kind,
            group_id: e.group_id,
            data: e.data,
            // Python's `str()` of the id: an event recorded without one.
            event_id: e.event_id.unwrap_or_else(|| "None".into()),
        })
        .collect())
}

/// What became of a received knock (`_record`'s outcome).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Dropped after it verified.
    Dropped,
    /// A rule approved it.
    Auto,
    /// Waiting for its owner domain's fetch.
    Checking,
    /// Waiting for the human.
    Held,
}

/// The states of a request that a human or a rule may still decide.
const UNDECIDED: [&str; 3] = ["pending", "auto", "checking"];

/// What a decision leaves for the knocker's next knocks
/// ([`knockers::reject`], [`knockers::lapse`]).
type Note = fn(&mut dyn Tx, &str, i64) -> Result<(), StorageError>;

/// A verified knock on its way into the store.
struct Arrival<'a> {
    verified: &'a dyn Knocked,
    request_id: &'a str,
    door_id: &'a str,
    directory: &'a str,
    name: &'a str,
    row: &'a str,
    msg_id: &'a str,
    size: usize,
}

/// Why a transaction stopped.
enum Abort {
    Storage(StorageError),
    Event(Failure),
}

impl From<StorageError> for Abort {
    fn from(e: StorageError) -> Self {
        Self::Storage(e)
    }
}

/// Run `body` in one transaction, its events recorded in it and told once
/// it commits; what it leaves for after the commit
/// ([`after_commit::after_commit`]) runs then, never on a rollback.
fn in_tx<H: KnockOwnerHost + ?Sized, T>(
    host: &H,
    body: impl FnOnce(&mut dyn Tx, &mut Vec<Event>) -> Result<T, Abort>,
) -> Result<T, Failure> {
    let mut failed = None;
    let mut batch = Vec::new();
    let mut body = Some(body);
    let done = after_commit::transaction(|| {
        host.store().transaction(|tx| {
            let run = body.take().expect("a transaction body runs once");
            run(tx, &mut batch).map_err(|a| match a {
                Abort::Storage(e) => e,
                Abort::Event(f) => {
                    failed = Some(f);
                    StorageError::Backend("rolled back".into())
                }
            })
        })
    });
    if let Some(f) = failed {
        return Err(f);
    }
    let value = done.map_err(stored)?;
    host.notify_soon(batch);
    Ok(value)
}

/// Record one event in `tx` (`emit`).
fn event<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    batch: &mut Vec<Event>,
    kind: &str,
    cause: &str,
    data: &Json,
) -> Result<(), Abort> {
    let recording = InTx {
        tx: RefCell::new(tx),
        engine: host.events(),
        now: host.now(),
    };
    emit::emit(
        &recording,
        None,
        kind,
        Some(cause),
        data,
        &mut Causes::default(),
        host.rng(),
        Some(batch),
    )
    .map_err(Abort::Event)
}

fn text(env: &Value, key: &str) -> String {
    env[key].as_str().unwrap_or_default().to_owned()
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn s(v: &str) -> Json {
    Json::String(v.to_owned())
}

fn n(v: i64) -> Json {
    Json::Number(v.into())
}

fn opt(v: Option<&str>) -> Json {
    v.map_or(Json::Null, s)
}

/// `knock_received`'s data (`_claim` last, as the Python's dict has it).
fn received(
    request_id: &str,
    row: (&str, &str, &str),
    fingerprint: &str,
    lapses_at: i64,
    owner: (Option<&str>, Option<&str>),
) -> Json {
    let (directory, name, identity) = row;
    let mut fields = vec![
        ("request_id", s(request_id)),
        ("directory", s(directory)),
        ("name", s(name)),
        ("identity", s(identity)),
        ("fingerprint", s(fingerprint)),
        ("lapses_at", n(lapses_at)),
    ];
    if let Some(domain) = owner.0 {
        fields.push(("owner_domain", s(domain)));
        fields.push(("owner_domain_check", opt(owner.1)));
    }
    obj(fields)
}

fn signed(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn unsigned(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

/// The door owner's side of knocking (`KnockService`): receiving a knock
/// on one of this runtime's doors, and the decisions on it.
pub struct OwnerKnocks<H> {
    host: H,
    opened: Mutex<Windows>,
    failures: Mutex<Windows>,
    ledger: Mutex<MemoryLedger>,
    dropped: AtomicU64,
}

impl<H: KnockOwnerHost> OwnerKnocks<H> {
    /// The owner's side, its replay ledger loaded from the database.
    ///
    /// # Errors
    ///
    /// The ledger's.
    pub fn new(host: H) -> Result<Self, LedgerError> {
        let ledger = Self::load(&host)?;
        Ok(Self {
            host,
            opened: Mutex::new(Windows::new(MINUTE_SECS, MAX_OPENED_PER_MINUTE)),
            failures: Mutex::new(Windows::new(HOUR_SECS, MAX_FAILURES_PER_HOUR)),
            ledger: Mutex::new(ledger),
            dropped: AtomicU64::new(0),
        })
    }

    fn load(host: &H) -> Result<MemoryLedger, LedgerError> {
        let capacity = host.limits().ledger_capacity;
        let mut failed = None;
        let done = host.store().transaction(|tx| {
            ledger::load(tx, Ledger::Knock, capacity).map_err(|e| match e {
                LedgerError::Storage(e) => e,
                core @ LedgerError::Core(_) => {
                    failed = Some(core);
                    StorageError::Backend("rolled back".into())
                }
            })
        });
        match (failed, done) {
            (Some(e), _) => Err(e),
            (None, done) => Ok(done?),
        }
    }

    /// The runtime.
    pub fn host(&self) -> &H {
        &self.host
    }

    /// Knocks dropped since start (the human's listing status).
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// A `knock` envelope on one of this runtime's doors (`on_knock`): its
    /// shape was checked, and it is not a duplicate `(sender, msg_id)`.
    /// Every failure drops it silently: recorded in the inbox and the audit
    /// log, acked, and nothing else (SPEC 6.6.3, 6.6.6).
    ///
    /// # Errors
    ///
    /// A transient failure: the store's, or the core's that isn't about the
    /// knock.
    ///
    /// # Panics
    ///
    /// On a lock another thread poisoned.
    pub async fn on_knock(&self, env: &Value) -> Result<(), Failure> {
        let (sender, door_id) = (text(env, "sender"), text(env, "door_id"));
        let mailbox = format!("mailbox:{sender}");
        let Ok(sealed) = b64_decode(&text(env, "ct"), "ct") else {
            return self
                .drop_knock(env, &mailbox, 0, "knock_check:malformed", true)
                .await;
        };
        let (now, limits) = (self.host.now(), self.host.limits());
        let failures = self.failures.lock().unwrap().count(&sender, now);
        if failures >= limits.failures_per_hour {
            return self
                .drop_knock(env, &mailbox, sealed.len(), "knock_rate_limited", false)
                .await;
        }
        if !self.host.has_door(&door_id) {
            return self
                .drop_knock(
                    env,
                    &mailbox,
                    sealed.len(),
                    "knock_check:unknown_door",
                    true,
                )
                .await;
        }
        // Before HPKE: opening costs an ML-KEM decapsulation.
        let taken = self
            .opened
            .lock()
            .unwrap()
            .take(&door_id, now, limits.opened_per_minute);
        if !taken {
            return self
                .drop_knock(env, &mailbox, sealed.len(), "knock_rate_limited", false)
                .await;
        }
        let opened = match self.host.open_knock(&door_id, &sealed, now) {
            // The door went in between (a withdrawal): as if it never was.
            None => {
                return self
                    .drop_knock(
                        env,
                        &mailbox,
                        sealed.len(),
                        "knock_check:unknown_door",
                        true,
                    )
                    .await;
            }
            Some(Ok(opened)) => opened,
            // Not about the knock (a poisoned door-keys lock, randomness):
            // it waits unacked and counts against nobody. Python drops by
            // kind, but can't reach this; a key whose state is unknown must
            // not lose every knock until a restart. Only the transient kind:
            // what a peer's sealed knock can make the core answer is never
            // one, so no peer can keep its knock coming back.
            Some(Err(e)) if e.kind() == ErrorKind::Transient => {
                return Err(Failure {
                    kind: Kind::Transient,
                    group_id: None,
                    reason: "AgentConnectError".into(),
                });
            }
            Some(Err(e)) => {
                let reason = format!("knock_check:{}", e.kind().as_str());
                return self
                    .drop_knock(env, &mailbox, sealed.len(), &reason, true)
                    .await;
            }
        };
        let verified = match self.host.verify_knock(opened) {
            Ok(verified) => verified,
            Err(e) if matches!(e.kind(), ErrorKind::Transient | ErrorKind::Other) => {
                // Storage, randomness: not about the knock.
                return Err(Failure {
                    kind: Kind::Transient,
                    group_id: None,
                    reason: "AgentConnectError".into(),
                });
            }
            Err(e) => {
                let reason = format!("knock_check:{}", e.kind().as_str());
                return self
                    .drop_knock(env, &mailbox, sealed.len(), &reason, true)
                    .await;
            }
        };
        self.record(env, &verified, &door_id, sealed.len()).await
    }

    async fn drop_knock(
        &self,
        env: &Value,
        sender: &str,
        size: usize,
        reason: &str,
        failed: bool,
    ) -> Result<(), Failure> {
        let msg_id = text(env, "msg_id");
        let now = self.host.now();
        if failed {
            // SPEC 6.6.3: failures count toward local rate limiting.
            self.failures.lock().unwrap().add(&text(env, "sender"), now);
        }
        let row = inbox_sender(env);
        in_tx(&self.host, |tx, _| {
            self.host.audit_knock(
                tx,
                &KnockAudit {
                    sender,
                    msg_id: &msg_id,
                    size,
                    decision: "drop",
                    reason,
                },
            )?;
            inbox::record(tx, &row, &msg_id, None, "dropped", now, None, None)?;
            Ok(())
        })?;
        self.dropped.fetch_add(1, Ordering::Relaxed);
        let code = reason.split(':').next().unwrap_or(reason);
        tracing::info!(reason = code, "knock_dropped");
        self.host.ack(&msg_id).await;
        Ok(())
    }
    /// Steps 6-8 in one transaction (`_record`): the ledger, the policy,
    /// the approval and the inbox row. The ledger comes first: a replay is
    /// dropped before anything else is written. If the transaction rolls
    /// back, the in-memory ledger is loaded again from the database (it has
    /// no remove).
    async fn record(
        &self,
        env: &Value,
        verified: &dyn Knocked,
        door_id: &str,
        size: usize,
    ) -> Result<(), Failure> {
        let host = &self.host;
        let (msg_id, row) = (text(env, "msg_id"), inbox_sender(env));
        let identity = verified.identity().to_owned();
        let request_id = knock_request_id(verified.knock_id());
        let door = in_tx(host, |tx, _| {
            Ok(doors::of(tx, None, None)?
                .into_iter()
                .find(|d| d.door_id == door_id))
        })?;
        let Some(door) = door else {
            // A door in the cache has its row.
            let mailbox = format!("mailbox:{}", text(env, "sender"));
            return self
                .drop_knock(env, &mailbox, size, "knock_check:unknown_door", false)
                .await;
        };
        let (directory, name) = (door.directory.as_str(), door.name.as_str());
        let limits = host.limits();
        let arrival = Arrival {
            verified,
            request_id: &request_id,
            door_id,
            directory,
            name,
            row: &row,
            msg_id: &msg_id,
            size,
        };
        let mut capped = Vec::new();
        let done = in_tx(host, |tx, batch| {
            let now = host.now();
            let drop_it =
                |tx: &mut dyn Tx, reason: &str| self.drop_verified(tx, &arrival, now, reason);
            let refused = ledger::remember(
                tx,
                Ledger::Knock,
                &mut self.ledger.lock().unwrap(),
                &mut |l| verified.remember_in(l),
                &b64(verified.knock_id()),
                verified.key_package_ref(),
                signed(verified.forget_after()),
                None,
            )?;
            let outcome = if let Some(reason) = refused {
                drop_it(tx, &reason)?
            } else if identity == host.me() {
                drop_it(tx, "knock_self")?
            } else if knocks::get(tx, &request_id)?.is_some() {
                // The knocker chose a knock_id it used before, past the
                // ledger's window: the id is still taken.
                drop_it(tx, "knock_replay")?
            } else if let Some(refused) = knockers::known(tx, &identity, now)?.refused(now) {
                // Before the rules: the human's no counts for more.
                drop_it(tx, refused.reason())?
            } else {
                let (on_door, for_identity) =
                    knocks::open_counts(tx, door_id, directory, name, &identity)?;
                let decision = policy::knock(&KnockInbound {
                    identity: identity.clone(),
                    door_id: door_id.to_owned(),
                    pending_on_door: unsigned(on_door),
                    pending_for_identity: unsigned(for_identity),
                    max_pending_per_door: limits.max_pending,
                });
                let ruled = if decision.verdict == Verdict::HoldForApproval {
                    Some(self.ruled(
                        tx,
                        (&identity, directory, name),
                        now,
                        &mut capped,
                        verified.owner_domain(),
                        (signed(verified.ts()), &request_id),
                    )?)
                } else {
                    None
                };
                match ruled {
                    // Only an open door matched, and it is full (ADR-007
                    // Decision 7): a flood mustn't fill the human's queue.
                    Some((ruled, ..)) if ruled.drop => drop_it(tx, "knock_rule_cap")?,
                    None => drop_it(tx, &decision.reason)?,
                    Some(ruled) => self.admit(tx, batch, &arrival, ruled, now)?,
                }
            };
            host.failpoint("knock.in_tx")
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            Ok(outcome)
        });
        let outcome = match done {
            Ok(outcome) => outcome,
            Err(e) => {
                if let Ok(ledger) = Self::load(host) {
                    *self.ledger.lock().unwrap() = ledger;
                }
                return Err(e);
            }
        };
        host.failpoint("knock.after_tx")
            .map_err(|e| emit::stored(StorageError::Backend(e.to_string())))?;
        self.recorded(&msg_id, &request_id, outcome, &capped).await;
        Ok(())
    }

    /// Store a knock the policy holds and the rules didn't drop: a rule's
    /// approval and a fetch it waits for are carried out after the commit;
    /// any other waits for the human, who is told.
    fn admit(
        &self,
        tx: &mut dyn Tx,
        batch: &mut Vec<Event>,
        a: &Arrival<'_>,
        (ruled, check, intro_id): (evaluation::Decision, Option<&'static str>, Option<String>),
        now: i64,
    ) -> Result<Outcome, Abort> {
        let host = &self.host;
        let verified = a.verified;
        let identity = verified.identity();
        let (request_id, row, msg_id) = (a.request_id, a.row, a.msg_id);
        let (door_id, directory, name, size) = (a.door_id, a.directory, a.name, a.size);
        let approval = ruled.approval.as_ref();
        let status = if ruled.pending {
            "checking"
        } else if approval.is_none() {
            "pending"
        } else {
            "auto"
        };
        let request = KnockRequestRow {
            request_id: request_id.to_owned(),
            knock_id: b64(verified.knock_id()),
            door_id: door_id.to_owned(),
            directory: directory.to_owned(),
            name: name.to_owned(),
            identity: identity.to_owned(),
            mailbox_id: verified.mailbox_id().to_owned(),
            kp_ref: b64(verified.key_package_ref()),
            display_name: Some(verified.display_name().to_owned()),
            note: verified.note().map(str::to_owned),
            ts: signed(verified.ts()),
            lapses_at: signed(verified.lapses_at()),
            received_at: now,
            status: status.to_owned(),
            rule: approval.map(|a| a.rule.clone()),
            anchor: approval.map(|a| a.anchor.clone()),
            rule_hash: approval.map(|a| a.hash.clone()),
            owner_domain: verified.owner_domain().map(str::to_owned),
            owner_check: check.map(str::to_owned),
            intro_id,
            ..KnockRequestRow::default()
        };
        knocks::add(tx, &request, &verified.to_secret_bytes())?;
        let outcome = if approval.is_some() || ruled.pending {
            // A rule's (carried out after the commit), or
            // waiting for its domain's fetch, from the timer's
            // pass.
            inbox::record(tx, row, msg_id, None, "done", now, None, None)?;
            if approval.is_some() {
                Outcome::Auto
            } else {
                Outcome::Checking
            }
        } else {
            host.audit_knock(
                tx,
                &KnockAudit {
                    sender: identity,
                    msg_id,
                    size,
                    decision: Verdict::HoldForApproval.as_str(),
                    reason: "knock",
                },
            )?;
            let data = received(
                request_id,
                (directory, name, identity),
                &verified.fingerprint(),
                signed(verified.lapses_at()),
                (verified.owner_domain(), check),
            );
            let cause = format!("knock={request_id}/received");
            event(host, tx, batch, "knock_received", &cause, &data)?;
            inbox::record(tx, row, msg_id, None, "done", now, None, None)?;
            Outcome::Held
        };
        Ok(outcome)
    }

    /// Drop a knock that verified (`drop_it`): audited under the knocker's
    /// identity, its inbox row `dropped`.
    fn drop_verified(
        &self,
        tx: &mut dyn Tx,
        a: &Arrival<'_>,
        now: i64,
        reason: &str,
    ) -> Result<Outcome, Abort> {
        self.host.audit_knock(
            tx,
            &KnockAudit {
                sender: a.verified.identity(),
                msg_id: a.msg_id,
                size: a.size,
                decision: "drop",
                reason,
            },
        )?;
        inbox::record(tx, a.row, a.msg_id, None, "dropped", now, None, None)?;
        tracing::info!(reason, "knock_dropped");
        Ok(Outcome::Dropped)
    }

    /// SPEC 6.6.3 step 8 (`_ruled`): the owner's standing rules, in the
    /// transaction with the ledger entry and the request (ADR-007 Decision
    /// 1), so no concurrent knock passes the same cap. The rules at a cap
    /// are told to the human after the commit (`capped`); nothing tells the
    /// knocker. With what a fresh fetch of a claimed owner domain says, if
    /// one is fresh: only a domain a rule allows is ever checked. With the
    /// knocker's unused introductions (ADR-007 Decision 5): one an
    /// `introductions` rule matches is used here, and its id returned.
    #[allow(clippy::type_complexity)]
    fn ruled(
        &self,
        tx: &mut dyn Tx,
        knocker: (&str, &str, &str),
        now: i64,
        capped: &mut Vec<(String, &'static str)>,
        owner_domain: Option<&str>,
        (ts, request_id): (i64, &str),
    ) -> Result<(evaluation::Decision, Option<&'static str>, Option<String>), StorageError> {
        let host = &self.host;
        let (identity, directory, name) = knocker;
        let introductions = host.introductions(tx, identity, now, ts)?;
        let domain_rules = host.owner_domain_rules(tx)?;
        let check = match owner_domain {
            Some(domain)
                if owner_domains::allowed(host.rules_active(), &domain_rules, Some(domain)) =>
            {
                owner_domains::check(tx, domain, identity, directory, name, now)?
            }
            _ => None,
        };
        let request = Request {
            via: "knock".into(),
            identity: identity.into(),
            directory: Some(directory.into()),
            name: Some(name.into()),
            owner_domain: owner_domain.map(Into::into),
            owner_check: check.map(Into::into),
            introductions: introductions.clone(),
            ..Request::default()
        };
        let ruled = host.decide(tx, &request, now)?;
        capped.extend(ruled.capped.iter().cloned());
        let mut intro_id = None;
        if let Some(approval) = &ruled.approval {
            // Its caps count it from now, whatever becomes of it (Decision 7).
            host.add_rule_use(tx, &approval.rule, now)?;
            if let Some(used) = host.pick_introduction(tx, &approval.rule, &introductions)? {
                intro_id = Some(host.use_introduction(tx, &used, request_id)?);
            }
            if approval.anchor == OPEN.anchor {
                host.add_open_identity(tx, &approval.rule, identity, now)?;
            }
        }
        Ok((ruled, check, intro_id))
    }

    /// After a knock's transaction committed (`_recorded`): the human hears
    /// of rules at a cap, the knock is acked, and a rule's decision is
    /// carried out.
    async fn recorded(
        &self,
        msg_id: &str,
        request_id: &str,
        outcome: Outcome,
        capped: &[(String, &'static str)],
    ) {
        self.host.tell_capped(capped).await;
        match outcome {
            Outcome::Dropped => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            Outcome::Held => {
                tracing::info!("knock_held");
                self.host.wake();
            }
            Outcome::Checking => {
                tracing::info!("knock_checking");
                self.host.wake();
            }
            Outcome::Auto => {}
        }
        self.host.ack(msg_id).await;
        if outcome == Outcome::Auto {
            self.host.approve_soon(request_id);
        }
    }

    /// **Human-only.** Nothing is sent to the knocker (SPEC 6.6.4): a
    /// rejection looks like no answer. It takes the human's proof, so an
    /// agent's request can't reach it:
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::knocks::owner::{KnockOwnerHost, OwnerKnocks};
    ///
    /// fn agent<H: KnockOwnerHost>(owner: &OwnerKnocks<H>) {
    ///     let _ = owner.reject("kn-1");
    /// }
    /// ```
    ///
    /// nor decide a request some other way from outside the runtime:
    ///
    /// ```compile_fail,E0624
    /// use agentconnect_runtime::knocks::owner::{KnockOwnerHost, OwnerKnocks};
    /// use agentconnect_runtime::store::knocks::KnockRequestRow;
    ///
    /// fn agent<H: KnockOwnerHost>(owner: &OwnerKnocks<H>, row: &KnockRequestRow) {
    ///     let _ = owner.decide(row, "rejected", "knock_rejected", None);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// `404 not_found` for no pending request of that id; the store's.
    pub fn reject(&self, _human: &Human<'_>, request_id: &str) -> Result<Value, OwnerError> {
        let row = in_tx(&self.host, |tx, _| Ok(knocks::get(tx, request_id)?))?;
        let Some(row) = row.filter(|r| r.status == "pending") else {
            return Err(ApiError::new(404, "not_found", "no such pending request").into());
        };
        self.decide(&row, "rejected", "knock_rejected", Some(knockers::reject))?;
        Ok(json!({"status": "rejected"}))
    }

    /// **Human-only.** Block `identity`: its knocks are dropped from now on, no
    /// standing rule approves it, and the ones that wait are rejected, as
    /// [`Self::reject`] does it. Its approvals that aren't carried out yet are
    /// withdrawn, the human's own too. The groups shared with it stay, and are
    /// answered.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::knocks::owner::{KnockOwnerHost, OwnerKnocks};
    ///
    /// fn agent<H: KnockOwnerHost>(owner: &OwnerKnocks<H>) {
    ///     let _ = owner.block("ac:v0:x");
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// `400 bad_request` for what isn't an identity, or is this runtime's own;
    /// the store's.
    pub fn block(&self, _human: &Human<'_>, identity: &str) -> Result<Json, OwnerError> {
        let bad = |why| OwnerError::from(ApiError::new(400, "bad_request", why));
        // In full, as a knock's is compared with it: the key alone, which
        // `identity_fingerprint` takes, would block nobody.
        if parse_identity(identity).is_err() {
            return Err(bad(knockers::NOT_AN_IDENTITY));
        }
        if identity == self.host.me() {
            return Err(bad("that is this runtime's own identity"));
        }
        let (rejected, withdrawn, groups) = in_tx(&self.host, |tx, batch| {
            knockers::block(tx, identity, self.host.now())?;
            let mut rejected = 0;
            let mut withdrawn = crate::approvals::withdraw_of(tx, identity, self.host.now())?;
            // By id: a row of somebody else that can't be read stops no block.
            for id in knocks::ids_in_states(tx, &["pending", "auto", "checking", "approving"])? {
                if knocks::knocker_of(tx, &id)?.as_deref() != Some(identity) {
                    continue;
                }
                let row = match knocks::get(tx, &id) {
                    Err(StorageError::Corrupt(_)) => None,
                    row => row?.filter(|r| r.status != "approving"),
                };
                if let Some(row) = row {
                    self.decide_in(tx, batch, &row, "rejected", "knock_rejected")?;
                    rejected += 1;
                } else {
                    add_failed(&self.host, tx, &id, "blocked")?;
                    withdrawn += 1;
                }
            }
            Ok((rejected, withdrawn, approve::shared(tx, identity)?))
        })?;
        Ok(obj(vec![
            ("identity", s(identity)),
            ("rejected", n(rejected)),
            ("withdrawn", n(withdrawn)),
            (
                "groups",
                Json::Array(groups.iter().map(|g| s(&g.group_id)).collect()),
            ),
        ]))
    }

    /// Decide a request a human or a rule may still decide (`_decide`): the
    /// audit row and the event only when this decision won, and then `note`
    /// what it means for the knocker's next knocks.
    ///
    /// # Errors
    ///
    /// The store's, or the event's.
    pub(crate) fn decide(
        &self,
        row: &KnockRequestRow,
        status: &str,
        kind: &str,
        note: Option<Note>,
    ) -> Result<(), Failure> {
        let host = &self.host;
        in_tx(host, |tx, batch| {
            if self.decide_in(tx, batch, row, status, kind)?
                && let Some(note) = note
            {
                note(tx, &row.identity, host.now())?;
            }
            Ok(())
        })
    }

    /// A decision's audit row (`_audit`).
    fn audit(
        &self,
        tx: &mut dyn Tx,
        row: &KnockRequestRow,
        decision: &str,
        reason: &str,
    ) -> Result<(), StorageError> {
        self.host.audit_knock(
            tx,
            &KnockAudit {
                sender: &row.identity,
                msg_id: "",
                size: 0,
                decision,
                reason,
            },
        )
    }

    /// A knock a rule decided goes to the human after all (`_to_human`).
    ///
    /// # Errors
    ///
    /// The store's, or the event's.
    #[allow(
        dead_code,
        reason = "a rule's knock the re-checks stop goes to the human"
    )]
    pub(crate) fn to_human(&self, row: &KnockRequestRow) -> Result<(), Failure> {
        let host = &self.host;
        let request_id = row.request_id.as_str();
        in_tx(host, |tx, batch| {
            if knocks::to_human(tx, request_id)? {
                self.audit(tx, row, Verdict::HoldForApproval.as_str(), "knock")?;
                let fingerprint = identity_fingerprint(&row.identity)
                    .map_err(|_| StorageError::Corrupt("knock_requests.identity".into()))?;
                let data = received(
                    request_id,
                    (&row.directory, &row.name, &row.identity),
                    &fingerprint,
                    row.lapses_at,
                    (row.owner_domain.as_deref(), row.owner_check.as_deref()),
                );
                let cause = format!("knock={request_id}/received");
                event(host, tx, batch, "knock_received", &cause, &data)?;
            }
            Ok(())
        })?;
        host.wake();
        Ok(())
    }

    /// [`Self::decide`], for the tests (the `testing` feature): never in a
    /// production build.
    ///
    /// # Errors
    ///
    /// As [`Self::decide`].
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn decide_for_tests(
        &self,
        row: &KnockRequestRow,
        status: &str,
        kind: &str,
    ) -> Result<(), Failure> {
        self.decide(row, status, kind, None)
    }

    /// [`Self::to_human`], for the tests (the `testing` feature): never in
    /// a production build.
    ///
    /// # Errors
    ///
    /// As [`Self::to_human`].
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn to_human_for_tests(&self, row: &KnockRequestRow) -> Result<(), Failure> {
        self.to_human(row)
    }

    /// A knock request as the rules see it after the decision
    /// (`request_of`): with its claim, and what the latest fetch of that
    /// domain said of the knocker, so a revocation seen since stops what
    /// isn't carried out yet.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn request_of(
        &self,
        tx: &mut dyn Tx,
        row: &KnockRequestRow,
    ) -> Result<Request, StorageError> {
        request_of(&self.host, tx, row)
    }

    /// Whether the rule that decided this knock still approves it, as it
    /// was when it decided (`_rule_stands`).
    ///
    /// # Errors
    ///
    /// The store's, also for a rule that can't be read.
    pub fn rule_stands(
        &self,
        tx: &mut dyn Tx,
        row: &KnockRequestRow,
    ) -> Result<bool, StorageError> {
        rule_stands(&self.host, tx, row)
    }

    /// Whether the connection a rule made for this knock is over
    /// (`_expired`): ended, or past its lifetime before the group was shown.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn expired(&self, tx: &dyn Tx, row: &KnockRequestRow) -> Result<bool, StorageError> {
        expired(&self.host, tx, row)
    }
}

/// [`OwnerKnocks::request_of`] over `host` alone: what the commit worker's
/// hooks use, which need none of the receiving side's state.
///
/// # Errors
///
/// The store's.
pub fn request_of<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    row: &KnockRequestRow,
) -> Result<Request, StorageError> {
    let owner_check = match row.owner_domain.as_deref() {
        None => None,
        Some(domain) => owner_domains::standing(
            tx,
            domain,
            &row.identity,
            &row.directory,
            &row.name,
            host.now(),
        )?,
    };
    Ok(Request {
        via: "knock".into(),
        identity: row.identity.clone(),
        directory: Some(row.directory.clone()),
        name: Some(row.name.clone()),
        owner_domain: row.owner_domain.clone(),
        owner_check,
        introductions: host.introductions_used_by(tx, row.intro_id.as_deref())?,
        ..Request::default()
    })
}

/// [`OwnerKnocks::rule_stands`] over `host` alone.
///
/// # Errors
///
/// The store's, also for a rule that can't be read.
pub fn rule_stands<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    row: &KnockRequestRow,
) -> Result<bool, StorageError> {
    let request = request_of(host, tx, row)?;
    // Python's `str()` of a missing value: no rule has that name.
    let rule = row.rule.as_deref().unwrap_or("None");
    let digest = row.rule_hash.as_deref().unwrap_or("None");
    host.still_approves(tx, &request, rule, digest)
}

/// [`OwnerKnocks::expired`] over `host` alone.
///
/// # Errors
///
/// The store's.
pub fn expired<H: KnockOwnerHost + ?Sized>(
    host: &H,
    tx: &dyn Tx,
    row: &KnockRequestRow,
) -> Result<bool, StorageError> {
    let Some(group_id) = row.group_id.as_deref() else {
        return Ok(false);
    };
    let Some((ended_at, ends)) = host.auto_connection_end(tx, group_id, &row.identity)? else {
        return Ok(false);
    };
    Ok(ended_at.is_some() || ends.is_some_and(|ends| host.now() >= ends))
}

/// Why a human's call on a knock failed.
#[derive(Debug, thiserror::Error)]
pub enum OwnerError {
    /// An answer for the local API.
    #[error("{}", .0.message)]
    Api(ApiError),
    /// The store's, or an event's.
    #[error("{}", .0.reason)]
    Failed(Failure),
}

impl From<ApiError> for OwnerError {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

impl From<Failure> for OwnerError {
    fn from(f: Failure) -> Self {
        Self::Failed(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_forgets_what_is_a_span_old() {
        let mut w = Windows::new(60, 10);
        assert!(w.take("d", 100, 2));
        assert!(w.take("d", 130, 2));
        assert!(!w.take("d", 159, 2));
        assert_eq!(w.count("d", 159), 2);
        // At exactly a span later the first is gone (`<= now - span`).
        assert!(w.take("d", 160, 2));
        assert_eq!(w.count("d", 160), 2);
        assert_eq!(w.count("d", 1_000), 0);
    }

    #[test]
    fn a_clock_put_back_keeps_a_window_for_its_span() {
        let mut w = Windows::new(60, 10);
        assert!(w.take("d", 3_700, 1));
        assert!(!w.take("d", 100, 1));
        assert!(!w.take("d", 159, 1));
        assert!(w.take("d", 160, 1));
    }

    #[test]
    fn a_full_window_counts_nothing_more() {
        let mut w = Windows::new(60, 10);
        for _ in 0..3 {
            assert!(w.take("d", 5, 3));
        }
        assert!(!w.take("d", 5, 3));
        assert_eq!(w.count("d", 5), 3);
        w.add("e", 5);
        w.add("e", 5);
        assert_eq!(w.count("e", 5), 2);
    }

    /// However many failures a sender adds, its window keeps at most the
    /// cap, and answers every limit up to the cap as Python's would.
    #[test]
    fn a_window_saturates_at_its_cap() {
        let mut w = Windows::new(3_600, 100);
        for i in 0..10_000 {
            w.add("s", i % 3_000);
        }
        assert_eq!(w.count("s", 3_000), 100);
        for limit in 1..=100 {
            assert!(w.count("s", 3_000) >= limit);
        }
        assert!(!w.take("s", 3_000, 100));
        // A limit above the cap is held to it.
        assert!(!w.take("s", 3_000, 1_000));
        assert_eq!(w.count("s", 3_000), 100);
    }

    #[test]
    fn the_least_recently_used_key_goes_first() {
        let mut w = Windows::bounded(60, 10, 3);
        for key in ["a", "b", "c"] {
            w.add(key, 1);
        }
        assert_eq!(w.count("a", 2), 1); // "a" is now the most recent
        w.add("d", 2); // "b" goes
        assert_eq!(w.tracked(), 3);
        assert_eq!(w.count("a", 2), 1);
        assert_eq!(w.count("c", 2), 1);
        assert_eq!(w.count("d", 2), 1);
        assert_eq!(w.count("b", 2), 0); // a new, empty window
        assert_eq!(w.tracked(), 3);
    }

    #[test]
    fn the_runtime_tracks_ten_thousand_keys() {
        let mut w = Windows::new(60, 10);
        for i in 0..=MAX_TRACKED {
            w.add(&i.to_string(), 1);
        }
        assert_eq!(w.tracked(), MAX_TRACKED);
        assert_eq!(w.count("0", 1), 0);
    }
}
