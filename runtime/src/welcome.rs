//! The joiner's side: a Welcome for one of this instance's pending joins
//! (`Engine._on_welcome_env`, `_on_welcome`, `_finish_welcome`,
//! `_rejoin_target`), and the frames parked for a group a Welcome may be
//! about to join (`_park`).
//!
//! What a join records once the core has joined a group is shared by a
//! Welcome that finishes (`_finish_welcome`) and one whose bookkeeping
//! failed (`_joined_out_of_sync`): the group's row, from the core's
//! metadata and epoch ([`add_joined_group`]).
//!
//! Finding the pending join a Welcome is for ([`matching`]) is shared with
//! the notice of a malformed Welcome (`_malformed_invite`). It costs one
//! keystore read and one authenticated decryption per pending join, and
//! writes nothing.

use std::fmt;

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::rng::Rng;
use agentconnect_core::{InviteLink, Rejoin};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::emit::{self, Causes, Event, Recording};
use crate::envelope;
use crate::expire::WELCOME_WAITING;
use crate::inbound::{Failure, Kind};
use crate::invites::{CREATOR_KEY, REJOIN_KEY};
use crate::joins::malformed::Unread;
use crate::platform::{FailpointError, Storage, StorageError, Tx};
use crate::pyjson::Json;
use crate::store::membership::{self, NewGroup};
use crate::store::{Store, groups, inbox, invites, kv};

/// What the core holds of a group it joined, for its row: its name and
/// purpose (from its metadata, empty when that can't be read) and the MLS
/// epoch the core is at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Joined<'a> {
    /// The group, base64url.
    pub group_id: &'a str,
    /// Its name.
    pub name: &'a str,
    /// What it is for.
    pub purpose: &'a str,
    /// The core's epoch.
    pub epoch: i64,
}

/// Record the row of a group the core joined (`add_group` in
/// `_finish_welcome` and `_joined_out_of_sync`): active, with an empty
/// policy (the refresh fills it from the core), the configured `adapter`,
/// joined and last committed `now`. `out_of_sync`: the reason, for a join
/// whose bookkeeping failed (`welcome_failed`), so the human sees the group
/// and can leave it.
///
/// # Errors
///
/// The store's.
pub fn add_joined_group(
    tx: &mut dyn Tx,
    joined: &Joined<'_>,
    adapter: &str,
    now: i64,
    out_of_sync: Option<&str>,
) -> Result<(), StorageError> {
    membership::add(
        tx,
        &NewGroup {
            group_id: joined.group_id.to_owned(),
            name: joined.name.to_owned(),
            purpose: joined.purpose.to_owned(),
            policy: Json::Object(Vec::new()),
            adapter: adapter.to_owned(),
            status: "active".into(),
            out_of_sync: out_of_sync.is_some(),
            out_of_sync_reason: out_of_sync.map(str::to_owned),
            epoch: joined.epoch,
            created_at: now,
            last_own_commit_at: now,
            msgs_since_commit: 0,
            hidden: false,
            origin: None,
            adapters: None,
            tier: false,
        },
    )
}

/// What finding a Welcome's pending join reads: this instance's pending
/// joins and the invite URL each keeps.
pub trait JoinSecrets {
    /// The invite ids of the joins this instance has pending, oldest first.
    ///
    /// # Errors
    ///
    /// [`Unread`]: the store's failure.
    fn pending_joins(&self) -> Result<Vec<String>, Unread>;

    /// The invite URL a pending join keeps (`join/<invite_id>`), if kept.
    ///
    /// # Errors
    ///
    /// [`Unread`]: the keystore's failure (a locked keystore).
    fn join_url(&self, invite_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Unread>;
}

/// Why [`matching`] found no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmatched {
    /// The pending joins couldn't be read.
    StoreFailed,
    /// A pending join's URL couldn't be read: the keystore is locked.
    KeystoreFailed,
    /// A pending join keeps a URL that isn't one: the Python's exception
    /// type (`UnicodeDecodeError`, `AgentConnectError`). The search stops.
    Unparsable(&'static str),
}

/// The pending join a Welcome opened under.
pub struct Matched {
    /// The invite it joins with.
    pub invite_id: String,
    /// The invite's link, which holds its secret.
    pub link: InviteLink,
}

impl fmt::Debug for Matched {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Matched")
            .field("invite_id", &self.invite_id)
            .finish_non_exhaustive()
    }
}

/// The pending join whose invite secret opens `wrapped`, trying each in
/// turn (`_on_welcome`'s and `_malformed_invite`'s search): one whose URL
/// isn't kept, or whose secret doesn't open it, is passed over. Nothing is
/// written: the caller decides what a locked keystore means.
///
/// # Errors
///
/// [`Unmatched`]: the store's or the keystore's failure, or a kept URL
/// that isn't one.
pub fn matching<H: JoinSecrets + ?Sized>(
    host: &H,
    wrapped: &[u8],
) -> Result<Option<Matched>, Unmatched> {
    let pending = host
        .pending_joins()
        .map_err(|Unread| Unmatched::StoreFailed)?;
    for invite_id in pending {
        let Some(url) = host
            .join_url(&invite_id)
            .map_err(|Unread| Unmatched::KeystoreFailed)?
        else {
            continue;
        };
        let text =
            std::str::from_utf8(&url).map_err(|_| Unmatched::Unparsable("UnicodeDecodeError"))?;
        let link =
            InviteLink::parse(text).map_err(|_| Unmatched::Unparsable("AgentConnectError"))?;
        if link.secret().unwrap_welcome(wrapped).is_ok() {
            return Ok(Some(Matched { invite_id, link }));
        }
    }
    Ok(None)
}

/// The groups frames are parked for at once (`MAX_PARKED_GROUPS`).
pub const MAX_PARKED_GROUPS: usize = 8;

/// The frames parked for one group (`MAX_PARKED_PER_GROUP`).
pub const MAX_PARKED_PER_GROUP: usize = 256;

/// The bytes of envelope text parked in all: what a relay can make the
/// node hold for Welcomes that may never come. The Python runtime counts
/// frames only.
pub const MAX_PARKED_BYTES: usize = 16 * crate::relay::MAX_FRAME;

/// Frames held for groups a Welcome may be about to join (`_parked`):
/// unacked, so the relay keeps them, and released when the group's Welcome
/// joins. Bounded by [`MAX_PARKED_GROUPS`], [`MAX_PARKED_PER_GROUP`] and
/// [`MAX_PARKED_BYTES`], and deduplicated by sender and message id, so a
/// relay can't grow it without limit. A frame past a bound isn't kept and
/// nothing kept is pushed out for it: the relay delivers it again.
#[derive(Default)]
pub struct Parked {
    groups: Vec<(String, Vec<(Value, usize)>)>,
    bytes: usize,
}

impl Parked {
    /// Hold `env` for `group_id` (`_park`); whether it is kept.
    pub fn park(&mut self, group_id: &str, env: &Value) -> bool {
        let size = serde_json::to_vec(env).map_or(usize::MAX, |text| text.len());
        let held = self.groups.iter().position(|(g, _)| g == group_id);
        if held.is_none() && self.groups.len() >= MAX_PARKED_GROUPS {
            return false;
        }
        let key = |e: &Value| (e.get("sender").cloned(), e.get("msg_id").cloned());
        let fits = self
            .bytes
            .checked_add(size)
            .is_some_and(|total| total <= MAX_PARKED_BYTES);
        let index = held.unwrap_or_else(|| {
            self.groups.push((group_id.to_owned(), Vec::new()));
            self.groups.len() - 1
        });
        let frames = &mut self.groups[index].1;
        let kept = fits
            && frames.len() < MAX_PARKED_PER_GROUP
            && frames.iter().all(|(e, _)| key(e) != key(env));
        if kept {
            frames.push((env.clone(), size));
            self.bytes += size;
        } else if frames.is_empty() {
            // A group is held only with a frame: one refused for its size
            // takes no place of a group's.
            self.groups.pop();
        }
        kept
    }

    /// The frames parked for `group_id`, in the order parked, no longer
    /// held (`_parked.pop`).
    pub fn release(&mut self, group_id: &str) -> Vec<Value> {
        let Some(index) = self.groups.iter().position(|(g, _)| g == group_id) else {
            return Vec::new();
        };
        let (_, frames) = self.groups.remove(index);
        self.bytes -= frames.iter().map(|(_, size)| size).sum::<usize>();
        frames.into_iter().map(|(env, _)| env).collect()
    }

    /// Whether any frame is parked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// Drop every parked frame: no join can come any more.
    pub fn clear(&mut self) {
        self.groups.clear();
        self.bytes = 0;
    }

    /// What is held, group by group in the order first parked: each
    /// frame's sender and message id.
    #[must_use]
    pub fn kept(&self) -> Vec<(String, Vec<(Value, Value)>)> {
        self.groups
            .iter()
            .map(|(g, frames)| {
                let ids = frames
                    .iter()
                    .map(|(e, _)| {
                        let field = |k: &str| e.get(k).cloned().unwrap_or(Value::Null);
                        (field("sender"), field("msg_id"))
                    })
                    .collect();
                (g.clone(), ids)
            })
            .collect()
    }
}

/// What a joined group's core metadata gives its row and records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMeta {
    /// Its name.
    pub name: String,
    /// What it is for.
    pub purpose: String,
    /// Its creator's identity.
    pub created_by: String,
}

/// What the joiner's side needs from the runtime.
pub trait JoinerHost {
    /// The daemon database's storage.
    type Storage: Storage;
    /// The daemon database.
    fn store(&self) -> &Store<Self::Storage>;
    /// The time, in seconds.
    fn now(&self) -> i64;
    /// This runtime's identity.
    fn me(&self) -> String;
    /// The name a join is shown under unless it asked for one
    /// (`config.display_name`).
    fn display_name(&self) -> String;
    /// The adapter a new group uses (`config.default_adapter`).
    fn default_adapter(&self) -> String;
    /// The invite URL the pending join through `invite_id` keeps
    /// (`keystore.get("join/<invite_id>")`).
    ///
    /// # Errors
    ///
    /// [`Unread`]: the keystore's failure.
    fn join_url(&self, invite_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Unread>;
    /// A failpoint (`failpoints.hit`), for tests.
    ///
    /// # Errors
    ///
    /// The failpoint's.
    fn failpoint(&self, name: &str) -> Result<(), FailpointError>;
    /// The core's journalled join of an invite's Welcome (`client.join`),
    /// guarded by the groups it knows and the group it rejoins: the joined
    /// group's id.
    ///
    /// # Errors
    ///
    /// The core's.
    #[allow(clippy::too_many_arguments)] // the core's arguments
    fn join(
        &self,
        link: &InviteLink,
        meta: &[u8],
        wrapped: &[u8],
        journal: (&str, &[u8]),
        known: &[Vec<u8>],
        rejoin: Option<&Rejoin>,
    ) -> Result<Vec<u8>, CoreError>;
    /// A joined group's metadata (`client.meta`).
    ///
    /// # Errors
    ///
    /// The core's.
    fn group_meta(&self, gid: &[u8]) -> Result<GroupMeta, CoreError>;
    /// A joined group's epoch (`client.epoch`).
    ///
    /// # Errors
    ///
    /// The core's.
    fn group_epoch(&self, gid: &[u8]) -> Result<i64, CoreError>;
    /// Consume a journal entry (`client.journal_consume`); a failure is
    /// suppressed, as the Python's is.
    fn journal_consume(&self, key: &str);
    /// A Welcome no pending join opened, for one of this runtime's knocks
    /// (`knocks.on_welcome`, SPEC 6.6.5): the group joined, or `None`.
    ///
    /// # Errors
    ///
    /// The knocks'.
    fn knock_welcome(&self, env: &Value, wrapped: &[u8]) -> Result<Option<String>, Failure>;
    /// A group the store holds was joined again (`groups.rejoined`), in
    /// `tx`: what the store held of it before.
    ///
    /// # Errors
    ///
    /// The groups'.
    fn rejoined(&self, tx: &mut dyn Tx, group_id: &str, meta: &GroupMeta) -> Result<Json, Failure>;
    /// Tell a rejoined group who was there before (`groups.tell_rejoined`),
    /// in `tx`.
    ///
    /// # Errors
    ///
    /// The groups'.
    fn tell_rejoined(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        before: &Json,
        inviter: &str,
    ) -> Result<(), Failure>;
    /// Read a group's members and state from the core (`_refresh`), in
    /// `tx`.
    ///
    /// # Errors
    ///
    /// The store's or the groups'.
    fn refresh(&self, tx: &mut dyn Tx, group_id: &str) -> Result<(), Failure>;
    /// Tell the group what this daemon can do (`send_capabilities`).
    fn send_capabilities(&self, group_id: &str);
    /// Send this daemon's Agent Card to `to` (`_send_card`).
    fn send_card(&self, group_id: &str, to: &[&str]);
    /// Delete a secret from the keystore, keeping its name for
    /// housekeeping if that fails (`_forget_secret`).
    fn forget_secret(&self, name: &str);
    /// A joiner starts stale and beacons from now on (`freshness.wake`).
    fn wake_freshness(&self);
    /// The engine's events.
    fn events(&self) -> &dyn Recording;
    /// The random source an event's id may need.
    fn rng(&self) -> &Rng;
    /// Tell the adapters of `events`: their transaction committed.
    fn notify_soon(&self, events: Vec<Event>);
    /// Ack the relay's message (`_ack`).
    fn ack(&self, msg_id: &str);
    /// Something changed (`_pulse`).
    fn pulse(&self);
}

/// The pending joins read once, and the keystore behind them.
struct Listed<'h, H: ?Sized> {
    host: &'h H,
    pending: Vec<String>,
}

impl<H: JoinerHost + ?Sized> JoinSecrets for Listed<'_, H> {
    fn pending_joins(&self) -> Result<Vec<String>, Unread> {
        Ok(self.pending.clone())
    }

    fn join_url(&self, invite_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Unread> {
        self.host.join_url(invite_id)
    }
}

fn failing(kind: Kind, reason: &str) -> Failure {
    Failure {
        kind,
        group_id: None,
        reason: reason.to_owned(),
    }
}

fn failpoint<H: JoinerHost + ?Sized>(host: &H, name: &str) -> Result<(), Failure> {
    host.failpoint(name)
        .map_err(|e| failing(Kind::Transient, &e.to_string()))
}

/// A Welcome (`_on_welcome_env`): joined, the group's id, whose parked
/// frames the caller releases (the Welcome itself is recorded and acked by
/// the join); `None` when nothing joined, the Welcome recorded and acked
/// here.
///
/// # Errors
///
/// As [`on_welcome`], or the store's: the Welcome waits, unacked.
pub fn on_welcome_env<H: JoinerHost + ?Sized>(
    host: &H,
    env: &Value,
) -> Result<Option<String>, Failure> {
    let (sender, msg_id) = (envelope::inbox_sender(env), envelope::msg_id(env));
    let joined = on_welcome(host, env)?;
    // The waiting Welcome stopped waiting (`_welcome_done`).
    host.store()
        .transaction(|tx| {
            if kv::get(tx, WELCOME_WAITING)?.is_some_and(|v| !v.is_empty()) {
                kv::set(tx, WELCOME_WAITING, "")?;
            }
            Ok(())
        })
        .map_err(emit::stored)?;
    if joined.is_none() {
        let now = host.now();
        let group_id = env.get("group_id").and_then(Value::as_str);
        host.store()
            .transaction(|tx| {
                inbox::record(tx, &sender, &msg_id, group_id, "done", now, None, None)
            })
            .map_err(emit::stored)?;
        host.ack(&msg_id);
    }
    Ok(joined)
}

/// Join from a wrapped Welcome (`_on_welcome`): the group joined (recorded
/// and acked), or `None` when it opened under no pending join and no knock
/// of this runtime's, or the core wouldn't join it.
///
/// # Errors
///
/// A `ct` that isn't base64, or a kept URL that isn't one: the Welcome
/// fails alone. A locked keystore: it waits as long as that lasts, and no
/// pending join lapses meanwhile (`welcome_waiting`). The core's or the
/// store's transient failure: it is retried.
pub fn on_welcome<H: JoinerHost + ?Sized>(
    host: &H,
    env: &Value,
) -> Result<Option<String>, Failure> {
    // A ct that isn't base64 is the sender's bytes, the same on every try
    // (the Python's `binascii.Error`).
    let ct = env.get("ct").and_then(Value::as_str).unwrap_or_default();
    let wrapped = b64_decode(ct, "ct").map_err(|_| failing(Kind::Fails, "Error"))?;
    let (sender, msg_id) = (envelope::inbox_sender(env), envelope::msg_id(env));
    let pending = host
        .store()
        .transaction(|tx| invites::pending_joins(tx))
        .map_err(emit::stored)?;
    let listed = Listed {
        host,
        pending: pending.iter().map(|p| p.invite_id.clone()).collect(),
    };
    let matched = match matching(&listed, &wrapped) {
        Ok(matched) => matched,
        Err(Unmatched::KeystoreFailed) => {
            // The keyring is locked: this Welcome waits (it is retried),
            // and no pending join lapses as "invite used" meanwhile.
            let now = host.now().to_string();
            host.store()
                .transaction(|tx| kv::set(tx, WELCOME_WAITING, &now))
                .map_err(emit::stored)?;
            return Err(failing(Kind::WaitsUnbounded, "KeystoreError"));
        }
        Err(Unmatched::StoreFailed) => return Err(failing(Kind::Transient, "StorageError")),
        Err(Unmatched::Unparsable(error)) => return Err(failing(Kind::Fails, error)),
    };
    let Some(Matched { invite_id, link }) = matched else {
        // No pending join opened it: one of this runtime's knocks may (SPEC
        // 6.6.5).
        let joined = host.knock_welcome(env, &wrapped)?;
        if joined.is_none() {
            tracing::info!("welcome_unmatched");
        }
        return Ok(joined);
    };
    failpoint(host, "welcome.before_core")?;
    let meta = pending
        .iter()
        .find(|p| p.invite_id == invite_id)
        .map_or_else(Vec::new, |p| crate::send::canonical(&p.meta));
    let key = envelope::journal_key(&sender, &msg_id);
    let context = crate::journal::context(env, true, Some(&invite_id), None);
    let (known, rejoin) = host
        .store()
        .transaction(|tx| {
            // A rejoin (SPEC §8, §9.1) may replace only a group this
            // instance is no longer in, or fell out of sync with; never one
            // it is a working member of.
            let known = groups::all(tx)?
                .iter()
                .map(|g| {
                    b64_decode(&g.group_id, "group_id")
                        .map_err(|_| StorageError::Corrupt("groups.group_id".into()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok((known, rejoin_target(tx, &invite_id)?))
        })
        .map_err(emit::stored)?;
    // Journalled (ADR-004): the same Welcome after a crash gives the joined
    // group back instead of failing on the spent KeyPackage.
    let joined = host.join(
        &link,
        &meta,
        &wrapped,
        (&key, &context),
        &known,
        rejoin.as_ref(),
    );
    drop(link);
    let gid = match joined {
        Ok(gid) => gid,
        Err(e) => return join_failed(host, &invite_id, &e).map(|()| None),
    };
    failpoint(host, "welcome.after_core")?;
    finish_welcome(host, env, &invite_id, &gid, None).map(Some)
}

/// The core wouldn't join (`_on_welcome`'s refusal): not now (retried),
/// consumed already (nothing to do), or refused. A refused Welcome has
/// used the KeyPackage up, so the join is over: failed, its secret
/// forgotten, and `join_failed` told with the error's kind. The Python
/// tells the error's text: a parser's message may quote what it parsed,
/// and this Welcome was a peer's.
fn join_failed<H: JoinerHost + ?Sized>(
    host: &H,
    invite_id: &str,
    e: &CoreError,
) -> Result<(), Failure> {
    let kind = e.kind();
    match kind.as_str() {
        "transient" => Err(failing(Kind::Transient, "AgentConnectError")),
        "duplicate" => Ok(()),
        reason => {
            let mut batch = Vec::new();
            let now = host.now();
            let mut failure = None;
            let done = host.store().transaction(|tx| {
                invites::finish_join(tx, invite_id, "failed", None)?;
                let data = Json::Object(vec![
                    ("invite_id".into(), Json::String(invite_id.to_owned())),
                    ("reason".into(), Json::String(reason.to_owned())),
                ]);
                record_event(
                    host,
                    tx,
                    now,
                    &mut batch,
                    (None, "join_failed"),
                    &data,
                    None,
                )
                .map_err(|f| {
                    failure = Some(f);
                    StorageError::Backend("rolled back".into())
                })
            });
            if let Some(f) = failure {
                return Err(f);
            }
            done.map_err(emit::stored)?;
            host.forget_secret(&format!("join/{invite_id}"));
            host.notify_soon(batch);
            Ok(())
        }
    }
}

/// The group a pending join rejoins, its creator and the roster last known
/// for it (`_rejoin_target`, kept by `accept_invite` with `rejoin`).
fn rejoin_target(tx: &dyn Tx, invite_id: &str) -> Result<Option<Rejoin>, StorageError> {
    let corrupt = || StorageError::Corrupt(format!("kv.{REJOIN_KEY}"));
    let Some(raw) = kv::get(tx, &format!("{REJOIN_KEY}/{invite_id}"))?.filter(|r| !r.is_empty())
    else {
        return Ok(None);
    };
    let target: Value = serde_json::from_str(&raw).map_err(|_| corrupt())?;
    let text = |key: &str| target.get(key).and_then(Value::as_str).ok_or_else(corrupt);
    let group_id = b64_decode(text("group_id")?, "group_id").map_err(|_| corrupt())?;
    let roster = match target.get("roster") {
        None => Vec::new(),
        Some(Value::Array(members)) => members
            .iter()
            .map(|m| m.as_str().map(str::to_owned).ok_or_else(corrupt))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(corrupt()),
    };
    Ok(Some(Rejoin {
        group_id,
        created_by: text("created_by")?.to_owned(),
        roster,
    }))
}

/// A stored value as the Python's `str()` spells it: a string as it is,
/// `None`, `True` and `False` by name, anything else as JSON.
fn py_str(v: &Json) -> String {
    match v {
        Json::String(s) => s.clone(),
        Json::Null => "None".into(),
        Json::Bool(true) => "True".into(),
        Json::Bool(false) => "False".into(),
        other => crate::pyjson::dumps(other),
    }
}

/// Record one event in `tx`, to tell once it commits.
fn record_event<H: JoinerHost + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    now: i64,
    batch: &mut Vec<Event>,
    (group_id, kind): (Option<&str>, &str),
    data: &Json,
    causes: Option<&mut Causes>,
) -> Result<(), Failure> {
    let recording = emit::InTx {
        tx: std::cell::RefCell::new(tx),
        engine: host.events(),
        now,
    };
    let mut none = Causes::default();
    emit::emit(
        &recording,
        group_id,
        kind,
        None,
        data,
        causes.unwrap_or(&mut none),
        host.rng(),
        Some(batch),
    )
}

/// Record a journalled join once, consume its entry and ack it
/// (`_finish_welcome`, ADR-004; also from the journal replay after a
/// crash). `sender` keys its row and entry, if not the envelope's own (an
/// entry an older daemon journalled).
///
/// # Errors
///
/// The store's, the core's, the groups' or an event's: the entry stays
/// pending, to be finished again.
pub fn finish_welcome<H: JoinerHost + ?Sized>(
    host: &H,
    env: &Value,
    invite_id: &str,
    gid: &[u8],
    sender: Option<&str>,
) -> Result<String, Failure> {
    let sender = sender.map_or_else(|| envelope::inbox_sender(env), str::to_owned);
    let msg_id = envelope::msg_id(env);
    let group_id = b64(gid);
    let applied = host
        .store()
        .transaction(|tx| inbox::state(tx, &sender, &msg_id))
        .map_err(emit::stored)?;
    let key = envelope::journal_key(&sender, &msg_id);
    if applied.is_none() {
        join_once(host, invite_id, gid, &group_id, (&sender, &msg_id), &key)?;
    }
    host.journal_consume(&key);
    failpoint(host, "welcome.after_consume")?;
    host.ack(&msg_id);
    host.pulse();
    Ok(group_id)
}

/// The join's effects, in one transaction (`_finish_welcome`'s body).
fn join_once<H: JoinerHost + ?Sized>(
    host: &H,
    invite_id: &str,
    gid: &[u8],
    group_id: &str,
    (sender, msg_id): (&str, &str),
    key: &str,
) -> Result<(), Failure> {
    let core = |e: CoreError| failing(Kind::Transient, e.kind().as_str());
    let meta = host.group_meta(gid).map_err(core)?;
    let mut batch = Vec::new();
    let mut failure = None;
    let mut causes = Causes::default();
    causes.enter(&format!("{key}/apply"));
    let done = host.store().transaction(|tx| {
        let mut body = || -> Result<(), Result<StorageError, Failure>> {
            let now = host.now();
            // The core joined only a group this join named as its rejoin,
            // or one this daemon had no record of (SPEC §9.1).
            let inviter = invites::pending_joins(tx)
                .map_err(Ok)?
                .into_iter()
                .find(|j| j.invite_id == invite_id)
                .and_then(|j| match &j.meta {
                    Json::Object(fields) => fields
                        .iter()
                        .find(|(k, _)| k == "inviter_name")
                        .map(|(_, v)| py_str(v)),
                    _ => None,
                })
                .unwrap_or_default();
            let before = if groups::get(tx, group_id).map_err(Ok)?.is_some() {
                Some(host.rejoined(tx, group_id, &meta).map_err(Err)?)
            } else {
                let epoch = host.group_epoch(gid).map_err(|e| Err(core(e)))?;
                let joined = Joined {
                    group_id,
                    name: &meta.name,
                    purpose: &meta.purpose,
                    epoch,
                };
                add_joined_group(tx, &joined, &host.default_adapter(), now, None).map_err(Ok)?;
                None
            };
            host.refresh(tx, group_id).map_err(Err)?;
            let name = invites::join_name(tx, invite_id)
                .map_err(Ok)?
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| host.display_name());
            membership::set_display_name(tx, group_id, &host.me(), &name).map_err(Ok)?;
            invites::finish_join(tx, invite_id, "joined", Some(group_id)).map_err(Ok)?;
            kv::delete(tx, &format!("{REJOIN_KEY}/{invite_id}")).map_err(Ok)?;
            kv::set(tx, &format!("{CREATOR_KEY}/{group_id}"), &meta.created_by).map_err(Ok)?;
            inbox::record(tx, sender, msg_id, Some(group_id), "done", now, None, None)
                .map_err(Ok)?;
            let data = Json::Object(vec![(
                "invite_id".into(),
                Json::String(invite_id.to_owned()),
            )]);
            record_event(
                host,
                tx,
                now,
                &mut batch,
                (Some(group_id), "joined"),
                &data,
                Some(&mut causes),
            )
            .map_err(Err)?;
            if let Some(before) = &before {
                host.tell_rejoined(tx, group_id, before, &inviter)
                    .map_err(Err)?;
            }
            host.send_capabilities(group_id);
            host.send_card(group_id, &["*"]);
            Ok(())
        };
        body().map_err(|e| match e {
            Ok(e) => e,
            Err(f) => {
                failure = Some(f);
                StorageError::Backend("rolled back".into())
            }
        })
    });
    if let Some(f) = failure {
        return Err(f);
    }
    done.map_err(emit::stored)?;
    // SPEC §6.3: the invite secret goes once the join succeeded; SPEC 9.5:
    // a joiner starts stale, and beacons from now on.
    host.forget_secret(&format!("join/{invite_id}"));
    host.wake_freshness();
    host.notify_soon(batch);
    Ok(())
}

#[cfg(test)]
mod tests;
