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
//! writes nothing; the agent's pending joins are bounded
//! ([`crate::invites::MAX_AGENT_PENDING_JOINS`]), the human's are the
//! human's.

use std::fmt;

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::group::peek_header;
use agentconnect_core::{InviteLink, Rejoin};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::emit;
use crate::envelope;
use crate::expire::WELCOME_WAITING;
use crate::frame::REFUSED_JOIN;
use crate::groups::rejoin::Before;
use crate::inbound::{Failure, Kind};
use crate::invites::{CREATOR_KEY, REJOIN_KEY};
use crate::joins::malformed::Unread;
use crate::platform::{FailpointError, Storage, StorageError, Tx};
use crate::pyjson::Json;
use crate::store::membership::{self, NewGroup};
use crate::store::{Store, groups, inbox, invites, kv, outbox};

/// What the core holds of a group it joined, for its row: its name and
/// purpose (from its metadata, empty when that can't be read) and the MLS
/// epoch the core is at.
#[derive(Clone, PartialEq, Eq)]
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

// A joined group's name and purpose are its creator's words.
crate::redact::redacting_debug!(Joined<'a> {
    shown: [group_id, epoch],
    hidden: [name, purpose],
});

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
    )?;
    crate::last_heard::begin(tx, joined.group_id, joined.epoch)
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

/// Where a Welcome's envelope keeps what tells of a message its join loses
/// ([`JoinerHost::lost_by_join`]), from the join to its record. The runtime
/// sets it: one the relay sent is dropped.
pub(crate) const LOST_BEFORE: &str = "_lost_before";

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
    missed: Vec<Missed>,
}

/// What [`Parked::hold`] pushed out of a group, the last epoch of it: one for
/// its application messages, one for its commits and proposals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Missed {
    group_id: String,
    /// A commit or a proposal, without which the group can't be followed.
    pub handshake: bool,
    /// The last epoch a message was pushed out of.
    pub epoch: u64,
    /// The first message of that epoch pushed out.
    pub msg_id: String,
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

    /// Whether `env` is held for `group_id`.
    #[must_use]
    pub fn holds(&self, group_id: &str, env: &Value) -> bool {
        let key = |e: &Value| (e.get("sender").cloned(), e.get("msg_id").cloned());
        let of_group = self.groups.iter().find(|(g, _)| g == group_id);
        of_group.is_some_and(|(_, frames)| frames.iter().any(|(e, _)| key(e) == key(env)))
    }

    /// The first application message of `group_id` of the lowest epoch from
    /// `since` on that is held, or was pushed out: its id and epoch.
    #[must_use]
    pub fn first_since(&self, group_id: &str, since: u64) -> Option<(String, u64)> {
        let of_group = self.groups.iter().filter(|(g, _)| g == group_id);
        let held = of_group
            .flat_map(|(_, frames)| frames)
            .filter_map(|(e, _)| {
                let application = e.get("kind").and_then(Value::as_str) == Some("application");
                let epoch = e.get("epoch").and_then(Value::as_u64);
                Some((envelope::msg_id(e), epoch.filter(|_| application)?))
            });
        let missed = self.missed.iter();
        let missed = missed.filter(|m| m.group_id == group_id && !m.handshake);
        missed
            .map(|m| (m.msg_id.clone(), m.epoch))
            .chain(held)
            .filter(|(_, epoch)| *epoch >= since)
            .min_by_key(|(_, epoch)| *epoch)
    }

    /// Hold `env` for `group_id` as [`Parked::park`] does, the group's
    /// oldest frames making room for it: those pushed out, which
    /// [`Parked::missed`] remembers. None goes for a frame that wouldn't fit
    /// without all of them either.
    pub fn hold(&mut self, group_id: &str, env: &Value) -> Vec<Value> {
        let size = serde_json::to_vec(env).map_or(usize::MAX, |text| text.len());
        let key = |e: &Value| (e.get("sender").cloned(), e.get("msg_id").cloned());
        let of_group = self.groups.iter().find(|(g, _)| g == group_id);
        let frames = of_group.map_or(&[][..], |(_, frames)| frames);
        let others = self.bytes - frames.iter().map(|(_, size)| size).sum::<usize>();
        let fits = others
            .checked_add(size)
            .is_some_and(|total| total <= MAX_PARKED_BYTES);
        if !fits || frames.iter().any(|(e, _)| key(e) == key(env)) {
            return Vec::new();
        }
        let mut pushed_out = Vec::new();
        while !self.park(group_id, env) {
            let Some(index) = self.groups.iter().position(|(g, _)| g == group_id) else {
                break; // no place for another group
            };
            let frames = &mut self.groups[index].1;
            let (oldest, size) = frames.remove(0);
            if frames.is_empty() {
                self.groups.remove(index);
            }
            self.bytes -= size;
            self.note_missed(group_id, &oldest);
            pushed_out.push(oldest);
        }
        pushed_out
    }

    fn note_missed(&mut self, group_id: &str, env: &Value) {
        let new = Missed {
            group_id: group_id.to_owned(),
            handshake: env.get("kind").and_then(Value::as_str) != Some("application"),
            epoch: env.get("epoch").and_then(Value::as_u64).unwrap_or(0),
            msg_id: envelope::msg_id(env),
        };
        let same = |m: &&mut Missed| m.group_id == group_id && m.handshake == new.handshake;
        match self.missed.iter_mut().find(same) {
            Some(old) if old.epoch >= new.epoch => {}
            Some(old) => *old = new,
            None => self.missed.push(new),
        }
    }

    /// What was pushed out of `group_id`, joined at epoch `joined`, that was
    /// sent since: the new membership misses it. Nothing pushed out of the
    /// group is remembered after this.
    pub fn missed(&mut self, group_id: &str, joined: u64) -> Vec<Missed> {
        let (mut of_group, others): (Vec<_>, Vec<_>) = std::mem::take(&mut self.missed)
            .into_iter()
            .partition(|m| m.group_id == group_id);
        self.missed = others;
        of_group.retain(|m| m.epoch >= joined);
        of_group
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

    /// Drop what is held for any group but `groups`, and what is remembered of
    /// it.
    pub fn keep_only(&mut self, groups: &[String]) {
        self.missed.retain(|m| groups.contains(&m.group_id));
        self.groups.retain(|(g, _)| groups.contains(g));
        let frames = self.groups.iter().flat_map(|(_, frames)| frames);
        self.bytes = frames.map(|(_, size)| size).sum();
    }

    /// Whether nothing is parked, or remembered of what was.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty() && self.missed.is_empty()
    }

    /// Drop every parked frame: no join can come any more.
    pub fn clear(&mut self) {
        self.groups.clear();
        self.missed.clear();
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

/// The notices held for one group ([`Notices`]).
pub const MAX_NOTICES: usize = 16;

/// The relay's notices of lost messages (`queue_overflow`) of groups that a
/// Welcome may be about to join: unacked, and handled once it joins. Apart from
/// [`Parked`], so that no message pushes one out. Bounded by [`MAX_NOTICES`],
/// and by [`MAX_PARKED_GROUPS`] for groups that aren't on record: anybody can add
/// this instance to one. One past a bound isn't kept: the relay delivers it
/// again.
#[derive(Default)]
pub struct Notices {
    groups: Vec<HeldNotices>,
}

/// The notices of one group, in the order they came.
pub struct HeldNotices {
    group_id: String,
    /// Whether the group is on record: a pending join rejoins it.
    pub on_record: bool,
    /// Each names another message.
    pub notices: Vec<Value>,
}

impl Notices {
    /// Hold `notice` of `group_id`; whether it is held, now or already.
    pub fn hold(&mut self, group_id: &str, on_record: bool, notice: Value) -> bool {
        let held = self.groups.iter().position(|g| g.group_id == group_id);
        let index = if let Some(index) = held {
            index
        } else {
            let unknown = self.groups.iter().filter(|g| !g.on_record).count();
            if !on_record && unknown >= MAX_PARKED_GROUPS {
                return false;
            }
            self.groups.push(HeldNotices {
                group_id: group_id.to_owned(),
                on_record,
                notices: Vec::new(),
            });
            self.groups.len() - 1
        };
        let notices = &mut self.groups[index].notices;
        if notices.iter().any(|n| n["msg_id"] == notice["msg_id"]) {
            return true;
        }
        let room = notices.len() < MAX_NOTICES;
        if room {
            notices.push(notice);
        }
        room
    }

    /// The groups with a notice held.
    #[must_use]
    pub fn groups(&self) -> Vec<String> {
        self.groups.iter().map(|g| g.group_id.clone()).collect()
    }

    /// The notices of `group_id`, no longer held.
    pub fn release(&mut self, group_id: &str) -> Option<HeldNotices> {
        let index = self.groups.iter().position(|g| g.group_id == group_id)?;
        Some(self.groups.remove(index))
    }
}

/// What a joined group's core metadata gives its row and records.
#[derive(Clone, PartialEq, Eq)]
pub struct GroupMeta {
    /// Its name.
    pub name: String,
    /// What it is for.
    pub purpose: String,
    /// Its creator's identity.
    pub created_by: String,
}

// A joined group's name and purpose are its creator's words.
crate::redact::redacting_debug!(GroupMeta {
    shown: [created_by],
    hidden: [name, purpose],
});

/// One transaction of a join's (`Engine._apply`): its writes, its events
/// and what it defers to its commit, all kept or all gone, as the host runs
/// them.
pub trait JoinTx {
    /// Run `f` on the transaction's store.
    ///
    /// # Errors
    ///
    /// The store's.
    fn stored(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<(), StorageError>,
    ) -> Result<(), Failure>;
    /// Record an event, told once the transaction commits (`emit`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn emit(&self, group_id: Option<&str>, kind: &str, data: &Json) -> Result<(), Failure>;
    /// A group the store holds was joined again (`groups.rejoined`): the
    /// daemon's record of the old membership forgotten, and what it was.
    ///
    /// # Errors
    ///
    /// The groups'.
    fn rejoined(&self, group_id: &str, meta: &GroupMeta) -> Result<Before, Failure>;
    /// Tell the human what a rejoin changed (`groups.tell_rejoined`).
    ///
    /// # Errors
    ///
    /// The groups'.
    fn tell_rejoined(&self, group_id: &str, before: &Before, inviter: &str) -> Result<(), Failure>;
    /// Tell the owner's human who holds a role in a group this new instance
    /// joined (`groups::rejoin::tell_roles_held`).
    ///
    /// # Errors
    ///
    /// The groups'.
    fn tell_roles_held(&self, group_id: &str) -> Result<(), Failure>;
    /// Read a group's members and state from the core (`_refresh`).
    ///
    /// # Errors
    ///
    /// The store's or the groups'.
    fn refresh(&self, group_id: &str) -> Result<(), Failure>;
    /// Delete a secret once the transaction commits, keeping its name for
    /// housekeeping if that fails (`_defer(_forget_secret)`). Not under the
    /// join secrets' lock: it is only the invite whose own Welcome just
    /// joined or failed, and an accept of that invite racing it is either
    /// redundant (joined) or made again by the human after it (failed).
    fn forget_secret_later(&self, name: &str);
    /// Wake the freshness timer once the transaction commits: a joiner
    /// starts stale and beacons from now on (`_defer(freshness.wake)`).
    fn wake_freshness_later(&self);
    /// Tell the group what this daemon can do (`send_capabilities`), in
    /// the transaction.
    ///
    /// # Errors
    ///
    /// The store's: the join rolls back, as `_apply`'s does.
    fn send_capabilities(&self, group_id: &str) -> Result<(), Failure>;
    /// Queue this daemon's Agent Card to `to` (`_send_card`), in the
    /// transaction.
    ///
    /// # Errors
    ///
    /// The store's: the join rolls back, as `_apply`'s does.
    fn send_card(&self, group_id: &str, to: &[&str]) -> Result<(), Failure>;
    /// Record pre-existing sibling replicas and schedule this instance's name
    /// card (when it has no full card and isn't joining a pair).
    ///
    /// # Errors
    ///
    /// The store's.
    fn joined_name(&self, group_id: &str) -> Result<(), Failure> {
        let _ = group_id;
        Ok(())
    }
    /// Record a knock pair's own name as already known.
    ///
    /// # Errors
    ///
    /// The store's.
    fn knocked_name(&self, group_id: &str) -> Result<(), Failure> {
        let _ = group_id;
        Ok(())
    }
}

/// What the joiner's side needs from the runtime.
pub trait JoinerHost {
    /// The daemon database's storage.
    type Storage: Storage;
    /// The daemon database, for reads and writes of their own.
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
    /// The commits and proposals of the group `gid`, this instance's own
    /// commits included, that the core processed before it joined by the
    /// Welcome with the journal key `welcome`, and whose effects aren't
    /// recorded yet: the sender and id of each. That join, recorded now,
    /// replaces what they would change.
    ///
    /// # Errors
    ///
    /// The journal can't be read.
    fn replaced_by_join(
        &self,
        _gid: &[u8],
        _welcome: &str,
    ) -> Result<Vec<(String, String)>, Failure> {
        Ok(Vec::new())
    }
    /// What tells of the first message of `group_id` that joining it again by
    /// the Welcome in `env` loses: one that waits here, and that the new
    /// membership can't read. Once the core has joined, that is what its
    /// journal entry says.
    ///
    /// # Errors
    ///
    /// The journal can't be read.
    fn lost_by_join(&self, _group_id: &str, _env: &Value) -> Result<Option<Value>, Failure> {
        Ok(None)
    }
    /// The core's journalled join of an invite's Welcome (`client.join`),
    /// guarded by the groups it knows and the group it rejoins: the joined
    /// group's id. One it refuses for them it leaves again, unless the group
    /// is one of those `in_use`.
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
        in_use: &[Vec<u8>],
    ) -> Result<Vec<u8>, CoreError>;
    /// The leave the core keeps for the Welcome it refused under `key`, as
    /// the row that sends it ([`leave_row`]); `None` if it made none.
    ///
    /// # Errors
    ///
    /// The core's, or the random source's: the Welcome is retried.
    fn refused_leave(&self, key: &str) -> Result<Option<Json>, Failure>;
    /// A row was queued: the outbox worker looks again (`_wake_outbox`).
    fn wake_outbox(&self);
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
    /// Consume a journal entry (`client.journal_consume`).
    ///
    /// # Errors
    ///
    /// The core's store's: the Welcome is retried, and not acked.
    fn journal_consume(&self, key: &str) -> Result<(), Failure>;
    /// A Welcome no pending join opened, for one of this runtime's knocks
    /// (`knocks.on_welcome`, SPEC 6.6.5): the group joined, or `None`.
    ///
    /// # Errors
    ///
    /// The knocks'.
    fn knock_welcome(&self, env: &Value, wrapped: &[u8]) -> Result<Option<String>, Failure>;
    /// Run `body` in one transaction (`_apply`), its events taking their
    /// causes from `scope` when given (`_causing`): what it defers runs
    /// once it commits, and none of it if `body` fails.
    ///
    /// # Errors
    ///
    /// `body`'s, or the store's.
    fn apply(
        &self,
        scope: Option<&emit::Scope>,
        body: &mut dyn FnMut(&dyn JoinTx) -> Result<(), Failure>,
    ) -> Result<(), Failure>;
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

/// The group the pending join that the Welcome in `env` opens under joins
/// again, whatever the envelope says; `None` for a first join, or if no pending
/// join opens it. Nothing is written.
///
/// # Errors
///
/// What [`matching`] couldn't read, or the store's failure.
pub fn rejoins<H: JoinerHost + ?Sized>(host: &H, env: &Value) -> Result<Option<String>, Unmatched> {
    let ct = env.get("ct").and_then(Value::as_str).unwrap_or_default();
    let Ok(wrapped) = b64_decode(ct, "ct") else {
        return Ok(None);
    };
    let pending = host.store().transaction(|tx| invites::pending_joins(tx));
    let pending = pending.map_err(|_| Unmatched::StoreFailed)?;
    let pending = pending.into_iter().map(|p| p.invite_id).collect();
    let Some(matched) = matching(&Listed { host, pending }, &wrapped)? else {
        return Ok(None);
    };
    let target = host
        .store()
        .transaction(|tx| rejoin_target(tx, &matched.invite_id));
    let target = target.map_err(|_| Unmatched::StoreFailed)?;
    Ok(target.map(|target| b64(&target.group_id)))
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
    let (known, in_use, rejoin) = host
        .store()
        .transaction(|tx| {
            // A rejoin (SPEC §8, §9.1) replaces the group on record, also one
            // this instance is a working member of: it may not have heard of
            // its removal yet, and the core refuses a Welcome that isn't newer
            // than the last join. But a refused one never makes it leave such
            // a group. Nothing makes it a working member between this read and
            // the join: only a Welcome does, and they are handled one at a time.
            let (mut known, mut in_use) = (Vec::new(), Vec::new());
            for g in groups::all(tx)? {
                let gid = b64_decode(&g.group_id, "group_id")
                    .map_err(|_| StorageError::Corrupt("groups.group_id".into()))?;
                if g.status == "active" && !g.out_of_sync {
                    in_use.push(gid.clone());
                }
                known.push(gid);
            }
            Ok((known, in_use, rejoin_target(tx, &invite_id)?))
        })
        .map_err(emit::stored)?;
    // Kept with the entry, so that a join finished after a crash tells of it.
    let lost = match &rejoin {
        Some(target) => host.lost_by_join(&b64(&target.group_id), env)?,
        None => None,
    };
    let mut env = env.clone();
    if let Some(fields) = env.as_object_mut() {
        fields.remove(LOST_BEFORE);
        fields.extend(lost.map(|lost| (LOST_BEFORE.to_owned(), lost)));
    }
    let context = crate::journal::context(&env, true, Some(&invite_id), None);
    // Journalled (ADR-004): the same Welcome after a crash gives the joined
    // group back instead of failing on the spent KeyPackage.
    let joined = host.join(
        &link,
        &meta,
        &wrapped,
        (&key, &context),
        &known,
        rejoin.as_ref(),
        &in_use,
    );
    drop(link);
    let gid = match joined {
        Ok(gid) => gid,
        Err(e) => {
            if refusal(&e) && host.refused_leave(&key)?.is_some() {
                failpoint(host, "welcome.after_core")?;
                return finish_refused(host, &env, &invite_id, &e, None).map(|()| None);
            }
            return join_failed(host, &invite_id, &e).map(|()| None);
        }
    };
    failpoint(host, "welcome.after_core")?;
    finish_welcome(host, &env, &invite_id, &gid, None).map(Some)
}

/// Whether the core refused a Welcome for the group it is for, which it then
/// leaves again (SPEC §9.1, "Rejoining").
fn refusal(e: &CoreError) -> bool {
    matches!(e, CoreError::GroupIdInUse | CoreError::RejoinMismatch(_))
}

/// The payload of the outbox row that sends the leave of a refused join: a
/// frame of its own, marked so that the relay's answer isn't taken for the
/// group this instance has on record under the same id.
///
/// # Errors
///
/// The core's, for bytes that aren't an MLS message.
pub fn leave_row(leave: &[u8], mailbox: &str, msg_id: &str) -> Result<Json, CoreError> {
    let header = peek_header(leave)?;
    let mut row = json!({
        "frame": {"t": "send", "env": {
            "v": 0,
            "kind": "proposal",
            "group_id": b64(&header.group_id),
            "epoch": header.epoch,
            "msg_id": msg_id,
            "sender": mailbox,
            "ct": b64(leave),
        }},
        "msg_id": msg_id,
    });
    row[REFUSED_JOIN] = Value::Bool(true);
    Ok(Json::from(&row))
}

/// Record a refused join whose leave the core keeps, once: the join failed,
/// the leave queued, and the Welcome handled, in one transaction; then the
/// core's entry is consumed (ADR-004). Also at the start after a crash, with
/// `sender` as for [`finish_welcome`].
///
/// # Errors
///
/// The store's, the core's or an event's: the entry stays, to be finished
/// again.
pub fn finish_refused<H: JoinerHost + ?Sized>(
    host: &H,
    env: &Value,
    invite_id: &str,
    e: &CoreError,
    sender: Option<&str>,
) -> Result<(), Failure> {
    let sender = sender.map_or_else(|| envelope::inbox_sender(env), str::to_owned);
    let msg_id = envelope::msg_id(env);
    let key = envelope::journal_key(&sender, &msg_id);
    let Some(row) = host.refused_leave(&key)? else {
        return Ok(()); // consumed, so recorded
    };
    let scope = emit::Scope::new(&sender, &msg_id, emit::Step::Apply);
    host.apply(Some(&scope), &mut |t| {
        let (mut recorded, mut ended) = (false, false);
        t.stored(&mut |tx| {
            recorded = inbox::state(tx, &sender, &msg_id)?.is_some();
            if recorded {
                return Ok(());
            }
            let group_id = env.get("group_id").and_then(Value::as_str);
            let now = host.now();
            outbox::enqueue(tx, "frame", None, &row, now)?;
            // A crash in between may have let the join lapse: told already.
            ended = invites::end_pending_join(tx, invite_id, "failed")?;
            inbox::record(tx, &sender, &msg_id, group_id, "done", now, None, None)
        })?;
        if ended {
            tell_join_failed(t, invite_id, failed_reason(e, e.kind().as_str()))?;
        }
        Ok(())
    })?;
    host.wake_outbox();
    host.journal_consume(&key)?;
    failpoint(host, "welcome.after_consume")
}

/// A join that failed: its secret forgotten, and `join_failed` told.
fn tell_join_failed(t: &dyn JoinTx, invite_id: &str, reason: &str) -> Result<(), Failure> {
    t.forget_secret_later(&format!("join/{invite_id}"));
    let data = Json::Object(vec![
        ("invite_id".into(), Json::String(invite_id.to_owned())),
        ("reason".into(), Json::String(reason.to_owned())),
    ]);
    t.emit(None, "join_failed", &data)
}

/// The core wouldn't join (`_on_welcome`'s refusal): not now (retried),
/// consumed already (nothing to do), or refused. A refused Welcome has
/// used the KeyPackage up, so the join is over: failed, its secret
/// forgotten, and `join_failed` told with its reason ([`failed_reason`]).
fn join_failed<H: JoinerHost + ?Sized>(
    host: &H,
    invite_id: &str,
    e: &CoreError,
) -> Result<(), Failure> {
    let kind = e.kind();
    match kind.as_str() {
        "transient" => Err(failing(Kind::Transient, "AgentConnectError")),
        "duplicate" => Ok(()),
        kind => host.apply(None, &mut |t| {
            t.stored(&mut |tx| invites::finish_join(tx, invite_id, "failed", None))?;
            tell_join_failed(t, invite_id, failed_reason(e, kind))
        }),
    }
}

/// Why a join failed, for the human: what `docs/groups.md` says of a group
/// id already in use and of a rejoin of another group, in words of our own,
/// and the error's `kind` for any other. The Python tells every error's
/// text, but a parser's may quote what it parsed, and this Welcome was a
/// peer's.
fn failed_reason<'a>(e: &CoreError, kind: &'a str) -> &'a str {
    match e {
        CoreError::GroupIdInUse => "a Welcome for a group id already in use",
        CoreError::RejoinMismatch("group_id") => "rejoin mismatch: group_id",
        CoreError::RejoinMismatch("created_by") => "rejoin mismatch: created_by",
        CoreError::RejoinMismatch("inviter") => "rejoin mismatch: inviter",
        CoreError::RejoinMismatch("epoch") => "rejoin mismatch: epoch",
        _ => kind,
    }
}

/// The group a pending join rejoins, its creator, the roster last known for it
/// (`_rejoin_target`, kept by `accept_invite` with `rejoin`) and the epoch of a
/// join of it recorded since ([`outdate`]).
pub(crate) fn rejoin_target(tx: &dyn Tx, invite_id: &str) -> Result<Option<Rejoin>, StorageError> {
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
        joined_at: match target.get(JOINED_AT) {
            None => None,
            Some(at) => Some(at.as_u64().ok_or_else(corrupt)?),
        },
    }))
}

/// In a pending rejoin's target: the epoch of a join of its group recorded
/// since it was accepted.
const JOINED_AT: &str = "joined_at";

/// The pending joins that rejoin `group_id`, but the one through `invite_id`:
/// their targets, by kv key. One that doesn't read is left out: it fails its
/// own join.
pub(crate) fn other_rejoins(
    tx: &dyn Tx,
    group_id: &str,
    invite_id: Option<&str>,
) -> Result<Vec<(String, Value)>, StorageError> {
    let mut others = Vec::new();
    for join in invites::pending_joins(tx)? {
        if Some(join.invite_id.as_str()) == invite_id {
            continue;
        }
        let key = format!("{REJOIN_KEY}/{}", join.invite_id);
        let target = kv::get(tx, &key)?.and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
        if let Some(target) = target
            && target.get("group_id").and_then(Value::as_str) == Some(group_id)
        {
            others.push((key, target));
        }
    }
    Ok(others)
}

/// This instance joined the group of these [`other_rejoins`] at `epoch`: they
/// take only a newer Welcome from now on (SPEC §9.1). In the transaction that
/// records the join.
pub(crate) fn outdate(
    tx: &mut dyn Tx,
    others: &[(String, Value)],
    epoch: i64,
) -> Result<(), StorageError> {
    let epoch = u64::try_from(epoch).unwrap_or(0);
    for (key, target) in others {
        let mut target = target.clone();
        let before = target.get(JOINED_AT).and_then(Value::as_u64);
        target[JOINED_AT] = epoch.max(before.unwrap_or(0)).into();
        kv::set(tx, key, &target.to_string())?;
    }
    Ok(())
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
    let key = envelope::journal_key(&sender, &msg_id);
    let lost = env.get(LOST_BEFORE);
    join_once(host, invite_id, gid, &group_id, (&sender, &msg_id), lost)?;
    host.journal_consume(&key)?;
    failpoint(host, "welcome.after_consume")?;
    host.ack(&msg_id);
    host.pulse();
    Ok(group_id)
}

/// The join's effects, in one transaction (`_finish_welcome`'s body), unless
/// the Welcome is recorded already.
fn join_once<H: JoinerHost + ?Sized>(
    host: &H,
    invite_id: &str,
    gid: &[u8],
    group_id: &str,
    (sender, msg_id): (&str, &str),
    lost: Option<&Value>,
) -> Result<(), Failure> {
    let core = |e: CoreError| failing(Kind::Transient, e.kind().as_str());
    let scope = emit::Scope::new(sender, msg_id, emit::Step::Apply);
    host.apply(Some(&scope), &mut |t| {
        let mut applied = false;
        t.stored(&mut |tx| {
            applied = inbox::state(tx, sender, msg_id)?.is_some();
            Ok(())
        })?;
        if applied {
            return Ok(());
        }
        let meta = host.group_meta(gid).map_err(core)?;
        let now = host.now();
        // The core joined only a group this join named as its rejoin, or
        // one this daemon had no record of (SPEC §9.1).
        let (mut inviter, mut held) = (String::new(), false);
        t.stored(&mut |tx| {
            inviter = invites::pending_joins(tx)?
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
            held = groups::get(tx, group_id)?.is_some();
            Ok(())
        })?;
        if held {
            // Recorded after this join, a removal of the old membership, say,
            // would end the new one.
            let replaced = host.replaced_by_join(gid, &envelope::journal_key(sender, msg_id))?;
            t.stored(&mut |tx| {
                replaced.iter().try_for_each(|(sender, id)| {
                    inbox::record(tx, sender, id, Some(group_id), "dropped", now, None, None)
                })
            })?;
        }
        let before = if held {
            Some(t.rejoined(group_id, &meta)?)
        } else {
            let epoch = host.group_epoch(gid).map_err(core)?;
            let joined = Joined {
                group_id,
                name: &meta.name,
                purpose: &meta.purpose,
                epoch,
            };
            let adapter = host.default_adapter();
            t.stored(&mut |tx| add_joined_group(tx, &joined, &adapter, now, None))?;
            None
        };
        let mut others = Vec::new();
        t.stored(&mut |tx| {
            others = other_rejoins(tx, group_id, Some(invite_id))?;
            Ok(())
        })?;
        if !others.is_empty() {
            let epoch = host.group_epoch(gid).map_err(core)?;
            t.stored(&mut |tx| outdate(tx, &others, epoch))?;
        }
        t.refresh(group_id)?;
        let (me, fallback) = (host.me(), host.display_name());
        t.stored(&mut |tx| {
            let name = invites::join_name(tx, invite_id)?
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| fallback.clone());
            membership::set_display_name(tx, group_id, &me, &name)?;
            invites::finish_join(tx, invite_id, "joined", Some(group_id))?;
            kv::delete(tx, &format!("{REJOIN_KEY}/{invite_id}"))?;
            kv::set(tx, &format!("{CREATOR_KEY}/{group_id}"), &meta.created_by)?;
            inbox::record(tx, sender, msg_id, Some(group_id), "done", now, None, None)
        })?;
        // SPEC §6.3: the invite secret goes once the join succeeded.
        t.forget_secret_later(&format!("join/{invite_id}"));
        let data = Json::Object(vec![(
            "invite_id".into(),
            Json::String(invite_id.to_owned()),
        )]);
        t.emit(Some(group_id), "joined", &data)?;
        // SPEC 9.5: a joiner starts stale, and beacons from now on.
        t.wake_freshness_later();
        if let Some(before) = &before {
            t.tell_rejoined(group_id, before, &inviter)?;
            if let Some(lost) = lost {
                let sent = lost.get("epoch").and_then(Value::as_i64);
                let epoch = host.group_epoch(gid).map_err(core)?;
                // The relay may have written no epoch into its notice.
                if sent.is_none_or(|sent| sent < epoch) {
                    t.emit(
                        Some(group_id),
                        "application_gap",
                        &crate::receive::gap(lost),
                    )?;
                }
            }
        } else {
            t.tell_roles_held(group_id)?;
        }
        t.send_capabilities(group_id)?;
        t.send_card(group_id, &["*"])?;
        t.joined_name(group_id)
    })
}

#[cfg(test)]
mod tests;
