//! Noticing a commit the group never followed (SPEC §8.3), as
//! `agentconnect.runtime.forkwatch` does.
//!
//! A relay can make a commit look accepted to its sender alone (a forged
//! `accepted`, the fan-out withheld): the sender moves to the next epoch by
//! itself and the others go on in the old one. After an own commit merges
//! into epoch `E+1`, this watches the instances that were members in `E` and
//! still are (the *survivors*; one the commit added is none):
//!
//! - anything a survivor sealed in `E+1` or later shows that one followed:
//!   it is watched no more, and the others still are, since a relay can pass
//!   the commit to some and not to the rest;
//! - two messages one survivor sealed in `E`, handled at least
//!   [`GRACE_SECS`] after the merge and then at least that long after the
//!   first, raise `relay_misbehaviour` ([`REASON`]) naming its member, once
//!   per group and epoch: the humans compare short codes (SAS).
//!
//! One late message isn't enough (a member that did follow can deliver a
//! message it sealed before, sent again byte for byte), and nothing handled
//! in a reconnect's drain, or replayed from the journal, counts: after a
//! restart everything that waited would look late at once. So a relay
//! can't raise the report cheaply, and only by withholding traffic it
//! could also withhold anyway; the codes decide.
//!
//! Only an instance with a text mailbox id is watched: one without can
//! never be heard. A further commit ends the watch. The state is one `kv` row per group,
//! written in the transaction of the message or commit that changes it. A
//! row that isn't the Python's shape is an error, never read as no watch:
//! a corrupt row must not end a watch silently.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::Value;

use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::{self, Json};
use crate::store::{MemberRow, kv};

/// How long after the own commit, and then between the two late messages.
pub const GRACE_SECS: i64 = 60;
/// The `relay_misbehaviour` reason.
pub const REASON: &str = "commit_not_fanned_out";

/// Where a group's watch is kept (`Store.GROUP_KEYS`).
#[must_use]
pub fn key(group_id: &str) -> String {
    format!("fork-watch/{group_id}")
}

/// Why the watch failed.
#[derive(Debug)]
pub enum Error {
    /// The store failed: worth trying again.
    Storage(StorageError),
    /// A stored watch that isn't the Python's shape: what was wrong.
    State(&'static str),
}

impl Error {
    /// Whether trying again may succeed: a store failure, but not a row it
    /// can't read or a lock order the node broke.
    #[must_use]
    pub fn transient(&self) -> bool {
        matches!(self, Self::Storage(e) if !e.is_permanent())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "{e}"),
            Self::State(what) => write!(f, "unreadable fork watch: {what}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<StorageError> for Error {
    fn from(e: StorageError) -> Self {
        Self::Storage(e)
    }
}

/// What the watch needs from the runtime.
pub trait ForkHost {
    /// The transaction of the message or commit being handled.
    fn tx(&mut self) -> &mut dyn Tx;
    /// This instance's clock when it handles the message.
    fn now(&self) -> i64;
    /// This instance's mailbox.
    fn mailbox(&self) -> &str;
    /// Connected, with the reconnect's drain handled (`Engine.drained`).
    fn drained(&self) -> bool;
    /// The group's members, as recorded now.
    ///
    /// # Errors
    ///
    /// The host's failure.
    fn members(&mut self, group_id: &str) -> Result<Vec<MemberRow>, Error>;
    /// Record an event in the transaction, told once it commits.
    ///
    /// # Errors
    ///
    /// The host's failure.
    fn emit(&mut self, group_id: &str, kind: &str, cause: &str, data: Json) -> Result<(), Error>;
}

/// One group's watch.
#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    /// The epoch the own commit moved the group to.
    epoch: i64,
    /// Mailbox -> when its first late message was handled.
    survivors: BTreeMap<String, Option<i64>>,
    /// When the watch began.
    since: i64,
    /// Whether the report was raised.
    alerted: bool,
}

impl State {
    fn from_json(v: &Value) -> Result<Self, Error> {
        let bad = Error::State;
        let survivors = v
            .get("survivors")
            .and_then(Value::as_object)
            .ok_or(bad("survivors"))?
            .iter()
            .map(|(m, first)| match first {
                Value::Null => Ok((m.clone(), None)),
                t => t
                    .as_i64()
                    .map(|t| (m.clone(), Some(t)))
                    .ok_or(bad("survivor")),
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            epoch: v.get("epoch").and_then(Value::as_i64).ok_or(bad("epoch"))?,
            survivors,
            since: v.get("since").and_then(Value::as_i64).ok_or(bad("since"))?,
            alerted: v
                .get("alerted")
                .and_then(Value::as_bool)
                .ok_or(bad("alerted"))?,
        })
    }

    /// `json.dumps(state, sort_keys=True)`.
    fn to_text(&self) -> String {
        let survivors = self
            .survivors
            .iter()
            .map(|(m, t)| (m.clone(), t.map_or(Json::Null, |t| Json::Number(t.into()))))
            .collect();
        pyjson::dumps_sorted(&Json::Object(vec![
            ("alerted".into(), Json::Bool(self.alerted)),
            ("epoch".into(), Json::Number(self.epoch.into())),
            ("since".into(), Json::Number(self.since.into())),
            ("survivors".into(), Json::Object(survivors)),
        ]))
    }
}

fn load(h: &mut dyn ForkHost, group_id: &str) -> Result<Option<State>, Error> {
    let Some(raw) = kv::get(h.tx(), &key(group_id))? else {
        return Ok(None);
    };
    let value: Value = serde_json::from_str(&raw).map_err(|_| Error::State("not JSON"))?;
    State::from_json(&value).map(Some)
}

fn save(h: &mut dyn ForkHost, group_id: &str, state: &State) -> Result<(), Error> {
    Ok(kv::set(h.tx(), &key(group_id), &state.to_text())?)
}

fn forget(h: &mut dyn ForkHost, group_id: &str) -> Result<(), Error> {
    h.tx().execute(
        "DELETE FROM kv WHERE key = ?",
        &[SqlValue::Text(key(group_id))],
    )?;
    Ok(())
}

/// A stored instance's mailbox id, if it is text: an instance stored
/// without one, or with one that isn't text, can never be heard, so it is
/// never watched.
fn mailbox_of(instance: &Value) -> Option<&str> {
    instance.get("mailbox_id").and_then(Value::as_str)
}

/// The mailboxes of the group's other instances, as recorded now
/// (`others`): call it before merging a commit.
///
/// # Errors
///
/// The host's failure.
pub fn others(h: &mut dyn ForkHost, group_id: &str) -> Result<BTreeSet<String>, Error> {
    let own = h.mailbox().to_owned();
    Ok(h.members(group_id)?
        .iter()
        .flat_map(|m| m.instances.iter().filter_map(mailbox_of))
        .filter(|m| *m != own && !m.is_empty())
        .map(str::to_owned)
        .collect())
}

/// A commit moved the group to `epoch` (`after_commit`); `before` is
/// [`others`] as it was. An own commit starts a watch over the survivors;
/// any commit, merged on top, ends the one before it.
///
/// # Errors
///
/// The host's failure.
pub fn after_commit(
    h: &mut dyn ForkHost,
    group_id: &str,
    epoch: u64,
    own: bool,
    before: &BTreeSet<String>,
) -> Result<(), Error> {
    let survivors: Vec<String> = if own {
        let now = others(h, group_id)?;
        before.intersection(&now).cloned().collect()
    } else {
        Vec::new()
    };
    if survivors.is_empty() {
        return forget(h, group_id);
    }
    let state = State {
        epoch: i64::try_from(epoch).map_err(|_| Error::State("epoch"))?,
        survivors: survivors.into_iter().map(|m| (m, None)).collect(),
        since: h.now(),
        alerted: false,
    };
    save(h, group_id, &state)
}

/// The member the instance at `mailbox` belongs to (`_identity`): the one
/// to compare short codes with.
fn identity(h: &mut dyn ForkHost, group_id: &str, mailbox: &str) -> Result<String, Error> {
    let mut members = h.members(group_id)?.into_iter();
    Ok(members
        .find(|m| {
            m.instances
                .iter()
                .any(|i| i.get("mailbox_id").and_then(Value::as_str) == Some(mailbox))
        })
        .map_or_else(String::new, |m| m.identity))
}

/// An authenticated message or proposal from the instance at `mailbox`,
/// sealed in `epoch` (`heard`), inside its transaction; `replayed` if it
/// came from the journal.
///
/// # Errors
///
/// The host's failure, or [`Error::State`] for a stored watch that isn't
/// the Python's shape.
pub fn heard(
    h: &mut dyn ForkHost,
    group_id: &str,
    mailbox: &str,
    epoch: u64,
    replayed: bool,
) -> Result<(), Error> {
    let Some(mut state) = load(h, group_id)? else {
        return Ok(());
    };
    let Some(&first) = state.survivors.get(mailbox) else {
        return Ok(());
    };
    // An epoch past what an i64 holds is past the watched one.
    if i64::try_from(epoch).map_or(true, |e| e >= state.epoch) {
        // It followed.
        state.survivors.remove(mailbox);
        if state.survivors.is_empty() {
            return forget(h, group_id);
        }
        return save(h, group_id, &state);
    }
    let now = h.now();
    let late = !(state.alerted || replayed || !h.drained());
    if !late || now < state.since.saturating_add(GRACE_SECS) {
        return Ok(());
    }
    match first {
        None => {
            state.survivors.insert(mailbox.to_owned(), Some(now));
            save(h, group_id, &state)
        }
        Some(first) if now >= first.saturating_add(GRACE_SECS) => {
            state.alerted = true;
            save(h, group_id, &state)?;
            let who = identity(h, group_id, mailbox)?;
            let data = Json::Object(vec![
                ("reason".into(), Json::String(REASON.into())),
                ("epoch".into(), Json::Number(state.epoch.into())),
                ("identity".into(), Json::String(who)),
            ]);
            let cause = format!("{REASON}/{group_id}/{}", state.epoch);
            h.emit(group_id, "relay_misbehaviour", &cause, data)
        }
        Some(_) => Ok(()),
    }
}
