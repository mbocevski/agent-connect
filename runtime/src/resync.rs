//! When an instance that fell out of sync asks its group for a way back
//! (ADR-014, "How often"). Only the times: no store and no clock here.
//!
//! One request is live per group. The same bytes go again every
//! [`RESEND_SECS`], and on connecting if the last time is [`RECONNECT_SECS`]
//! ago. A new request, with a new `KeyPackage`, follows after a day, and after
//! a week once [`DAILY`] were made. If the group answered and no Welcome that
//! can be used came, the next one is made at once, at most [`EARLY`] times in
//! a day.
//!
//! A time that lies ahead of the clock was written before the clock was set
//! back. Waiting for it could take years, so what it holds up is due.

pub mod confirm;
pub mod lost;
pub mod ways;

use crate::capabilities::CAPABILITIES;
use crate::freshness::BEACON;
use crate::pyjson::Json;
use crate::store::outbox::OutboxRow;
use crate::worker::truthy;

/// The same request goes again after this long.
pub const RESEND_SECS: i64 = 6 * 3600;
/// On connecting it goes again only after this long, or a bad connection would
/// use up what the relay takes in a day.
pub const RECONNECT_SECS: i64 = 3600;
/// How long after its leaf was replaced the instance waits for the Welcome.
pub const WELCOME_SECS: i64 = 10 * 60;
/// So many requests are made a day apart, the later ones a week apart.
pub const DAILY: u32 = 7;
/// So many in a day are made early, for a Welcome that didn't come.
pub const EARLY: usize = 2;
/// How long a request can be answered: until the next one, at the latest.
pub const LIFETIME_SECS: u64 = 7 * 24 * 3600;
const DAY_SECS: i64 = 24 * 3600;
const WEEK_SECS: i64 = 7 * DAY_SECS;

/// The messages that go to a group before it is confirmed: they say nothing
/// that the agent or the human wrote, or that the human leaves. No beacon: it
/// would vouch for the group to others who came back to it, and in a false copy
/// two such instances would confirm it to each other.
const BEFORE_CONFIRMED: [&str; 2] = [CAPABILITIES, "control.leave"];

/// Whether the outbox row goes out although this instance came back to its
/// group and nobody confirmed yet that it is the real one (ADR-014, "Until the
/// group is confirmed"). Whatever isn't named here waits: a message would tell
/// a false group what the agent says, and a change would be taken for done.
#[must_use]
pub fn goes_unconfirmed(row: &OutboxRow) -> bool {
    let says = |inner: &Json| match inner.get("kind") {
        Some(Json::String(kind)) => BEFORE_CONFIRMED.contains(&kind.as_str()),
        _ => false,
    };
    match row.kind.as_str() {
        // A leave, the only one there is.
        "proposal" => true,
        "commit" => row
            .payload
            .get("intent")
            .is_some_and(commit_goes_unconfirmed),
        // A short-code run's, by which the human checks the group.
        "app" => truthy(row.payload.get("sas")) || row.payload.get("inner").is_some_and(says),
        _ => false,
    }
}

/// Whether the outbox row goes out although somebody is still in the group whom
/// the human was removing when this instance fell out of sync: the removal
/// itself, and what says nothing. Unlike before the confirmation, a beacon does,
/// as the others may wait for it.
#[must_use]
pub fn goes_before_removal(row: &OutboxRow) -> bool {
    let removes = row.payload.get("intent").is_some_and(is_removal);
    row.kind == "commit" && removes || is_beacon(row) || goes_unconfirmed(row)
}

/// [`goes_before_removal`] for a commit, by its `intent`.
#[must_use]
pub fn commit_goes_before_removal(intent: &Json) -> bool {
    is_removal(intent) || commit_goes_unconfirmed(intent)
}

fn is_removal(intent: &Json) -> bool {
    let kind = intent.get("type");
    matches!(kind, Some(Json::String(k)) if k == "remove" || k == "remove_instances")
}

/// Whether the outbox row is a beacon.
#[must_use]
pub fn is_beacon(row: &OutboxRow) -> bool {
    let kind = row.payload.get("inner").and_then(|inner| inner.get("kind"));
    matches!(kind, Some(Json::String(kind)) if kind == BEACON)
}

/// Whether the outbox row is a beacon or an Agent Card the runtime sends by
/// itself, rather than something the agent or the human asked to send.
#[must_use]
pub fn is_runtime_own(row: &OutboxRow) -> bool {
    let kind = row.payload.get("inner").and_then(|inner| inner.get("kind"));
    matches!(
        kind,
        Some(Json::String(k)) if k == BEACON || k == crate::capabilities::AGENT_CARD
    )
}

/// [`goes_unconfirmed`] for a commit, by its `intent`: only this instance's own
/// new key, which changes nothing for anybody.
#[must_use]
pub fn commit_goes_unconfirmed(intent: &Json) -> bool {
    intent.get("type") == Some(&Json::String("update".into()))
}

/// For how long the runtime has to have been running until the human is told that
/// nobody answered.
pub const UNANSWERED_SECS: i64 = DAY_SECS;

/// And until it stops asking, and what waited for the way back fails.
pub const GIVE_UP_SECS: i64 = 30 * DAY_SECS;

/// What was asked for one group so far, in unix seconds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Asked {
    /// How many requests were made, without the early ones: whoever answers
    /// and sends no Welcome doesn't slow the instance down.
    pub made: u32,
    /// When the last of these was made. The live request may be a later,
    /// early one.
    pub made_at: Option<i64>,
    /// When the live request last went out, if it did.
    pub sent_at: Option<i64>,
    /// When the relay first delivered a commit that replaces this instance's
    /// leaf, since the live request was made.
    pub replaced_at: Option<i64>,
    /// When the last early requests were made, at most [`EARLY`].
    pub early: Vec<i64>,
}

impl Asked {
    /// A new request was made at `now`, and is the live one from now on.
    pub fn note_made(&mut self, now: i64, early: bool) {
        self.sent_at = None;
        self.replaced_at = None;
        if early {
            let old = (self.early.len() + 1).saturating_sub(EARLY);
            self.early.drain(..old);
            self.early.push(now);
        } else {
            self.made = self.made.saturating_add(1);
            self.made_at = Some(now);
        }
    }
}

/// What to do for a group that is out of sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Make a new request and send it.
    Make {
        /// Whether it is an early one ([`Asked::early`]).
        early: bool,
    },
    /// Send the live request again.
    Send,
    /// Nothing before this time.
    Wait(i64),
}

/// The next step at `now`. `connecting`: the link has just come up, and this
/// is the first look since.
#[must_use]
pub fn next(asked: &Asked, now: i64, connecting: bool) -> Step {
    let Some(made_at) = asked.made_at else {
        return Step::Make { early: false };
    };
    let every = if asked.made < DAILY {
        DAY_SECS
    } else {
        WEEK_SECS
    };
    let make = due(made_at, every, now);
    if make <= now {
        return Step::Make { early: false };
    }
    let early = asked
        .replaced_at
        .map(|at| due(at, WELCOME_SECS, now).max(early_again(&asked.early, now)));
    if early.is_some_and(|at| at <= now) {
        return Step::Make { early: true };
    }
    let pause = if connecting {
        RECONNECT_SECS
    } else {
        RESEND_SECS
    };
    // Also once it seems answered: the relay may deliver the commit that
    // answered an earlier request again.
    let send = asked.sent_at.map_or(now, |at| due(at, pause, now));
    if send <= now {
        return Step::Send;
    }
    Step::Wait(early.map_or(make, |at| at.min(make)).min(send))
}

/// When `every` seconds after `at` are over; now, if `at` is yet to come.
fn due(at: i64, every: i64, now: i64) -> i64 {
    if at > now {
        now
    } else {
        at.saturating_add(every)
    }
}

/// When another early request may be made: once fewer than [`EARLY`] are
/// from the last day.
fn early_again(early: &[i64], now: i64) -> i64 {
    let mut ends: Vec<i64> = early.iter().map(|at| due(*at, DAY_SECS, now)).collect();
    ends.sort_unstable();
    let last = ends.len().checked_sub(EARLY).map(|i| ends[i]);
    last.unwrap_or(now)
}

#[cfg(test)]
mod tests;
