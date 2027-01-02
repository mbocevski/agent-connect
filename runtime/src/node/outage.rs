//! What the node does while one of its databases can't work (a full disk, an
//! I/O error, a damaged page): no message is judged by it.
//!
//! - **It says nothing about the message.** A frame whose handling failed
//!   while a database did ([`super::Databases::outages`]) waits as one that
//!   needs a locked keystore does ([`Kind::WaitsUnbounded`]): unacked, never
//!   counted and never failed alone. Nothing a peer or the relay sends makes
//!   a database count an outage, so no message can wait this way by what is
//!   in it.
//! - **It is set aside after one try**, so the frames after it go on: a copy
//!   is kept and tried at growing pauses, without a reconnect. Past a bound
//!   it is left to the relay, and after [`KEPT_FOR`] it is given up and its
//!   loss told.
//! - **While the journal's entries can't be read, nothing is handled.** Any
//!   group may have a step the core took and the node didn't finish, and
//!   nobody knows which. So the replay is tried again in place, and once it is
//!   given up every message is refused, unacked, until a later connection's
//!   replay has read them. The relay delivers all of it again then.
//! - **The group's later messages wait behind it.** They were delivered after
//!   it: handled before it, a commit's followers would look like messages
//!   from an epoch ahead, and put the group out of sync. So they are refused
//!   at once, unacked. What a connection still delivers of a group after one
//!   was refused on it is refused too, and one reconnect asks for it all once
//!   the waiting one is done with. What was held here for a join came before
//!   it, so that goes first.
//! - **A Welcome stands in the line of its group**, as a message does: it
//!   waits for what came before it, and what comes after it waits. Other
//!   groups have lines of their own. The envelope names the group, but a relay
//!   could change that name. So for a rejoin the pending join tells the group,
//!   once the database can be read; the Welcome can't be joined before that.
//!   For a first join there is only the envelope: a wrong name can delay a
//!   rejoin of the group it names, for [`KEPT_FOR`] at most, but loses
//!   nothing, and what the group sent before is held
//!   ([`crate::welcome::Parked`]) under any name.
//! - **It may pass a message that fails for long**, or a group damaged for
//!   good could never be rejoined: right after a failed try of that message,
//!   from the [`MAX_TRANSIENT_RETRIES`]th on, never at another time, so that
//!   it doesn't pass one that could be handled again. The new membership
//!   can't read what it passed, so the human is told of that loss, unless it
//!   is recorded or journalled already. The join's journal entry carries what
//!   to tell, so it is told once with the join, also after a restart.
//! - **Nobody can tell what was saved.** A browser's database can report a
//!   commit as failed that it saved. It is asked then
//!   ([`agentconnect_core::commit_check`]); if it can't say, the node's
//!   memory may differ from it, so both databases take nothing more, the
//!   workers end, and the call that met it answers `interrupted`
//!   ([`Outcome`]). The host stops the node and opens it again.
//! - **The human hears once**, not at every try, and again if a later
//!   connection had no such failure with nothing kept, or the node was caught
//!   up.

use std::cmp::Ordering as CmpOrdering;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use agentconnect_core::encoding::b64;
use agentconnect_core::journal::JournalEntry;
use agentconnect_core::provider::{StoreFaults, Trouble};

use super::Node;
use super::inbound::storage;
use super::unusable::Unusable;
use crate::envelope;
use crate::errors::ApiError;
use crate::expire::WELCOME_WAITING;
use crate::inbound::{
    Failure, FrameFailing, Kind, MAX_TRANSIENT_RETRIES, REPLAY_GROUP, REPLAY_REFUSED, STORE_FAILS,
};
use crate::platform::{SqlValue, StorageError, Timer, Transport, Tx};
use crate::receive::{Dispatching, known_id, text};
use crate::relay::CONNECTION_KEY;
use crate::retention::MAILBOX_TTL_SECS;
use crate::store::kv;
use crate::store::membership::{REJOINED, UNFINISHED_STEP};
use crate::welcome;

/// Why a message waits behind an earlier one of its group.
pub(super) const BEHIND: &str = "waits_for_an_earlier_message";

/// Why a frame that waited is given up for good ([`KEPT_FOR`]).
const KEPT_TOO_LONG: &str = "kept_too_long";

/// What a call that changes something answers when nobody can tell whether
/// it did.
const MAYBE_DONE: &str = "the database can't say whether this was saved: it may or may not have \
    been carried out. Check before you repeat it";

/// The most groups whose messages wait. The relay names the group, so it
/// could name any number while the runtime's own database fails.
const MAX_GROUPS: usize = 1024;

/// The most messages of a group that are noted while nobody can tell whether
/// they are safe. The last one counts as lost: what comes after it isn't noted.
const MAX_UNSURE: usize = 16;

/// The most frames kept for a later try, and their bytes. Past either a frame
/// is left to the relay, which delivers it again on a later connection.
const MAX_KEPT: usize = 64;
const MAX_KEPT_BYTES: usize = 16 << 20;

/// The pauses before a frame's tries: from 1 s, doubling, to the longest;
/// once the human was told ([`MAX_TRANSIENT_RETRIES`]), one a minute.
const LONGEST_PAUSE: Duration = Duration::from_secs(64);
const LATER_PAUSE: Duration = Duration::from_mins(1);

/// In the frame that replays a group's entries: whether one can't be finished
/// for another reason than a database that fails.
const UNFINISHED: &str = "unfinished";

/// How long the node has a step it can't finish, in seconds, before the human is
/// told: until the [`MAX_TRANSIENT_RETRIES`]th try, if it isn't started again.
const TOLD_AFTER: u64 = 120;

/// After the epoch of a rejoin ([`REJOINED`]): its loss was told.
const LOSS_TOLD: &str = " told";

/// The longest key of a frame ([`subject`]), several times what a sound one
/// has.
const MAX_KEY: usize = 512;

/// How long a frame is kept: as long as the relay keeps a message. Nothing is
/// expected to come later than that ([`crate::retention::HOP_MEMORY_SECS`]).
const KEPT_FOR: Duration = Duration::from_secs(MAILBOX_TTL_SECS.unsigned_abs());

/// Between a failed try of one frame and the next try of any: the frames the
/// relay delivers go on in between, however many wait.
const BETWEEN_TRIES: Duration = Duration::from_secs(1);

/// A group's message that a failing database left unhandled.
struct Waiting {
    /// Its key ([`subject`]).
    key: String,
    /// The connection it last came on.
    connection: u64,
    /// Its place among the frames as they arrived on that one.
    arrival: u64,
    /// It was held here for a join, and released: what was held with it comes
    /// after it. What was held goes before any other that waits.
    released: bool,
    /// It is the replay of the group's journal entries: the core handled what
    /// they are of, so they come before all that is still to be handled.
    replay: bool,
}

/// A group that takes no messages now, or only its waiting one.
#[derive(Default)]
struct Shut {
    waiting: Option<Waiting>,
    /// The connection something of it was refused on: what that one still
    /// delivers would overtake what was refused.
    closed: Option<u64>,
    /// The arrival of the first that was refused on that connection.
    since: u64,
    /// The application messages refused on a connection, the last one that any
    /// was refused on, up to the first that a join is sure to lose.
    refused: Vec<Refused>,
}

impl Shut {
    /// The frame of `arrival` was refused on `connection`.
    fn close(&mut self, connection: u64, arrival: u64) {
        if self.closed.is_none_or(|closed| closed < connection) {
            (self.closed, self.since) = (Some(connection), arrival);
        }
    }
}

/// An application message that was refused.
struct Refused {
    connection: u64,
    arrival: u64,
    /// What tells of its loss ([`lost`]).
    lost: Value,
    /// Enough of its frame to ask whether it is safe ([`Node::is_safe`]).
    /// `None` if it isn't, or if there is no room to note what comes after it.
    ask: Option<Value>,
}

/// A frame kept for a later try.
struct Kept {
    frame: Value,
    size: usize,
    key: String,
    tries: u32,
    due: SystemTime,
    /// When it was last tried, among the others.
    turn: u64,
    /// The connection it came on last.
    connection: u64,
    /// Its place among the frames as they arrived.
    arrival: u64,
    /// The line it stands in, if it is a Welcome.
    line: Option<Line>,
    /// When it came first.
    received: Moment,
    /// When it was tried last, if it was.
    last_try: Option<Moment>,
}

/// A time by the clock, and by the seconds that have really run
/// ([`Timer::running`]).
#[derive(Clone, Copy, Debug)]
struct Moment {
    at: SystemTime,
    ran: Duration,
}

impl Moment {
    fn now(timer: &impl Timer) -> Self {
        Self {
            at: timer.now(),
            ran: timer.running(),
        }
    }

    /// `at`, the clock never having been set.
    #[cfg(test)]
    fn of(at: SystemTime) -> Self {
        let ran = at.duration_since(SystemTime::UNIX_EPOCH).unwrap();
        Self { at, ran }
    }
}

impl Kept {
    /// Whether it has been kept for `time` at `now`: by what has run, and by
    /// the clock only if that is believed.
    fn kept_for(&self, time: Duration, now: Moment, believed: bool) -> bool {
        let told = now.at.duration_since(self.received.at);
        now.ran.saturating_sub(self.received.ran) >= time
            || (believed && told.is_ok_and(|age| age >= time))
    }

    fn came(&self) -> Came {
        Came {
            connection: self.connection,
            arrival: self.arrival,
        }
    }

    /// Its place, if it is a Welcome.
    fn place(&self) -> Option<Place<'_>> {
        let group = &self.line.as_ref()?.group;
        Some(Place {
            group,
            key: &self.key,
            came: self.came(),
        })
    }

    /// Whether it is a Welcome to `group`.
    fn welcomes_to(&self, group: &str) -> bool {
        self.line.as_ref().is_some_and(|line| line.group == group)
    }
}

/// When a frame came last.
#[derive(Clone, Copy)]
struct Came {
    connection: u64,
    arrival: u64,
}

impl Came {
    /// Whether it stands before `other` in the relay's order. Each connection
    /// starts over with what isn't acked: what came again on a later one is
    /// before what hasn't yet. Once that connection has `drained`, what didn't
    /// come again was handled and acked, so it was before.
    fn before(self, other: Self, drained: bool) -> bool {
        match self.connection.cmp(&other.connection) {
            CmpOrdering::Equal => self.arrival < other.arrival,
            CmpOrdering::Greater => !drained,
            CmpOrdering::Less => drained,
        }
    }
}

/// Where a Welcome stands in its group's line.
struct Place<'a> {
    group: &'a str,
    key: &'a str,
    came: Came,
}

/// Whether it is a Welcome's turn.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    Now,
    /// It passes the message its group waits for, which just failed again.
    Passes,
    Waits,
}

/// The line of a group that a Welcome stands in.
#[derive(Clone, PartialEq, Eq)]
struct Line {
    group: String,
    /// Whether the pending join it is for was read: until then the group is
    /// the one the envelope names, which anyone on the way may have changed.
    /// It can't be joined meanwhile either.
    known: bool,
}

/// The frame being handled.
#[derive(Default)]
struct InHand {
    /// The connection it came on; `None` for one held here before.
    marked: Option<u64>,
    arrival: u64,
    /// The line it stands in, if it is a Welcome.
    line: Option<Line>,
    /// The frame that failed just before it, if it is a kept one's turn.
    follows: Option<String>,
}

#[derive(Default)]
struct State {
    /// The groups that wait or are closed.
    groups: HashMap<String, Shut>,
    /// The connection something was refused on of a group that found no place
    /// in `groups`: any group not in it is closed for that one.
    others_closed: Option<u64>,
    kept: Vec<Kept>,
    bytes: usize,
    turns: u64,
    /// No waiting frame is tried before this.
    resting: Option<SystemTime>,
    /// The kept frame being tried.
    trying: Option<String>,
    arrivals: u64,
    in_hand: InHand,
    /// The frame that failed last, if none was handled since.
    failed: Option<String>,
    /// The groups whose Welcome passed a message that failed, and what tells
    /// of what the join loses, if it loses anything.
    passed: HashMap<String, Option<Value>>,
    /// The groups this instance rejoined, with [`rejoin_of`] each, as last read
    /// from the store ([`Node::load_rejoins`]).
    rejoined: HashMap<String, (u64, bool)>,
    /// The groups a join may come for whose messages found no room to be held
    /// ([`crate::welcome::Parked`]), with the connection of the last one.
    unheld: HashMap<String, u64>,
    /// The same for groups that found no place in `unheld`.
    others_unheld: Option<u64>,
    /// The journal's entries couldn't be read at the last replay: any group may
    /// have an unfinished one.
    unread: bool,
    /// The last connection a message was refused on for that. What it still
    /// delivers would overtake what was refused.
    all_closed: Option<u64>,
}

/// A message that a join may lose: enough of its frame to ask whether it is
/// safe (`None` if it isn't), and what tells of its loss.
type MayLose = (Option<Value>, Value);

/// What tells of the first message that isn't `safe`.
fn first_lost(asked: Vec<MayLose>, safe: impl Fn(&Value) -> bool) -> Option<Value> {
    let mut asked = asked.into_iter();
    let first = asked.find(|(frame, _)| frame.as_ref().is_none_or(|frame| !safe(frame)));
    first.map(|(_, lost)| lost)
}

impl State {
    /// Whether every group waits, or was refused something on `connection`,
    /// for the journal's entries.
    fn shuts_all(&self, connection: u64) -> bool {
        self.unread || self.all_closed.is_some_and(|closed| closed >= connection)
    }

    /// A place for `group`, unless too many wait.
    fn shut(&mut self, group: &str) -> Option<&mut Shut> {
        if !self.groups.contains_key(group) && self.groups.len() >= MAX_GROUPS {
            return None;
        }
        Some(self.groups.entry(group.to_owned()).or_default())
    }

    fn close(&mut self, group: &str, connection: u64) {
        let arrival = self.in_hand.arrival;
        match self.shut(group) {
            Some(shut) => shut.close(connection, arrival),
            None => self.others_closed = self.others_closed.max(Some(connection)),
        }
    }

    /// The message in hand, `frame` of `group`, is refused on `connection`, or
    /// failed on it without a copy. It isn't known to be safe, and is `sure` not
    /// to be, or that is asked again once a join would lose it.
    fn note_refused(&mut self, group: &str, frame: &Value, connection: u64, sure: bool) {
        let arrival = self.in_hand.arrival;
        let (Some(shut), Some(lost)) = (self.groups.get_mut(group), lost(frame)) else {
            return;
        };
        if let Some(last) = shut.refused.last() {
            if last.connection < connection {
                shut.refused.clear();
            } else if last.connection > connection || last.ask.is_none() {
                return;
            }
        }
        let env = frame
            .get("env")
            .filter(|_| !sure && shut.refused.len() + 1 < MAX_UNSURE);
        shut.refused.push(Refused {
            connection,
            arrival,
            lost,
            ask: env.map(|env| {
                json!({"env": {"kind": env["kind"], "sender": env["sender"],
                    "msg_id": env["msg_id"]}})
            }),
        });
    }

    /// The Welcome in hand, if it is one, is given up on `connection` and not
    /// kept: what comes after it waits for it all the same.
    fn leave_welcome(&mut self, connection: u64) {
        if let Some(line) = self.in_hand.line.take() {
            self.close(&line.group, connection);
            self.in_hand.line = Some(line);
        }
    }

    /// Whether it is the turn of the Welcome at `place`, on `connection`,
    /// whose drain has ended or not (`drained`), right after the failed try
    /// of `follows`.
    fn turn(
        &self,
        place: &Place<'_>,
        connection: u64,
        drained: bool,
        follows: Option<&str>,
    ) -> Turn {
        // An older one of the group always goes first: handled later, it
        // would put the group back to where it was.
        let older = |k: &Kept| k.key != place.key && k.came().before(place.came, drained);
        let mut kept = self.kept.iter();
        if kept.any(|k| k.welcomes_to(place.group) && older(k)) {
            return Turn::Waits;
        }
        // One of an earlier connection comes again after what was sent before
        // it, or there is nothing more to come.
        if place.came.connection < connection && !drained {
            return Turn::Waits;
        }
        let Some(shut) = self.groups.get(place.group) else {
            return Turn::Now;
        };
        let before = |connection, arrival| {
            let came = Came {
                connection,
                arrival,
            };
            came.before(place.came, drained)
        };
        let waiting = shut.waiting.as_ref();
        // One that hasn't come again yet may be gone from the relay. What was
        // refused behind it is then before the Welcome.
        if !drained && waiting.is_some_and(|w| w.connection < place.came.connection) {
            return Turn::Waits;
        }
        let first = |w: &&Waiting| w.replay || before(w.connection, w.arrival);
        if let Some(waiting) = waiting.filter(first) {
            let long = self.kept.iter().find(|k| k.key == waiting.key);
            // One there was no room for has failed on this connection.
            return if long.is_none_or(|k| {
                k.tries >= MAX_TRANSIENT_RETRIES && follows == Some(waiting.key.as_str())
            }) {
                Turn::Passes
            } else {
                Turn::Waits
            };
        }
        let closed = shut.closed.filter(|closed| *closed >= connection);
        if shut.waiting.is_none() && closed.is_some_and(|closed| before(closed, shut.since)) {
            return Turn::Waits;
        }
        Turn::Now
    }

    /// The kept Welcome whose turn it is only now, right after the failed try
    /// of the message it passes.
    fn passing(&self, connection: u64, drained: bool) -> Option<usize> {
        let failed = self.failed.as_deref()?;
        self.kept.iter().position(|k| {
            let place = k.place();
            place.is_some_and(|p| self.turn(&p, connection, drained, Some(failed)) == Turn::Passes)
        })
    }

    /// What the join of the Welcome at `place` may lose, which passes the
    /// message its group waits for: that one, then those refused between the
    /// two, the application messages among them. The first that isn't safe is
    /// lost ([`first_lost`]), also if nobody could tell when it was refused.
    fn may_lose(&self, place: &Place<'_>) -> Vec<MayLose> {
        let Some(shut) = self.groups.get(place.group) else {
            return Vec::new();
        };
        let waiting = shut.waiting.as_ref();
        let failed = self
            .kept
            .iter()
            .find(|k| waiting.is_some_and(|w| w.key == k.key));
        let refused = shut
            .refused
            .iter()
            .filter(|r| r.connection == place.came.connection && r.arrival < place.came.arrival);
        let failed = failed.and_then(|k| Some((Some(k.frame.clone()), lost(&k.frame)?)));
        let refused = refused.map(|r| (r.ask.clone(), r.lost.clone()));
        failed.into_iter().chain(refused).collect()
    }

    fn forget(&mut self, key: &str) -> Option<Value> {
        let index = self.kept.iter().position(|k| k.key == key)?;
        let kept = self.kept.swap_remove(index);
        self.bytes -= kept.size;
        Some(kept.frame)
    }
}

/// What an outage left waiting.
#[derive(Default)]
pub(super) struct Outage {
    state: Mutex<State>,
    /// [`State::rejoined`] is what the store has.
    rejoins_read: AtomicBool,
    /// The connection a frame last failed on for an outage.
    connection: Mutex<Option<u64>>,
    /// The connection whose drain was handled to its end last.
    drained: AtomicU64,
    /// Whether the human heard of this outage.
    told: AtomicBool,
    /// The groups whose journal entries meet a runtime database that fails,
    /// and whether their Welcomes' do too.
    #[cfg(test)]
    damaged_entries: Mutex<Vec<(String, bool)>>,
    /// The groups whose joins nothing can finish, and how that fails.
    #[cfg(test)]
    unfinished_joins: Mutex<Vec<(String, Kind)>>,
}

impl Outage {
    /// A rejoin, or that its loss was told, is being recorded: it is read again
    /// before the next frame.
    pub(super) fn rejoins_changed(&self) {
        self.rejoins_read.store(false, Ordering::SeqCst);
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn connection(&self) -> MutexGuard<'_, Option<u64>> {
        self.connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the frame `key` of `group` is refused: an earlier one waits, or
    /// one was refused on its connection. `marked` is the connection it came
    /// on; a frame without one was held here, before what the group refused.
    fn refuses(&self, group: &str, key: &str, marked: Option<u64>, now: u64) -> bool {
        let mut state = self.state();
        let (others, arrival) = (state.others_closed, state.in_hand.arrival);
        let Some(shut) = state.groups.get_mut(group) else {
            return marked.is_some_and(|m| others.is_some_and(|closed| m <= closed));
        };
        match &shut.waiting {
            Some(waiting) if waiting.key == key => return false,
            Some(waiting) if marked.is_none() && !waiting.released => return false,
            Some(_) => {
                shut.close(marked.unwrap_or(now), arrival);
                return true;
            }
            None => {}
        }
        let Some(marked) = marked else {
            return false;
        };
        if shut.closed.is_some_and(|closed| marked <= closed) {
            return true;
        }
        state.groups.remove(group);
        false
    }

    /// Whether the message `key` is refused, whatever its group, that came on
    /// `connection`: the journal's entries can't be read, or one was refused on
    /// it for that. Not a kept one's try, which is made only later: it came on
    /// such a connection and has its place in its group's line.
    fn refuses_all(&self, key: &str, connection: u64) -> bool {
        let mut state = self.state();
        if state.unread {
            state.all_closed = state.all_closed.max(Some(connection));
            return true;
        }
        let tried = |k: &Kept| k.key == key && k.connection == connection;
        state.all_closed.is_some_and(|closed| connection <= closed)
            && !(state.trying.as_deref() == Some(key) && state.kept.iter().any(tried))
    }

    /// The journal's entries were read: whether anything was refused on
    /// `connection` before.
    fn entries_read(&self, connection: u64) -> bool {
        let mut state = self.state();
        state.unread = false;
        state.all_closed == Some(connection)
    }

    /// The frame `key` failed for an outage: its group waits for it, and it is
    /// kept if there is room. How many tries it had, if it is; `now_tried` of
    /// them now, none for a Welcome that waits for what came before it.
    fn keep(
        &self,
        (group, key): (Option<&str>, &str),
        frame: &Value,
        connection: u64,
        now: Moment,
        now_tried: u32,
    ) -> Option<u32> {
        let mut state = self.state();
        let state = &mut *state;
        state.trying = None;
        if now_tried > 0 {
            state.resting = Some(now.at + BETWEEN_TRIES);
            state.failed = Some(key.to_owned());
        }
        if let Some(group) = group {
            let waiting = Waiting {
                key: key.to_owned(),
                connection,
                arrival: state.in_hand.arrival,
                released: state.in_hand.marked.is_none(),
                replay: text(frame, "t") == Some(REPLAY_GROUP),
            };
            if let Some(shut) = state.shut(group) {
                shut.waiting = Some(waiting);
            } else {
                state.close(group, connection);
                return None;
            }
        }
        state.turns += 1;
        let turn = state.turns;
        let size = serde_json::to_vec(frame).map_or(usize::MAX, |text| text.len());
        let before = state.kept.iter().position(|k| k.key == key);
        let (before, received, last_try) = before.map_or((0, now, None), |index| {
            let old = state.kept.swap_remove(index);
            state.bytes -= old.size;
            (old.tries, old.received, old.last_try)
        });
        let tries = before + now_tried;
        let fits = state
            .bytes
            .checked_add(size)
            .is_some_and(|total| total <= MAX_KEPT_BYTES);
        if !fits || state.kept.len() >= MAX_KEPT {
            if let Some(group) = group {
                state.close(group, connection);
                if well_formed(frame) {
                    state.note_refused(group, frame, connection, false);
                }
            }
            state.leave_welcome(connection);
            return None;
        }
        let pause = pause_after(tries);
        state.bytes += size;
        state.kept.push(Kept {
            frame: frame.clone(),
            size,
            key: key.to_owned(),
            tries,
            due: now.at + pause,
            turn,
            connection,
            arrival: state.in_hand.arrival,
            line: state.in_hand.line.clone(),
            received,
            last_try: if now_tried > 0 { Some(now) } else { last_try },
        });
        Some(tries)
    }

    /// Whether the replay of `group` is kept, and `is` so.
    fn kept_replay(&self, group: &str, is: impl Fn(&Kept) -> bool) -> bool {
        let key = replay_key(group);
        self.state().kept.iter().any(|k| k.key == key && is(k))
    }

    /// When the next kept frame is to be tried, on `connection`.
    fn next_try(&self, connection: u64) -> Option<SystemTime> {
        let state = self.state();
        if state.shuts_all(connection) {
            return None;
        }
        if state
            .passing(connection, self.has_drained(connection))
            .is_some()
        {
            return Some(SystemTime::UNIX_EPOCH);
        }
        let due = state.kept.iter().map(|k| k.due).min()?;
        Some(state.resting.map_or(due, |resting| due.max(resting)))
    }

    fn has_drained(&self, connection: u64) -> bool {
        self.drained.load(Ordering::SeqCst) >= connection
    }

    /// The kept frame to try at `now`, on `connection`: a Welcome that passes
    /// the message that just failed, or, of those due, the one whose last try
    /// is the longest ago.
    fn due(&self, now: SystemTime, connection: u64) -> Option<Value> {
        let mut state = self.state();
        let state = &mut *state;
        if state.shuts_all(connection) {
            return None;
        }
        let drained = self.has_drained(connection);
        let passing = state.passing(connection, drained);
        if passing.is_none() && state.resting.is_some_and(|resting| now < resting) {
            return None;
        }
        let index = if let Some(index) = passing {
            index
        } else {
            loop {
                let due = state.kept.iter().enumerate().filter(|(_, k)| k.due <= now);
                let (index, next) = due.min_by_key(|(_, k)| k.turn)?;
                let waits = match next.place() {
                    Some(place) => state.turn(&place, connection, drained, None) == Turn::Waits,
                    None => behind_another(&state.groups, next),
                };
                if !waits {
                    break index;
                }
                state.kept[index].due = now + BETWEEN_TRIES;
            }
        };
        state.turns += 1;
        let next = &mut state.kept[index];
        // Not again at once, should it be refused.
        next.due = now + BETWEEN_TRIES;
        next.turn = state.turns;
        state.trying = Some(next.key.clone());
        Some(next.frame.clone())
    }

    /// A frame that was tried and failed after it had been kept for as long as
    /// the relay keeps a message ([`KEPT_FOR`]). That last try is made however
    /// old the frame is: the machine may have slept, and a database works
    /// again at the first try after it was opened anew. Not a frame that tells
    /// of lost messages: it isn't a message.
    fn overdue(&self, believed: bool) -> Option<Value> {
        let state = self.state();
        let mut kept = state.kept.iter();
        let overdue = kept.find(|k| {
            text(&k.frame, "t") == Some("deliver")
                && k.last_try
                    .is_some_and(|at| k.kept_for(KEPT_FOR, at, believed))
        });
        overdue.map(|k| k.frame.clone())
    }

    /// The group's kept message `key` is given up: `marker`, which tells of
    /// its loss, is kept in its place, and the group waits for that.
    fn replace(&self, group: &str, key: &str, marker: Value, now: SystemTime) {
        let Some((_, marker_key)) = subject(&marker) else {
            return;
        };
        let mut state = self.state();
        let state = &mut *state;
        if let Some(waiting) = state
            .groups
            .get_mut(group)
            .and_then(|shut| shut.waiting.as_mut())
            .filter(|waiting| waiting.key == key)
        {
            waiting.key.clone_from(&marker_key);
        }
        if let Some(kept) = state.kept.iter_mut().find(|k| k.key == key) {
            let size = marker.to_string().len();
            state.bytes = state.bytes - kept.size + size;
            kept.size = size;
            kept.key = marker_key;
            kept.frame = marker;
            kept.due = now;
        }
    }

    /// A frame is taken in hand; `line` is where it stands if it is a Welcome.
    /// One kept here before keeps its arrival, until a later connection
    /// delivers it again: what came before it on that one has a new arrival.
    fn begin(&self, key: Option<&str>, marked: Option<u64>, line: Option<Line>) {
        let mut state = self.state();
        let state = &mut *state;
        state.arrivals += 1;
        let mut arrival = state.arrivals;
        // A panic of another frame isn't the kept one's.
        state.trying = state.trying.take().filter(|t| Some(t.as_str()) == key);
        let mut kept = state.kept.iter_mut();
        if let Some(kept) = kept.find(|k| Some(k.key.as_str()) == key) {
            if let Some(marked) = marked.filter(|marked| *marked > kept.connection) {
                (kept.connection, kept.arrival) = (marked, arrival);
                kept.frame[CONNECTION_KEY] = json!(marked);
                let mut waiting = state.groups.values_mut().filter_map(|s| s.waiting.as_mut());
                if let Some(waiting) = waiting.find(|w| w.key == kept.key) {
                    (waiting.connection, waiting.arrival) = (marked, arrival);
                }
            } else {
                arrival = kept.arrival;
            }
        }
        state.in_hand = InHand {
            marked,
            arrival,
            line,
            // Only one that waited already: when another comes the failed one
            // may be fine again.
            follows: state.failed.take().filter(|_| state.trying.is_some()),
        };
    }

    /// Whether the Welcome in hand, `key` to `group`, has to wait for what
    /// came before it. If it passes a message that fails, what the join will
    /// lose is noted: nothing that is `safe` from it.
    fn welcome_waits(
        &self,
        (group, key): (&str, &str),
        now: u64,
        safe: impl Fn(&Value) -> bool,
    ) -> bool {
        let mut state = self.state();
        let hand = &state.in_hand;
        let place = Place {
            group,
            key,
            came: Came {
                connection: hand.marked.unwrap_or(now),
                arrival: hand.arrival,
            },
        };
        let turn = state.turn(&place, now, self.has_drained(now), hand.follows.as_deref());
        match turn {
            Turn::Passes => {
                // `safe` reads the store, and a transaction reads this state
                // ([`Node::handled`]): never the store with this lock held.
                let asked = state.may_lose(&place);
                drop(state);
                let lost = first_lost(asked, safe);
                self.state().passed.insert(group.to_owned(), lost);
            }
            // It passes nothing any more. What a join that got as far as the
            // core lost is in its journal entry.
            Turn::Now => {
                state.passed.remove(group);
            }
            Turn::Waits => {}
        }
        turn == Turn::Waits
    }

    /// Whether a Welcome to `group` waits that came before the message in
    /// hand. One of an earlier connection comes again on this one after what
    /// was sent before it.
    fn behind_a_welcome(&self, group: &str, now: u64) -> bool {
        let drained = self.has_drained(now);
        let state = self.state();
        let InHand {
            marked, arrival, ..
        } = state.in_hand;
        state.kept.iter().any(|k| {
            k.welcomes_to(group)
                && marked.map_or(k.arrival < arrival, |connection| {
                    let came = Came {
                        connection,
                        arrival,
                    };
                    k.came().before(came, drained)
                })
        })
    }

    /// Whether any Welcome is kept.
    fn a_welcome_waits(&self) -> bool {
        self.state().kept.iter().any(|k| k.line.is_some())
    }

    /// The message in hand is refused, for a Welcome that waits.
    fn refuse(&self, group: &str, connection: u64) {
        self.state().close(group, connection);
    }

    /// The Welcome in hand, if it is one, is given up on `connection`.
    fn welcome_given_up(&self, connection: u64) {
        self.state().leave_welcome(connection);
    }

    /// The message in hand found no room to be held for `group`'s join.
    fn not_held(&self, group: &str, now: u64) {
        let mut state = self.state();
        let connection = state.in_hand.marked.unwrap_or(now);
        if state.unheld.len() >= MAX_GROUPS && !state.unheld.contains_key(group) {
            state.others_unheld = state.others_unheld.max(Some(connection));
        } else {
            state.unheld.insert(group.to_owned(), connection);
        }
    }

    /// Whether an earlier message of `group` than the one in hand found no
    /// room to be held on its connection.
    fn holds_no_more(&self, group: &str) -> bool {
        let state = self.state();
        let unheld = state.unheld.get(group).copied().or(state.others_unheld);
        let marked = state.in_hand.marked;
        unheld.is_some_and(|unheld| marked.is_some_and(|marked| marked <= unheld))
    }

    /// `group` was joined. Whether messages of it have to come again on
    /// `connection`, for which it stays closed then: some found no room to be
    /// held, or the Welcome passed one that failed: that one, if it was kept.
    fn joined(&self, group: &str, connection: u64) -> (bool, Option<Value>) {
        let mut state = self.state();
        let state = &mut *state;
        let unheld = state.unheld.remove(group).or(state.others_unheld);
        let missing = unheld.is_some_and(|unheld| unheld >= connection);
        let passed = state.passed.remove(group);
        let again = missing || passed.is_some();
        let mut gone = None;
        if again {
            // One that failed meanwhile came after what wasn't held, and one
            // that was passed can't be read any more.
            let shut = state.groups.get_mut(group);
            let waiting = shut.and_then(|shut| shut.waiting.take());
            if let Some(waiting) = waiting.filter(|_| passed.is_some()) {
                gone = state.forget(&waiting.key);
                if waiting.replay {
                    // It took the place of the one that was passed.
                    let of_group =
                        |k: &&Kept| subject(&k.frame).is_some_and(|(of, _)| of == Some(group));
                    let key = state.kept.iter().find(of_group).map(|k| k.key.clone());
                    gone = key.and_then(|key| state.forget(&key));
                }
            }
            state.close(group, connection);
        }
        (again, gone)
    }

    /// The line the kept Welcome `key` stands in, if that is known.
    fn known_line(&self, key: &str) -> Option<Line> {
        let state = self.state();
        let kept = state.kept.iter().find(|k| k.key == key)?;
        kept.line.clone().filter(|line| line.known)
    }

    /// The kept Welcomes whose pending join wasn't read yet.
    fn unread_welcomes(&self) -> Vec<(String, Value)> {
        let state = self.state();
        let unread = |k: &&Kept| k.line.as_ref().is_some_and(|line| !line.known);
        let kept = state.kept.iter().filter(unread);
        kept.map(|k| (k.key.clone(), k.frame.clone())).collect()
    }

    /// The kept Welcome `key` stands in `line`: whether that takes it out of
    /// another one that was refused messages behind it on `connection`, so that
    /// they have to come again.
    fn line_up(&self, key: &str, line: Line, connection: u64) -> bool {
        let mut state = self.state();
        let state = &mut *state;
        let Some(kept) = state.kept.iter_mut().find(|k| k.key == key) else {
            return false;
        };
        let new = line.group.clone();
        let left = kept.line.replace(line).map(|old| old.group);
        let Some(left) = left.filter(|left| *left != new) else {
            return false;
        };
        // It didn't wait in the new one yet: what failed last may be fine.
        state.failed = None;
        match state.groups.get(&left) {
            Some(shut) => shut.waiting.is_none() && shut.closed == Some(connection),
            None => state.others_closed == Some(connection),
        }
    }

    /// The frame `key` was handled, or failed alone; `group` is the one it is
    /// a message of or the Welcome to. Whether that has to hear again what it
    /// refused on `connection`, the current one.
    fn settled(&self, group: Option<&str>, key: &str, connection: u64) -> bool {
        let mut state = self.state();
        let state = &mut *state;
        state.trying = None;
        state.forget(key);
        let line = state.in_hand.line.take();
        let welcome = line.is_some();
        let group = group.or(line.as_ref().map(|line| line.group.as_str()));
        let Some(group) = group else {
            return false;
        };
        if welcome {
            state.passed.remove(group);
        }
        let Some(shut) = state.groups.get_mut(group) else {
            return welcome && state.others_closed == Some(connection);
        };
        match &shut.waiting {
            Some(waiting) if waiting.key == key => shut.waiting = None,
            None if welcome => {}
            _ => return false,
        }
        let closed = shut.closed;
        if closed.is_none_or(|closed| closed < connection) {
            state.groups.remove(group);
        }
        closed == Some(connection)
    }

    /// The try of a kept frame panicked: it isn't tried again, and its group
    /// stays closed for `connection`.
    fn panicked(&self, connection: u64) {
        let mut state = self.state();
        state.leave_welcome(connection);
        let Some(key) = state.trying.take() else {
            return;
        };
        state.forget(&key);
        for shut in state.groups.values_mut() {
            if let Some(waiting) = shut.waiting.take_if(|w| w.key == key) {
                shut.close(connection, waiting.arrival);
            }
        }
    }

    /// The drain of `connection` is over. A message that last failed on an
    /// earlier one and isn't kept here didn't come again, so nothing waits for
    /// it any more: whether any did.
    fn drained(&self, connection: u64) -> bool {
        self.drained.store(connection, Ordering::SeqCst);
        let failed_before = self.connection().is_none_or(|last| last < connection);
        let mut state = self.state();
        let state = &mut *state;
        let kept = &state.kept;
        // While a frame is kept the outage isn't over: its tries are far apart,
        // and a short connection may see none.
        if failed_before && kept.is_empty() {
            self.told.store(false, Ordering::SeqCst);
        }
        let mut gone = false;
        state.groups.retain(|_, shut| {
            let lost = shut
                .waiting
                .as_ref()
                .is_some_and(|w| w.connection < connection && kept.iter().all(|k| k.key != w.key));
            if lost {
                gone = true;
                shut.waiting = None;
            }
            shut.waiting.is_some() || shut.closed.is_some_and(|closed| closed >= connection)
        });
        for mark in [&mut state.others_closed, &mut state.others_unheld] {
            *mark = mark.filter(|on| *on >= connection);
        }
        state.unheld.retain(|_, on| *on >= connection);
        gone
    }

    /// Whether nothing waits, and nothing was refused on `connection`.
    fn over(&self, connection: u64) -> bool {
        let state = self.state();
        state.kept.is_empty()
            && !state.shuts_all(connection)
            && state.others_closed.is_none_or(|closed| closed < connection)
            && state.groups.values().all(|shut| {
                shut.waiting.is_none() && shut.closed.is_none_or(|closed| closed < connection)
            })
    }

    /// Whether `group` waits, or refused something on `connection`.
    fn shuts(&self, group: &str, connection: u64) -> bool {
        let state = self.state();
        if state.shuts_all(connection) {
            return true;
        }
        match state.groups.get(group) {
            Some(shut) => {
                shut.waiting.is_some() || shut.closed.is_some_and(|closed| closed >= connection)
            }
            None => state
                .others_closed
                .is_some_and(|closed| closed >= connection),
        }
    }
}

/// Whether `frame` has no envelope, or a sound one. A message with another is
/// dropped once it is handled, so no join loses it, and what a relay may write
/// into it has no limit.
fn well_formed(frame: &Value) -> bool {
    let env = frame.get("env");
    env.is_none_or(|env| envelope::problem(env).is_none())
}

/// Whether `frame` delivers a Welcome.
fn is_welcome(frame: &Value) -> bool {
    let env = frame
        .get("env")
        .filter(|_| text(frame, "t") == Some("deliver"));
    env.and_then(|env| text(env, "kind")) == Some("welcome_wrapped")
}

/// Whether the kept message `kept` would be refused now: another one of its
/// group waits before it, or one was refused that comes again before it.
fn behind_another(groups: &HashMap<String, Shut>, kept: &Kept) -> bool {
    let group = subject(&kept.frame).and_then(|(group, _)| group);
    let Some(shut) = group.and_then(|group| groups.get(group)) else {
        return false;
    };
    match &shut.waiting {
        Some(waiting) => waiting.key != kept.key,
        None => shut.closed.is_some_and(|closed| kept.connection <= closed),
    }
}

/// The group a message's envelope names.
fn group_of(frame: &Value) -> Option<&str> {
    frame.pointer("/env/group_id").and_then(Value::as_str)
}

/// What tells of the loss of `frame`, as the relay does when its queue was
/// full: of an application message, or of one that tells of a loss itself. Never
/// long, whatever is in the frame.
fn lost(frame: &Value) -> Option<Value> {
    if text(frame, "t") == Some("queue_overflow") {
        return Some(known_marker(frame));
    }
    let env = frame.get("env")?;
    let application = text(env, "kind") == Some("application");
    application.then(|| known_marker(&marker(env, "application")))
}

/// What tells of a message that the join of the journal entry with `context`
/// loses.
fn lost_before(context: &[u8]) -> Option<Value> {
    let context = crate::limits::loads(context, crate::limits::MAX_PAYLOAD_DEPTH).ok()?;
    context.get("env")?.get(welcome::LOST_BEFORE).cloned()
}

/// A `queue_overflow` for the message in the envelope `env`.
fn marker(env: &Value, lost: &str) -> Value {
    json!({"t": "queue_overflow", "group_id": env["group_id"], "msg_id": env["msg_id"],
        "epoch": env["epoch"], "lost": lost})
}

/// How long a frame waits after its `tries`th try.
fn pause_after(tries: u32) -> Duration {
    if tries >= MAX_TRANSIENT_RETRIES {
        LATER_PAUSE
    } else {
        LONGEST_PAUSE.min(Duration::from_secs(1 << tries.saturating_sub(1)))
    }
}

/// A step that the node can't finish yet, as it is stored, so that it counts on
/// after a restart ([`UNFINISHED_STEP`]).
#[derive(Default, serde::Deserialize)]
struct Unfinished {
    /// Which it is: a hash of its journal key.
    step: String,
    /// How long it is unfinished, in seconds: the pauses that its tries came
    /// after, and one second for each start. So no clock changes it, the time
    /// the node didn't run isn't in it, and it is rather too short than too long.
    waited: u64,
    /// Whether the human was told.
    told: bool,
}

fn unfinished_key(group_id: &str) -> String {
    format!("{UNFINISHED_STEP}/{group_id}")
}

fn rejoined_key(group_id: &str) -> String {
    format!("{REJOINED}/{group_id}")
}

/// The epoch of an instance's last rejoin, and whether the human was told that
/// messages from before it are lost; `None` for what doesn't read.
fn rejoin_of(kept: &str) -> Option<(u64, bool)> {
    let (epoch, told) = match kept.strip_suffix(LOSS_TOLD) {
        Some(epoch) => (epoch, true),
        None => (kept, false),
    };
    Some((epoch.parse().ok()?, told))
}

/// The groups this instance rejoined, with [`rejoin_of`] each.
fn rejoins(tx: &mut dyn Tx) -> Result<HashMap<String, (u64, bool)>, StorageError> {
    let kept = tx.query(
        "SELECT key, value FROM kv WHERE key GLOB ?",
        &[SqlValue::Text(rejoined_key("*"))],
    )?;
    let mut rejoins = HashMap::new();
    for row in kept {
        let (Some(SqlValue::Text(key)), Some(SqlValue::Text(value))) = (row.first(), row.get(1))
        else {
            continue;
        };
        if let (Some(group), Some(rejoin)) = (key.strip_prefix(&rejoined_key("")), rejoin_of(value))
        {
            rejoins.insert(group.to_owned(), rejoin);
        }
    }
    Ok(rejoins)
}

/// This instance rejoined `group_id` in `epoch`, noted with the join.
pub(super) fn note_rejoin(tx: &mut dyn Tx, group_id: &str, epoch: i64) -> Result<(), StorageError> {
    kv::set(tx, &rejoined_key(group_id), &epoch.to_string())
}

/// The human is told that messages from before the rejoin of `group_id` are
/// lost.
pub(super) fn rejoin_loss_told(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    let kept = kv::get(tx, &rejoined_key(group_id))?;
    // One that doesn't read counts as none, and must not end a join.
    match kept.as_deref().and_then(rejoin_of) {
        Some((epoch, _)) => kv::set(tx, &rejoined_key(group_id), &format!("{epoch}{LOSS_TOLD}")),
        None => Ok(()),
    }
}

/// The `queue_overflow` marker `frame` with only what one is known to say, each
/// field as far as it is well formed: the relay wrote it, and it may be long.
pub(super) fn known_marker(frame: &Value) -> Value {
    let lost = text(frame, "lost").filter(|lost| ["application", "handshake"].contains(lost));
    json!({"t": "queue_overflow", "group_id": frame["group_id"],
        "msg_id": known_id(frame.get("msg_id")),
        "epoch": frame.get("epoch").and_then(Value::as_u64), "lost": lost})
}

/// What a frame is of: its group, if it is a message of one or tells of one's
/// lost messages, and a key of its own. `None` for a frame that is no
/// delivery, or that names nothing. The key is never long: it is kept for each
/// group that waits, also of an envelope that wasn't checked yet.
fn subject(frame: &Value) -> Option<(Option<&str>, String)> {
    let (group, key) = named_by(frame)?;
    if key.len() <= MAX_KEY {
        return Some((group, key));
    }
    Some((group, format!("long/{}", b64(&Sha256::digest(key)))))
}

/// [`subject`], with the key as long as what the frame names.
fn named_by(frame: &Value) -> Option<(Option<&str>, String)> {
    if text(frame, "t") == Some("queue_overflow") {
        let group = text(frame, "group_id").filter(|g| g.len() <= envelope::MAX_ID_LEN)?;
        let msg_id = text(frame, "msg_id").unwrap_or_default();
        return Some((Some(group), format!("queue_overflow/{msg_id}")));
    }
    if text(frame, "t") == Some(REPLAY_GROUP) {
        let group = text(frame, "group_id")?;
        return Some((Some(group), replay_key(group)));
    }
    if text(frame, "t") == Some(REPLAY_REFUSED) {
        return Some((None, REPLAY_REFUSED.to_owned()));
    }
    if let Some((group, key)) = group_message(frame) {
        return Some((Some(group), key));
    }
    let env = frame
        .get("env")
        .filter(|_| text(frame, "t") == Some("deliver"))?;
    let (kind, sender, msg_id) = (
        text(env, "kind")?,
        text(env, "sender")?,
        text(env, "msg_id")?,
    );
    // A kind has keys of its own (SPEC 6.2).
    let key = envelope::journal_key(sender, msg_id);
    Some((None, format!("{kind}/{key}")))
}

/// The key of the replay of `group`'s journal entries.
fn replay_key(group: &str) -> String {
    format!("{REPLAY_GROUP}/{group}")
}

/// What a call from outside the node met, for its answer if it fails.
pub(crate) struct Outcome {
    faults: StoreFaults,
    /// The databases took nothing more before the call began.
    late: bool,
    /// The runtime's database, unless the node is stopped, and how often
    /// each had failed before the call.
    store: Option<(StoreFaults, [u64; 2])>,
}

impl Outcome {
    /// `e` as the call answers it: `interrupted` if nobody can tell since the
    /// call began whether a step was saved, and `busy` if it began later and
    /// so did nothing. An unexpected failure that came with one of a database
    /// is that one's: `database_unusable`, and `told` which it is.
    pub(crate) fn of(&self, e: ApiError, told: bool) -> ApiError {
        if self.late {
            ApiError::new(503, "busy", "the node is stopped")
        } else if self.faults.ended() {
            ApiError::new(503, "interrupted", MAYBE_DONE)
        } else if let Some(unusable) = self.unusable().filter(|_| e.code == "internal") {
            let message = if told {
                unusable.sentence()
            } else {
                "not now".to_owned()
            };
            ApiError::new(503, "database_unusable", message)
        } else {
            e
        }
    }

    /// The database that failed since the call began.
    fn unusable(&self) -> Option<Unusable> {
        let (store, before) = self.store.as_ref()?;
        Unusable::since(*before, [store, &self.faults])
    }
}

/// The group and the journal key of a group message's frame.
fn group_message(frame: &Value) -> Option<(&str, String)> {
    let env = frame
        .get("env")
        .filter(|_| text(frame, "t") == Some("deliver"))?;
    if !matches!(
        text(env, "kind"),
        Some("application" | "commit" | "proposal")
    ) {
        return None;
    }
    let group = text(env, "group_id").filter(|g| g.len() <= envelope::MAX_ID_LEN)?;
    let (sender, msg_id) = (text(env, "sender")?, text(env, "msg_id")?);
    Some((group, envelope::journal_key(sender, msg_id)))
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Whether nobody can tell if a step was saved, or, in a browser, a
    /// database can't be relied on any more. The node does nothing more: its
    /// host stops it and opens it again, which reads what is there.
    #[must_use]
    pub fn outcome_unknown(&self) -> bool {
        self.core_faults.ended()
    }

    /// Waits until the node stops: what was wrong with its databases if it
    /// ended by itself ([`Node::outcome_unknown`]), and `None` if its host
    /// stopped it. The host opens one that ended again. It keeps nothing of
    /// the node.
    pub fn ended_by_itself(&self) -> impl Future<Output = Option<Trouble>> + use<T, M> {
        let mut stop = self.stop.subscribe();
        let core = self.core_faults.clone();
        let store = self.databases().map(|d| d.store().faults().clone());
        async move {
            let _ = stop.wait_for(|stopped| *stopped).await;
            core.ended().then(|| {
                core.trouble()
                    .or_else(|| store.and_then(|faults| faults.trouble()))
                    .unwrap_or(Trouble::Other)
            })
        }
    }

    /// Watch what a call that begins now meets.
    pub(crate) fn outcome(&self) -> Outcome {
        Outcome {
            faults: self.core_faults.clone(),
            late: self.outcome_unknown(),
            store: self.databases().map(|d| {
                let both = d.both_faults();
                (both[0].clone(), super::unusable::counts(both))
            }),
        }
    }

    /// **Tests only**: the runtime's database fails while `entry` is finished,
    /// if its group is one of the damaged. Whether it does.
    #[cfg(test)]
    pub(super) fn damages(&self, entry: &agentconnect_core::journal::JournalEntry) -> bool {
        let group = agentconnect_core::encoding::b64(&entry.group_id);
        let hit = super::lock(&self.outage.damaged_entries)
            .iter()
            .any(|(id, welcomes)| *id == group && (*welcomes || !entry.welcome));
        if let Some(databases) = self.databases().filter(|_| hit) {
            databases.store().faults().fail("query", 10);
        }
        hit
    }

    /// **Tests only**: how finishing `entry` fails, if it is one of the joins
    /// that can't be finished.
    #[cfg(test)]
    pub(super) fn unfinished(
        &self,
        entry: &agentconnect_core::journal::JournalEntry,
    ) -> Option<Failure> {
        let group = agentconnect_core::encoding::b64(&entry.group_id);
        let joins = super::lock(&self.outage.unfinished_joins);
        let (_, kind) = joins.iter().find(|(id, _)| entry.welcome && *id == group)?;
        Some(Failure {
            kind: *kind,
            group_id: None,
            reason: "unfinished".into(),
        })
    }

    /// How many calls of the node's databases have failed because one
    /// couldn't work; what a later reading is compared with.
    pub(super) fn outages(&self) -> u64 {
        self.databases().map_or(0, |d| d.outages())
    }

    /// `failure` as it stands for a step that began when `before` outages
    /// had been counted: one that came with an outage says nothing about the
    /// message, whatever it was taken for on its way here.
    pub(super) fn judged(&self, before: u64, failure: Failure) -> Failure {
        if matches!(failure.kind, Kind::Transient | Kind::Fails) && self.outages() > before {
            Failure {
                kind: Kind::WaitsUnbounded,
                group_id: failure.group_id,
                reason: STORE_FAILS.into(),
            }
        } else {
            failure
        }
    }

    /// Why `frame` can't be handled yet: an earlier message of its group, or a
    /// Welcome to it, waits for a database that failed, or one was refused for
    /// that on the frame's connection. It is given up at once, a Welcome with
    /// a copy kept.
    pub(super) fn waits_behind(&self, frame: &Value) -> Result<(), Failure> {
        let subject = subject(frame);
        let marked = frame.get(CONNECTION_KEY).and_then(Value::as_u64);
        let key = subject.as_ref().map(|(_, key)| key.as_str());
        let refused = key
            .zip(marked)
            .is_some_and(|(key, on)| self.outage.refuses_all(key, on));
        if refused {
            self.outage.begin(key, marked, None);
            return Err(Failure {
                kind: Kind::NotServed,
                group_id: None,
                reason: BEHIND.into(),
            });
        }
        let line = key.and_then(|key| self.line_of(frame, key));
        self.outage.begin(key, marked, line.clone());
        let Some((group, key)) = subject else {
            return Ok(());
        };
        let connections = self.link.connections();
        let behind = |group_id: Option<&str>| Failure {
            kind: Kind::NotServed,
            group_id: group_id.map(str::to_owned),
            reason: BEHIND.into(),
        };
        if let Some(Line { group, .. }) = &line {
            let safe = |frame: &Value| self.is_safe(frame);
            if !self.outage.welcome_waits((group, &key), connections, safe) {
                return Ok(());
            }
            let on = marked.unwrap_or(connections);
            let now = Moment::now(&self.timer);
            self.outage.keep((None, &key), frame, on, now, 0);
            self.note_welcome_waiting();
            return Err(behind(None));
        }
        let Some(group) = group else {
            return Ok(());
        };
        if text(frame, "t") == Some(REPLAY_GROUP) {
            return Ok(());
        }
        if self.outage.refuses(group, &key, marked, connections) {
            // What is journalled is no loss: the replay records it.
            if !self.is_held(group, frame) && well_formed(frame) {
                let safety = self.safety(frame);
                if safety != Some(true) {
                    let on = marked.unwrap_or(connections);
                    let mut state = self.outage.state();
                    state.note_refused(group, frame, on, safety == Some(false));
                }
            }
            return Err(behind(Some(group)));
        }
        if self.outage.behind_a_welcome(group, connections)
            && self.a_join_may_touch(group, frame)?
        {
            self.outage.refuse(group, marked.unwrap_or(connections));
            return Err(behind(Some(group)));
        }
        Ok(())
    }

    /// The line that `frame`, of `key`, stands in if it is a Welcome: the
    /// group's that its pending join is for, so that no name on the envelope
    /// lets it pass another. For a first join, or while the pending joins can't
    /// be read, the one the envelope names. One that names what can't be a group
    /// is dropped once it is handled, and stands in none.
    fn line_of(&self, frame: &Value, key: &str) -> Option<Line> {
        let named = group_of(frame)
            .filter(|group| is_welcome(frame) && group.len() <= envelope::MAX_ID_LEN)?;
        if let Some(line) = self.outage.known_line(key) {
            return Some(line);
        }
        let Ok(rejoins) = self.welcome_rejoins(&frame["env"]) else {
            return Some(Line {
                group: named.to_owned(),
                known: false,
            });
        };
        // An older one that couldn't be read when it came goes first, if it is
        // for the same group.
        self.line_up_unread();
        let group = rejoins.unwrap_or_else(|| named.to_owned());
        Some(Line { group, known: true })
    }

    /// The kept Welcomes whose pending joins couldn't be read when they came
    /// stand in the line of the group they are for, if they can be read now.
    fn line_up_unread(&self) {
        for (key, frame) in self.outage.unread_welcomes() {
            let Ok(rejoins) = self.welcome_rejoins(&frame["env"]) else {
                return;
            };
            let named = || group_of(&frame).map(str::to_owned);
            if let Some(group) = rejoins.or_else(named) {
                let line = Line { group, known: true };
                if self.outage.line_up(&key, line, self.link.connections()) {
                    self.ask_reconnect();
                }
            }
        }
    }

    /// Whether the message `frame` of `group` may be of the membership a
    /// waiting Welcome gives: a pending join names the group, or it isn't on
    /// record and a join may come. Of a group that is active and in sync only
    /// one of a later epoch may, as a member that is up to date gets none.
    ///
    /// # Errors
    ///
    /// The store's: the message fails for that itself.
    fn a_join_may_touch(&self, group: &str, frame: &Value) -> Result<bool, Failure> {
        let row = self.tx(|tx| crate::store::groups::get(tx, group))?;
        let Some(row) = row else {
            return Ok(self.may_a_join_come());
        };
        if !self.rejoined_groups()?.iter().any(|g| g == group) {
            return Ok(false);
        }
        let epoch = frame.get("env").and_then(|env| env.get("epoch"));
        let later = epoch
            .and_then(Value::as_u64)
            .is_some_and(|epoch| i64::try_from(epoch).is_ok_and(|epoch| epoch > row.epoch));
        Ok(crate::invites::rejoinable(&row) || later)
    }

    /// No pending join lapses while a Welcome waits, as for a locked keystore.
    /// Cleared once one is handled.
    fn note_welcome_waiting(&self) {
        let now = self.now_secs().to_string();
        if self.tx(|tx| kv::set(tx, WELCOME_WAITING, &now)).is_err() {
            tracing::warn!("welcome_waiting_unrecorded");
        }
    }

    /// The frame in hand is given up: a Welcome's group, whichever it is, takes
    /// nothing more from this connection.
    pub(super) fn welcome_given_up(&self) {
        self.outage.welcome_given_up(self.link.connections());
    }

    /// The message in hand found no room to be held for the join of `group_id`.
    pub(super) fn not_held(&self, group_id: &str) {
        self.outage.not_held(group_id, self.link.connections());
    }

    /// Whether an earlier message of `group_id` found none.
    pub(super) fn holds_no_more(&self, group_id: &str) -> bool {
        self.outage.holds_no_more(group_id)
    }

    /// `group_id` was joined: what has to come again is asked for.
    pub(super) fn joined_after_outage(&self, group_id: &str) {
        let (again, passed) = self.outage.joined(group_id, self.link.connections());
        if let Some(passed) = passed {
            // Told of, and it might fail for ever.
            let message = passed.get("env").unwrap_or(&passed);
            let sent = message.get("epoch").and_then(Value::as_u64);
            let joined = self.group_epoch(group_id);
            if sent.is_some_and(|sent| joined.is_some_and(|joined| sent < joined)) {
                self.send_ack(&envelope::msg_id(message));
            }
        }
        if again {
            self.not_caught_up();
            self.ask_reconnect();
        }
    }

    /// What tells of the first message that joining `group_id` again now loses
    /// ([`crate::welcome::JoinerHost::lost_by_join`]).
    ///
    /// # Errors
    ///
    /// The journal can't be read, or the Welcome in hand isn't known to stand
    /// in the group's line: it is set aside, and its line read again.
    pub(super) fn lost_by_join(
        &self,
        group_id: &str,
        env: &Value,
    ) -> Result<Option<Value>, Failure> {
        let key = envelope::journal_key(&envelope::inbox_sender(env), &envelope::msg_id(env));
        let pending = self.journal_pending().map_err(storage)?;
        if let Some(entry) = pending.iter().find(|e| e.welcome && e.key == key) {
            return Ok(lost_before(&entry.context));
        }
        let state = self.outage.state();
        let line = state.in_hand.line.as_ref();
        if line.is_some_and(|line| !line.known || line.group != group_id) {
            // The pending joins couldn't be read when it was put in a line, so
            // it hasn't waited for what came before it in the group's own.
            return Err(Failure {
                kind: Kind::WaitsUnbounded,
                group_id: None,
                reason: STORE_FAILS.into(),
            });
        }
        let passed = state.passed.get(group_id).cloned().flatten();
        drop(state);
        // What was held for a join that isn't finished yet could have been read
        // after it, and is older than the membership this one gives.
        let unfinished = |e: &&JournalEntry| e.welcome && b64(&e.group_id) == group_id;
        let held = match pending.iter().find(unfinished) {
            Some(entry) => {
                let since = self.core_epoch(&entry.group_id).map_err(storage)?;
                self.first_held(group_id, since).map(|(msg_id, epoch)| {
                    let env = json!({"group_id": group_id, "msg_id": msg_id, "epoch": epoch});
                    marker(&env, "application")
                })
            }
            None => None,
        };
        let sent = |lost: &Value| lost["epoch"].as_u64().unwrap_or(u64::MAX);
        Ok(passed.into_iter().chain(held).min_by_key(sent))
    }

    /// The epoch of the group `gid` in the core.
    fn core_epoch(&self, gid: &[u8]) -> Result<u64, String> {
        let databases = self.databases().ok_or("stopped")?;
        let core = databases
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let group = core.load_group(gid).map_err(|e| e.to_string())?;
        Ok(group.ok_or("no group")?.epoch())
    }

    /// `frame`'s handling ended with `failure`, which an outage may be
    /// behind ([`Node::judged`]).
    pub(super) fn note_outage(&self, frame: &Value, failure: &Failure) {
        if !failure.store_fails() {
            return;
        }
        *self.outage.connection() = Some(self.link.connections());
        if is_welcome(frame) {
            self.note_welcome_waiting();
        }
    }

    /// `frame`, which an outage left unhandled, is seen to: kept for a later
    /// try, or left to the relay if there is no room. `false` for one that is
    /// no message, the journal's replay: it is tried again in place.
    pub(super) fn keep_for_later(&self, frame: &Value, failure: &Failure) -> bool {
        let Some((group, key)) = subject(frame) else {
            return false;
        };
        let connections = self.link.connections();
        let marked = frame.get(CONNECTION_KEY).and_then(Value::as_u64);
        let mut frame = frame.clone();
        let own_step = text(&frame, "t") == Some(REPLAY_GROUP);
        if own_step {
            frame[UNFINISHED] = json!(!failure.store_fails());
        }
        let tries = self.outage.keep(
            (group, &key),
            &frame,
            marked.unwrap_or(connections),
            Moment::now(&self.timer),
            1,
        );
        self.not_caught_up();
        match tries {
            // Told once, as an outage is, also of what nothing serves yet: it
            // is a step of the node's own, and nobody can send any.
            Some(tries) if own_step && !failure.store_fails() => {
                let told = Failure {
                    kind: Kind::Transient,
                    group_id: failure.group_id.clone(),
                    reason: failure.reason.clone(),
                };
                let counted = group.map(|group| self.tell_unfinished(group, tries, &told));
                // Not stored, it counts in this run at least.
                if !matches!(counted, Some(Ok(()))) && tries == MAX_TRANSIENT_RETRIES {
                    self.tell_give_up(&told);
                }
            }
            Some(tries) if tries < MAX_TRANSIENT_RETRIES => {}
            Some(_) => self.tell_give_up(failure),
            None => {
                self.tell_give_up(failure);
                self.ask_reconnect();
            }
        }
        true
    }

    /// The first step of `group` in the journal couldn't be finished at its
    /// `tries`th try of this run, for `failure`: the human is told of it once,
    /// when it has been so for [`TOLD_AFTER`], however often the node is started
    /// meanwhile.
    fn tell_unfinished(&self, group: &str, tries: u32, failure: &Failure) -> Result<(), Failure> {
        let steps = self.journal_pending().map_err(|_| failure.clone())?;
        let step = steps.iter().find(|entry| b64(&entry.group_id) == group);
        let Some(step) = step.map(|entry| entry.key.as_bytes()) else {
            return Err(failure.clone());
        };
        let step = b64(&Sha256::digest(step));
        let key = unfinished_key(group);
        let read = |tx: &mut dyn Tx| kv::get(tx, &key);
        let kept: Option<String> = self.tx(read)?;
        // One that doesn't read, or is another step's, counts as none.
        let kept = kept.and_then(|kept| serde_json::from_str::<Unfinished>(&kept).ok());
        let mut kept = match kept.filter(|kept| kept.step == step) {
            Some(mut kept) => {
                let since = pause_after(tries.saturating_sub(1).max(1)).as_secs();
                kept.waited = kept.waited.saturating_add(since);
                kept
            }
            None => Unfinished {
                step,
                ..Unfinished::default()
            },
        };
        if !kept.told && kept.waited >= TOLD_AFTER {
            // Told before it is noted: the event is recorded once for the step.
            let cause = format!("{UNFINISHED_STEP}/{group}/{}", kept.step);
            kept.told = self.tell_given_up(failure, Some(&cause));
        }
        let kept = json!({"step": kept.step, "waited": kept.waited, "told": kept.told}).to_string();
        self.tx(|tx| kv::set(tx, &key, &kept))
    }

    /// The replay stopped at an entry of `group`, or for a database at the
    /// refused joins: they are tried again apart from the others.
    pub(super) fn keep_replay(&self, group: Option<&str>, failure: &Failure) {
        let frame = match group {
            Some(group) => json!({"t": REPLAY_GROUP, "group_id": group}),
            None => json!({"t": REPLAY_REFUSED}),
        };
        self.note_outage(&frame, failure);
        self.keep_for_later(&frame, failure);
    }

    /// Whether the entries of `group` are tried apart, after one failed for
    /// another reason than a database: a new connection changes nothing then.
    pub(super) fn replayed_apart(&self, group: &str) -> bool {
        self.outage
            .kept_replay(group, |k| k.frame[UNFINISHED] == json!(true))
    }

    /// Whether the try in hand of the entries of `group` counts as a handling:
    /// one in as many as a frame is tried in place ([`MAX_TRANSIENT_RETRIES`]).
    pub(super) fn counts_try(&self, group: &str) -> bool {
        self.outage
            .kept_replay(group, |k| k.tries % MAX_TRANSIENT_RETRIES == 0)
    }

    /// The journal's entries can't be read, whatever the reason: `failure` as
    /// one of a database, and nothing the relay sends is handled until they are.
    pub(super) fn entries_unread(&self, failure: Failure) -> Failure {
        self.outage.state().unread = true;
        Failure {
            kind: Kind::WaitsUnbounded,
            reason: STORE_FAILS.into(),
            ..failure
        }
    }

    /// The journal's entries were read. What this connection was refused
    /// meanwhile is asked for again.
    pub(super) fn entries_read(&self) {
        if self.outage.entries_read(self.link.connections()) {
            self.ask_reconnect();
        }
    }

    /// When the next frame kept for a later try is to be tried.
    pub(super) fn next_kept_try(&self) -> Option<SystemTime> {
        self.outage.next_try(self.link.connections())
    }

    /// The kept frame whose try is due, if one is.
    pub(super) fn kept_due(&self) -> Option<Value> {
        self.give_up_overdue();
        // Before the turns are told: in the line it was only named for, one
        // could wait for a group that is none of its own.
        self.line_up_unread();
        self.outage.due(self.timer.now(), self.link.connections())
    }

    /// The kept frames that are too old are tried no more. A group's message
    /// among them is lost: the group hears of it as of one that the relay's
    /// full queue dropped, unless it has passed the epoch of a commit or a
    /// proposal, which changes nothing any more.
    fn give_up_overdue(&self) {
        let now = self.timer.now();
        let believed = self.believes_clock();
        while let Some(frame) = self.outage.overdue(believed) {
            let Some((group, key)) = subject(&frame) else {
                return;
            };
            let env = &frame["env"];
            let kind = text(env, "kind").unwrap_or_default();
            tracing::warn!(group = %crate::log::hid_str(group), "kept_too_long");
            if let Some(group) = group {
                let epoch = env.get("epoch").and_then(Value::as_u64);
                let application = kind == "application";
                let passed = !application
                    && Dispatching::group_epoch(self, group)
                        .is_some_and(|now| epoch.is_some_and(|epoch| epoch < now));
                if !passed {
                    let lost = if application {
                        "application"
                    } else {
                        "handshake"
                    };
                    let marker = marker(env, lost);
                    self.outage.replace(group, &key, marker, now);
                    continue;
                }
            } else {
                let data = crate::json_object! { "reason": KEPT_TOO_LONG };
                if self
                    .emit_event(None, "processing_failed", None, &data)
                    .is_err()
                {
                    tracing::warn!("processing_failed_unrecorded");
                }
            }
            self.outage_settled(&frame);
        }
    }

    /// Whether the message `frame`, which failed for a database, is from before
    /// this instance's rejoin of its group: the new membership can't read it,
    /// however often it is tried. It is acked then, and holds nothing up. The
    /// human is told of the loss, unless that was done or the message is
    /// recorded. It waits as before while the loss can't be recorded, and if it
    /// is journalled, or that can't be read: the replay records it.
    pub(super) fn lost_to_a_rejoin(&self, frame: &Value) -> bool {
        let Some((group, _)) = group_message(frame) else {
            return false;
        };
        let lost = self.lose_to_a_rejoin(group, &frame["env"]);
        let lost = lost.unwrap_or(false);
        if lost {
            self.send_ack(&envelope::msg_id(&frame["env"]));
        }
        lost
    }

    fn lose_to_a_rejoin(&self, group: &str, env: &Value) -> Result<bool, Failure> {
        let Some((joined, told)) = self.outage.state().rejoined.get(group).copied() else {
            return Ok(false);
        };
        let sent = env.get("epoch").and_then(Value::as_u64);
        if sent.is_none_or(|sent| sent >= joined) || self.journal_entry(env)?.is_some() {
            return Ok(false);
        }
        let (sender, msg_id) = (envelope::inbox_sender(env), envelope::msg_id(env));
        let recorded = self.tx(|tx| crate::store::inbox::state(tx, &sender, &msg_id));
        // One that can't be looked up may be lost, so it is told of.
        let lost = !matches!(recorded, Ok(Some(_)));
        if lost && !told && text(env, "kind") == Some("application") {
            self.tell_rejoin_loss(group, joined, env)?;
        }
        Ok(true)
    }

    /// The human is told once that messages from before the rejoin of `group` in
    /// the epoch `joined` are lost: `lost`, an envelope or a marker, is the first.
    fn tell_rejoin_loss(&self, group: &str, joined: u64, lost: &Value) -> Result<(), Failure> {
        // The rejoin's own: a message told of after an earlier one may come
        // again, and its event would be no new one.
        let cause = format!("{REJOINED}/{group}/{joined}");
        self.transact(None, |t| {
            let data = crate::receive::gap(lost);
            t.emit(Some(group), "application_gap", Some(&cause), &data)?;
            t.stored(|tx| rejoin_loss_told(tx, group))
        })?;
        self.outage.rejoins_changed();
        Ok(())
    }

    /// [`Dispatching::marker_from_before`]. The relay takes a commit or a
    /// proposal only in the group's epoch, but a message also in the one before:
    /// a marker that names that epoch may be of a loss after the rejoin.
    pub(super) fn marker_from_before(&self, group: &str, frame: &Value) -> Result<bool, Failure> {
        let Some(epoch) = frame.get("epoch").and_then(Value::as_u64) else {
            return Ok(false);
        };
        let kept: Option<String> = self.tx(|tx| kv::get(tx, &rejoined_key(group)))?;
        let Some((joined, told)) = kept.as_deref().and_then(rejoin_of) else {
            return Ok(false);
        };
        let application = crate::receive::lost_application(frame);
        if epoch >= joined.saturating_sub(u64::from(application)) {
            return Ok(false);
        }
        if application && !told {
            self.tell_rejoin_loss(group, joined, frame)?;
        }
        Ok(true)
    }

    /// Reads which groups this instance rejoined, if that may have changed or
    /// couldn't be read before. It is read ahead of a message: while one
    /// fails, it may be that nothing can be read.
    pub(super) fn load_rejoins(&self) {
        if self.outage.rejoins_read.swap(true, Ordering::SeqCst) {
            return;
        }
        match self.tx(|tx| rejoins(tx)) {
            Ok(rejoined) => self.outage.state().rejoined = rejoined,
            Err(_) => self.outage.rejoins_changed(),
        }
    }

    /// Whether the group that `frame` tells of lost messages of can be read:
    /// if it can't, the loss would be acked without being told.
    pub(super) fn loss_can_be_told(&self, frame: &Value) -> Result<(), Failure> {
        if text(frame, "t") != Some("queue_overflow") {
            return Ok(());
        }
        let group = text(frame, "group_id").unwrap_or_default();
        self.tx(|tx| crate::store::groups::get(tx, group)).map(drop)
    }

    /// The handling of a frame panicked.
    pub(super) fn outage_panicked(&self) {
        self.outage.panicked(self.link.connections());
    }

    /// `frame` is done with: handled, or failed alone. What its group refused
    /// meanwhile is asked for again; if nothing was, and nothing else waits,
    /// the node is caught up again.
    pub(super) fn outage_settled(&self, frame: &Value) {
        let Some((group, key)) = subject(frame) else {
            return;
        };
        let connection = self.link.connections();
        if let Some(group) = group.filter(|_| text(frame, "t") == Some(REPLAY_GROUP)) {
            // Left there, it is no other step's.
            let _ = self.tx(|tx| kv::delete(tx, &unfinished_key(group)));
        }
        if self.outage.settled(group, &key, connection) {
            self.ask_reconnect();
        }
        if is_welcome(frame) && self.outage.a_welcome_waits() {
            self.note_welcome_waiting();
        }
        if self.drained() != connection {
            self.catch_up_again();
            self.wake_outbox();
        }
    }

    /// Caught up, if only what waited for a database stood in the way: the
    /// drain of this connection was handled to its end, nothing of it was
    /// given up for another reason, and nothing waits or was refused.
    pub(super) fn catch_up_again(&self) {
        let connection = self.link.connections();
        if self.drained() != connection && self.drain_ended() && self.outage.over(connection) {
            self.outage.told.store(false, Ordering::SeqCst);
            Dispatching::caught_up(self, connection);
            Node::wake_groups(self);
            Node::wake_mismatch_leaves(self);
        }
    }

    /// Whether the drain of this connection was handled to its end, and
    /// nothing of it was given up but for a database that fails.
    pub(super) fn drain_ended(&self) -> bool {
        let connection = self.link.connections();
        connection > 0
            && self.outage.drained.load(Ordering::SeqCst) == connection
            && self.gave_up_on() < connection
    }

    /// Whether messages wait for a database, or were refused behind one on
    /// this connection.
    pub(super) fn outage_waits(&self) -> bool {
        !self.outage.over(self.link.connections())
    }

    /// Whether the messages of `group_id` wait ([`Node::outage_waits`]).
    pub(super) fn group_waits(&self, group_id: &str) -> bool {
        self.outage.shuts(group_id, self.link.connections())
    }

    /// The drain of `connection` is over: whether messages waited behind one
    /// that didn't come again, so that they have to be delivered again.
    pub(super) fn outage_drained(&self, connection: u64) -> bool {
        self.outage.drained(connection)
    }

    /// Whether a frame of this connection failed for an outage.
    pub(super) fn outage_now(&self) -> bool {
        *self.outage.connection() == Some(self.link.connections())
    }

    /// Whether the human is told of a frame given up with `failure`: of an
    /// outage once, and of anything else each time.
    pub(super) fn tells_give_up(&self, failure: &Failure) -> bool {
        !failure.store_fails() || !self.outage.told.load(Ordering::SeqCst)
    }

    /// The human was told of a frame given up with `failure`.
    pub(super) fn told_give_up(&self, failure: &Failure) {
        if failure.store_fails() {
            self.outage.told.store(true, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests;
