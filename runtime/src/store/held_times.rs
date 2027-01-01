//! How long a held message has waited, whatever the clock did meanwhile.
//!
//! A held message is stored with the clock's time and the end of its window. If
//! the clock is wrong at either, the window ends too early, and the content is
//! gone, or too late. So the seconds that the runtime has been running are
//! counted ([`Timer::running`](crate::platform::Timer::running)), and each held
//! message notes where the count was when it was held. Its age is that
//! count's, or what [`trusted`](super::trusted) says if that is more
//! ([`end`]).
//!
//! While the clock isn't believed, the count stands still when the runtime is
//! off, and neither is more than the true age. So a message is kept until then,
//! but it can't be approved once its window has passed by the clock ([`unsure`]):
//! nobody knows which of the two is right. While it is believed, the time off or
//! asleep is in the count.
//!
//! A message held while the clock was ahead is younger by the right clock than it
//! is, so then the clock can't tell that its window has passed. For such a one a
//! second count is asked, which is never less than what has passed
//! ([`Ran::most`]): it takes every step forward of the clock for time that was off. If the clock is
//! back at a start, the time off can't be told, and it takes any window for passed.
//!
//! A note or a count that is lost or can't be read starts again from zero. That
//! keeps a message longer; what can be approved is still bounded by the clock.

use std::collections::BTreeMap;

use super::held::HeldRow;
use super::trusted::{ADJUST_SECS, Trusted};
use super::{kv, t, text};
use crate::platform::{SqlValue, StorageError, Tx};

/// The `kv` key of the count.
const RAN: &str = "held-ran";
/// The `kv` keys of the notes: this, and the hold's id.
const FROM: &str = "held-from:";
/// The first text after every key that begins with [`FROM`].
const PAST: &str = "held-from;";

/// Longer than any window can be set.
const UNKNOWN_SECS: i64 = 366 * 86_400;

/// The seconds counted: what has passed lies between the two.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ran {
    /// What has run, and the time off while the clock is believed.
    pub least: i64,
    /// What has run, and every step forward of the clock.
    pub most: i64,
}

impl Ran {
    /// With the clock and what has run gone from `before` to `next`, its
    /// [`Trusted::step`] after `secs` more seconds.
    #[must_use]
    pub fn after(self, before: Trusted, next: Trusted, secs: i64) -> Self {
        Self {
            least: self.least.saturating_add(before.passed(next, secs)),
            most: self.most.saturating_add(before.passed_at_most(next, secs)),
        }
    }

    /// With a time off that nobody can tell.
    #[must_use]
    pub const fn after_unknown(self) -> Self {
        Self {
            most: self.most.saturating_add(UNKNOWN_SECS),
            ..self
        }
    }
}

/// A held message's note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Note {
    /// The count when it was held.
    from: Ran,
    /// Whether the clock has been seen before the time it was held at.
    behind: bool,
}

/// What the age of a held message goes by.
#[derive(Clone, Copy, Debug)]
pub struct Times {
    /// The clock.
    pub now: i64,
    /// How far it is believed, at `now`.
    pub trusted: Trusted,
    /// The seconds counted until `now`.
    pub ran: Ran,
}

fn ran_in(kept: &str) -> Option<Ran> {
    let (least, most) = kept.split_once('/')?;
    Some(Ran {
        least: least.parse().ok()?,
        most: most.parse().ok()?,
    })
}

impl Note {
    /// `behind`: whether the clock is before the message's time now.
    const fn new(from: Ran, behind: bool) -> Self {
        Self { from, behind }
    }

    fn read(v: &SqlValue) -> Option<Self> {
        let kept = text(v, "kv.value").ok()?;
        let (from, behind) = match kept.strip_suffix('<') {
            Some(from) => (from, true),
            None => (kept.as_str(), false),
        };
        Some(Self {
            from: ran_in(from)?,
            behind,
        })
    }

    /// Whether it can be right, `ran` being the count.
    const fn fits(self, ran: Ran) -> bool {
        self.from.least <= ran.least && self.from.most <= ran.most
    }

    fn save(self, tx: &mut dyn Tx, hold_id: &str) -> Result<(), StorageError> {
        let Ran { least, most } = self.from;
        let behind = if self.behind { "<" } else { "" };
        kv::set(
            tx,
            &format!("{FROM}{hold_id}"),
            &format!("{least}/{most}{behind}"),
        )
    }
}

/// Whether the clock at `now` is before `created_at`, by more than it is
/// corrected in passing.
const fn is_behind(now: i64, created_at: i64) -> bool {
    now < created_at.saturating_sub(ADJUST_SECS)
}

/// The count as it was last stored, and the clock then; 0 for none, and for one
/// that can't be read.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn stored(tx: &dyn Tx) -> Result<(Ran, Option<i64>), StorageError> {
    let rows = tx.query("SELECT value FROM kv WHERE key = ?", &[t(RAN)])?;
    let read = |v: &SqlValue| {
        let kept = text(v, "kv.value").ok()?;
        let (ran, clock) = kept.split_once('@')?;
        Some((ran_in(ran)?, Some(clock.parse().ok()?)))
    };
    Ok(rows
        .first()
        .and_then(|r| read(&r[0]))
        .unwrap_or((Ran::default(), None)))
}

fn store(tx: &mut dyn Tx, ran: Ran, now: i64) -> Result<(), StorageError> {
    let Ran { least, most } = ran;
    kv::set(tx, RAN, &format!("{least}/{most}@{now}"))
}

fn notes(tx: &dyn Tx) -> Result<BTreeMap<String, Option<Note>>, StorageError> {
    let rows = tx.query(
        "SELECT key, value FROM kv WHERE key >= ? AND key < ?",
        &[t(FROM), t(PAST)],
    )?;
    rows.iter()
        .map(|r| {
            let key = text(&r[0], "kv.key")?;
            Ok((key[FROM.len()..].to_owned(), Note::read(&r[1])))
        })
        .collect()
}

fn noted(tx: &dyn Tx, hold_id: &str) -> Result<Option<Note>, StorageError> {
    let rows = tx.query(
        "SELECT value FROM kv WHERE key = ?",
        &[t(&format!("{FROM}{hold_id}"))],
    )?;
    Ok(rows.first().and_then(|r| Note::read(&r[0])))
}

/// Note that `hold_id` is held at `now`, `ran` being the count. Holding the same
/// message again changes nothing.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn note(tx: &mut dyn Tx, hold_id: &str, ran: Ran, now: i64) -> Result<(), StorageError> {
    let key = format!("{FROM}{hold_id}");
    let kept = tx.query("SELECT 1 FROM kv WHERE key = ?", &[t(&key)])?;
    if !kept.is_empty() {
        return Ok(());
    }
    store(tx, ran, now)?;
    Note::new(ran, false).save(tx, hold_id)
}

/// Note that `hold_id`, held before, counts as held at `now`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn note_again(tx: &mut dyn Tx, hold_id: &str, ran: Ran, now: i64) -> Result<(), StorageError> {
    kv::delete(tx, &format!("{FROM}{hold_id}"))?;
    note(tx, hold_id, ran, now)
}

/// Note `item` anew, as held now, if its note is lost or can't be right.
/// Whoever approves a message does this first, so that a window can't start
/// again at every look: if the note can't be stored, neither can the approval.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn renote(tx: &mut dyn Tx, item: &HeldRow, times: &Times) -> Result<(), StorageError> {
    let Times { now, ran, .. } = *times;
    if noted(&*tx, &item.hold_id)?.is_some_and(|note| note.fits(ran)) {
        return Ok(());
    }
    Note::new(ran, is_behind(now, item.created_at)).save(tx, &item.hold_id)
}

/// Store the count, `ran` at `now`, while a message is held. A note goes with its
/// message; a message without one, or with one that can't be right, gets it now.
/// One whose time the clock is seen before gets that noted.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn count(tx: &mut dyn Tx, ran: Ran, now: i64) -> Result<(), StorageError> {
    let mut held = BTreeMap::new();
    for r in tx.query(
        "SELECT hold_id, created_at FROM held WHERE status = 'pending'",
        &[],
    )? {
        // One whose id or time can't be read can't be decided either.
        if let (Ok(hold_id), SqlValue::Integer(at)) = (text(&r[0], "held.hold_id"), &r[1]) {
            held.insert(hold_id, is_behind(now, *at));
        }
    }
    let notes = notes(&*tx)?;
    for gone in notes.keys().filter(|id| !held.contains_key(*id)) {
        kv::delete(tx, &format!("{FROM}{gone}"))?;
    }
    for (hold_id, behind) in &held {
        let kept = notes.get(hold_id).copied().flatten();
        let note = kept
            .filter(|n| n.fits(ran))
            .unwrap_or(Note::new(ran, *behind));
        let note = Note {
            behind: note.behind || *behind,
            ..note
        };
        if kept != Some(note) {
            note.save(tx, hold_id)?;
        }
    }
    if held.is_empty() {
        return Ok(());
    }
    let (before, clock) = stored(&*tx)?;
    // Also when the clock alone was set: the time off is told by it.
    let set = clock.is_none_or(|c| c.abs_diff(now) > ADJUST_SECS.unsigned_abs());
    if before != ran || set {
        store(tx, ran, now)?;
    }
    Ok(())
}

/// When the window of `item`, a pending one, ends by the clock as it is now:
/// once the message has waited for as long as its window is. The one rule for
/// what is shown and dropped, and nothing past it is approved.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn end(tx: &dyn Tx, item: &HeldRow, times: &Times) -> Result<i64, StorageError> {
    let Times { now, trusted, ran } = *times;
    let window = window(item);
    let from = noted(tx, &item.hold_id)?.map_or(ran, |note| note.from);
    let counted = ran.least.saturating_sub(from.least).max(0);
    let told = trusted.at.saturating_sub(item.created_at);
    if !trusted.waits() && told >= 0 && counted <= told.saturating_add(ADJUST_SECS) {
        return Ok(item.expires_at);
    }
    let left = window.saturating_sub(counted.max(told));
    Ok(now.saturating_add(left))
}

/// Whether nobody knows if the window of `item` has passed: it has by the clock,
/// which isn't believed, or the clock was ahead when it was held and it may have
/// ([`Ran::most`]). `item` is as it is stored. Such a message is kept, and not
/// approved.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn unsure(tx: &dyn Tx, item: &HeldRow, times: &Times) -> Result<bool, StorageError> {
    let Times { now, trusted, ran } = *times;
    if trusted.waits() && now >= item.expires_at {
        return Ok(true);
    }
    let note = noted(tx, &item.hold_id)?.unwrap_or(Note::new(ran, false));
    let at_most = ran.most.saturating_sub(note.from.most);
    Ok((note.behind || is_behind(now, item.created_at)) && at_most >= window(item))
}

fn window(item: &HeldRow) -> i64 {
    item.expires_at.saturating_sub(item.created_at).max(0)
}
