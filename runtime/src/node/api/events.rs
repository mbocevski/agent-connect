//! `GET /v0/events` as JSON (`_events` without `Accept:
//! text/event-stream`, and the agent's `AgentApi.events`): the events after
//! `after`, at most [`PAGE`], with whether retention dropped some of them.
//!
//! The human reads every event by the table's `seq`, and reading them
//! without a group marks them read, so retention may drop the human's own.
//! The agent reads the events it may see by its own gap-free sequence, the
//! restricted tier's agent the tier's by the tier's: neither sees the
//! safety policy's events or the knocks, which never get their numbers.
//! The event stream (`text/event-stream`) is the SSE adapter's, not this.

use super::super::Node;
use super::{ApiError, Caller, refuse};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::events::{self, Event};

/// The most events one call answers (`Store.events`' `limit`).
pub(crate) const PAGE: i64 = 200;

/// The first character of each run of ten that Python's `int()` reads as
/// the digits 0 to 9 (`unicodedata.decimal`, Unicode 16.0, as Python 3.14
/// has it), in order; `runtime-events-route.json` pins it against Python's.
const DECIMAL_ZEROS: [u32; 76] = [
    0x30, 0x660, 0x6f0, 0x7c0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xbe6, 0xc66, 0xce6, 0xd66,
    0xde6, 0xe50, 0xed0, 0xf20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90,
    0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0, 0xff10,
    0x104a0, 0x10d30, 0x10d40, 0x11066, 0x110f0, 0x11136, 0x111d0, 0x112f0, 0x11450, 0x114d0,
    0x11650, 0x116c0, 0x116d0, 0x116da, 0x11730, 0x118e0, 0x11950, 0x11bf0, 0x11c50, 0x11d50,
    0x11da0, 0x11f50, 0x16130, 0x16a60, 0x16ac0, 0x16b50, 0x16d70, 0x1ccf0, 0x1d7ce, 0x1d7d8,
    0x1d7e2, 0x1d7ec, 0x1d7f6, 0x1e140, 0x1e2f0, 0x1e4f0, 0x1e5f1, 0x1e950, 0x1fbf0,
];

/// The digit Python's `int()` reads `c` as, if any.
fn decimal(c: char) -> Option<u32> {
    let c = u32::from(c);
    let run = DECIMAL_ZEROS.partition_point(|zero| *zero <= c);
    let zero = DECIMAL_ZEROS[run.checked_sub(1)?];
    (c - zero < 10).then_some(c - zero)
}

/// Whether `str.strip()` removes `c` (`str.isspace`).
fn space(c: char) -> bool {
    matches!(
        c,
        '\t'..='\r'
            | '\u{1c}'..=' '
            | '\u{85}'
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

/// What Python's `int()` makes of a string.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PyInt {
    /// An integer an `i64` holds.
    Int(i64),
    /// An integer past an `i64`: the store can't bind it.
    Huge,
    /// Not an integer: `int()` raises `ValueError`.
    Bad,
}

/// Whether Python's `int()` strips `c`: the spaces `str.isspace` knows,
/// but for `\x1c` to `\x1f`. `int()` reads a non-ASCII space as a space,
/// and an ASCII character as C's `isspace` does, which has none of those.
fn int_space(c: char) -> bool {
    space(c) && !('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python's `int(raw)`, base 10: spaces stripped ([`int_space`]), a sign,
/// then decimal digits of any script with single underscores between them.
pub(crate) fn py_int(raw: &str) -> PyInt {
    let s = raw.trim_matches(int_space);
    let (negative, digits) = match s.chars().next() {
        Some('-') => (true, &s[1..]),
        Some('+') => (false, &s[1..]),
        _ => (false, s),
    };
    let mut value: i128 = 0;
    let mut huge = false;
    let mut after_digit = false;
    for c in digits.chars() {
        if c == '_' && after_digit {
            after_digit = false;
            continue;
        }
        let Some(d) = decimal(c) else {
            return PyInt::Bad;
        };
        after_digit = true;
        match value
            .checked_mul(10)
            .and_then(|v| v.checked_add(i128::from(d)))
        {
            Some(v) => value = v,
            None => huge = true,
        }
    }
    if !after_digit {
        // Empty, a sign alone, or ending in an underscore.
        return PyInt::Bad;
    }
    if negative {
        value = -value;
    }
    match i64::try_from(value) {
        Ok(v) if !huge => PyInt::Int(v),
        _ => PyInt::Huge,
    }
}

/// Who reads the events.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Reader {
    /// The human: every event, by the table's `seq`.
    Human,
    /// The agent, by its own sequence.
    Agent,
    /// The restricted tier's agent, by the tier's sequence.
    Restricted,
}

/// What the route reads and writes of the store.
pub(crate) trait Feed {
    /// The events after `after` for `reader`, at most [`PAGE`].
    ///
    /// # Errors
    ///
    /// The store's.
    fn read(
        &mut self,
        reader: Reader,
        after: i64,
        group_id: Option<&str>,
    ) -> Result<Vec<Event>, StorageError>;
    /// The human has read every event up to `seq` (`events_read`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn mark_read(&mut self, seq: i64) -> Result<(), StorageError>;
    /// The last number retention dropped in `reader`'s sequence.
    ///
    /// # Errors
    ///
    /// The store's.
    fn purged(&mut self, reader: Reader) -> Result<i64, StorageError>;
}

impl Feed for &mut dyn Tx {
    fn read(
        &mut self,
        reader: Reader,
        after: i64,
        group_id: Option<&str>,
    ) -> Result<Vec<Event>, StorageError> {
        let tx: &dyn Tx = &**self;
        match reader {
            Reader::Human => events::all(tx, after, PAGE, group_id),
            Reader::Agent => events::agent(tx, after, PAGE, group_id),
            Reader::Restricted => events::restricted(tx, after, PAGE, group_id),
        }
    }

    fn mark_read(&mut self, seq: i64) -> Result<(), StorageError> {
        events::read(&mut **self, seq)
    }

    fn purged(&mut self, reader: Reader) -> Result<i64, StorageError> {
        let tx: &dyn Tx = &**self;
        match reader {
            Reader::Human => Ok(events::purged(tx)?.0),
            Reader::Agent => Ok(events::purged(tx)?.1),
            Reader::Restricted => events::restricted_purged(tx),
        }
    }
}

/// An event as the API answers it (`Store._event`), its keys in that order.
fn event_json(e: Event) -> Json {
    let opt = |s: Option<String>| s.map_or(Json::Null, Json::String);
    Json::Object(vec![
        ("seq".into(), Json::Number(e.seq.into())),
        ("group_id".into(), opt(e.group_id)),
        ("type".into(), Json::String(e.kind)),
        ("data".into(), e.data),
        ("at".into(), Json::Number(e.at.into())),
        ("event_id".into(), opt(e.event_id)),
    ])
}

/// The JSON answer for `reader` (`_events`, `AgentApi.events`): the events
/// after `after`, `gap` when retention dropped some of them, and the
/// lowest number it may have left. The human's read of every group marks
/// what it read.
///
/// # Errors
///
/// The store's.
pub(crate) fn answer(
    feed: &mut dyn Feed,
    reader: Reader,
    after: i64,
    group_id: Option<&str>,
) -> Result<Json, StorageError> {
    let rows = feed.read(reader, after, group_id)?;
    if let (Reader::Human, None, Some(last)) = (reader, group_id, rows.last()) {
        // Read: retention may drop the human's own events now.
        feed.mark_read(last.seq)?;
    }
    let purged = feed.purged(reader)?;
    Ok(Json::Object(vec![
        (
            "events".into(),
            Json::Array(rows.into_iter().map(event_json).collect()),
        ),
        ("gap".into(), Json::Bool(after < purged)),
        ("oldest_available".into(), Json::Number((purged + 1).into())),
    ]))
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `GET /v0/events` as JSON: the events after `after` (the query's,
    /// as Python's `int()` reads it; none or empty is 0) for the caller,
    /// only `group`'s when one is given and not empty.
    ///
    /// # Errors
    ///
    /// `400 bad_request` for an `after` that isn't an integer; `500
    /// internal` for one past what the store holds, or the store's failure.
    pub fn events(
        &self,
        caller: &Caller<'_>,
        after: Option<&str>,
        group: Option<&str>,
    ) -> Result<Json, ApiError> {
        let after = match after
            .filter(|a| !a.is_empty())
            .map_or(PyInt::Int(0), py_int)
        {
            PyInt::Int(after) => after,
            // `int()`'s ValueError, as the API's catch-all answers it.
            PyInt::Bad => return Err(refuse(400, "bad_request", "malformed request")),
            PyInt::Huge => return Err(super::internal("OverflowError")),
        };
        let group = group.filter(|g| !g.is_empty());
        let reader = match caller {
            Caller::Human(_) => Reader::Human,
            Caller::Agent => Reader::Agent,
            Caller::Restricted => Reader::Restricted,
        };
        self.api_tx(|mut tx| answer(&mut tx, reader, after, group))
    }
}

#[cfg(test)]
mod tests;
