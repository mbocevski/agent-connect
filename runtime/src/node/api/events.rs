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

#[cfg(any(test, not(feature = "native")))]
mod asks;

#[cfg(any(test, not(feature = "native")))]
use std::sync::atomic::{AtomicI64, Ordering};

use super::super::Node;
use super::{ApiError, Caller, refuse};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::events::{self, Event};

/// The most events one call answers (`Store.events`' `limit`).
pub(crate) const PAGE: i64 = 200;

/// What the `after` query makes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum After {
    /// An integer an `i64` holds.
    Int(i64),
    /// An integer past an `i64`, which no cursor is.
    Huge,
    /// Not an integer this route reads.
    Bad,
}

/// The `after` query, read strictly: ASCII digits, an optional `+` or `-`
/// before them, and around them only the spaces C's `isspace` knows (tab,
/// line feed, vertical tab, form feed, carriage return and space). Python's
/// `int()` reads the same strings the same way, a negative cursor included,
/// but also takes underscores between digits, other scripts' digits and
/// non-ASCII spaces: those are refused here, as a client sends none of
/// them, and reading them would tie the route to a Python version's
/// Unicode tables.
pub(crate) fn cursor(raw: &str) -> After {
    let s = raw.trim_matches([' ', '\t', '\n', '\u{b}', '\u{c}', '\r']);
    let (negative, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return After::Bad;
    }
    digits.parse::<i128>().map_or(After::Huge, |v| {
        let v = if negative { -v } else { v };
        i64::try_from(v).map_or(After::Huge, After::Int)
    })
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
        ("data".into(), crate::names::enrich_event_data(&e.data)),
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
    Ok(page(rows, after, purged))
}

/// `rows` as the route answers them, for a reader at `after` whose events up
/// to `purged` are gone.
fn page(rows: Vec<Event>, after: i64, purged: i64) -> Json {
    Json::Object(vec![
        (
            "events".into(),
            Json::Array(rows.into_iter().map(event_json).collect()),
        ),
        ("gap".into(), Json::Bool(after < purged)),
        ("oldest_available".into(), Json::Number((purged + 1).into())),
    ])
}

/// How far the human's handle in a browser was told of events
/// ([`Node::persons_events`]): the greatest `read_to` it was given. It goes
/// with the handle, so the first call after a restart marks nothing.
#[cfg(any(test, not(feature = "native")))]
#[derive(Debug, Default)]
pub struct PersonsReading {
    told: AtomicI64,
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `GET /v0/events` as JSON: the events after `after` (the query's,
    /// read strictly: ASCII digits, a sign, and C's spaces around them;
    /// none or empty is 0) for the caller,
    /// only `group`'s when one is given and not empty.
    ///
    /// # Errors
    ///
    /// `400 bad_request` for an `after` that isn't an integer, or is one
    /// past an `i64`; `500 internal` for the store's failure.
    pub fn events(
        &self,
        caller: &Caller<'_>,
        after: Option<&str>,
        group: Option<&str>,
    ) -> Result<Json, ApiError> {
        let after = match after
            .filter(|a| !a.is_empty())
            .map_or(After::Int(0), cursor)
        {
            After::Int(after) => after,
            // As the API's catch-all answers `int()`'s ValueError. A cursor
            // past an `i64` is the client's too: never a 500, where the
            // Python's store raises on binding it.
            After::Bad | After::Huge => {
                return Err(refuse(400, "bad_request", "malformed request"));
            }
        };
        let group = group.filter(|g| !g.is_empty());
        let reader = match caller {
            Caller::Human(_) => Reader::Human,
            Caller::Agent => Reader::Agent,
            Caller::Restricted => Reader::Restricted,
        };
        self.api_tx(|mut tx| answer(&mut tx, reader, after, group))
    }

    /// `GET /v0/events` for the human's handle in a browser (ADR-011 §7):
    /// the events of [`crate::emit::BROWSER_EVENTS`] after `after`, as
    /// [`Node::events`] answers, and `read_to`: how far it read, also past
    /// events of other kinds. That is the next `after`, so nobody reads
    /// those again each time. `gap` is about every event, as there: it may be
    /// one of those that went. `more` says that there are notices beyond this
    /// page's. `asks` is what waits for the person's answer now, whatever
    /// `after` is, and `asks_cut` whether some of it was left out
    /// ([`asks`](mod@asks)); neither changes `read_to` or marks anything.
    ///
    /// What the caller goes on from it has had, so that is marked read, the
    /// kinds it isn't shown too, and retention may take it. But never past
    /// what `handle` was told of: an `after` far ahead would mark events that
    /// are still to come, and nobody would ever see them.
    ///
    /// # Errors
    ///
    /// As [`Node::events`], and as a call through the router if a database
    /// fails: `503 database_unusable`, told as there.
    #[cfg(any(test, not(feature = "native")))]
    pub fn persons_events(
        &self,
        _human: &crate::tokens::Human<'_>,
        after: Option<&str>,
        handle: &PersonsReading,
    ) -> Result<Json, ApiError> {
        let After::Int(after) = after
            .filter(|a| !a.is_empty())
            .map_or(After::Int(0), cursor)
        else {
            return Err(refuse(400, "bad_request", "malformed request"));
        };
        let had = after.min(handle.told.load(Ordering::SeqCst));
        let (outcome, now) = (self.outcome(), self.now_secs());
        let (page, read_to) = self
            .api_tx(|tx| {
                events::read(&mut *tx, had)?;
                // One past the page, to say whether there are more.
                let kinds = &crate::emit::BROWSER_EVENTS;
                let mut rows = events::of_kinds(&*tx, after, PAGE + 1, kinds)?;
                let more = i64::try_from(rows.len()).is_ok_and(|n| n > PAGE);
                if more {
                    rows.pop();
                }
                let purged = events::purged(&*tx)?.0;
                // Only what is or was there, never the caller's own `after`.
                let read_to = match rows.last() {
                    Some(last) if i64::try_from(rows.len()) == Ok(PAGE) => last.seq,
                    _ => events::newest(&*tx)?.max(purged),
                };
                let (asks, cut) = asks::asks(&*tx, now)?;
                let mut page = page(rows, after, purged);
                if let Json::Object(fields) = &mut page {
                    fields.push(("read_to".into(), Json::Number(read_to.into())));
                    fields.push(("more".into(), Json::Bool(more)));
                    fields.push(("asks".into(), Json::Array(asks)));
                    fields.push(("asks_cut".into(), Json::Bool(cut)));
                }
                Ok((page, read_to))
            })
            .map_err(|e| {
                let e = outcome.of(e, true);
                if e.code == "database_unusable" {
                    self.tell_unusable();
                }
                e
            })?;
        handle.told.fetch_max(read_to, Ordering::SeqCst);
        Ok(page)
    }

    /// Whether `caller` may stream `group`'s items (`ApiServer._events`):
    /// a group the node has, and, for the restricted tier's token, one of
    /// the tier's; for the agent's, one not hidden from it (an approved
    /// knock's group before the knocker is in, a tier group).
    ///
    /// # Errors
    ///
    /// 404 `not_found` for any other, as for an unknown one; 500
    /// `internal` when the store fails.
    pub fn stream_group(&self, caller: &Caller<'_>, group: &str) -> Result<(), ApiError> {
        use crate::emit::Recording as _;
        let known = self
            .api_tx(|tx| crate::store::groups::get(&*tx, group))?
            .is_some();
        let failed = |f: crate::inbound::Failure| super::internal(&f.reason);
        let shown = known
            && match caller {
                Caller::Restricted => self.visible_to_restricted(group).map_err(failed)?,
                Caller::Agent => !self.hidden_from_agent(Some(group)).map_err(failed)?,
                Caller::Human(_) => true,
            };
        if shown {
            Ok(())
        } else {
            Err(refuse(404, "not_found", "no such group"))
        }
    }
}

#[cfg(test)]
mod tests;
