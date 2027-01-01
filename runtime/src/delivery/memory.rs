//! The boundary's stand-in engine (ADR-011 phase 2a): an inbox in memory,
//! and a [`Host`] over it that answers what the Rust engine will answer
//! once it is assembled. The Python hosts drive it through core-py's
//! `Runtime` (spike A's boundary), and the runner's tests drive it here.
//!
//! **Its fixed answers**, all in [`MemoryHost`]'s [`Host`] impl, which the
//! real engine replaces:
//!
//! - every adapter of the runtime is listed for every group, and runs;
//! - no group is gated (SPEC §10.4), a restricted tier's, or held;
//! - no sender's connection is ending (a connection ends through
//!   [`Inbox::end_connection`] instead, which drops its rows);
//! - every sender has the default trust (unverified, no rule's anchor) and
//!   no member record, and no message triggers a particular adapter;
//! - there is no relay to ack, no event to record and no pending limit.
//!
//! A row's delivery has `Delivery.to_json`'s shape; its body carries the
//! row's `seq` and the payload it was received with ([`parts`] reads them
//! back for the adapter).

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentconnect_core::clock::Clock;

use super::{Gate, Handlers, lock};
use crate::deliver::{Checked, Cursors, Handed, Host, Member, Row};
use crate::inbound::{BoxFuture, Failure};
use crate::json_object;
use crate::platform::Timer;
use crate::pyjson::Json;

/// Recorded for an adapter that took a row: `ack`, or `drop` when the
/// adapter refused it for good.
pub type Took = &'static str;

/// One row of the inbox.
#[derive(Clone)]
struct MemRow {
    seq: i64,
    group: String,
    sender: String,
    msg_id: String,
    payload: String,
    /// Its sender's connection ended: never handed over.
    dropped: bool,
    /// The adapters that took it, in order.
    took: Vec<(String, Took)>,
}

crate::redact::redacting_debug!(MemRow {
    shown: [seq, group, sender, msg_id, dropped, took],
    hidden: [payload],
});

/// The inbox, in memory, in arrival order.
#[derive(Default)]
pub struct Inbox {
    rows: Mutex<Vec<MemRow>>,
    next_seq: AtomicI64,
    /// Run on the first read that finds rows (tests only: a close racing a
    /// worker's read).
    #[cfg(test)]
    pub(crate) on_read: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    pub(crate) fired: std::sync::atomic::AtomicBool,
    /// Reads that fail before the next succeeds (tests only: a store
    /// failure).
    #[cfg(test)]
    pub(crate) failing_reads: std::sync::atomic::AtomicUsize,
    /// Reads of the pending groups that fail first (tests only).
    #[cfg(test)]
    pub(crate) failing_group_reads: std::sync::atomic::AtomicUsize,
    /// Holds a worker's last read (tests only).
    #[cfg(test)]
    pub(crate) last_read: crate::runner::last_read::LastRead,
}

impl std::fmt::Debug for Inbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Inbox")
    }
}

fn s(v: &str) -> Json {
    Json::String(v.to_owned())
}

impl MemRow {
    fn pending(&self, adapters: usize) -> bool {
        !self.dropped && self.took.len() < adapters
    }

    fn took_by(&self, adapter: &str) -> bool {
        self.took.iter().any(|(a, _)| a == adapter)
    }

    /// `Delivery.to_json`'s shape, with the stand-in's defaults.
    fn delivery(&self) -> Json {
        let obj = |m: Vec<(&str, Json)>| {
            Json::Object(m.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
        };
        obj(vec![
            ("group_id", s(&self.group)),
            ("msg_id", s(&self.msg_id)),
            ("kind", s("a2a.message")),
            (
                "body",
                obj(vec![
                    ("seq", Json::Number(self.seq.into())),
                    ("payload", s(&self.payload)),
                ]),
            ),
            (
                "sender",
                obj(vec![
                    ("identity", s(&self.sender)),
                    ("instance_id", s("")),
                    ("display_name", Json::Null),
                    ("verified", Json::Bool(false)),
                    ("trust", s("unverified")),
                    ("anchor", Json::Null),
                    ("new_since_verified", Json::Bool(false)),
                    (
                        "short_id",
                        s(&crate::names::identity_short_id(&self.sender).unwrap_or_default()),
                    ),
                ]),
            ),
            ("to", Json::Array(Vec::new())),
            ("addressed_to_me", Json::Bool(false)),
            ("scope", s("")),
            ("trust_state", obj(Vec::new())),
            ("origin", s("")),
            ("hop", Json::Number(0.into())),
            ("inner", obj(Vec::new())),
            ("untrusted", Json::Bool(true)),
            ("frame_text", Json::Bool(true)),
            ("tier", Json::Null),
        ])
    }
}

/// What the adapter gets of a stand-in delivery: its `seq`, group, sender,
/// msg id and payload.
#[must_use]
pub fn parts(delivery: &Json) -> Option<(i64, &str, &str, &str, &str)> {
    fn text(j: Option<&Json>) -> Option<&str> {
        match j {
            Some(Json::String(s)) => Some(s.as_str()),
            _ => None,
        }
    }
    let body = delivery.get("body")?;
    let Some(Json::Number(seq)) = body.get("seq") else {
        return None;
    };
    Some((
        seq.as_i64()?,
        text(delivery.get("group_id"))?,
        text(delivery.get("sender")?.get("identity"))?,
        text(delivery.get("msg_id"))?,
        text(body.get("payload"))?,
    ))
}

impl Inbox {
    /// A message received in `group` from `sender`: pending for every
    /// adapter. Its place in the inbox.
    pub fn receive(&self, group: &str, sender: &str, msg_id: &str, payload: &str) -> i64 {
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst) + 1;
        lock(&self.rows).push(MemRow {
            seq,
            group: group.to_owned(),
            sender: sender.to_owned(),
            msg_id: msg_id.to_owned(),
            payload: payload.to_owned(),
            dropped: false,
            took: Vec::new(),
        });
        seq
    }

    /// Rows not yet taken by every one of `adapters`, nor dropped.
    #[must_use]
    pub fn pending_count(&self, adapters: usize) -> usize {
        lock(&self.rows)
            .iter()
            .filter(|r| r.pending(adapters))
            .count()
    }

    /// Whether row `seq` is still in the inbox, not dropped: the check a
    /// hand-over starts with (spike A, rule 3).
    #[must_use]
    pub fn still_pending(&self, seq: i64) -> bool {
        lock(&self.rows).iter().any(|r| r.seq == seq && !r.dropped)
    }

    /// What each adapter made of each row, `(msg_id, adapter, took)`, in
    /// the inbox's order and by adapter name within a row.
    #[must_use]
    pub fn taken(&self) -> Vec<(String, String, Took)> {
        let mut out = Vec::new();
        for row in lock(&self.rows).iter() {
            let mut took = row.took.clone();
            took.sort_by(|a, b| a.0.cmp(&b.0));
            for (adapter, what) in took {
                out.push((row.msg_id.clone(), adapter, what));
            }
        }
        out
    }

    /// `adapter` refused row `seq` for good: it counts as taken, as
    /// `drop`. The runner records it as acked after.
    pub fn record_drop(&self, seq: i64, adapter: &str) {
        if let Some(row) = lock(&self.rows).iter_mut().find(|r| r.seq == seq)
            && !row.took_by(adapter)
        {
            row.took.push((adapter.to_owned(), "drop"));
        }
    }

    /// The end of `identity`'s connection to `group`: its rows no adapter
    /// took yet are dropped. Their msg ids.
    pub fn end_connection(&self, group: &str, identity: &str) -> Vec<String> {
        lock(&self.rows)
            .iter_mut()
            .filter(|r| r.group == group && r.sender == identity && !r.dropped && r.took.is_empty())
            .map(|r| {
                r.dropped = true;
                r.msg_id.clone()
            })
            .collect()
    }
}

/// The stand-in engine over an [`Inbox`]: every hand-over goes through
/// the adapters' [`Handlers`].
pub struct MemoryHost<C, T> {
    inbox: Arc<Inbox>,
    handlers: Vec<Arc<Handlers<C, T>>>,
    gate: Arc<Gate<C, T>>,
    cursors: Cursors,
}

impl<C, T> std::fmt::Debug for MemoryHost<C, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemoryHost")
    }
}

impl<C: Clock, T: Timer> MemoryHost<C, T> {
    /// The stand-in over `inbox`, handing over through `handlers`.
    #[must_use]
    pub fn new(
        inbox: Arc<Inbox>,
        handlers: Vec<Arc<Handlers<C, T>>>,
        gate: Arc<Gate<C, T>>,
    ) -> Self {
        Self {
            inbox,
            handlers,
            gate,
            cursors: Cursors::default(),
        }
    }

    fn names(&self) -> Vec<String> {
        self.handlers.iter().map(|h| h.name().to_owned()).collect()
    }
}

/// One of the failures the test asked for, if any are left.
#[cfg(test)]
fn take_one(failing: &std::sync::atomic::AtomicUsize) -> bool {
    failing
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
}

#[cfg(test)]
fn store_failed() -> Failure {
    Failure {
        kind: crate::inbound::Kind::Transient,
        group_id: None,
        reason: "the store failed".into(),
    }
}

#[allow(clippy::unnecessary_wraps)] // the trait's answers
fn ok<V>(v: V) -> Result<V, Failure> {
    Ok(v)
}

impl<C, T> Host for MemoryHost<C, T>
where
    C: Clock + Send + Sync,
    T: Timer,
{
    fn now(&self) -> i64 {
        i64::try_from(self.gate.clock.unix_millis() / 1000).unwrap_or(i64::MAX)
    }

    fn me(&self) -> &'static str {
        ""
    }

    fn cursors(&self) -> &Cursors {
        &self.cursors
    }

    fn pending_groups(&self) -> Result<Vec<String>, Failure> {
        #[cfg(test)]
        if take_one(&self.inbox.failing_group_reads) {
            return Err(store_failed());
        }
        #[cfg(test)]
        self.inbox.last_read.look();
        let adapters = self.handlers.len();
        let mut groups: Vec<String> = Vec::new();
        for row in lock(&self.inbox.rows)
            .iter()
            .filter(|r| r.pending(adapters))
        {
            if !groups.contains(&row.group) {
                groups.push(row.group.clone());
            }
        }
        ok(groups)
    }

    fn pending(
        &self,
        group: &str,
        limit: i64,
        adapter: Option<&str>,
        after: i64,
    ) -> Result<Vec<Row>, Failure> {
        #[cfg(test)]
        if take_one(&self.inbox.failing_reads) {
            return Err(store_failed());
        }
        let adapters = self.handlers.len();
        let rows: Vec<Row> = lock(&self.inbox.rows)
            .iter()
            .filter(|r| {
                r.group == group
                    && r.pending(adapters)
                    && r.seq > after
                    && adapter.is_none_or(|a| !r.took_by(a))
            })
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(|r| Row {
                seq: r.seq,
                sender: String::new(),
                msg_id: r.msg_id.clone(),
                group_id: Some(r.group.clone()),
                delivery: Some(r.delivery()),
            })
            .collect();
        #[cfg(test)]
        if !rows.is_empty()
            && !self.inbox.fired.swap(true, Ordering::SeqCst)
            && let Some(on_read) = self.inbox.on_read.get()
        {
            on_read();
        }
        #[cfg(test)]
        if rows.is_empty() {
            self.inbox.last_read.empty();
        }
        ok(rows)
    }

    fn row_state(&self, seq: i64) -> Result<Option<String>, Failure> {
        let adapters = self.handlers.len();
        let rows = lock(&self.inbox.rows);
        ok(rows.iter().find(|r| r.seq == seq).map(|r| {
            if r.dropped {
                "dropped"
            } else if r.pending(adapters) {
                "pending"
            } else {
                "done"
            }
            .to_owned()
        }))
    }

    fn pending_load(&self, _: &str) -> Result<(i64, Option<i64>), Failure> {
        ok((0, None)) // no pending limit
    }

    fn delivered_to(&self, seq: i64, adapter: &str) -> Result<bool, Failure> {
        let rows = lock(&self.inbox.rows);
        ok(rows.iter().any(|r| r.seq == seq && r.took_by(adapter)))
    }

    fn take_unacked(&self, _: &str, _: bool) -> Result<Vec<String>, Failure> {
        ok(Vec::new()) // no relay
    }

    fn settle(&self, _: &str, _: &[String]) -> Result<i64, Failure> {
        ok(0) // the adapter list never changes
    }

    fn mark_delivered(&self, seq: i64, adapter: &str, names: &[String]) -> Result<bool, Failure> {
        let adapters = self.handlers.len();
        let mut rows = lock(&self.inbox.rows);
        let Some(row) = rows.iter_mut().find(|r| r.seq == seq) else {
            return ok(false);
        };
        if !row.pending(adapters) {
            return ok(false);
        }
        if !row.took_by(adapter) {
            row.took.push((adapter.to_owned(), "ack"));
        }
        ok(names.iter().all(|n| row.took_by(n)))
    }

    fn flags(&self, _: &str) -> Result<Option<Json>, Failure> {
        ok(None)
    }

    fn set_flags_and_record(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &Json,
    ) -> Result<Option<Json>, Failure> {
        ok(None) // no event to record
    }

    fn drop_ending(
        &self,
        _: i64,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: usize,
    ) -> Result<(), Failure> {
        ok(()) // no connection is ending here
    }

    fn hold_if_gone(&self, _: &str, _: &Row) -> Result<Checked, Failure> {
        ok(Checked::Passes) // no group of this host asks for verified members
    }

    fn put_card(
        &self,
        _: &str,
        _: &crate::admissions::Instance,
        _: i64,
        _: &Json,
    ) -> Result<bool, Failure> {
        ok(false)
    }

    fn set_display_name(&self, _: &str, _: &str, _: &str) -> Result<(), Failure> {
        ok(())
    }

    fn adapter_names(&self, _: &str) -> Result<Vec<String>, Failure> {
        ok(self.names()) // every adapter, for every group
    }

    fn unavailable(&self, _: &str) -> Result<Option<Vec<String>>, Failure> {
        ok(None) // every listed adapter runs
    }

    fn gated(&self, _: &str) -> Result<bool, Failure> {
        ok(false) // never gated
    }

    fn ending(&self, _: &str, _: &str, _: &str) -> Result<bool, Failure> {
        ok(false)
    }

    fn view(&self, group: &str) -> Result<Option<Json>, Failure> {
        ok(Some(json_object! {"group_id": group}))
    }

    fn member(&self, _: &str, _: &crate::admissions::Instance) -> Result<Option<Member>, Failure> {
        ok(None)
    }

    fn trust_of(&self, _: &str, _: &str, _: bool) -> Result<(String, Option<String>), Failure> {
        ok(("unverified".into(), None)) // the default trust
    }

    fn trust_state(&self, _: &str) -> Result<Json, Failure> {
        ok(Json::Object(Vec::new()))
    }

    fn restricted(&self, _: &str) -> Result<bool, Failure> {
        ok(false)
    }

    fn triggered_adapter(&self, _: &str, _: &Json) -> Result<Option<String>, Failure> {
        ok(None)
    }

    fn hand_over<'a>(
        &'a self,
        adapter: &'a str,
        view: &'a Json,
        delivery: &'a Json,
    ) -> BoxFuture<'a, Handed> {
        Box::pin(async move {
            let group = match delivery.get("group_id") {
                Some(Json::String(g)) => g.as_str(),
                _ => "",
            };
            match self.handlers.iter().find(|h| h.name() == adapter) {
                Some(handlers) => handlers.hand_over(group, view, delivery).await,
                None => Handed::Retry,
            }
        })
    }

    fn failed_report(&self, _: &str, _: &str) -> Option<i64> {
        None
    }

    fn failed_counted(&self, _: &str, _: &str, _: bool) {}

    fn emit<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a str,
        _: Json,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async { ok(()) })
    }

    fn ack<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async { ok(()) })
    }

    fn notify(&self, _: Vec<Json>) {}

    fn pulse(&self) {}

    fn sleep(&self, delay: Duration) -> BoxFuture<'_, ()> {
        Box::pin(self.gate.sleep(delay))
    }
}

#[cfg(test)]
mod debug_tests {
    use super::*;

    /// An inbox row's payload is not printed.
    #[test]
    fn an_inbox_row_hides_its_payload() {
        let row = MemRow {
            seq: 1,
            group: "the-shown-field".into(),
            sender: "s".into(),
            msg_id: "m".into(),
            payload: "the-hidden-content-0xC0FFEE".into(),
            dropped: false,
            took: vec![],
        };
        for output in [format!("{row:?}"), format!("{row:#?}")] {
            assert!(!output.contains("0xC0FFEE"), "{output}");
            assert!(output.contains("the-shown-field"), "{output}");
            assert!(output.contains("payload: [redacted]"), "{output}");
        }
    }
}
