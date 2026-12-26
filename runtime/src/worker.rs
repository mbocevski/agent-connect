//! The outbox worker (`Engine._outbox`, `_run_row` and `_row_failed`): it
//! waits for the relay link, takes the next row that may run
//! ([`crate::outbox::Scheduler`]), runs it ([`crate::send`],
//! [`crate::commit`], [`crate::frame`], or a leave proposal), and records how
//! it ended, telling whoever waits on a row that failed for good.
//!
//! How a run that stopped is taken ([`Stop`]): a dropped link runs the row
//! again after the reconnect; the relay's send budget pauses every lane;
//! "not now" postpones only the row's own lane; a leave that waits for its
//! commit holds the group's messages and lets that commit go ahead; anything
//! else fails the row.
//! A floor grant that fails is taken back in the transaction that fails it.
//!
//! **A row the store can't read** (a payload this runtime's JSON refuses:
//! NaN or Infinity, a lone surrogate, nesting past the limit, an integer of
//! 2^64 or more, all of which Python's `json.dumps` can write) **is failed,
//! and the outbox goes on**:
//! it can't be sent as it is, and leaving it queued would stop every row
//! behind it, in every lane. It is failed by its `seq` with an empty
//! payload, as an answered row keeps no content, and nobody is told: its
//! message id can't be read either. The Python runtime sends such a row,
//! and its peers drop it as malformed (SPEC §7.2); the Rust runtime doesn't
//! send it.
//!
//! What it asks of the rest of the runtime is [`WorkerHost`] and [`Sched`];
//! this is their order, pinned by `testdata/runtime-outbox-worker.json`.

use crate::commit::BENIGN;
use crate::json_object;
use crate::platform::StorageError;
use crate::pyjson::Json;
use crate::send::{BoxFuture, Ran, Stop};
use crate::store::GroupRow;
use crate::store::outbox::{COMMIT_DROPPED, OutboxRow, REFUSED};

/// Marks the row of a removal that takes a joiner out again whose join
/// failed after its Add: beside the intent, which is the one of any removal.
pub const UNDOES_JOIN: &str = "undoes_join";

/// Set in a failed message's row, in memory only: nobody was sent it.
const NEVER_SENT: &str = "never_sent";

/// The scheduling state the worker drives ([`crate::outbox::Scheduler`]
/// over the store).
pub trait Sched {
    /// The next row that may run now.
    ///
    /// # Errors
    ///
    /// The store's.
    fn next_row(&mut self) -> Result<Option<OutboxRow>, StorageError>;

    /// Postpone row `seq` after its own backoff.
    fn postpone(&mut self, seq: i64);

    /// A leave in `group_id` waits for its commit: hold the group's
    /// messages that aren't sealed yet until one takes it in.
    fn await_commit(&mut self, group_id: &str);

    /// Pause every lane.
    fn pause(&mut self);

    /// Row `seq` ran to an end, `done` if it went through.
    fn finished(&mut self, seq: i64, done: bool);

    /// When to look again with nothing new queued.
    fn due(&self) -> Option<f64>;
}

/// What [`step`] asks of the rest of the runtime.
pub trait WorkerHost: Sync {
    /// Wait until the relay link is up.
    fn wait_connected(&self) -> BoxFuture<'_, ()>;

    /// Wait for a new row, or until `due` (unix seconds) if any.
    fn idle(&self, due: Option<f64>) -> BoxFuture<'_, ()>;

    /// The group, as stored.
    ///
    /// # Errors
    ///
    /// The store's.
    fn group(&self, group_id: &str) -> Result<Option<GroupRow>, Stop>;

    /// Run a frame row ([`crate::frame::run_frame`]).
    fn run_frame<'a>(&'a self, row: &'a OutboxRow) -> BoxFuture<'a, Result<Ran, Stop>>;

    /// Run an application message's row ([`crate::send::run_app`]).
    fn run_app<'a>(
        &'a self,
        row: &'a OutboxRow,
        group: GroupRow,
    ) -> BoxFuture<'a, Result<Ran, Stop>>;

    /// Run a commit's row ([`crate::commit::run_commit`]).
    fn run_commit<'a>(
        &'a self,
        row: &'a OutboxRow,
        group: &'a GroupRow,
    ) -> BoxFuture<'a, Result<Ran, Stop>>;

    /// Run a leave proposal's row (`GroupService.run_proposal`).
    fn run_proposal<'a>(
        &'a self,
        row: &'a OutboxRow,
        group: &'a GroupRow,
    ) -> BoxFuture<'a, Result<Ran, Stop>>;

    /// In one transaction: set row `seq`'s state, and take back a failed
    /// floor grant's write (`FloorService.unsent`) when one is given; the
    /// floor's event, if any.
    ///
    /// # Errors
    ///
    /// The store's.
    fn finish_row(
        &self,
        seq: i64,
        state: &str,
        unsent: Option<(&str, &str)>,
    ) -> Result<Option<Json>, Stop>;

    /// Fail the first queued row whose payload the store can't read, if
    /// one is ([`crate::store::outbox::fail_unreadable`]).
    ///
    /// # Errors
    ///
    /// The store's.
    fn fail_unreadable(&self) -> Result<Option<i64>, StorageError>;

    /// Tell an event.
    fn notify(&self, event: Json) -> BoxFuture<'_, Result<(), Stop>>;

    /// A ceremony message failed for good (`Sas.on_send_failed`).
    fn sas_send_failed(&self, sas: &Json, code: &str);

    /// The removal that ends a rule's connection failed
    /// (`Rules.removal_failed`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn removal_failed(&self, group_id: &str, identity: &str, code: &str) -> Result<(), Stop>;

    /// A succession commit failed for good (`Engine._succession_failed`):
    /// whether the human is to hear of it.
    ///
    /// # Errors
    ///
    /// The store's.
    fn succession_failed(&self, group_id: &str, intent: &Json) -> Result<bool, Stop>;

    /// Whether an instance that the removal `intent` names is still in the
    /// group; `None` if the host can't tell.
    fn still_there(&self, _group_id: &str, _intent: &Json) -> Option<bool> {
        None
    }

    /// Whether whom the removal `intent` names is in the group now, as this
    /// instance sees it; not if it is out of sync.
    fn still_member(&self, _group_id: &str, _intent: &Json) -> bool {
        false
    }

    /// Whether this instance is in the group and in sync with it, so that it
    /// knows what became of a commit it queued; not if that can't be told.
    fn in_sync(&self, group_id: &str) -> bool;

    /// Whether a commit of the removal in row `seq` may have reached the
    /// group, whatever the relay said of it
    /// ([`crate::store::outbox::may_have_landed`]); also if that can't be
    /// told. Asked before the row is finished, which drops its content.
    fn may_have_landed(&self, seq: i64) -> bool;

    /// Whether message row `seq` was never sent
    /// ([`crate::store::outbox::never_sent`]); not if that can't be told.
    /// Asked before the row is finished, which drops its content.
    fn never_sent(&self, _seq: i64) -> bool {
        false
    }

    /// Emit an event about the group; `cause`, if any, names it (the
    /// Python's `emit(..., cause=...)`, from which its id comes), and is
    /// never part of its data.
    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        cause: Option<&'a str>,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Stop>>;

    /// Tell those watching that the outbox moved (`_pulse`).
    fn pulse(&self);
}

/// Python's truth value of a JSON value.
fn truthy(v: Option<&Json>) -> bool {
    match v {
        None | Some(Json::Null) => false,
        Some(Json::Bool(b)) => *b,
        Some(Json::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Json::String(s)) => !s.is_empty(),
        Some(Json::Array(items)) => !items.is_empty(),
        Some(Json::Object(members)) => !members.is_empty(),
    }
}

/// Python's `str()` of a JSON scalar, `None` when absent. A list or an
/// object comes out as its JSON form, which isn't Python's `str()` of it;
/// the worker only reads scalars (message ids, identities) through it.
fn py_str(v: Option<&Json>) -> String {
    match v {
        None | Some(Json::Null) => "None".into(),
        Some(Json::Bool(b)) => if *b { "True" } else { "False" }.into(),
        Some(Json::String(s)) => s.clone(),
        Some(other) => crate::pyjson::dumps(other),
    }
}

fn json_of(v: Option<&Json>) -> Json {
    v.cloned().unwrap_or(Json::Null)
}

/// Run a row by its kind (`_run_row`): a frame alone, anything else only
/// in an active group.
async fn run_row<H: WorkerHost + ?Sized>(host: &H, row: &OutboxRow) -> Result<Ran, Stop> {
    if row.kind == "frame" {
        return host.run_frame(row).await;
    }
    let group = host.group(row.group_id.as_deref().unwrap_or_default())?;
    let Some(group) = group.filter(|g| g.status == "active") else {
        return Ok(Ran::Failed("failed".into()));
    };
    match row.kind.as_str() {
        "app" => host.run_app(row, group).await,
        "commit" => host.run_commit(row, &group).await,
        "proposal" => host.run_proposal(row, &group).await,
        _ => Ok(Ran::Failed("failed".into())),
    }
}

/// What telling whoever waits for a row that failed asks of the runtime
/// ([`row_failed`]): the outbox worker's, and a rejoin's for the rows of
/// the old membership, each with its own error.
pub trait RowFailedHost {
    /// What the host fails with.
    type Error;

    /// A ceremony message failed for good (`Sas.on_send_failed`).
    fn sas_send_failed(&self, sas: &Json, code: &str);

    /// The removal that ends a rule's connection failed
    /// (`Rules.removal_failed`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn removal_failed(&self, group_id: &str, identity: &str, code: &str)
    -> Result<(), Self::Error>;

    /// A succession commit failed for good (`Engine._succession_failed`):
    /// whether the human is to hear of it.
    ///
    /// # Errors
    ///
    /// The store's.
    fn succession_failed(&self, group_id: &str, intent: &Json) -> Result<bool, Self::Error>;

    /// Whether an instance that the removal `intent` names is still in the
    /// group; `None` if the host can't tell.
    fn still_there(&self, _group_id: &str, _intent: &Json) -> Option<bool> {
        None
    }

    /// Whether whom the removal `intent` names is in the group now, as this
    /// instance sees it; not if it is out of sync.
    fn still_member(&self, _group_id: &str, _intent: &Json) -> bool {
        false
    }

    /// Whether this instance is in the group and in sync with it, so that it
    /// knows what became of a commit it queued; not if that can't be told.
    fn in_sync(&self, group_id: &str) -> bool;

    /// Emit an event about the group, named by `cause` if any.
    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        cause: Option<&'a str>,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Self::Error>>;
}

impl<H: WorkerHost + ?Sized> RowFailedHost for H {
    type Error = Stop;

    fn sas_send_failed(&self, sas: &Json, code: &str) {
        WorkerHost::sas_send_failed(self, sas, code);
    }

    fn removal_failed(&self, group_id: &str, identity: &str, code: &str) -> Result<(), Stop> {
        WorkerHost::removal_failed(self, group_id, identity, code)
    }

    fn succession_failed(&self, group_id: &str, intent: &Json) -> Result<bool, Stop> {
        WorkerHost::succession_failed(self, group_id, intent)
    }

    fn still_there(&self, group_id: &str, intent: &Json) -> Option<bool> {
        WorkerHost::still_there(self, group_id, intent)
    }

    fn still_member(&self, group_id: &str, intent: &Json) -> bool {
        WorkerHost::still_member(self, group_id, intent)
    }

    fn in_sync(&self, group_id: &str) -> bool {
        WorkerHost::in_sync(self, group_id)
    }

    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        cause: Option<&'a str>,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Stop>> {
        WorkerHost::emit(self, group_id, kind, cause, data)
    }
}

/// The data of `removal_failed`, which tells the human whom the removal
/// `intent` was for: `commit_failed`, for the agent too, doesn't. With `known`
/// unset the outcome is unknown: the removal may have landed all the same. So
/// it is for a code that says this instance lost the group's state. `cause` is the `commit_failed`'s,
/// whose id the human can match the two by.
#[must_use]
pub fn removal_failed_data(
    group_id: &str,
    intent: &Json,
    code: &str,
    known: bool,
    cause: &str,
) -> Json {
    let known = known && !matches!(code, "out_of_sync" | "rejoined");
    let mut data = json_object! {"identity": json_of(intent.get("identity"))};
    if let Json::Object(members) = &mut data {
        if let Some(named) = intent.get("instances") {
            members.push(("instances".into(), named.clone()));
        }
        let failed = crate::emit::caused_id(Some(group_id), "commit_failed", cause);
        for (key, value) in [
            ("intent", json_of(intent.get("type"))),
            ("code", Json::from(code)),
            (
                "outcome",
                Json::from(if known { "failed" } else { "unknown" }),
            ),
            ("commit_failed_event_id", Json::String(failed)),
        ] {
            members.push((key.into(), value));
        }
    }
    data
}

/// Whether the row's commit removes a member, or some of its instances.
fn is_removal(row: &OutboxRow) -> bool {
    let kind = row.payload.get("intent").and_then(|i| i.get("type"));
    matches!(kind, Some(Json::String(k)) if k == "remove" || k == "remove_instances")
}

/// Tell whoever waits for a row that failed for good with `code`
/// (`_row_failed`).
///
/// # Errors
///
/// The host's.
pub async fn row_failed<H: RowFailedHost + ?Sized>(
    host: &H,
    row: &OutboxRow,
    code: &str,
) -> Result<(), H::Error> {
    if row.kind == "app" && truthy(row.payload.get("sas")) {
        // A ceremony message: the run's, never the agent's to hear.
        host.sas_send_failed(row.payload.get("sas").unwrap_or(&Json::Null), code);
        return Ok(());
    }
    let Some(group_id) = row.group_id.as_deref() else {
        return Ok(());
    };
    if row.kind == "app" {
        let mut data = json_object! {"msg_id": json_of(row.payload.get("msg_id")), "code": code};
        if truthy(row.payload.get(NEVER_SENT))
            && let Json::Object(members) = &mut data
        {
            members.push(("sent".into(), Json::Bool(false)));
        }
        return host.emit(group_id, "send_failed", None, data).await;
    }
    let intent = row.payload.get("intent");
    let knock = matches!(intent, Some(i @ Json::Object(_)) if i.get("type") == Some(&Json::String("knock_add".into())));
    if row.kind == "commit" && code != BENIGN && !knock {
        let intent = intent.filter(|i| truthy(Some(i)));
        let kind = intent.and_then(|i| i.get("type"));
        let undone = intent.filter(|_| truthy(row.payload.get(UNDOES_JOIN)));
        let still_there = undone.and_then(|i| host.still_there(group_id, i));
        if still_there == Some(false) {
            // Whoever's join this was to undo is gone already: nothing failed.
            return Ok(());
        }
        let removal = is_removal(row);
        if removal {
            // The removal that ends a rule's connection: the human hears.
            let identity = py_str(intent.and_then(|i| i.get("identity")));
            host.removal_failed(group_id, &identity, code)?;
        }
        if let (Some(i), Some(Json::String(k))) = (intent, kind)
            && k == "succession"
            && !host.succession_failed(group_id, i)?
        {
            return Ok(());
        }
        // (An approved knock's Add failing is the human's to hear.)
        // Named by its row, as the Python names it (`cause=`): the event's
        // id comes from it, and it isn't part of the event.
        let cause = format!("outbox/{}", row.seq);
        let mut data = json_object! {"intent": json_of(kind), "code": code};
        // Whether the removal can't have landed: no commit was ever made for
        // it, and the group's state here is current.
        let known = removal && !truthy(row.payload.get(COMMIT_DROPPED)) && host.in_sync(group_id);
        if still_there == Some(true)
            && known
            && let Some(identity) = undone.and_then(|i| i.get("identity"))
            && let Json::Object(members) = &mut data
        {
            // Nobody asked for this removal: the human hears whom it left in
            // the group, and so does the agent.
            members.push(("still_member".into(), identity.clone()));
        }
        if truthy(row.payload.get(COMMIT_DROPPED))
            && let Json::Object(members) = &mut data
        {
            // Its commit may have been sent, and only the relay says that it
            // was refused.
            members.push(("outcome".into(), Json::from("unknown")));
        }
        host.emit(group_id, "commit_failed", Some(&cause), data)
            .await?;
        if removal && let Some(i) = intent {
            let mut data = removal_failed_data(group_id, i, code, known, &cause);
            if host.still_member(group_id, i)
                && let Json::Object(members) = &mut data
            {
                members.push(("still_member".into(), Json::Bool(true)));
            }
            host.emit(group_id, "removal_failed", Some(&cause), data)
                .await?;
        }
    }
    Ok(())
}

/// One turn of the outbox worker (`Engine._outbox`'s loop body).
///
/// # Errors
///
/// A store failure that isn't an unreadable row (the caller backs off), or
/// a failure telling whoever waits on a failed row.
pub async fn step<H: WorkerHost + ?Sized>(
    host: &H,
    sched: &mut (dyn Sched + Send),
) -> Result<(), Stop> {
    // Before the row is chosen: a row picked while the link was down would
    // otherwise go right after the reconnect, past the wait for the drain.
    host.wait_connected().await;
    let row = match sched.next_row() {
        Ok(row) => row,
        Err(e) => {
            // A row the store can't read is failed, so it stops nothing.
            return match host.fail_unreadable() {
                Ok(Some(_)) => {
                    host.pulse();
                    Ok(())
                }
                // No row to fail is the read's own error; a failure to fail
                // one is its.
                failed => Err(Stop::Error(
                    failed
                        .err()
                        .map_or_else(|| e.to_string(), |f| f.to_string()),
                )),
            };
        }
    };
    let Some(mut row) = row else {
        host.idle(sched.due()).await;
        return Ok(());
    };
    let (state, code) = match run_row(host, &row).await {
        Ok(Ran::Done) => ("done", "failed".to_owned()),
        Ok(Ran::Failed(code)) => ("failed", code),
        Ok(Ran::Refused(code)) => (REFUSED, code),
        Err(Stop::NotConnected) => return Ok(()),
        Err(Stop::RateLimited) => {
            // The send budget is used up: every lane waits, and then the
            // oldest row goes first.
            tracing::warn!(kind = %row.kind, "outbox_throttled");
            sched.pause();
            return Ok(());
        }
        Err(Stop::Transient) => {
            // The row stays queued and runs again from what it recorded,
            // after a backoff. Only its own lane waits for it.
            tracing::warn!(kind = %row.kind, "outbox_transient");
            sched.postpone(row.seq);
            return Ok(());
        }
        Err(Stop::LeftMeanwhile) => ("failed", "failed".to_owned()),
        Err(Stop::ProposalPending) => {
            // The row stays queued, uncounted, and the commit that takes in
            // the leave goes past it.
            tracing::info!(kind = %row.kind, "outbox_awaits_commit");
            sched.await_commit(row.group_id.as_deref().unwrap_or_default());
            return Ok(());
        }
        Err(Stop::Behind) => {
            // The row stays queued until the next commit comes, and only its
            // own lane waits for it: the scheduler has it already.
            tracing::info!(kind = %row.kind, "outbox_behind");
            return Ok(());
        }
        Err(Stop::Error(_)) => {
            // Its kind only: the error's text can hold what the row does.
            tracing::error!(kind = %row.kind, "outbox_failed");
            ("failed", "failed".to_owned())
        }
    };
    sched.finished(row.seq, state == "done");
    if state != "done"
        && row.kind == "commit"
        && host.may_have_landed(row.seq)
        && let Json::Object(payload) = &mut row.payload
    {
        // The row was read before its run, and its content goes when it ends.
        payload.push((COMMIT_DROPPED.into(), Json::Bool(true)));
    }
    if state == "failed"
        && row.kind == "app"
        && host.never_sent(row.seq)
        && let Json::Object(payload) = &mut row.payload
    {
        payload.push((NEVER_SENT.into(), Json::Bool(true)));
    }
    let msg_id = py_str(row.payload.get("msg_id"));
    let group_id = py_str(
        row.group_id
            .as_ref()
            .map(|g| Json::String(g.clone()))
            .as_ref(),
    );
    // A floor grant's write was taken when it was sealed: taken back in
    // the same transaction.
    let unsent = (state == "failed" && row.kind == "app" && truthy(row.payload.get("floor")))
        .then_some((group_id.as_str(), msg_id.as_str()));
    if let Some(event) = host.finish_row(row.seq, state, unsent)? {
        host.notify(event).await?;
    }
    if state != "done" {
        row_failed(host, &row, &code).await?;
    }
    host.pulse();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(text: &str) -> Json {
        crate::pyjson::loads(text.as_bytes(), 8).unwrap()
    }

    #[test]
    fn truth_is_pythons() {
        for (text, want) in [
            ("null", false),
            ("true", true),
            ("false", false),
            ("0", false),
            ("0.5", true),
            ("\"\"", false),
            ("\"x\"", true),
            ("[]", false),
            ("[0]", true),
            ("{}", false),
            ("{\"a\": 1}", true),
        ] {
            assert_eq!(truthy(Some(&json(text))), want, "{text}");
        }
        assert!(!truthy(None));
    }

    #[test]
    fn a_scalars_str_is_pythons() {
        assert_eq!(py_str(None), "None");
        assert_eq!(py_str(Some(&json("true"))), "True");
        assert_eq!(py_str(Some(&json("false"))), "False");
        assert_eq!(py_str(Some(&json("\"m1\""))), "m1");
    }
}
