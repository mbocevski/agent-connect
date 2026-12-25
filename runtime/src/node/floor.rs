//! The floor register on the node (ADR-011 phase 2e; `FloorService` in the
//! engine): the host of [`crate::floor::register`] over one of the node's
//! transactions, and the grant a received message carries
//! ([`accept`], from the message's effects).
//!
//! The register lives in the store, so it goes back with its transaction.
//! What it reads is the core's (the policy, the members, the epoch) and
//! the store's; the events it raises are recorded in the transaction and
//! handed on once it commits.
//!
//! A copy of the floor for instances that joined, and a grant of this
//! instance's, are queued through the node's send path in the same
//! transaction ([`InTx::queue`]), as the Python's `queue_message`. Neither
//! meets a seam of the send path's today (a floor message is never held
//! for approval, nor asks the floor whom it triggers); if one did, the host
//! records which port it hit ([`FloorHost::seam`]) and fails, so the
//! transaction rolls back and the message waits for that port.

use std::cell::{Cell, RefMut};
use std::sync::PoisonError;

use agentconnect_core::encoding::b64_decode;
use serde_json::{Map, Value};

use super::Node;
use super::inbound::not_ported;
use super::send::{Queued, Unsent};
use super::tx::InTx;
use crate::floor::FLOOR_KIND;
use crate::floor::register::{self, ClientMember, Error, GrantError, Host};
use crate::inbound::{Failure, Kind};
use crate::limits::{self, MAX_PAYLOAD_DEPTH};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::{self, Json};
use crate::send::{Message, Stop};
use crate::store::{MemberRow, groups, members, outbox};

/// The floor register's host over one of the node's transactions.
pub(super) struct FloorHost<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    /// The transaction, lent to the host while it uses it; given back
    /// while the send path queues a message on it.
    tx: Option<RefMut<'b, &'a mut dyn Tx>>,
    me: String,
    instance: String,
    mailbox: String,
    seam: Cell<Option<&'static str>>,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> FloorHost<'b, 'a, T, M> {
    /// Over `t`, whose transaction it borrows while it uses it, until it
    /// is dropped.
    pub(super) fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self {
            t,
            tx: None,
            me: t.node.me(),
            instance: format!("{:016x}", t.node.instance().instance_id()),
            mailbox: t.node.mailbox(),
            seam: Cell::new(None),
        }
    }

    /// The port a seam hit, if one did: the first one.
    pub(super) fn seam(&self) -> Option<&'static str> {
        self.seam.get()
    }

    fn hit(&self, port: &'static str) -> String {
        if self.seam.get().is_none() {
            self.seam.set(Some(port));
        }
        format!("not_ported: {port}")
    }

    /// A seam the send path hit, as the register's error: recorded, so the
    /// message waits for its port.
    fn seam_error(&self, port: &'static str) -> Error {
        Error::Host(self.hit(port))
    }

    /// The register's `answer` as the node reports it: a seam the host hit
    /// is the message's to wait for, whatever the register answered (what
    /// it wrote rolls back, and nothing is sent).
    fn settled<R>(&self, group_id: &str, answer: Result<R, Error>) -> Result<R, Failure> {
        match self.seam() {
            Some(port) => Err(not_ported(port)),
            None => answer.map_err(|e| failure(group_id, &e)),
        }
    }

    /// Run `f` on the group's core state.
    fn group<R>(
        &self,
        group_id: &str,
        f: impl FnOnce(&agentconnect_core::Group) -> agentconnect_core::Result<R>,
    ) -> Result<R, Error> {
        let client = self
            .t
            .databases()
            .client()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let gid = b64_decode(group_id, "group_id").map_err(|e| core(&e))?;
        let group = client
            .load_group(&gid)
            .map_err(|e| core(&e))?
            .ok_or_else(|| Error::Host("unknown group".into()))?;
        f(&group).map_err(|e| core(&e))
    }
}

/// A core failure as the register's: one of the transient kind (storage,
/// keys, randomness, internal) says nothing about the message, so it is the
/// store's and retried, as the Python's `_transient` reads it; any other
/// fails the message alone.
fn core(e: &agentconnect_core::Error) -> Error {
    if e.kind() == agentconnect_core::ErrorKind::Transient {
        Error::Storage(StorageError::Backend(e.to_string()))
    } else {
        Error::Host(e.to_string())
    }
}

/// The node's failure (the send path's, or recording an event's) as the
/// register's, its kind kept: a row it couldn't read and a broken lock
/// order fail alone as the store's, any other that fails alone is the
/// host's, and the rest are the store's, retried.
fn register_error(failure: Failure) -> Error {
    match (failure.kind, failure.reason.as_str()) {
        (Kind::Fails, "CorruptRow") => Error::Storage(StorageError::Corrupt(failure.reason)),
        (Kind::Fails, "LockOrder") => Error::Storage(StorageError::LockOrder(failure.reason)),
        (Kind::Fails, _) => Error::Host(failure.reason),
        _ => Error::Storage(StorageError::Backend(failure.reason)),
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Host for FloorHost<'_, '_, T, M> {
    fn tx(&mut self) -> &mut dyn Tx {
        let t = self.t;
        &mut ***self.tx.get_or_insert_with(|| t.lend())
    }

    fn me(&self) -> &str {
        &self.me
    }

    fn instance(&self) -> &str {
        &self.instance
    }

    fn mailbox(&self) -> &str {
        &self.mailbox
    }

    /// `json.loads(client.policy(gid))`: in the order the core wrote it.
    fn policy(&mut self, group_id: &str) -> Result<Json, Error> {
        let text = self.group(group_id, |g| g.policy()?.to_json())?;
        pyjson::loads(&text, MAX_PAYLOAD_DEPTH).map_err(|_| Error::Host("policy".into()))
    }

    fn client_members(&mut self, group_id: &str) -> Result<Vec<ClientMember>, Error> {
        let members = self.group(group_id, agentconnect_core::Group::members)?;
        Ok(members
            .into_iter()
            .map(|m| ClientMember {
                identity: m.identity,
                mailbox_id: m.mailbox_id,
                leaf_index: u64::from(m.leaf_index),
            })
            .collect())
    }

    fn epoch(&mut self, group_id: &str) -> Result<u64, Error> {
        self.group(group_id, |g| Ok(g.epoch()))
    }

    fn members(&mut self, group_id: &str) -> Result<Vec<MemberRow>, Error> {
        Ok(members::of(self.tx(), group_id)?)
    }

    fn group_status(&mut self, group_id: &str) -> Result<Option<String>, Error> {
        Ok(groups::get(self.tx(), group_id)?.map(|g| g.status))
    }

    fn outbox_state(&mut self, msg_id: &str) -> Result<Option<String>, Error> {
        Ok(outbox::state_of(self.tx(), msg_id)?)
    }

    /// Recorded in the transaction and handed on once it commits.
    fn emit(&mut self, group_id: &str, kind: &str, data: Json) -> Result<(), Error> {
        let t = self.t;
        t.emit_with(self.tx(), Some(group_id), kind, None, &data)
            .map_err(register_error)
    }

    /// Recorded in the transaction and handed on once it commits: nothing
    /// is left for the caller to tell.
    fn record(
        &mut self,
        group_id: &str,
        kind: &str,
        cause: &str,
        data: Json,
    ) -> Result<Value, Error> {
        let t = self.t;
        t.emit_with(self.tx(), Some(group_id), kind, Some(cause), &data)
            .map_err(register_error)?;
        Ok(Value::Null)
    }

    /// [`send_copy`], the transaction given back first: the send path
    /// borrows it itself.
    fn queue_copy(&mut self, group_id: &str, body: Json, to: Vec<String>) -> Result<String, Error> {
        self.tx = None;
        send_copy(self.t, group_id, body, to, |p| self.seam_error(p))
    }

    /// [`send_grant`], the transaction given back first.
    fn queue_grant(
        &mut self,
        group_id: &str,
        body: Json,
        origin: &str,
    ) -> Result<String, GrantError> {
        self.tx = None;
        send_grant(self.t, group_id, body, origin, |p| self.seam_error(p))
    }
}

/// Queue `m` in `t` (`Engine.queue_message`), which must not be lent
/// ([`answered`]).
fn queued<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    m: &Message,
    seam: impl FnOnce(&'static str) -> Error,
) -> Result<Queued, Error> {
    answered(t.queue(m), seam)
}

/// What the send path answered, as the register's: a seam it hit is
/// `seam`'s error, any other failure the register's with its kind kept
/// ([`register_error`]).
fn answered(
    queued: Result<Queued, Unsent>,
    seam: impl FnOnce(&'static str) -> Error,
) -> Result<Queued, Error> {
    match queued {
        Ok(queued) => Ok(queued),
        Err(Unsent::Seam(port)) => Err(seam(port)),
        Err(Unsent::Failed(failure)) => Err(register_error(failure)),
    }
}

/// `_send_copy`'s `queue_message`: the daemon's own control to the
/// instances that joined, on nobody's behalf, in `t` (not lent). A refusal
/// propagates, as the Python's `DaemonError` does.
///
/// # Errors
///
/// The send path's refusal or failure, or `seam`'s error for its seam.
pub(super) fn send_copy<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    body: Json,
    to: Vec<String>,
    seam: impl FnOnce(&'static str) -> Error,
) -> Result<String, Error> {
    let copy = Message {
        group_id: group_id.to_owned(),
        body,
        to: Some(to),
        kind: FLOOR_KIND.to_owned(),
        origin: "agent".to_owned(),
        reply_to: None,
        internal: false,
        addressee: None,
        floor_grant: false,
        daemon_control: true,
        instance: None,
    };
    match queued(t, &copy, seam)? {
        Queued::Done(msg_id, _) => Ok(msg_id),
        Queued::Refused(refused) => Err(Error::Host(refused.code)),
    }
}

/// `FloorService.grant`'s `queue_message`: a grant the floor checked, to
/// the whole group, as `origin`, in `t` (not lent). The send path's refusal
/// is the grant's answer.
///
/// # Errors
///
/// [`GrantError::Refused`], or the send path's failure (`seam`'s error for
/// its seam).
pub(super) fn send_grant<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    body: Json,
    origin: &str,
    seam: impl FnOnce(&'static str) -> Error,
) -> Result<String, GrantError> {
    let grant = Message {
        group_id: group_id.to_owned(),
        body,
        to: None,
        kind: FLOOR_KIND.to_owned(),
        origin: origin.to_owned(),
        reply_to: None,
        internal: false,
        addressee: None,
        floor_grant: true,
        daemon_control: false,
        instance: None,
    };
    match queued(t, &grant, seam)? {
        Queued::Done(msg_id, _) => Ok(msg_id),
        Queued::Refused(refused) => Err(GrantError::Refused(refused)),
    }
}

/// The floor's part of a merged commit (`FloorService.after_commit`), in
/// the commit's transaction: the register's answer, and the send path's
/// seam if it hit one (which is the message's to wait for, whatever the
/// register answered).
pub(super) fn after_commit<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    summary: &Value,
    joined: &[String],
) -> (Result<(), Error>, Option<&'static str>) {
    let mut host = FloorHost::new(t);
    let done = register::after_commit(&mut host, group_id, summary, joined);
    (done, host.seam())
}

/// The grant a received application event carries, if it is a
/// `control.floor` within the SPEC §7.2 bounds (`_floor_inner`): one
/// outside them is malformed and moves nothing.
pub(super) fn floor_inner(event: &Value) -> Option<Map<String, Value>> {
    let inner = limits::parse_inner(&super::event::plaintext(event))?;
    let floor = inner.get("kind").and_then(Value::as_str) == Some(crate::floor::FLOOR_KIND);
    (floor && limits::inner_problem(&inner).is_none()).then_some(inner)
}

/// A received grant, in its message's transaction (`FloorService.accept`,
/// SPEC §9.3): whatever this member's own delivery policy decided, it moves
/// the group's floor register if it is valid.
pub(super) fn accept<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    event: &Value,
    inner: &Map<String, Value>,
) -> Result<(), Failure> {
    let sender = &event["sender"];
    let text = |k: &str| sender.get(k).and_then(Value::as_str).unwrap_or_default();
    let (identity, instance) = (text("identity"), text("instance_id_hex"));
    // `int(event["epoch"])`: an event without one fails the message, never
    // judged as epoch 0.
    let Some(epoch) = event.get("epoch").and_then(Value::as_u64) else {
        return Err(failure(group_id, &Error::Host("no epoch".into())));
    };
    let mut host = FloorHost::new(t);
    let accepted = register::accept(&mut host, group_id, epoch, identity, instance, inner);
    host.settled(group_id, accepted)
}

/// Whom a received message triggers in a `moderated` group
/// (`FloorService.triggers`), in its transaction: the effective moderator
/// and the floor holder, both `None` in any other floor mode.
///
/// # Errors
///
/// The register's failure, as [`accept`]'s.
pub(super) fn triggers<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    policy: &Value,
) -> Result<(Option<String>, Option<String>), Failure> {
    let mut host = FloorHost::new(t);
    let triggers = register::triggers(&mut host, group_id, &Json::from(policy));
    host.settled(group_id, triggers)
}

/// Give `group_id` a floor row with nobody holding the floor if it has
/// none (`FloorService.ensure`), in `t`.
///
/// # Errors
///
/// The register's failure, as [`accept`]'s.
pub(super) fn ensure<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    let mut host = FloorHost::new(t);
    let ensured = register::ensure(&mut host, group_id);
    host.settled(group_id, ensured)
}

/// Whether a received `control.floor` is valid on the facts of the epoch
/// it was sent in (`FloorService.judge` answering a write), in its
/// message's transaction: one that isn't is ignored (SPEC §9.3).
///
/// # Errors
///
/// The register's failure, as [`accept`]'s.
pub(super) fn judged<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    (epoch, sender, instance): (u64, &str, &str),
    inner: &Map<String, Value>,
) -> Result<bool, Failure> {
    let mut host = FloorHost::new(t);
    let judged = register::judge(&mut host, group_id, epoch, sender, instance, inner);
    host.settled(group_id, judged.map(|write| write.is_some()))
}

/// The relay took this instance's `control.floor` `msg_id`
/// (`FloorService.confirmed`), in a transaction of its own: for the outbox
/// worker once the relay accepted the row. The write is final, and the
/// instances that joined since it was sealed get a copy if it changes the
/// settled value, queued in the same transaction. A seam it hits and a
/// store failure postpone the row (`Stop::Transient`); a stored state it
/// can't read fails it.
///
/// # Errors
///
/// [`Stop::Transient`] or [`Stop::Error`].
pub(super) fn floor_confirmed<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    group_id: &str,
    msg_id: &str,
) -> Result<(), Stop> {
    node.transact(None, |t| {
        let mut host = FloorHost::new(t);
        let done = register::confirmed(&mut host, group_id, msg_id);
        host.settled(group_id, done)
    })
    .map_err(stop_of)
}

/// The outbox's answer to the register's failure on a row: a stored state
/// it can't read fails the row; anything else postpones it.
pub(super) fn stop_of(f: Failure) -> Stop {
    match f.kind {
        Kind::Fails => Stop::Error(f.reason),
        _ => Stop::Transient,
    }
}

/// This instance's own `control.floor` as it is sealed in `epoch`
/// (`FloorService.seal`), in the seal's transaction: a grant gets the
/// epoch's next counter in its body, and its write is taken now, pending
/// until the relay takes it. A copy takes nothing. `floor_changed` is
/// recorded in the transaction and told once it commits.
///
/// # Errors
///
/// The register's failure, as [`accept`]'s; a row without its `inner` or
/// `msg_id` fails alone.
pub(super) fn seal<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    payload: &mut Json,
    epoch: u64,
) -> Result<(), Failure> {
    let unreadable = || failure(group_id, &Error::State("a floor row's payload"));
    let Json::Object(members) = payload else {
        return Err(unreadable());
    };
    let msg_id = match members.iter().find(|(k, _)| k == "msg_id") {
        Some((_, Json::String(msg_id))) => msg_id.clone(),
        _ => return Err(unreadable()),
    };
    let inner = members
        .iter_mut()
        .find(|(k, _)| k == "inner")
        .map(|(_, v)| v)
        .ok_or_else(unreadable)?;
    let mut host = FloorHost::new(t);
    let sealed = register::seal(&mut host, group_id, inner, &msg_id, epoch);
    host.settled(group_id, sealed).map(drop)
}

/// A sealed grant of this instance that will never go out
/// (`FloorService.unsent`), in the transaction that fails its row: its
/// write is taken back, and `floor_changed` recorded there.
///
/// # Errors
///
/// The register's failure, as [`accept`]'s.
pub(super) fn unsent<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    msg_id: &str,
) -> Result<(), Failure> {
    let mut host = FloorHost::new(t);
    let taken = register::unsent(&mut host, group_id, msg_id);
    host.settled(group_id, taken).map(drop)
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Take back each own grant that never went out and isn't known to
    /// ([`register::reconcile`]): at the start, and once a row that can't be
    /// read was failed. Each group in its own transaction; one that fails is
    /// logged, and the next start tries again.
    pub(super) fn reconcile_floor(&self) {
        let groups = match self.tx(|tx| groups::all(tx)) {
            Ok(groups) => groups,
            Err(e) => {
                tracing::warn!(reason = %e.reason, "floor_reconcile_failed");
                return;
            }
        };
        for group in groups {
            let group = group.group_id;
            let done = self.transact(None, |t| {
                let mut host = FloorHost::new(t);
                let taken = register::reconcile(&mut host, &group);
                host.settled(&group, taken).map(drop)
            });
            if let Err(failure) = done {
                tracing::warn!(
                    group = %crate::log::hid_str(Some(&group)),
                    reason = %failure.reason,
                    "floor_reconcile_failed"
                );
            }
        }
    }
}

/// The register's failure as the node reports it, against the group: the
/// store's as every store failure is read ([`Failure::of_storage`]: tried
/// again, unless no retry passes); the rest fail the message alone.
fn failure(group_id: &str, e: &Error) -> Failure {
    let (kind, reason) = match e {
        Error::Storage(s) => {
            return Failure {
                group_id: Some(group_id.to_owned()),
                ..Failure::of_storage(s)
            };
        }
        Error::State(_) => (Kind::Fails, "FloorState"),
        Error::Host(_) => (Kind::Fails, "FloorError"),
    };
    Failure {
        kind,
        group_id: Some(group_id.to_owned()),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::groups::FollowupHost as _;
    use crate::node::apply::run_to_end;
    use crate::node::groups::GroupsHost;
    use crate::node::test_support::{Native, node, query};
    use crate::platform::{SqlValue, Storage as _};

    /// The host's own answers, over the fixture's group: the core's policy
    /// in its order, its members and epoch, the store's groups and outbox;
    /// the send path a seam that fails.
    #[tokio::test]
    async fn the_host_answers_for_the_node() {
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            let mut host = FloorHost::new(t);
            assert_eq!(host.mailbox(), node.mailbox());
            assert_eq!(host.me(), node.me());
            assert_eq!(
                host.instance(),
                format!("{:016x}", node.instance().instance_id())
            );
            let policy = Value::from(&host.policy(&group).unwrap());
            assert_eq!(policy["floor"], "free");
            // A group id that isn't base64 is the core's refusal, never read
            // as another group.
            assert!(matches!(host.policy("not base64!"), Err(Error::Host(_))));
            let members = host.client_members(&group).unwrap();
            assert_eq!(members.len(), 1);
            assert_eq!(members[0].identity, node.me());
            assert_eq!(host.epoch(&group).unwrap(), 0);
            assert_eq!(host.outbox_state("nothing").unwrap(), None);
            assert_eq!(
                host.group_status(&group).unwrap().as_deref(),
                Some("active")
            );
            assert_eq!(host.members(&group).unwrap().len(), 1);
            let recorded = host.record(&group, "floor_changed", "c", Json::Object(Vec::new()));
            assert_eq!(recorded.unwrap(), Value::Null);
            assert!(matches!(host.epoch("AAAA"), Err(Error::Host(_))));
            assert!(matches!(host.epoch("not base64!"), Err(Error::Host(_))));
            // The send path refuses a body that isn't a floor's: as the
            // Python's DaemonError, the copy's propagates, the grant's is
            // its answer.
            let copy = host.queue_copy(&group, Json::Null, Vec::new());
            assert!(
                matches!(&copy, Err(Error::Host(code)) if code == "bad_request"),
                "{copy:?}"
            );
            let grant = host.queue_grant(&group, Json::Null, "human");
            assert!(matches!(&grant, Err(GrantError::Refused(_))), "{grant:?}");
            assert_eq!(host.seam(), None);
            Ok(())
        })
        .unwrap();
    }

    /// A stored floor state of a shape the Python wouldn't write fails the
    /// message alone; the store's failure would be transient.
    #[tokio::test]
    async fn an_unreadable_register_fails_the_message() {
        let (_dir, node, group) = node();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE floor_state SET state = '{\"facts\": 5}' WHERE group_id = ?",
                    &[SqlValue::Text(group.clone())],
                )
                .map(drop)
            })
            .unwrap();
        let me = node.me();
        let inner = json!({"kind": "control.floor", "body": {"holder": me, "counter": 1}});
        let event = json!({"epoch": 0, "sender": {"identity": me, "instance_id_hex": "00"}});
        let got = node
            .transact(None, |t| {
                accept(t, &group, &event, inner.as_object().unwrap())
            })
            .unwrap_err();
        assert_eq!((got.kind, got.reason.as_str()), (Kind::Fails, "FloorState"));
        assert_eq!(got.group_id.as_deref(), Some(group.as_str()));
        let storage = failure(&group, &Error::Storage(StorageError::Backend("x".into())));
        assert_eq!(
            (storage.kind, storage.reason.as_str()),
            (Kind::Transient, "StorageError")
        );
        let host = failure(&group, &Error::Host("x".into()));
        assert_eq!(host.reason, "FloorError");
        // A row the store can't read, and a broken lock order, fail alone
        // as every store failure is read (`Failure::of_storage`), against
        // the group.
        for (e, reason) in [
            (StorageError::Corrupt("floor_state".into()), "CorruptRow"),
            (StorageError::LockOrder("bug".into()), "LockOrder"),
        ] {
            let got = failure(&group, &Error::Storage(e));
            assert_eq!((got.kind, got.reason.as_str()), (Kind::Fails, reason));
            assert_eq!(got.group_id.as_deref(), Some(group.as_str()));
        }
        assert_eq!(storage.group_id.as_deref(), Some(group.as_str()));
    }

    /// An event the host can't record fails the register's call as the
    /// store's failure: retried, never failing the message alone.
    #[tokio::test]
    async fn an_event_that_cant_be_recorded_fails_the_call() {
        let (_dir, node, group) = node();
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("DROP TABLE events", &[]).map(drop))
            .unwrap();
        node.transact(None, |t| {
            let mut host = FloorHost::new(t);
            let data = || Json::Object(Vec::new());
            let told = host.emit(&group, "floor_changed", data());
            assert!(
                matches!(&told, Err(Error::Storage(s)) if !s.is_permanent()),
                "{told:?}"
            );
            assert_eq!(failure(&group, &told.unwrap_err()).kind, Kind::Transient);
            let recorded = host.record(&group, "floor_changed", "c", data());
            assert!(
                matches!(&recorded, Err(Error::Storage(s)) if !s.is_permanent()),
                "{recorded:?}"
            );
            Ok(())
        })
        .unwrap();
    }

    /// The group's floor holder and register state, as stored.
    fn floor_row(node: &crate::node::test_support::Native, group: &str) -> (SqlValue, Value) {
        let rows = node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.query(
                    "SELECT holder, state FROM floor_state WHERE group_id = ?",
                    &[SqlValue::Text(group.into())],
                )
            })
            .unwrap();
        let state = match &rows[0][1] {
            SqlValue::Text(t) => serde_json::from_str(t).unwrap(),
            _ => Value::Null,
        };
        (rows[0][0].clone(), state)
    }

    /// The fixture's group with its floor moderated in epoch 0, its owner
    /// (this instance) the moderator, and the state's `joins` `joins`.
    fn moderated(node: &crate::node::test_support::Native, group: &str, joins: &Value) {
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE floor_state SET state = json_set(state, \
                     '$.facts.0.mode', 'moderated', '$.joins', json(?)) WHERE group_id = ?",
                    &[
                        SqlValue::Text(joins.to_string()),
                        SqlValue::Text(group.into()),
                    ],
                )
                .map(drop)
            })
            .unwrap();
    }

    /// A grant from this instance, in epoch `epoch` of the event.
    fn own_grant(
        node: &crate::node::test_support::Native,
        epoch: Option<u64>,
    ) -> (Value, Map<String, Value>) {
        let me = node.me();
        let instance = format!("{:016x}", node.instance().instance_id());
        let inner = json!({"kind": "control.floor", "sender": me,
            "body": {"holder": me, "counter": 1}});
        let mut event = json!({"sender": {"identity": me, "instance_id_hex": instance}});
        if let Some(epoch) = epoch {
            event["epoch"] = json!(epoch);
        }
        (event, inner.as_object().unwrap().clone())
    }

    /// A grant that moves what instances that joined later were told
    /// queues them a copy, with the grant's move, in the message's
    /// transaction.
    #[tokio::test]
    async fn a_grant_that_needs_a_copy_queues_one() {
        let (_dir, node, group) = node();
        let later = json!({"1": {"identities": ["ac:v0:later"], "copier": true}});
        moderated(&node, &group, &later);
        let (event, inner) = own_grant(&node, Some(0));
        node.transact(None, |t| accept(t, &group, &event, &inner))
            .unwrap();
        assert_eq!(floor_row(&node, &group).0, SqlValue::Text(node.me()));
        let copies = floor_queued(&node);
        assert_eq!(copies.len(), 1, "{copies:?}");
        assert_eq!(copies[0]["inner"]["to"], json!(["ac:v0:later"]));
        assert_eq!(copies[0]["inner"]["body"]["copy"]["join"], 1);
    }

    /// The grant's sender is the one MLS authenticated, never the inner's
    /// claim: a stranger's grant whose inner names the owner as its sender
    /// is refused, and moves nothing.
    #[tokio::test]
    async fn a_grant_whose_inner_claims_the_owner_from_a_stranger_is_refused() {
        let (_dir, node, group) = node();
        moderated(&node, &group, &json!({}));
        let (_, inner) = own_grant(&node, Some(0));
        let event = json!({"epoch": 0,
            "sender": {"identity": "ac:v0:stranger", "instance_id_hex": "00000000000000aa"}});
        node.transact(None, |t| accept(t, &group, &event, &inner))
            .unwrap();
        assert_eq!(floor_row(&node, &group).0, SqlValue::Null, "no holder");
        // The member's own grant does move it.
        let (event, inner) = own_grant(&node, Some(0));
        node.transact(None, |t| accept(t, &group, &event, &inner))
            .unwrap();
        assert_eq!(floor_row(&node, &group).0, SqlValue::Text(node.me()));
    }

    /// An event without its epoch fails the message, as the Python's
    /// `int(event["epoch"])` raises: never judged as epoch 0.
    #[tokio::test]
    async fn a_grant_without_its_epoch_fails_the_message() {
        let (_dir, node, group) = node();
        moderated(&node, &group, &json!({}));
        let (event, inner) = own_grant(&node, None);
        let got = node
            .transact(None, |t| accept(t, &group, &event, &inner))
            .unwrap_err();
        assert_eq!((got.kind, got.reason.as_str()), (Kind::Fails, "FloorError"));
        assert_eq!(floor_row(&node, &group).0, SqlValue::Null);
    }

    /// A core failure of the transient kind is retried as the store's; any
    /// other fails the message alone.
    #[test]
    fn a_transient_core_failure_is_retried() {
        let transient = core(&agentconnect_core::Error::Rng);
        assert!(matches!(transient, Error::Storage(_)), "{transient:?}");
        let group = "g";
        assert_eq!(failure(group, &transient).kind, Kind::Transient);
        let refused = core(&agentconnect_core::Error::Malformed("policy"));
        assert!(matches!(refused, Error::Host(_)), "{refused:?}");
        assert_eq!(failure(group, &refused).kind, Kind::Fails);
    }

    /// The group's floor register state, with `pending` this instance's
    /// own grant `msg_id` at `[epoch, counter, me, instance]`, and `joins`.
    fn pending_grant(node: &crate::node::test_support::Native, group: &str, joins: &Value) {
        let me = node.me();
        let instance = format!("{:016x}", node.instance().instance_id());
        let pending = json!({"m-own": [0, 1, me, instance]});
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE floor_state SET state = json_set(state, \
                     '$.facts.0.mode', 'moderated', '$.pending', json(?), '$.joins', json(?)) \
                     WHERE group_id = ?",
                    &[
                        SqlValue::Text(pending.to_string()),
                        SqlValue::Text(joins.to_string()),
                        SqlValue::Text(group.into()),
                    ],
                )
                .map(drop)?;
                // Its write, which counts once it is no longer pending.
                let key = crate::floor::Key {
                    epoch: 0,
                    counter: 1,
                    sender: me.clone(),
                    instance: instance.clone(),
                };
                crate::store::floor::add_write(
                    tx,
                    group,
                    &key,
                    crate::floor::WriteKind::Grant,
                    Some(&me),
                )
                .map(drop)
            })
            .unwrap();
    }

    /// A pending grant whose row is gone never went out: the node's start
    /// takes it back and tells it. One that is still queued stays.
    #[tokio::test]
    async fn the_start_takes_back_a_grant_that_never_went_out() {
        for queued in [false, true] {
            let (_dir, node, group) = node();
            let node = std::sync::Arc::new(node);
            pending_grant(&node, &group, &json!({}));
            if queued {
                node.stored(|tx| {
                    let sql = "INSERT INTO outbox (kind, group_id, payload, state, created_at) \
                               VALUES ('app', ?, '{\"msg_id\": \"m-own\"}', 'queued', 1)";
                    tx.execute(sql, &[SqlValue::Text(group.clone())]).map(drop)
                })
                .unwrap();
            }
            let spawn = crate::platform::TokioSpawn::new(tokio::runtime::Handle::current());
            node.start(&spawn);
            let pending = floor_row(&node, &group).1["pending"].get("m-own").is_some();
            let writes = query(&node, "SELECT COUNT(*) FROM floor_writes");
            assert_eq!(pending, queued);
            assert_eq!(writes, [vec![SqlValue::Integer(i64::from(queued))]]);
        }
    }

    /// A group whose register can't be read keeps no other group's grant
    /// from being taken back. With a group that can't be read itself nothing
    /// is, and the node still starts.
    #[tokio::test]
    async fn a_register_that_cant_be_read_stops_no_other_group() {
        let records = crate::node::test_support::log_records();
        for (broken, taken_back) in [
            (
                "UPDATE floor_state SET state = 'cut' WHERE group_id = ?",
                true,
            ),
            ("UPDATE groups SET origin = 'cut' WHERE group_id = ?", false),
        ] {
            let (_dir, node, group) = node();
            let node = std::sync::Arc::new(node);
            {
                // The seeded node's first id is the fixture's group's.
                let databases = node.databases().unwrap();
                let client = databases.client().lock().unwrap();
                assert!(client.create_group("", "").is_err());
            }
            let digest = crate::tokens::HumanDigest::for_tests("human token");
            let human = crate::node::api::Caller::Human(digest.admit("human token").unwrap());
            let named = pyjson::loads(br#"{"name": "Ops"}"#, 8).unwrap();
            let made = Value::from(&node.create_group(&human, &named).unwrap());
            let other = made["group_id"].as_str().unwrap();
            pending_grant(&node, other, &json!({}));
            node.stored(|tx| tx.execute(broken, &[SqlValue::Text(group)]).map(drop))
                .unwrap();
            node.start(&crate::platform::TokioSpawn::new(
                tokio::runtime::Handle::current(),
            ));
            let pending = floor_row(&node, other).1["pending"].get("m-own").is_some();
            assert_eq!(pending, !taken_back, "{broken}");
            let mut logged = std::mem::take(&mut *records.lock().unwrap());
            logged.retain(|r| r.event == "floor_reconcile_failed");
            assert_eq!(logged.len(), 1, "{broken}: {logged:?}");
        }
    }

    /// Once the relay took this instance's grant, it is no longer pending.
    /// A msg id that isn't one of its pending grants, and a group with no
    /// floor row, change nothing.
    #[tokio::test]
    async fn a_confirmed_grant_is_no_longer_pending() {
        let (_dir, node, group) = node();
        pending_grant(&node, &group, &json!({}));
        floor_confirmed(&node, &group, "m-other").unwrap();
        assert!(floor_row(&node, &group).1["pending"].get("m-own").is_some());
        floor_confirmed(&node, &group, "m-own").unwrap();
        assert_eq!(floor_row(&node, &group).1["pending"], json!({}));
        floor_confirmed(&node, "no-such-group", "m-own").unwrap();
    }

    /// A confirmation that changes what instances that joined later were
    /// told queues them a copy in its transaction. A state it can't read
    /// fails the row.
    #[tokio::test]
    async fn a_confirmation_needing_a_copy_queues_one() {
        let (_dir, node, group) = node();
        let later = json!({"1": {"identities": ["ac:v0:later"], "copier": true}});
        pending_grant(&node, &group, &later);
        floor_confirmed(&node, &group, "m-own").unwrap();
        assert_eq!(floor_row(&node, &group).1["pending"], json!({}));
        let copies = floor_queued(&node);
        assert_eq!(copies.len(), 1, "{copies:?}");
        assert_eq!(copies[0]["inner"]["to"], json!(["ac:v0:later"]));
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute("UPDATE floor_state SET state = '{\"facts\": 5}'", &[])
                    .map(drop)
            })
            .unwrap();
        assert!(matches!(
            floor_confirmed(&node, &group, "m-own"),
            Err(Stop::Error(_))
        ));
    }

    /// The `control.floor` rows queued, their payloads.
    fn floor_queued(node: &Native) -> Vec<Value> {
        node.transact(None, |t| t.stored(|tx| outbox::in_state(tx, "queued")))
            .unwrap()
            .into_iter()
            .map(|row| Value::from(&row.payload))
            .filter(|p| row_kind(p) == Some(FLOOR_KIND))
            .collect()
    }

    fn row_kind(payload: &Value) -> Option<&str> {
        payload.get("inner")?.get("kind")?.as_str()
    }

    /// The fixture's group, its floor moderated by a commit of its own: the
    /// core is at epoch 1, its owner (this instance) the moderator.
    fn moderated_core(node: &Native, group: &str) {
        let databases = node.databases().unwrap();
        let client = databases.client().lock().unwrap();
        let raw = b64_decode(group, "group").unwrap();
        let mut g = client.load_group(&raw).unwrap().unwrap();
        let mut policy = g.policy().unwrap();
        policy.floor = agentconnect_core::policy::Floor::Moderated;
        let out = g.set_policy(&client, &policy).unwrap();
        g.confirm_pending_commit(&client, &out.msg_id).unwrap();
    }

    /// The core's summary of this instance's commit in `epoch`, adding the
    /// instances `added` (identity, mailbox id).
    fn summary(node: &Native, epoch: u64, added: &[(&str, &str)]) -> Json {
        let added: Vec<Value> = added
            .iter()
            .map(|(identity, mailbox)| json!({"identity": identity, "mailbox_id": mailbox}))
            .collect();
        Json::from(
            &json!({"epoch": epoch, "committer": {"identity": node.me()},
            "added": added, "removed": []}),
        )
    }

    /// The groups' `floor_after_commit` over a transaction of its own, the
    /// groups host's failure if it fails.
    fn after_commit(
        node: &Native,
        group: &str,
        summary: &Json,
        joined: &[String],
    ) -> Result<(), Failure> {
        node.transact(None, |t| {
            let h = GroupsHost::new(t);
            let done = run_to_end(h.floor_after_commit(group, summary, joined)).unwrap();
            assert_eq!(h.seam(), None, "no seam");
            done.map_err(|e| h.failure(group, e))
        })
    }

    const FLOOR_TABLES: [&str; 3] = [
        "SELECT * FROM floor_state",
        "SELECT * FROM floor_writes",
        "SELECT * FROM outbox",
    ];

    /// A merged commit through the groups' host hits no seam, and keeps
    /// the new epoch's facts as the register does.
    #[tokio::test]
    async fn a_merged_commit_keeps_the_new_epochs_facts_as_the_register_does() {
        let (_dir, node, group) = node();
        moderated_core(&node, &group);
        let summary = summary(&node, 1, &[]);
        let mut expected = None;
        node.transact(None, |t| {
            let mut host = FloorHost::new(t);
            register::after_commit(&mut host, &group, &Value::from(&summary), &[]).unwrap();
            drop(host);
            let tables = FLOOR_TABLES.map(|sql| t.stored(|tx| tx.query(sql, &[])).unwrap());
            expected = Some(tables);
            Err::<(), _>(not_ported("test roll back"))
        })
        .unwrap_err();
        after_commit(&node, &group, &summary, &[]).unwrap();
        assert_eq!(Some(FLOOR_TABLES.map(|sql| query(&node, sql))), expected);
        assert_eq!(
            floor_row(&node, &group).1["facts"]["1"]["mode"],
            "moderated"
        );
    }

    /// A commit that joins a newcomer to a moderated floor someone holds
    /// queues it one copy of the floor, as the Python's `_send_copy`: a
    /// daemon control to the newcomer's identities, hop 0, replying to
    /// nothing, the floor's holder, its counter and where it comes from.
    #[tokio::test]
    async fn a_commit_that_joins_a_newcomer_queues_it_a_copy() {
        let (_dir, node, group) = node();
        moderated_core(&node, &group);
        let (me, instance) = (node.me(), format!("{:016x}", node.instance().instance_id()));
        after_commit(&node, &group, &summary(&node, 1, &[]), &[]).unwrap();
        let (event, inner) = own_grant(&node, Some(1));
        node.transact(None, |t| accept(t, &group, &event, &inner))
            .unwrap();
        assert_eq!(floor_row(&node, &group).0, SqlValue::Text(me.clone()));
        assert_eq!(floor_queued(&node).len(), 0);
        let newcomer = "ac:v0:newcomer".to_owned();
        let joined = summary(&node, 1, &[(&newcomer, "mb-newcomer")]);
        after_commit(&node, &group, &joined, std::slice::from_ref(&newcomer)).unwrap();
        let copies = floor_queued(&node);
        assert_eq!(copies.len(), 1, "{copies:?}");
        let copy = &copies[0]["inner"];
        assert_eq!(copy["to"], json!([newcomer]));
        assert_eq!(copy["origin"], "agent");
        assert_eq!(copy["hop"], 0);
        assert_eq!(copy.get("reply_to"), None);
        assert_eq!(copy.get("addressee"), None);
        assert_eq!(
            copy["body"],
            json!({"holder": me, "counter": 1, "copy": {"epoch": 1, "sender": me,
                "instance": instance, "join": 1, "seq": 1}})
        );
        assert_eq!(copies[0]["floor"], true);
        assert_eq!(floor_row(&node, &group).1["joins"]["1"]["seq"], 1);
    }

    /// The Python's queued grant (`runtime-queue-message.json`): the outbox
    /// payload of the agent's `control.floor` it queued.
    fn python_grant() -> Json {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../testdata/runtime-queue-message.json");
        let cases: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let case = cases["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| {
                c["case"]["kind"] == "control.floor"
                    && c["case"]["floor_grant"] == true
                    && c["ended"]["status"] == "queued"
            })
            .unwrap();
        let prefix = format!(
            "enqueue:app:{}:",
            case["case"]["group_id"].as_str().unwrap()
        );
        let call = case["calls"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .find_map(|c| c.strip_prefix(&prefix))
            .unwrap();
        pyjson::loads(call.as_bytes(), MAX_PAYLOAD_DEPTH).unwrap()
    }

    fn keys(j: &Json) -> Vec<&str> {
        let mut keys = Vec::new();
        if let Json::Object(fields) = j {
            keys.extend(fields.iter().map(|(k, _)| k.as_str()));
        }
        keys
    }

    fn field<'j>(j: &'j Json, name: &str) -> &'j Json {
        j.get(name).unwrap_or(&Json::Null)
    }

    /// A grant that passes its checks is queued as the Python queues it:
    /// a `control.floor` to the whole group, taken when it is sealed, as
    /// the origin that asked; its msg id is the answer's.
    #[tokio::test]
    async fn a_grant_that_passes_its_checks_is_queued_as_the_python_queues_it() {
        let (_dir, node, group) = node();
        moderated_core(&node, &group);
        let me = node.me();
        let python = python_grant();
        for (n, origin) in ["agent", "human"].into_iter().enumerate() {
            let granted = node
                .transact(None, |t| {
                    let mut host = FloorHost::new(t);
                    let granted = register::grant(&mut host, &group, Some(&me), origin);
                    assert_eq!(host.seam(), None);
                    Ok(granted)
                })
                .unwrap()
                .unwrap();
            let granted = Value::from(&granted);
            assert_eq!(granted["status"], "granted");
            let rows = query(
                &node,
                &format!(
                    "SELECT payload FROM outbox WHERE json_extract(payload, '$.msg_id') = '{}'",
                    granted["msg_id"].as_str().unwrap()
                ),
            );
            assert_eq!(rows.len(), 1, "{origin}");
            let SqlValue::Text(text) = &rows[0][0] else {
                panic!("{rows:?}")
            };
            let payload = pyjson::loads(text.as_bytes(), MAX_PAYLOAD_DEPTH).unwrap();
            let (inner, py_inner) = (field(&payload, "inner"), field(&python, "inner"));
            assert_eq!(keys(&payload), keys(&python), "{origin}");
            assert_eq!(keys(inner), keys(py_inner), "{origin}");
            assert_eq!(field(&payload, "floor"), field(&python, "floor"));
            for name in ["v", "to", "kind"] {
                assert_eq!(
                    field(inner, name),
                    field(py_inner, name),
                    "{origin}: {name}"
                );
            }
            assert_eq!(field(inner, "origin"), &Json::String(origin.into()));
            let body = Value::from(field(inner, "body"));
            assert_eq!(body, json!({"holder": me, "counter": 0}), "{origin}");
            if origin == "agent" {
                assert_eq!(field(inner, "hop"), field(py_inner, "hop"));
            }
            assert_eq!(floor_queued(&node).len(), n + 1);
        }
    }

    /// A grant the send path refuses (a connection in the group is
    /// ending) answers with the send path's refusal, and nothing of it is
    /// written even when the caller commits.
    #[tokio::test]
    async fn a_grant_the_send_path_refuses_is_its_refusal_and_writes_nothing() {
        let (_dir, node, group) = node();
        moderated_core(&node, &group);
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                crate::store::trust::add_auto(
                    tx,
                    &crate::store::trust::AutoConnection {
                        group_id: group.clone(),
                        identity: "ac:v0:jo".into(),
                        rule: "friends".into(),
                        anchor: "pinned".into(),
                        via: "join".into(),
                        request_id: "r1".into(),
                        rule_hash: "h".into(),
                        ending: Some("revoked".into()),
                        ..crate::store::trust::AutoConnection::default()
                    },
                )
                .map(drop)
            })
            .unwrap();
        let tables = || {
            ["outbox", "audit", "floor_state", "floor_writes"]
                .map(|table| query(&node, &format!("SELECT * FROM {table}")))
        };
        let before = tables();
        let granted = node
            .transact(None, |t| {
                let mut host = FloorHost::new(t);
                Ok(register::grant(&mut host, &group, None, "agent"))
            })
            .unwrap();
        match granted {
            Err(GrantError::Refused(e)) => assert_eq!(e.code, "not_sent"),
            other => panic!("{other:?}"),
        }
        assert_eq!(tables(), before);
    }

    /// A grant is never held for the human's approval, even in a group
    /// that holds what its agent sends: `control.floor` isn't a kind the
    /// policy holds, so it is queued, and no seam is hit.
    #[tokio::test]
    async fn a_grant_is_never_held_for_approval() {
        let (_dir, node, group) = node();
        moderated_core(&node, &group);
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                let overrides = json!({"require_approval": "outbound"});
                crate::store::policy::set_safety_overrides(
                    tx,
                    &group,
                    overrides.as_object().unwrap(),
                )
            })
            .unwrap();
        node.transact(None, |t| {
            let mut host = FloorHost::new(t);
            let granted = register::grant(&mut host, &group, None, "agent");
            assert!(granted.is_ok(), "{granted:?}");
            assert_eq!(host.seam(), None);
            Ok(())
        })
        .unwrap();
        assert_eq!(floor_queued(&node).len(), 1);
    }

    /// A store failure in the floor's part of a commit is retried; a floor
    /// register that can't be read fails the message alone.
    #[tokio::test]
    async fn a_store_failure_after_a_commit_is_retried_and_a_corrupt_register_fails_alone() {
        let (_dir, node, group) = node();
        let summary = summary(&node, 0, &[]);
        let failed = |sql: &str| {
            node.transact(None, |t| {
                t.stored(|tx| tx.execute(sql, &[]).map(drop))?;
                let h = GroupsHost::new(t);
                let done = run_to_end(h.floor_after_commit(&group, &summary, &[])).unwrap();
                let e = done.unwrap_err();
                assert_eq!(h.seam(), None, "{sql}");
                Err::<(), _>(h.failure(&group, e))
            })
            .unwrap_err()
        };
        let got = failed("DROP TABLE floor_state");
        assert_eq!(got.kind, Kind::Transient, "{got:?}");
        let got = failed("UPDATE floor_state SET state = '{\"facts\": 5}'");
        assert_eq!((got.kind, got.reason.as_str()), (Kind::Fails, "CorruptRow"));
    }

    /// A queued floor row that isn't what the send path writes (no message
    /// id, or not an object) can't be sealed: it fails alone, its register
    /// untouched.
    #[tokio::test]
    async fn a_floor_row_the_send_path_didnt_write_fails_alone() {
        let (_dir, node, group) = node();
        for (name, mut payload) in [
            (
                "no msg id",
                pyjson::loads(br#"{"inner": {"body": {}}}"#, 8).unwrap(),
            ),
            ("not an object", pyjson::loads(br#"["msg_id"]"#, 8).unwrap()),
            ("no inner", pyjson::loads(br#"{"msg_id": "m"}"#, 8).unwrap()),
        ] {
            let failed = node
                .transact(None, |t| seal(t, &group, &mut payload, 0))
                .unwrap_err();
            assert_eq!(
                (failed.kind, failed.reason.as_str()),
                (Kind::Fails, "FloorState"),
                "{name}"
            );
        }
        assert_eq!(
            query(&node, "SELECT COUNT(*) FROM floor_writes"),
            [vec![SqlValue::Integer(0)]]
        );
    }

    /// A seam the host hit is what the node reports, whatever the
    /// register answered: the first one, named, waiting for its port.
    #[tokio::test]
    async fn a_seam_the_host_hit_is_what_the_message_waits_for() {
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            let host = FloorHost::new(t);
            assert_eq!(host.settled(&group, Ok(5)), Ok(5));
            // The send path's seam, as its answer reads it: recorded.
            let seamed = answered(Err(Unsent::Seam("holds")), |p| host.seam_error(p));
            assert!(
                matches!(&seamed, Err(Error::Host(r)) if r == "not_ported: holds"),
                "{seamed:?}"
            );
            let _ = host.hit("floor");
            let got = host.settled(&group, Ok(())).unwrap_err();
            assert_eq!(
                (got.kind, got.reason.as_str()),
                (Kind::NotServed, "not_ported:holds")
            );
            Ok(())
        })
        .unwrap();
    }

    /// The send path's failure, as the register's, keeps its kind.
    #[test]
    fn the_send_paths_failure_keeps_its_kind() {
        let of = |kind, reason: &str| {
            let failure = Failure {
                kind,
                group_id: None,
                reason: reason.into(),
            };
            let e = register_error(failure);
            let storage_fails = matches!(&e, Error::Storage(s) if s.is_permanent());
            (e, storage_fails)
        };
        assert!(of(Kind::Fails, "CorruptRow").1);
        assert!(of(Kind::Fails, "LockOrder").1);
        assert!(matches!(of(Kind::Fails, "x").0, Error::Host(_)));
        let (retried, fails) = of(Kind::Transient, "queue");
        assert!(matches!(retried, Error::Storage(_)) && !fails);
    }

    /// What a grant and a copy queue goes back with their transaction:
    /// nothing is kept, and the outbox isn't woken.
    #[tokio::test]
    async fn a_rolled_back_transaction_keeps_no_copy_or_grant() {
        let (_dir, node, group) = node();
        moderated_core(&node, &group);
        let me = node.me();
        let (before, wakes) = (query(&node, "SELECT * FROM outbox"), node.outbox_wakes());
        node.transact(None, |t| {
            let mut host = FloorHost::new(t);
            register::grant(&mut host, &group, Some(&me), "human").unwrap();
            let body = json!({"holder": me, "counter": 1,
                "copy": {"epoch": 1, "sender": me, "instance": host.instance(), "join": 1, "seq": 1}});
            host.queue_copy(&group, Json::from(&body), vec!["ac:v0:later".into()])
                .unwrap();
            drop(host);
            assert_eq!(
                t.stored(|tx| tx.query("SELECT * FROM outbox", &[]))
                    .unwrap()
                    .len(),
                before.len() + 2
            );
            Err::<(), _>(not_ported("test roll back"))
        })
        .unwrap_err();
        assert_eq!(query(&node, "SELECT * FROM outbox"), before);
        assert_eq!(node.outbox_wakes(), wakes);
    }

    /// The fixture's group moderated in the core, this instance holding its
    /// floor, and a commit joining a newcomer: the copy the commit owes it.
    fn holding(node: &Native, group: &str) -> (Json, String) {
        moderated_core(node, group);
        after_commit(node, group, &summary(node, 1, &[]), &[]).unwrap();
        let (event, inner) = own_grant(node, Some(1));
        node.transact(None, |t| accept(t, group, &event, &inner))
            .unwrap();
        let newcomer = "ac:v0:newcomer".to_owned();
        (summary(node, 1, &[(&newcomer, "mb-newcomer")]), newcomer)
    }

    /// The commit's floor, `sql` run first in its transaction, as the
    /// groups' host reports it; the transaction rolls back.
    fn after_commit_with(
        node: &Native,
        group: &str,
        sql: &str,
        summary: &Json,
        joined: &[String],
    ) -> Failure {
        node.transact(None, |t| {
            t.stored(|tx| tx.execute(sql, &[]).map(drop))?;
            let h = GroupsHost::new(t);
            let done = run_to_end(h.floor_after_commit(group, summary, joined)).unwrap();
            assert_eq!(h.seam(), None, "{sql}");
            Err::<(), _>(done.map_or_else(|e| h.failure(group, e), |()| panic!("{sql}: done")))
        })
        .unwrap_err()
    }

    /// A copy the send path can't queue (the store failed under it) is the
    /// store's failure, and the commit's message is tried again; a copy the
    /// send path refuses (the group is no longer active) fails the message
    /// alone, as the Python's `DaemonError` does. Neither keeps anything.
    #[tokio::test]
    async fn a_copy_that_cant_be_queued_is_retried_and_a_refused_one_fails_alone() {
        let (_dir, node, group) = node();
        let (joined, newcomer) = holding(&node, &group);
        let to = [newcomer];
        let before = floor_row(&node, &group);
        let got = after_commit_with(&node, &group, "DROP TABLE outbox", &joined, &to);
        assert_eq!(got.kind, Kind::Transient, "{got:?}");
        let got = after_commit_with(
            &node,
            &group,
            "UPDATE groups SET status = 'left'",
            &joined,
            &to,
        );
        assert_eq!((got.kind, got.reason.as_str()), (Kind::Fails, "CoreError"));
        assert_eq!(floor_row(&node, &group), before);
        assert_eq!(floor_queued(&node).len(), 0);
    }

    /// A summary of an epoch the core has already left records no facts
    /// for it: only the current epoch's are the core's to give.
    #[tokio::test]
    async fn a_summary_of_an_epoch_the_core_has_left_records_no_facts_for_it() {
        let (_dir, node, group) = node();
        moderated_core(&node, &group);
        let facts = || floor_row(&node, &group).1["facts"].clone();
        let before = facts();
        after_commit(&node, &group, &summary(&node, 0, &[]), &[]).unwrap();
        assert_eq!(facts(), before);
        assert_eq!(facts().get("1"), None);
        after_commit(&node, &group, &summary(&node, 1, &[]), &[]).unwrap();
        assert_eq!(facts()["1"]["mode"], "moderated");
    }

    /// A grant at or below the register's folded bound changes nothing and
    /// writes nothing: no grant can come after the value it was folded into.
    #[tokio::test]
    async fn a_grant_below_the_folded_bound_writes_nothing() {
        let (_dir, node, group) = node();
        moderated(&node, &group, &json!({}));
        let me = node.me();
        let instance = format!("{:016x}", node.instance().instance_id());
        let bound = json!([0, 5, me, instance]);
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                tx.execute(
                    "UPDATE floor_state SET state = json_set(state, '$.bound', json(?)) \
                     WHERE group_id = ?",
                    &[
                        SqlValue::Text(bound.to_string()),
                        SqlValue::Text(group.clone()),
                    ],
                )
                .map(drop)
            })
            .unwrap();
        let (writes, holder) = (
            query(&node, "SELECT * FROM floor_writes"),
            floor_row(&node, &group).0,
        );
        let (event, inner) = own_grant(&node, Some(0));
        node.transact(None, |t| accept(t, &group, &event, &inner))
            .unwrap();
        assert_eq!(query(&node, "SELECT * FROM floor_writes"), writes);
        assert_eq!(floor_row(&node, &group).0, holder);
    }

    /// A message to seal as this instance's grant that isn't an object is
    /// refused as unreadable, never sealed.
    #[tokio::test]
    async fn a_grant_to_seal_that_isnt_an_object_is_refused() {
        let (_dir, node, group) = node();
        node.transact(None, |t| {
            let mut host = FloorHost::new(t);
            let sealed = register::seal(&mut host, &group, &mut Json::Null, "m-1", 0);
            assert!(matches!(sealed, Err(Error::State(_))), "{sealed:?}");
            Ok(())
        })
        .unwrap();
    }

    /// A confirmation the store fails under is postponed (tried again),
    /// never failed for good.
    #[tokio::test]
    async fn a_confirmation_the_store_fails_under_is_postponed() {
        let (_dir, node, group) = node();
        pending_grant(&node, &group, &json!({}));
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("DROP TABLE floor_state", &[]).map(drop))
            .unwrap();
        assert_eq!(
            floor_confirmed(&node, &group, "m-own"),
            Err(Stop::Transient)
        );
    }
}
