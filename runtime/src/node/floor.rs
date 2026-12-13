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
//! What isn't on the node yet is a seam: the send path, which a copy of
//! the floor for instances that joined, and a grant of this instance's,
//! go out through. A seam records which port it hit
//! ([`FloorHost::seam`]) and fails, so the transaction rolls back and the
//! message waits for that port.

use std::cell::{Cell, RefMut};
use std::sync::PoisonError;

use agentconnect_core::encoding::b64_decode;
use serde_json::{Map, Value};

use super::Node;
use super::inbound::not_ported;
use super::tx::InTx;
use crate::floor::register::{self, ClientMember, Error, GrantError, Host};
use crate::inbound::{Failure, Kind};
use crate::limits::{self, MAX_PAYLOAD_DEPTH};
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::{self, Json};
use crate::send::Stop;
use crate::store::{MemberRow, groups, members, outbox};

/// The send path: a copy of the floor, and a grant of this instance's.
const SEND: &str = "send path";

/// The floor register's host over one of the node's transactions.
pub(super) struct FloorHost<'b, 'a, T: Transport + 'static, M: Timer + 'static> {
    t: &'b InTx<'a, T, M>,
    tx: RefMut<'b, &'a mut dyn Tx>,
    me: String,
    instance: String,
    mailbox: String,
    seam: Cell<Option<&'static str>>,
}

impl<'b, 'a, T: Transport + 'static, M: Timer + 'static> FloorHost<'b, 'a, T, M> {
    /// Over `t`, whose transaction it borrows until it is dropped.
    pub(super) fn new(t: &'b InTx<'a, T, M>) -> Self {
        Self {
            t,
            tx: t.lend(),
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

impl<T: Transport + 'static, M: Timer + 'static> Host for FloorHost<'_, '_, T, M> {
    fn tx(&mut self) -> &mut dyn Tx {
        &mut **self.tx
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
        Ok(members::of(&**self.tx, group_id)?)
    }

    fn group_status(&mut self, group_id: &str) -> Result<Option<String>, Error> {
        Ok(groups::get(&**self.tx, group_id)?.map(|g| g.status))
    }

    fn groups(&mut self) -> Result<Vec<(String, String)>, Error> {
        Ok(groups::all(&**self.tx)?
            .into_iter()
            .map(|g| (g.group_id, g.status))
            .collect())
    }

    fn outbox_state(&mut self, msg_id: &str) -> Result<Option<String>, Error> {
        Ok(outbox::state_of(&**self.tx, msg_id)?)
    }

    /// Recorded in the transaction and handed on once it commits.
    fn emit(&mut self, group_id: &str, kind: &str, data: Json) -> Result<(), Error> {
        self.t
            .emit_with(&mut **self.tx, Some(group_id), kind, None, &data)
            .map_err(|f| Error::Host(f.reason))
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
        self.t
            .emit_with(&mut **self.tx, Some(group_id), kind, Some(cause), &data)
            .map_err(|f| Error::Host(f.reason))?;
        Ok(Value::Null)
    }

    /// The send path: its port.
    fn queue_copy(&mut self, _: &str, _: Json, _: Vec<String>) -> Result<String, Error> {
        Err(Error::Host(self.hit(SEND)))
    }

    /// The send path: its port.
    fn queue_grant(&mut self, _: &str, _: Json, _: &str) -> Result<String, GrantError> {
        Err(GrantError::Failed(Error::Host(self.hit(SEND))))
    }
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
    // A seam it hit is the message's to wait for, whatever it answered:
    // what it wrote rolls back, and nothing is sent.
    match host.seam() {
        Some(port) => Err(not_ported(port)),
        None => accepted.map_err(|e| failure(group_id, &e)),
    }
}

/// The relay took this instance's `control.floor` `msg_id`
/// (`FloorService.confirmed`), in a transaction of its own: for the outbox
/// worker once the relay accepted the row. The write is final, and the
/// instances that joined since it was sealed get a copy if it changes the
/// settled value. A seam it hits (a copy goes through the send path) and a
/// store failure postpone the row (`Stop::Transient`); a stored state it
/// can't read fails it.
///
/// # Errors
///
/// [`Stop::Transient`] or [`Stop::Error`].
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the node's outbox worker calls it once the relay took a row"
    )
)]
pub(super) fn floor_confirmed<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
    group_id: &str,
    msg_id: &str,
) -> Result<(), Stop> {
    node.transact(None, |t| {
        let mut host = FloorHost::new(t);
        let done = register::confirmed(&mut host, group_id, msg_id);
        match host.seam() {
            Some(port) => Err(not_ported(port)),
            None => done.map_err(|e| failure(group_id, &e)),
        }
    })
    .map_err(|f| match f.kind {
        Kind::Fails => Stop::Error(f.reason),
        _ => Stop::Transient,
    })
}

/// The register's failure as the node reports it: the store's is
/// transient, the rest fail the message alone.
fn failure(group_id: &str, e: &Error) -> Failure {
    let (kind, reason) = match e {
        Error::Storage(_) => (Kind::Transient, "StorageError"),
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
    use crate::node::test_support::node;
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
            let members = host.client_members(&group).unwrap();
            assert_eq!(members.len(), 1);
            assert_eq!(members[0].identity, node.me());
            assert_eq!(host.epoch(&group).unwrap(), 0);
            assert_eq!(host.groups().unwrap(), [(group.clone(), "active".into())]);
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
            assert!(host.queue_copy(&group, Json::Null, Vec::new()).is_err());
            assert!(host.queue_grant(&group, Json::Null, "human").is_err());
            assert_eq!(host.seam(), Some("send path"));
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
    }

    /// An event the host can't record fails the register's call, as the
    /// host's failure.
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
            assert!(matches!(told, Err(Error::Host(_))), "{told:?}");
            let recorded = host.record(&group, "floor_changed", "c", data());
            assert!(matches!(recorded, Err(Error::Host(_))), "{recorded:?}");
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

    /// A grant that moves what instances that joined later were told needs
    /// a copy sent to them: the send path's seam, so the message waits for
    /// its port and nothing is kept.
    #[tokio::test]
    async fn a_grant_that_needs_a_copy_waits_for_the_send_path() {
        let (_dir, node, group) = node();
        let later = json!({"1": {"identities": ["ac:v0:later"], "copier": true}});
        moderated(&node, &group, &later);
        let before = floor_row(&node, &group);
        let (event, inner) = own_grant(&node, Some(0));
        let got = node
            .transact(None, |t| accept(t, &group, &event, &inner))
            .unwrap_err();
        assert_eq!(got.kind, Kind::WaitsUnbounded, "{got:?}");
        assert_eq!(got.reason, "not_ported:send path", "{got:?}");
        assert_eq!(floor_row(&node, &group), before, "nothing kept");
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
    /// told needs a copy, the send path's seam: the row is postponed, and
    /// nothing is kept. A state it can't read fails the row.
    #[tokio::test]
    async fn a_confirmation_needing_a_copy_is_postponed() {
        let (_dir, node, group) = node();
        let later = json!({"1": {"identities": ["ac:v0:later"], "copier": true}});
        pending_grant(&node, &group, &later);
        let before = floor_row(&node, &group);
        assert_eq!(
            floor_confirmed(&node, &group, "m-own"),
            Err(Stop::Transient)
        );
        assert_eq!(floor_row(&node, &group), before, "nothing kept");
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
}
