//! Asking the group for a way back once this instance is out of sync
//! (ADR-014): the worker that makes a request, sends it, and sends it again.
//! [`crate::resync`] says when.
//!
//! It asks only while the core keeps what the way back needs, and only over
//! a connection whose relay names the feature. An older relay refuses the
//! envelope without saying which one it refused.
//!
//! The core makes a request in the transaction that records it, and commits
//! first. After a crash between the two the core has one request that was
//! never sent. It names one leaf more in the next one, and expires.

use std::sync::{Arc, PoisonError};
use std::time::{Duration, UNIX_EPOCH};

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::group::Group;
use agentconnect_core::{Client, SqliteStore};
use serde_json::Value;

use super::Node;
use super::tx::InTx;
use crate::after_commit;
use crate::inbound::Failure;
use crate::json_object;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::relay::Feature;
use crate::resync::lost::WayBack;
use crate::resync::{self, LIFETIME_SECS, Step};
use crate::send::Stop;
use crate::store::resyncs::{self, Live};
use crate::store::{GroupRow, asking, groups, membership, outbox};

/// How long until a commit that may be under way is looked at again.
const COMMIT_SECS: i64 = 60;
/// How long until a group that can't be asked now is looked at again.
const UNABLE_SECS: i64 = 24 * 3600;

/// What a look at one group found.
enum Found {
    /// The live request is to go out.
    Send(Live),
    /// Nothing before this time.
    Wait(i64),
}

/// What became of a request that was sent.
enum Sent {
    /// The relay passes it on.
    Taken,
    /// Refused for good. That counts as sent: the same bytes would be refused
    /// again at once, and by the next time the group may have moved on.
    Refused,
    /// Refused, as this instance isn't in the group, or there is none: an
    /// invite is needed.
    NoMember,
    /// It is tried again soon.
    NotNow,
}

/// Why no request can be made.
enum Unable {
    /// The core refused.
    Core(CoreError),
    /// The core has confirmed the group, and with that dropped what a way back
    /// needs; the store lost that, and the human doubts the group. Only whoever
    /// is in it could answer.
    Settled,
}

/// The codes of [`Sent::NoMember`].
const NO_MEMBER: [&str; 2] = ["not_member", "unknown_group"];

/// Whether this instance is in the group and out of sync with it. Only then
/// is there a way back to ask for, and to take.
pub(super) fn fell_out(group: &GroupRow) -> bool {
    group.status == "active" && group.out_of_sync
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Something about `group_id` changed. Wake the worker once the transaction
    /// open on this thread commits, or now if none is: a look before that
    /// wouldn't find the group.
    pub(super) fn wake_asking(&self, group_id: &str) {
        super::lock(&self.unanswerable).remove(group_id);
        let wake = Arc::clone(&self.ask_wake);
        after_commit::after_commit(Box::new(move || wake.notify_one()));
    }

    /// Whether this instance may still come back into `group_id`, which it is
    /// out of sync with: a request can be answered, or one will be made. Its
    /// messages wait for that. While the store can't say, they do too. Not once
    /// the last try showed that nobody will answer, or it has given up.
    pub(super) fn may_return(&self, group_id: &str) -> bool {
        if super::lock(&self.unanswerable).contains(group_id) {
            return false;
        }
        let now = self.now_secs();
        // Whether it has given up, and if not, whether a request is out.
        let asked = self.tx(|tx| {
            let over = asking::get(tx, group_id)?.is_some_and(|a| a.over);
            let live = resyncs::live_groups(tx, now)?.iter().any(|g| g == group_id);
            Ok((!over).then_some(live))
        });
        let Some(live) = asked.unwrap_or(Some(true)) else {
            return false;
        };
        live || self.link.supports(Feature::ResyncRequest) && self.keeps_a_way_back()
    }

    /// Nobody will answer for `group_id`, as far as this node can tell: the
    /// messages that waited for it fail now.
    fn give_up_waiting(&self, group_id: &str) {
        super::lock(&self.unanswerable).insert(group_id.to_owned());
        self.wake_outbox();
    }

    /// **Tests only**: this node asks its groups for a way back, as no release
    /// does yet: its leaves list `ac_resync`, and it keeps the keys that a
    /// return needs. For a node that isn't started, at every start.
    ///
    /// No release may do this before a node that came back holds back its
    /// agent's messages and its person's changes until other members confirmed
    /// the group (ADR-014, "Until the group is confirmed"): a member that works
    /// with the relay could lead it into a group of its own.
    ///
    /// # Errors
    ///
    /// Why not; nothing changed then. In a group that it is in already its leaf
    /// has to list it: what a node does after an upgrade isn't done here.
    #[cfg(any(test, feature = "testing"))]
    pub fn enable_resync_for_tests(&self) -> Result<(), String> {
        let held = self.tx(|tx| groups::all(tx)).map_err(|e| e.reason)?;
        let databases = self.databases().ok_or("stopped")?;
        let mut client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let me = client.instance().mailbox_id().clone();
        for row in held.iter().filter(|g| g.status == "active") {
            let listed = b64_decode(&row.group_id, "group_id")
                .and_then(|gid| client.load_group(&gid))
                .and_then(|group| group.map_or(Ok(Vec::new()), |g| g.members_without_resync()));
            let without = listed.map_err(|e| e.to_string())?;
            if without.iter().any(|m| m.mailbox_id == me) {
                return Err("a group was joined without re-sync".into());
            }
        }
        client.list_resync_for_testing();
        client.keep_epoch_keys_for_testing(true);
        client.keep_leaf_keys_for_testing(true);
        Ok(())
    }

    /// The commit `env`, held for a join of `group_id`, may be the answer to
    /// this instance's request: by the relay's `routing`, it replaces its leaf.
    /// The Welcome has ten minutes from then on.
    pub(super) fn note_replaced(&self, group_id: &str, env: &Value) {
        let me = self.mailbox();
        let names = |list: &str| {
            let list = env["routing"][list].as_array();
            list.is_some_and(|l| l.iter().any(|m| m.as_str() == Some(&me)))
        };
        if env["kind"] != "commit" || !names("add") || !names("remove") {
            return;
        }
        let now = self.now_secs();
        let noted = self.tx(|tx| {
            let kept = resyncs::get(tx, group_id)?;
            let Some(mut kept) = kept.filter(|k| k.asked.replaced_at.is_none()) else {
                return Ok(());
            };
            kept.asked.replaced_at = Some(now);
            resyncs::put(tx, group_id, &kept)
        });
        match noted {
            Ok(()) => self.wake_asking(group_id),
            // It is held unacked, so the relay delivers it again.
            Err(failure) => tracing::warn!(reason = ?failure.kind, "resync_replaced_not_noted"),
        }
    }

    /// A pass, then a wait for a wake, a change of the link or the pass's
    /// next due time.
    pub(super) async fn ask_worker(&self) {
        let mut link = self.link.connected_changes();
        let mut again = self.timer_backoff();
        let mut seen = 0;
        loop {
            let connections = self.link.connections();
            let due = self
                .ask_step(connections != seen, || again.next_delay())
                .await;
            seen = connections;
            let due = match due {
                Ok((due, held_up)) => {
                    if !held_up {
                        again.reset();
                    }
                    due
                }
                Err(failure) => {
                    tracing::warn!(reason = ?failure.kind, "resync_request_failed");
                    #[allow(clippy::cast_precision_loss)] // unix seconds
                    Some(self.now_secs() as f64 + again.next_delay())
                }
            };
            let sleep = async {
                match due {
                    Some(at) => {
                        let at = UNIX_EPOCH + Duration::try_from_secs_f64(at).unwrap_or_default();
                        self.timer.sleep_until(at).await;
                    }
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = self.ask_wake.notified() => {}
                // The link lives as long as the node: it never ends.
                Ok(()) = link.changed() => {}
                () = sleep => {}
            }
        }
    }

    /// Ask for each group whose time has come. When the next is due (unix
    /// seconds), and whether the relay said "not now", so that it is tried
    /// again after `pause` seconds. One group's failure doesn't stop the
    /// others'.
    #[allow(clippy::cast_precision_loss)] // unix seconds
    pub(super) async fn ask_step(
        &self,
        connecting: bool,
        mut pause: impl FnMut() -> f64,
    ) -> Result<(Option<f64>, bool), Failure> {
        if !self.link.supports(Feature::ResyncRequest) || !self.keeps_a_way_back() {
            return Ok((None, false));
        }
        let mut due: Option<f64> = None;
        let mut held_up = false;
        for group in self.tx(|tx| groups::all(tx))? {
            if !fell_out(&group) {
                continue;
            }
            let id = group.group_id.as_str();
            let at = match self.ask(id, connecting).await {
                Ok(Some(at)) => at as f64,
                Ok(None) => {
                    held_up = true;
                    self.now_secs() as f64 + pause()
                }
                Err(failure) => {
                    let (group, why) = (crate::log::hid_str(Some(id)), failure.kind);
                    tracing::warn!(%group, reason = ?why, "resync_request_failed");
                    held_up = true;
                    self.now_secs() as f64 + pause()
                }
            };
            due = Some(due.map_or(at, |d| d.min(at)));
        }
        Ok((due, held_up))
    }

    /// How it stands with the way back into `group_id`, for whom wants to change
    /// that group from here.
    pub(super) fn way_back(&self, tx: &dyn Tx, group_id: &str) -> Result<WayBack, StorageError> {
        if !self.keeps_a_way_back() {
            return Ok(WayBack::Off);
        }
        let asked = asking::get(tx, group_id)?;
        if let Some(asked) = &asked {
            if asked.over {
                return Ok(WayBack::Over);
            }
            if let Some((why, who)) = &asked.unable {
                return Ok(WayBack::Unable(why.clone(), who.clone()));
            }
        }
        Ok(match asked {
            _ if !self.missing_features().is_empty() => WayBack::OldRelay,
            Some(asked) if asked.told.contains(told::REQUESTED) => WayBack::Asking(asked.ran),
            _ => WayBack::Soon,
        })
    }

    /// The human wants this instance to ask for a way back into `group_id` now, as
    /// if it hadn't yet: the days it goes on for begin again. How it stands then;
    /// `None` if a commit of this instance is on its way, which has to end first.
    ///
    /// The request is made at once, unless the relay is known to take none, so that
    /// the caller can drop it all in the same transaction if none is possible.
    ///
    /// # Errors
    ///
    /// The store's or the core's.
    pub(super) fn ask_again(
        &self,
        t: &InTx<'_, T, M>,
        group_id: &str,
    ) -> Result<Option<WayBack>, Failure> {
        let now = self.now_secs();
        t.stored(|tx| {
            asking::forget(tx, group_id)?;
            if let Some(mut kept) = resyncs::get(tx, group_id)? {
                // The live one goes out again, if it can still be answered.
                kept.asked.sent_at = None;
                resyncs::put(tx, group_id, &kept)?;
            }
            asking::begin(tx, group_id, now).map(drop)
        })?;
        self.wake_asking(group_id);
        if self.missing_features().is_empty() {
            if t.stored(|tx| Ok(outbox::groups_with_a_commit(tx)?.contains(group_id)))? {
                return Ok(None);
            }
            let (_, unable) = t.stored(|tx| self.due(tx, group_id, false))?;
            self.wake_changes();
            if let Some(why) = unable {
                self.cannot_ask(t, group_id, why)?;
            }
        }
        t.stored(|tx| self.way_back(tx, group_id)).map(Some)
    }

    /// What the connected relay lacks of what this node uses, by the names of
    /// SPEC §8.2, for the human: they can ask its operator to update it. Not
    /// [`Feature::Ping`], as the node does without it over an older relay.
    pub(super) fn missing_features(&self) -> Vec<&'static str> {
        let feature = Feature::ResyncRequest;
        // In this order: a connection that ends meanwhile lacks nothing.
        let lacks = !self.link.supports(feature) && self.link.connected();
        let missing = (lacks && self.keeps_a_way_back()).then(|| feature.name());
        missing.into_iter().collect()
    }

    fn keeps_a_way_back(&self) -> bool {
        self.databases().is_some_and(|databases| {
            let client = databases.client().lock();
            client
                .unwrap_or_else(PoisonError::into_inner)
                .keeps_removals()
        })
    }

    /// The step that is due for one group, and when the next is. `None` if
    /// the relay didn't take the request now.
    async fn ask(&self, group_id: &str, connecting: bool) -> Result<Option<i64>, Failure> {
        let live = match self.look(group_id, connecting)? {
            Found::Wait(at) => return Ok(Some(at)),
            Found::Send(live) => live,
        };
        let sent = self.send_ask(group_id, &live).await;
        match sent {
            Sent::NotNow => return Ok(None),
            Sent::Refused => {}
            Sent::Taken => {
                super::lock(&self.unanswerable).remove(group_id);
            }
            // The relay may be wrong, so it is asked again as often as ever.
            Sent::NoMember => self.give_up_waiting(group_id),
        }
        let now = self.now_secs();
        self.transact(None, |t| {
            let still = t.stored(|tx| {
                let Some(mut kept) = resyncs::get(tx, group_id)? else {
                    return Ok(false);
                };
                // Another request may have taken its place meanwhile.
                if kept.live.as_ref() == Some(&live) {
                    kept.asked.sent_at = Some(now);
                    resyncs::put(tx, group_id, &kept)?;
                }
                Ok(true)
            })?;
            match sent {
                Sent::Taken if still => told::requested(t, group_id),
                Sent::NoMember if still => told::unanswered(t, group_id, "not_member", &[]),
                _ => Ok(()),
            }
        })?;
        match self.look(group_id, false)? {
            Found::Wait(at) => Ok(Some(at)),
            Found::Send(_) => Ok(Some(now)),
        }
    }

    /// What is due for the group, a new request made and recorded if one is.
    fn look(&self, group_id: &str, connecting: bool) -> Result<Found, Failure> {
        let (found, unable) = self.tx(|tx| self.due(tx, group_id, connecting))?;
        self.wake_changes();
        if let Some(why) = unable {
            self.transact(None, |t| self.cannot_ask(t, group_id, why))?;
        }
        Ok(found)
    }

    /// [`Self::look`] in the caller's transaction, and why no request could be made.
    fn due(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        connecting: bool,
    ) -> Result<(Found, Option<Unable>), StorageError> {
        let now = self.now_secs();
        let wait = |at: i64| Ok((Found::Wait(at), None));
        if !groups::get(tx, group_id)?.is_some_and(|g| fell_out(&g)) {
            // It ended since it was listed, or is in step again.
            return wait(now.saturating_add(UNABLE_SECS));
        }
        if asking::begin(tx, group_id, now)?.over {
            return wait(now.saturating_add(UNABLE_SECS));
        }
        if self.is_settled(tx, group_id)? {
            return Ok((
                Found::Wait(now.saturating_add(UNABLE_SECS)),
                Some(Unable::Settled),
            ));
        }
        let mut kept = resyncs::get(tx, group_id)?.unwrap_or_default();
        // One that can't be answered any more isn't sent again.
        let live = kept.live.clone().filter(|l| l.expires_at > now);
        let early = match (resync::next(&kept.asked, now, connecting), live) {
            (Step::Wait(at), _) => return wait(at),
            (Step::Send, Some(live)) => return Ok((Found::Send(live), None)),
            (Step::Send, None) => false,
            (Step::Make { early }, _) => early,
        };
        if outbox::groups_with_a_commit(tx)?.contains(group_id) {
            // Its answer may still be under way: it ends first.
            return wait(now.saturating_add(COMMIT_SECS));
        }
        let made = {
            let databases = self
                .databases()
                .ok_or_else(|| StorageError::Backend("stopped".into()))?;
            let client = databases
                .client()
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            make(&client, group_id)
        };
        let live = match made {
            Ok(live) => live,
            Err(CoreError::Storage(_)) => {
                return Err(StorageError::Backend("no request could be made".into()));
            }
            Err(why) => {
                // A member that can't take one back, or a group that this
                // instance isn't in: later, when that may have changed.
                let at = now.saturating_add(UNABLE_SECS);
                return Ok((Found::Wait(at), Some(Unable::Core(why))));
            }
        };
        kept.asked.note_made(now, early);
        kept.live = Some(live.clone());
        resyncs::put(tx, group_id, &kept)?;
        Ok((Found::Send(live), None))
    }

    /// Whether the human doubts the group, and the core has confirmed it
    /// ([`Unable::Settled`]).
    fn is_settled(&self, tx: &dyn Tx, group_id: &str) -> Result<bool, StorageError> {
        if !membership::unconfirmed(tx, group_id)?.is_some_and(|kept| kept.doubted) {
            return Ok(false);
        }
        let failed = || StorageError::Backend("the group can't be read".into());
        let gid = b64_decode(group_id, "group_id").map_err(|_| failed())?;
        let databases = self.databases().ok_or_else(failed)?;
        let client = (databases.client().lock()).unwrap_or_else(PoisonError::into_inner);
        let Some(group) = client.load_group(&gid).map_err(|_| failed())? else {
            return Ok(false);
        };
        let open = group.unconfirmed(&client).map_err(|_| failed())?;
        Ok(open.is_none())
    }

    /// No request can be made, for `why`: the human hears it, and what waited for
    /// the way back fails.
    fn cannot_ask(&self, t: &InTx<'_, T, M>, group_id: &str, why: Unable) -> Result<(), Failure> {
        let group = crate::log::hid_str(Some(group_id));
        let error = match &why {
            Unable::Core(why) => why.kind().as_str(),
            Unable::Settled => "settled",
        };
        tracing::info!(%group, error, "resync_not_possible");
        self.give_up_waiting(group_id);
        let (reason, who) = match why {
            // Its own leaf may be why, which it can't change from here: no
            // member's update helps then.
            Unable::Core(CoreError::ResyncUnsupported(who)) if who.contains(&self.me()) => {
                ("not_possible", vec![self.me()])
            }
            Unable::Core(CoreError::ResyncUnsupported(who)) => ("old_member", who),
            Unable::Core(CoreError::NotPermitted(_)) => ("no_room", Vec::new()),
            _ => ("not_possible", Vec::new()),
        };
        told::unanswered(t, group_id, reason, &who)
    }

    /// Send the request under a new `msg_id`, and what the relay says of it.
    async fn send_ask(&self, group_id: &str, live: &Live) -> Sent {
        let Some(msg_id) = self.try_new_msg_id() else {
            return Sent::NotNow; // no randomness now
        };
        let env = json_object! {
            "v": 0_i64,
            "kind": "resync_request",
            "group_id": group_id,
            "epoch": live.epoch,
            "msg_id": msg_id.as_str(),
            "sender": self.mailbox(),
            "ct": b64(&live.ct),
        };
        let frame = json_object! {"t": "send", "env": env};
        match self.outbox_request(&frame, &msg_id).await {
            Ok(Ok(())) => Sent::Taken,
            Ok(Err(refusal)) if NO_MEMBER.contains(&&*refusal.code) => Sent::NoMember,
            Ok(Err(refusal)) if !crate::outbox::retryable(&refusal.code) => Sent::Refused,
            Err(Stop::Error(_)) => Sent::Refused,
            _ => Sent::NotNow,
        }
    }
}

/// The core merged the commit that answers this instance's own request: it is
/// out of the group until the Welcome comes. The group stays on record, out of
/// sync.
pub(super) fn replaced_in<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    let now = t.node.now_secs();
    let group = t.stored(|tx| {
        // The core has the request, also if its row went with a rollback.
        let mut kept = resyncs::get(tx, group_id)?.unwrap_or_default();
        kept.asked.replaced_at.get_or_insert(now);
        resyncs::put(tx, group_id, &kept)?;
        groups::get(tx, group_id)
    })?;
    if group.is_some_and(|g| !g.out_of_sync) {
        return Node::mark_out_of_sync(t, group_id, "replaced", None, Vec::new());
    }
    t.node.wake_asking(group_id);
    Ok(())
}

/// A new request of this instance's. A commit of its own that is still
/// pending goes first; the core keeps that one's key.
fn make(client: &Client<SqliteStore>, group_id: &str) -> agentconnect_core::Result<Live> {
    let gid = b64_decode(group_id, "group_id")?;
    let mut group: Group = client.load_group(&gid)?.ok_or(CoreError::NotMember)?;
    if group.has_pending_commit() {
        group.discard_pending_commit(client)?;
    }
    let out = group.request_resync(client, LIFETIME_SECS)?;
    let number = |n: u64| i64::try_from(n).map_err(|_| CoreError::Internal("request out of range"));
    Ok(Live {
        epoch: number(out.epoch)?,
        ct: out.ct,
        digest: out.digest,
        expires_at: number(out.expires_at)?,
    })
}

pub(super) mod by_word;
pub(super) mod confirm;
pub(super) mod removal;
pub(super) mod told;
mod welcome;
pub(super) use welcome::heard_before_return;

pub(super) use confirm::{heard, settle as settle_unconfirmed};

#[cfg(test)]
mod tests;
