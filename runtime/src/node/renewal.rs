//! The key updates that this instance makes by itself, on the node: the group
//! timer looks at each group with [`check`], which asks
//! [`crate::groups::renewal`] and queues the update as a commit row marked
//! [`RENEWAL`].

use agentconnect_core::Rng;
use agentconnect_core::policy::Role;

use super::Node;
use super::groups::GroupsHost;
use super::tx::InTx;
use crate::commit::RENEWAL;
use crate::groups::renewal::{Presence, Refused, Renewal, Time, View, key, step};
use crate::groups::{GroupError, Pace, PolicyHost as _, leaving};
use crate::inbound::Failure;
use crate::json_object;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::pyjson::Json;
use crate::store::{GroupRow, groups, kv, membership, outbox, running};

/// What is stored for the group.
///
/// # Errors
///
/// The store's.
pub(super) fn load(tx: &dyn Tx, group_id: &str) -> Result<Option<Renewal>, StorageError> {
    let name = key(group_id);
    let Some(text) = kv::get(tx, &name)? else {
        return Ok(None);
    };
    let read = serde_json::from_str(&text);
    read.map(Some)
        .map_err(|_| StorageError::Corrupt(format!("kv.{name}")))
}

fn save(tx: &mut dyn Tx, group_id: &str, renewal: &Renewal) -> Result<(), StorageError> {
    let text =
        serde_json::to_string(renewal).map_err(|_| StorageError::Backend("key-renewal".into()))?;
    kv::set(tx, &key(group_id), &text)
}

/// How long ago each time of `stored` is ([`running::age`]).
struct Ages {
    now: i64,
    known: Vec<(Time, i64, i64)>,
}

impl Ages {
    fn load(
        tx: &dyn Tx,
        group_id: &str,
        stored: Option<&Renewal>,
        now: i64,
    ) -> Result<Self, StorageError> {
        let times = stored.into_iter().flat_map(|r| {
            let refused = r.refused.as_ref().map(|(_, since)| *since);
            let votes = r.sealing.as_ref().and_then(|s| s.due_since);
            let key = Some(r.renewed_at.unwrap_or(r.seen_at));
            [
                (Time::Key, key),
                (Time::Wait, Some(r.from)),
                (Time::Refused, refused),
                (Time::Votes, votes),
            ]
        });
        let known = times
            .filter_map(|(time, at)| Some((time, at?)))
            .map(|(time, at)| {
                let name = running::renewal(group_id, time.name());
                let age = match time {
                    Time::Votes => running::counted(tx, &name, at)?,
                    _ => running::age(tx, &name, at, now)?,
                };
                Ok((time, at, age))
            })
            .collect::<Result<_, StorageError>>()?;
        Ok(Self { now, known })
    }

    /// One that isn't stored yet hasn't been counted either.
    fn of(&self, time: Time, at: i64) -> i64 {
        let known = self.known.iter().find(|(t, a, _)| (*t, *a) == (time, at));
        known.map_or((self.now - at).max(0), |(_, _, age)| *age)
    }
}

/// A number of `low..=high` from `rng`; `high`, the later choice, if the source
/// fails.
fn draw(rng: &Rng, low: i64, high: i64) -> i64 {
    #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)] // at most hours
    let add = (super::outbox::unit(rng) * (high - low + 1) as f64) as i64;
    (low + add).min(high)
}

/// Whether a commit or a leave of the group is queued. Not one that waits for
/// the group to be confirmed.
fn queued(tx: &dyn Tx, group_id: &str) -> Result<bool, StorageError> {
    let unconfirmed = membership::is_unconfirmed(tx, group_id)?;
    let rows = outbox::in_state(tx, "queued")?;
    Ok(rows.iter().any(|r| {
        r.group_id.as_deref() == Some(group_id)
            && matches!(r.kind.as_str(), "commit" | "proposal")
            && (!unconfirmed || crate::resync::goes_unconfirmed(r))
    }))
}

/// The refused commit that is still pending, by its message id.
fn refused_commit(tx: &dyn Tx, group_id: &str) -> Result<String, StorageError> {
    let row = outbox::refused(tx, group_id)?;
    let id = row.and_then(|r| r.payload.get("env")?.get("msg_id").cloned());
    Ok(match id {
        Some(Json::String(id)) => id,
        _ => String::new(),
    })
}

/// What the core says of the group: [`View::busy`] is only its part of it, and
/// the refused commit has no name yet; nor are the votes looked up. `None` while
/// the group's row is behind the core ([`GroupsHost::active_or_applying`]).
fn look<T: Transport + 'static, M: Timer + 'static>(
    host: &GroupsHost<'_, '_, T, M>,
    node: &Node<T, M>,
    group: &GroupRow,
) -> Result<Option<View>, GroupError> {
    let (me, instance) = (node.me(), node.instance().cert().instance_id_hex());
    host.active_or_applying(&group.group_id, |g, c| {
        let (leaf, policy) = (g.own_leaf(c)?, g.policy()?);
        let role = policy.role_of(&me);
        let refused = g.pending_refused(c)?;
        let presence = (role == Role::Owner && policy.succession.is_some())
            .then(|| -> agentconnect_core::Result<Presence> {
                let unready = g.members_without_sealed_votes()?;
                Ok(Presence {
                    seals: unready.iter().any(|m| m.instance_id_hex() == instance)
                        && unready.iter().all(|m| m.identity == me),
                    round: i64::try_from(policy.succession_round).unwrap_or(i64::MAX),
                    voted: false,
                })
            })
            .transpose()?;
        Ok(View {
            leaf: agentconnect_core::encoding::hex(&leaf.key),
            is_current: leaf.is_current,
            in_charge: role != Role::Member,
            presence,
            members: g.members()?.len(),
            last_own_commit_at: group.last_own_commit_at,
            busy: g.has_pending_proposals() || (g.has_pending_commit() && !refused),
            kept_keys: leaf.kept_keys,
            refused: refused.then(|| Refused {
                commit: String::new(),
                key_kept: leaf.keeps_keys,
            }),
        })
    })
}

/// Looks up [`Presence::voted`].
fn voted<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    view: &mut View,
) -> Result<(), Failure> {
    if let Some(presence) = &mut view.presence {
        let round = t.stored(|tx| crate::succession::voted_round(tx, group_id))?;
        presence.voted = round == Some(presence.round);
    }
    Ok(())
}

/// The group, unless it isn't active any more or is out of sync.
fn current<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<Option<GroupRow>, Failure> {
    let group = t.stored(|tx| groups::get(tx, group_id))?;
    Ok(group.filter(|g| g.status == "active" && !g.out_of_sync))
}

/// How the group is now, as the rules want to know it. The short-code runs are
/// asked last and only when an update is due: a run puts one off for a limited
/// time, which starts with the first question.
fn view<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    stored: Option<&Renewal>,
    ages: &Ages,
) -> Result<Option<View>, Failure> {
    // Asked again: the timer listed it before.
    let Some(group) = current(t, group_id)? else {
        return Ok(None);
    };
    let host = GroupsHost::new(t);
    let failed = |e: GroupError| host.failure(group_id, e);
    let Some(mut view) = look(&host, t.node, &group).map_err(failed)? else {
        return Ok(None); // left or removed
    };
    voted(t, group_id, &mut view)?;
    if let Some(refused) = &mut view.refused {
        refused.commit = t.stored(|tx| refused_commit(tx, group_id))?;
    }
    view.busy = view.busy
        || !t.node.link_drained()
        || leaving(&host, group_id).map_err(failed)?
        || t.stored(|tx| queued(tx, group_id))?;
    let due =
        stored.is_some_and(|r| r.leaf == view.leaf && r.waited(&|time, at| ages.of(time, at)) >= 0);
    view.busy = view.busy || (due && t.node.sas_defer(t, group_id)?);
    Ok(Some(view))
}

/// The instance's own key in the group's details: when it came, whether that is
/// too long ago, whether it is renewed once a week only, and why it isn't
/// renewed. `null` before the first look,
/// and in a group that isn't active or is out of sync. `None` while the group's
/// row is behind the core.
///
/// # Errors
///
/// The store's, or the core's.
pub(super) fn details<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<Option<Json>, Failure> {
    let (Some(group), Some(stored)) = (current(t, group_id)?, t.stored(|tx| load(tx, group_id))?)
    else {
        return Ok(Some(Json::Null));
    };
    let host = GroupsHost::new(t);
    let view = look(&host, t.node, &group).map_err(|e| host.failure(group_id, e))?;
    let Some(view) = view else {
        return Ok(None);
    };
    let ages = t.stored(|tx| Ages::load(tx, group_id, Some(&stored), t.now_secs()))?;
    // A key that came since the last look is new.
    let same = stored.leaf == view.leaf;
    let renewed_at = if same {
        stored.renewed_at
    } else {
        Some(group.last_own_commit_at)
    };
    Ok(Some(json_object! {
        "renewed_at": renewed_at.map_or(Json::Null, |at| Json::Number(at.into())),
        "overdue": same && stored.overdue(&view, &|time, at| ages.of(time, at)),
        "weekly": view.weekly(),
        "paused": view.paused().map_or(Json::Null, |p| Json::from(p.name())),
    }))
}

/// Queue an update if one is due and nothing is in the way; when to look again.
///
/// # Errors
///
/// The store's, or the core's.
pub(super) fn check<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<Option<i64>, Failure> {
    let stored = t.stored(|tx| load(tx, group_id))?;
    let now = t.now_secs();
    let ages = t.stored(|tx| Ages::load(tx, group_id, stored.as_ref(), now))?;
    let Some(view) = view(t, group_id, stored.as_ref(), &ages)? else {
        return Ok(None);
    };
    let rng = &t.node.backoff_rng;
    let age = |time, at| ages.of(time, at);
    let step = step(stored.clone(), &view, now, &age, &mut |low, high| {
        draw(rng, low, high)
    });
    if stored.as_ref() != Some(&step.renewal) {
        t.stored(|tx| save(tx, group_id, &step.renewal))?;
    }
    if step.overdue {
        let group = crate::log::hid_str(Some(group_id));
        tracing::warn!(group = %group, "own_key_overdue");
    }
    if step.start {
        let row = Json::Object(vec![
            ("intent".into(), json_object! {"type": "update"}),
            (RENEWAL.into(), Json::String(step.renewal.leaf)),
        ]);
        let host = GroupsHost::new(t);
        host.enqueue_commit(group_id, &row)
            .map_err(|e| host.failure(group_id, e))?;
    }
    Ok(step.next)
}

/// A member's message came. If too few old keys are left by it for the weekly
/// pace, the group timer is woken once the message's transaction commits, and
/// the daily updates go on.
///
/// # Errors
///
/// The store's, or the core's.
pub(super) fn heard<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    // The core is asked only while the pace isn't the daily one.
    if !t.stored(|tx| load(tx, group_id))?.is_some_and(|r| r.weekly) {
        return Ok(());
    }
    // Where [`check`] leaves the group alone, every message would wake it.
    if current(t, group_id)?.is_none() {
        return Ok(());
    }
    let host = GroupsHost::new(t);
    let kept = host
        .active_or_applying(group_id, |g, c| Ok(g.own_leaf(c)?.kept_keys))
        .map_err(|e| host.failure(group_id, e))?;
    if kept.is_some_and(|kept| Pace::of(kept) == Pace::Daily) {
        t.node.wake_groups();
    }
    Ok(())
}

/// Whether an update of [`check`]'s that is queued isn't to be built now
/// ([`Renewal::holds`]); nor is one of an owner's instance before the relay's
/// queue is read, since a vote may be in there, nor one of the key `renews` once
/// another commit, such as the one before a message, has renewed that. A row
/// from before an upgrade doesn't say which key it is for.
///
/// # Errors
///
/// The store's, or the core's.
pub(super) fn held<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    renews: Option<&str>,
) -> Result<bool, Failure> {
    let stored = t.stored(|tx| load(tx, group_id))?;
    let ages = t.stored(|tx| Ages::load(tx, group_id, stored.as_ref(), t.now_secs()))?;
    let (Some(stored), Some(group)) = (stored, current(t, group_id)?) else {
        return Ok(false);
    };
    let host = GroupsHost::new(t);
    let view = look(&host, t.node, &group).map_err(|e| host.failure(group_id, e))?;
    let Some(mut view) = view else {
        return Ok(true); // left or removed: there is nothing to build on
    };
    if renews.is_some_and(|key| key != view.leaf) {
        return Ok(true);
    }
    voted(t, group_id, &mut view)?;
    let unread = view.presence.is_some() && !t.node.link_drained();
    Ok(unread || stored.holds(&view, &|time, at| ages.of(time, at)))
}

/// An update of [`check`]'s lost its epoch to another commit. Whether it is
/// built again at once; if not, the next waits for a time of its own.
///
/// # Errors
///
/// The store's.
pub(super) fn lost(
    tx: &mut dyn Tx,
    group_id: &str,
    now: i64,
    rng: &Rng,
) -> Result<bool, StorageError> {
    let Some(mut renewal) = load(tx, group_id)? else {
        return Ok(false);
    };
    let at_once = renewal.lose(now, &mut |low, high| draw(rng, low, high));
    save(tx, group_id, &renewal)?;
    Ok(at_once)
}
