//! The group that this instance came back to, once those who may say so have
//! confirmed it ([`crate::resync::confirm`] has the rules). What is heard
//! counts for the return it was heard under: it is kept, looked at and acted on
//! in the message's transaction.

use std::collections::BTreeSet;

use agentconnect_core::group::{LastConfirmed, MemberInfo};
use agentconnect_core::policy::GroupPolicy;

use crate::freshness;
use crate::inbound::Failure;
use crate::node::fresh::FreshTx;
use crate::node::groups::GroupsHost;
use crate::node::tx::InTx;
use crate::platform::{StorageError, Timer, Transport, Tx};
use crate::resync::confirm::{Changes, Return, Verdict};
use crate::resync::ways::Ways;
use crate::store::policy::{AuditRow, audit_add};
use crate::store::{admissions, groups, membership};

/// The group as the core has it.
struct Seen {
    epoch: u64,
    /// What it last knew for sure; `None` if the core has confirmed the group. It
    /// did so in a transaction that the store rolled back.
    last: Option<LastConfirmed>,
    members: Vec<MemberInfo>,
    policy: GroupPolicy,
}

/// A beacon in `group_id`, the message `(sender, msg_id)`, of the member with
/// the mailbox id `mailbox`, sealed in `epoch`.
///
/// # Errors
///
/// The store's, or the core's.
pub(in crate::node) fn heard<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    mailbox: &str,
    (sender, msg_id): (&str, &str),
    epoch: u64,
) -> Result<(), Failure> {
    let Some(mut kept) = t.stored(|tx| membership::unconfirmed(tx, group_id))? else {
        return Ok(());
    };
    let seen = look(t, group_id)?;
    let Some(last) = seen.last.as_ref().filter(|_| !kept.unreadable) else {
        return settle(t, group_id);
    };
    let older = kept.older.contains(&(sender.to_owned(), msg_id.to_owned()));
    if older || epoch < last.returned_at {
        return Ok(());
    }
    let admitted = t.stored(|tx| admissions::confirmed(tx, group_id))?;
    let me = t.node.me();
    let back = seen.back(last, &me, &admitted);
    let from = seen.members.iter().find(|m| m.mailbox_id == mailbox);
    let Some(from) = from.filter(|m| back.counts(m)) else {
        return Ok(());
    };
    if kept.heard.insert(from.identity.clone()) {
        t.stored(|tx| membership::set_unconfirmed(tx, group_id, &kept))?;
    }
    settle(t, group_id)
}

/// The person compared short codes with `identity`'s `instance` (hex), and they
/// matched, after this return. It counts when the person confirms the group
/// ([`Return::unaccounted`]).
///
/// # Errors
///
/// The store's, or the core's.
pub(in crate::node) fn compared<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    (identity, instance): (&str, &str),
) -> Result<(), Failure> {
    let Some(mut kept) = t.stored(|tx| membership::unconfirmed(tx, group_id))? else {
        return Ok(());
    };
    let seen = look(t, group_id)?;
    let Some(last) = seen.last.as_ref().filter(|_| !kept.unreadable) else {
        return settle(t, group_id);
    };
    let admitted = t.stored(|tx| admissions::confirmed(tx, group_id))?;
    let me = t.node.me();
    let back = seen.back(last, &me, &admitted);
    let mut theirs = seen.members.iter();
    let with = theirs.find(|m| m.identity == identity && m.instance_id_hex() == instance);
    if with.is_some_and(|m| back.vouches(m)) && kept.compared.insert(identity.to_owned()) {
        t.stored(|tx| membership::set_unconfirmed(tx, group_id, &kept))?;
    }
    Ok(())
}

/// The person takes back that the codes of `identity` matched, who may have left
/// the group since. Whether that had been kept.
///
/// # Errors
///
/// The store's.
pub(in crate::node) fn not_compared(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
) -> Result<bool, StorageError> {
    let Some(mut kept) = membership::unconfirmed(tx, group_id)? else {
        return Ok(false);
    };
    let was = kept.compared.remove(identity);
    if was {
        membership::set_unconfirmed(tx, group_id, &kept)?;
    }
    Ok(was)
}

/// The human doesn't trust the group: from now on nobody confirms it but them,
/// until they do, leave it or join anew. That holds also if this instance can't
/// ask for another way back, which a relay can bring about, and in whatever the
/// next answer leads into.
///
/// # Errors
///
/// The store's.
pub(in crate::node) fn doubted<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    let kept = t.stored(|tx| membership::unconfirmed(tx, group_id))?;
    let Some(mut kept) = kept.filter(|k| !k.unreadable) else {
        return Ok(());
    };
    kept.doubted = true;
    // The doubt holds also if the core can't say who let this instance in.
    if let Some(last) = look(t, group_id).ok().and_then(|seen| seen.last) {
        kept.distrusted = Some(last.answered_by.identity);
    }
    t.stored(|tx| membership::set_unconfirmed(tx, group_id, &kept))
}

/// Confirms the group if enough speaks for it now, unless the human doubts it or
/// this instance is out of step with it: the next answer may lead into another
/// one, and would be refused if this one were confirmed meanwhile.
///
/// # Errors
///
/// The store's, or the core's.
pub(in crate::node) fn settle<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Failure> {
    let Some(kept) = t.stored(|tx| membership::unconfirmed(tx, group_id))? else {
        return Ok(());
    };
    if kept.doubted {
        return Ok(());
    }
    let host = GroupsHost::new(t);
    let seen = look(t, group_id)?;
    let request = match &seen.last {
        None => None,
        Some(_) if is_away(t, group_id)? => return Ok(()),
        Some(last) => {
            let admitted = t.stored(|tx| admissions::confirmed(tx, group_id))?;
            let anchored = is_anchored(t, group_id).map_err(crate::emit::stored)?;
            let me = t.node.me();
            let verdict = seen
                .back(last, &me, &admitted)
                .verdict(&kept.heard, anchored);
            if verdict != Verdict::Confirmed {
                return Ok(());
            }
            Some(last.request)
        }
    };
    host.confirm(group_id, request.as_ref(), false)
        .map_err(|e| host.failure(group_id, e))?;
    tracing::info!(group = %crate::log::hid_str(Some(group_id)), "resync_confirmed");
    Ok(())
}

/// Whether this instance fell out of the group, or its human had it ask for
/// another way back.
fn is_away<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<bool, Failure> {
    let group = t.stored(|tx| groups::get(tx, group_id))?;
    Ok(group.as_ref().is_some_and(super::fell_out))
}

/// The unconfirmed group as the person has to look at it.
pub(in crate::node) struct View {
    /// The group's epoch now: what the person was shown is of this one.
    pub(in crate::node) epoch: u64,
    pub(in crate::node) kept: membership::Unconfirmed,
    /// `None` if the core has confirmed the group already: there is nothing to
    /// compare it with, and nobody to account for.
    pub(in crate::node) last: Option<LastConfirmed>,
    pub(in crate::node) members: Vec<MemberInfo>,
    pub(in crate::node) needed: usize,
    /// The policy asks for signs of life, which this instance doesn't send
    /// meanwhile: the others may be waiting for them (SPEC §9.5).
    pub(in crate::node) others_wait: bool,
    /// What the person can do.
    pub(in crate::node) ways: Ways,
    /// Whom the person has to account for first.
    pub(in crate::node) open: BTreeSet<String>,
    pub(in crate::node) changes: Changes,
}

impl View {
    /// Those in the group that this instance tried to remove, one of their
    /// instances at least.
    pub(in crate::node) fn barred(&self) -> BTreeSet<String> {
        let roster = self.last.iter().flat_map(|last| &last.roster);
        let barred = roster.filter(|k| k.barred);
        let here = |m: &MemberInfo| self.members.iter().any(|n| n.mailbox_id == m.mailbox_id);
        barred
            .filter(|k| here(&k.member))
            .map(|k| k.member.identity.clone())
            .collect()
    }
}

/// What the person sees of a group that isn't confirmed, with those `out` of
/// whom they say that they left it; `None` for one that is confirmed.
///
/// # Errors
///
/// The store's, or the core's.
pub(in crate::node) fn view<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    out: &BTreeSet<String>,
) -> Result<Option<View>, Failure> {
    // Nothing is left to confirm if the members did it a moment ago.
    settle(t, group_id)?;
    unsettled(t, group_id, out)
}

/// [`view`], also if enough speaks for the group already.
///
/// # Errors
///
/// [`view`]'s.
pub(in crate::node) fn unsettled<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    out: &BTreeSet<String>,
) -> Result<Option<View>, Failure> {
    let Some(kept) = t.stored(|tx| membership::unconfirmed(tx, group_id))? else {
        return Ok(None);
    };
    let seen = look(t, group_id)?;
    let me = t.node.me();
    let closed = !t.node.may_own;
    let away = is_away(t, group_id)?;
    let Some(last) = &seen.last else {
        if !kept.doubted {
            return Ok(None);
        }
        // Without the last state nobody can say who is missing.
        return Ok(Some(View {
            epoch: seen.epoch,
            needed: 0,
            others_wait: seen.policy.freshness.is_some(),
            ways: Ways {
                closed,
                away,
                settled: true,
                owner: seen.policy.owner == me,
                ..Ways::default()
            },
            changes: Changes::default(),
            open: BTreeSet::new(),
            kept,
            last: None,
            members: seen.members,
        }));
    };
    let admitted = t.stored(|tx| admissions::confirmed(tx, group_id))?;
    let anchored = is_anchored(t, group_id).map_err(crate::emit::stored)?;
    let back = seen.back(last, &me, &admitted);
    // Enough others spoke for it: the person only has to look at it. What they
    // say counts for nothing once the person doubted it.
    let open = match back.verdict(&kept.heard, anchored) {
        // No account of the members would be enough.
        _ if kept.unreadable => BTreeSet::new(),
        Verdict::Human | Verdict::Confirmed if !kept.doubted => BTreeSet::new(),
        _ => back.unaccounted(&kept.compared, out),
    };
    let ways = back.ways(&open, anchored);
    Ok(Some(View {
        epoch: seen.epoch,
        needed: back.needed(),
        others_wait: seen.policy.freshness.is_some(),
        ways: Ways {
            // Nobody owns a group in a browser, and nobody confirms one there.
            closed,
            away,
            unreadable: kept.unreadable,
            others_can: ways.others_can && !kept.doubted,
            ..ways
        },
        changes: back.changes(),
        open,
        kept,
        last: seen.last,
        members: seen.members,
    }))
}

/// The person confirms the group that they saw as `shown`, with those `out` of
/// whom they say that they left it. The audit keeps that both were their word.
///
/// # Errors
///
/// The store's, or the core's.
pub(in crate::node) fn by_hand<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    shown: &View,
    out: &BTreeSet<String>,
) -> Result<(), Failure> {
    let was = |i: &&String| {
        shown
            .last
            .iter()
            .flat_map(|l| &l.roster)
            .any(|k| k.member.identity == **i)
    };
    let said = out.iter().filter(was).map(|i| (i.as_str(), "said_out"));
    for (sender, reason) in said.chain([("human", "confirmed")]) {
        let row = AuditRow {
            group_id,
            at: t.now_secs(),
            direction: "local",
            sender,
            msg_id: "",
            kind: "resync",
            size: 0,
            decision: "approved",
            reason,
            names: None,
        };
        t.stored(|tx| audit_add(tx, &row, t.node.kept.audit))?;
    }
    let host = GroupsHost::new(t);
    host.confirm(group_id, shown.last.as_ref().map(|l| &l.request), true)
        .map_err(|e| host.failure(group_id, e))?;
    tracing::info!(group = %crate::log::hid_str(Some(group_id)), "resync_confirmed_by_hand");
    Ok(())
}

/// The group, and what was last confirmed of it, as the core has them.
fn look<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<Seen, Failure> {
    let host = GroupsHost::new(t);
    host.with_group(group_id, |group, client| {
        Ok(Seen {
            epoch: group.epoch(),
            last: group.unconfirmed(client)?,
            members: group.members()?,
            policy: group.policy()?,
        })
    })
    .map_err(|e| host.failure(group_id, e))
}

/// Whether the group has an anchor that has nothing against it, and that is
/// confirmed itself.
fn is_anchored<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<bool, StorageError> {
    let read = |tx: &mut dyn Tx| {
        let Some(group) = groups::get(tx, group_id)? else {
            return Ok(None);
        };
        let anchor = freshness::anchor_of(&group.policy)?;
        Ok(match anchor {
            Some((anchor, _)) if !membership::is_unconfirmed(tx, &anchor)? => Some(group),
            _ => None,
        })
    };
    let group = {
        let mut tx = t.lend();
        read(&mut **tx)?
    };
    group.map_or(Ok(false), |group| {
        Ok(freshness::anchor_problem(&FreshTx::new(t), &group)?.is_none())
    })
}

impl Seen {
    fn back<'a>(
        &'a self,
        last: &'a LastConfirmed,
        me: &'a str,
        admitted: &'a crate::admissions::Admissions,
    ) -> Return<'a> {
        Return {
            me,
            last,
            admitted,
            members: &self.members,
            policy: &self.policy,
        }
    }
}
