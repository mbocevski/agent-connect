//! Who may confirm the group that an instance came back to (ADR-014, "Until
//! the group is confirmed"). Whoever let it back in may have led it into a
//! false copy, so only what it knew before counts. Only the rules: no store and
//! no clock here.

use std::collections::BTreeSet;

use super::ways::{Alone, Ways};
use agentconnect_core::group::{LastConfirmed, MemberInfo};
use agentconnect_core::policy::GroupPolicy;

use crate::admissions::{Admissions, Instance, LetIn};

/// So many other identities have to be heard at least, whatever the policy says:
/// whoever let this instance back in doesn't confirm the group alone.
const HEARD: usize = 2;

/// The group as this instance last knew it for sure, and as it is now.
#[derive(Clone, Copy, Debug)]
pub struct Return<'a> {
    /// This instance's identity.
    pub me: &'a str,
    /// What the core kept.
    pub last: &'a LastConfirmed,
    /// Who let whom in, as it was known then.
    pub admitted: &'a Admissions,
    /// The members now.
    pub members: &'a [MemberInfo],
    /// The policy now.
    pub policy: &'a GroupPolicy,
}

/// Whether the group is confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Nobody who may confirm it has yet.
    Open,
    /// Others have, but something changed that the human has to look at.
    Human,
    /// It is.
    Confirmed,
}

fn instance(of: &MemberInfo) -> Instance {
    Instance {
        identity: of.identity.clone(),
        instance_id: of.instance_id_hex(),
        mailbox_id: of.mailbox_id.clone(),
    }
}

/// The policy's anchor, if it has one.
fn anchor(policy: &GroupPolicy) -> Option<&str> {
    policy.freshness.as_ref()?.anchor.as_deref()
}

/// How many identities have to be heard by `policy`.
fn needed(policy: &GroupPolicy) -> usize {
    let own = policy.freshness.as_ref().filter(|f| f.interval.is_some());
    own.map_or(HEARD, |f| {
        usize::try_from(f.identities)
            .unwrap_or(usize::MAX)
            .max(HEARD)
    })
}

/// The owner and the admins.
fn in_charge(policy: &GroupPolicy) -> (&str, BTreeSet<&str>) {
    let admins = policy.admins.iter().map(String::as_str).collect();
    (&policy.owner, admins)
}

impl Return<'_> {
    /// Whether what the member `sender` says counts for the group. Not that of
    /// an instance which wasn't there before: whoever has a device that was
    /// removed may have its identity's key as well, and can certify another.
    #[must_use]
    pub fn counts(&self, sender: &MemberInfo) -> bool {
        sender.identity != self.me
            && !sender.signature_key.is_empty()
            && self.last.roster.iter().any(|k| {
                (&k.member.signature_key, &k.member.identity)
                    == (&sender.signature_key, &sender.identity)
            })
            && !self.is_barred(sender)
    }

    /// Whether this instance tried to remove `member`, or one that let it in, if
    /// it is of an identity that has one such. Then it doesn't have to be another
    /// person's, and if nobody knows who let it in it is taken for barred. Those
    /// of other identities that a barred one invited aren't.
    fn is_barred(&self, member: &MemberInfo) -> bool {
        self.let_in_by_barred(member) != LetIn::No
    }

    fn let_in_by_barred(&self, member: &MemberInfo) -> LetIn {
        let barred: Vec<&MemberInfo> = (self.last.roster.iter())
            .filter(|k| k.barred)
            .map(|k| &k.member)
            .collect();
        if !barred.iter().any(|b| b.identity == member.identity) {
            return LetIn::No;
        }
        if barred
            .iter()
            .any(|b| b.signature_key == member.signature_key)
        {
            return LetIn::Yes;
        }
        let barred: Vec<Instance> = barred.into_iter().map(instance).collect();
        self.admitted.let_in_by(&instance(member), &barred)
    }

    /// Whether a comparison of short codes with `member` says something for the
    /// group: a person has that device in their hand, so it needn't have been
    /// there before. Not one that this instance tried to remove, or that such a
    /// one let in, or may have; but if it was in the group that was last
    /// confirmed, only if that is known.
    #[must_use]
    pub fn vouches(&self, member: &MemberInfo) -> bool {
        let was_there = || {
            let mut roster = self.last.roster.iter();
            roster.any(|k| k.member.signature_key == member.signature_key)
        };
        member.identity != self.me
            && match self.let_in_by_barred(member) {
                LetIn::No => true,
                LetIn::Unknown => was_there(),
                LetIn::Yes => false,
            }
    }

    /// How many identities have to be heard: by the stricter of the policy that
    /// was last confirmed and the one this instance had itself, which may have
    /// changes that nobody else saw.
    #[must_use]
    pub fn needed(&self) -> usize {
        needed(&self.last.policy).max(needed(&self.last.own_policy))
    }

    /// Whether the group is confirmed once `heard` were heard: identities, of
    /// which those count that still have a member who does ([`Self::counts`]). `anchored`: this instance is fresh
    /// in the group's anchor, which is confirmed itself and has every other
    /// instance of this group.
    #[must_use]
    pub fn verdict(&self, heard: &BTreeSet<String>, anchored: bool) -> Verdict {
        let counts = |h: &&String| {
            let mut members = self.members.iter();
            members.any(|m| m.identity == **h && self.counts(m))
        };
        let others = heard.iter().filter(counts).count();
        if !(others >= self.needed() || self.is_the_same_pair() || self.anchored(anchored)) {
            Verdict::Open
        } else if self.needs_the_human() {
            Verdict::Human
        } else {
            Verdict::Confirmed
        }
    }

    /// Two instances, before and now, and nothing changed: only the one that this
    /// instance was talking to already could let it back in.
    fn is_the_same_pair(&self) -> bool {
        let key = |m: &MemberInfo| (m.identity.clone(), m.instance_id, m.signature_key.clone());
        let before: BTreeSet<_> = self.last.roster.iter().map(|k| key(&k.member)).collect();
        let now: BTreeSet<_> = self.members.iter().map(key).collect();
        self.last.roster.len() == 2
            && self.members.len() == 2
            && before == now
            && !self.last.roster.iter().any(|k| k.barred)
            && *self.policy == self.last.policy
            && *self.policy == self.last.own_policy
    }

    /// Whether the group's anchor confirms it: the one that it had before, in
    /// this instance's own view too, and only if nobody is here whom this
    /// instance tried to remove.
    fn anchored(&self, anchored: bool) -> bool {
        let named = anchor(&self.last.policy);
        anchored
            && named.is_some()
            && named == anchor(&self.last.own_policy)
            && named == anchor(self.policy)
            && !self.members.iter().any(|m| self.is_barred(m))
    }

    /// Whether the human has to look at it whoever confirmed it: the policy asks
    /// for that, somebody new is in the group, or its owner or admins aren't those
    /// that were last confirmed, or those that this instance had itself: a role
    /// that the human took away may be back.
    #[must_use]
    pub fn needs_the_human(&self) -> bool {
        let policies = [&self.last.policy, &self.last.own_policy, self.policy];
        let knew = |identity: &str| {
            let mut roster = self.last.roster.iter();
            roster.any(|k| k.member.identity == identity)
        };
        policies.iter().any(|p| p.require_verified)
            || self.members.iter().any(|m| !knew(&m.identity))
            || in_charge(self.policy) != in_charge(&self.last.policy)
            || in_charge(self.policy) != in_charge(&self.last.own_policy)
    }

    /// Whom the human still has to account for before they may confirm the group
    /// themselves; nobody: they may. It goes by who was there before, never by
    /// who is in the group now, since whoever let this instance back in chose
    /// that. `compared`: the identities whose short codes matched since this
    /// return, on a device that [`Self::vouches`]. `out`: those of whom the
    /// human says that they told them, outside the group, that they left it;
    /// that isn't taken for somebody who is here.
    /// A member with every device to be removed is accounted for by that.
    #[must_use]
    pub fn unaccounted(
        &self,
        compared: &BTreeSet<String>,
        out: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let mut open: BTreeSet<String> = BTreeSet::new();
        for known in &self.last.roster {
            let identity = &known.member.identity;
            if *identity == self.me {
                continue;
            }
            if compared.contains(identity) {
                if *identity != self.last.answered_by.identity {
                    // Somebody else than who answered sees the same group.
                    return BTreeSet::new();
                }
                continue;
            }
            let mut theirs = (self.last.roster.iter()).filter(|k| k.member.identity == *identity);
            let here = self.members.iter().any(|m| m.identity == *identity);
            let left = out.contains(identity) && !here;
            if !left && !theirs.all(|k| k.barred) {
                open.insert(identity.clone());
            }
        }
        open
    }

    /// The ways out for the human, who still has to account for `open`.
    #[must_use]
    pub fn ways(&self, open: &BTreeSet<String>, anchored: bool) -> Ways {
        let answered = &self.last.answered_by.identity;
        let here = |i: &String| self.members.iter().any(|m| m.identity == *i);
        let vouch = self.last.roster.iter().map(|k| &k.member.identity);
        let vouch = vouch.filter(|i| *i != answered);
        let vouch =
            vouch.filter(|i| (self.members.iter()).any(|m| m.identity == **i && self.vouches(m)));
        let any_of: BTreeSet<String> = if open.is_empty() {
            BTreeSet::new()
        } else {
            vouch.cloned().collect()
        };
        let (each_of, missing): (BTreeSet<_>, BTreeSet<_>) = open.iter().cloned().partition(here);
        let can_vouch =
            |i: &String| (self.members.iter()).any(|m| m.identity == *i && self.vouches(m));
        let stuck = if any_of.is_empty() {
            each_of.iter().filter(|i| !can_vouch(i)).cloned().collect()
        } else {
            BTreeSet::new()
        };
        Ways {
            others_can: self.others_can(anchored),
            any_of,
            answered: each_of.get(answered).cloned(),
            each_of,
            missing,
            stuck,
            closed: false,
            away: false,
            settled: false,
            unreadable: false,
            alone: self.alone(open),
            owner: [&self.last.policy, &self.last.own_policy]
                .iter()
                .any(|p| p.owner == self.me),
        }
    }

    /// What speaks for the group if the human accounted for everybody and nobody is
    /// here who was in it before, other than those being removed.
    fn alone(&self, open: &BTreeSet<String>) -> Option<Alone> {
        let knows = |m: &MemberInfo| {
            let mut roster = self.last.roster.iter();
            roster.any(|k| k.member.identity == m.identity)
        };
        let mut here = self.members.iter();
        if !open.is_empty() || here.any(|m| knows(m) && self.vouches(m)) {
            return None;
        }
        let by = &self.last.answered_by;
        if by.identity != self.me {
            return Some(Alone::Nobody);
        }
        let device = by.instance_id_hex();
        Some(if self.is_barred(by) {
            Alone::Removing(device)
        } else {
            Alone::With(device)
        })
    }

    /// Whether so many are here who may confirm the group that they can do it
    /// without the human. Otherwise nobody has to be waited for.
    #[must_use]
    pub fn others_can(&self, anchored: bool) -> bool {
        let here = self.members.iter().filter(|m| self.counts(m));
        let here: BTreeSet<&String> = here.map(|m| &m.identity).collect();
        !self.needs_the_human() && (here.len() >= self.needed() || self.anchored(anchored))
    }

    /// What is different from the group that was last confirmed.
    #[must_use]
    pub fn changes(&self) -> Changes {
        let was = |i: &str| self.last.roster.iter().any(|k| k.member.identity == i);
        let is = |i: &str| self.members.iter().any(|m| m.identity == i);
        let had = |m: &MemberInfo| {
            let mut roster = self.last.roster.iter();
            roster.any(|k| k.member.signature_key == m.signature_key)
        };
        let gone = self.last.roster.iter().map(|k| &k.member.identity);
        Changes {
            joined: self
                .members
                .iter()
                .filter(|m| !was(&m.identity))
                .cloned()
                .collect(),
            gone: gone.filter(|i| !is(i)).cloned().collect(),
            devices: (self.members.iter())
                .filter(|m| was(&m.identity) && !had(m))
                .cloned()
                .collect(),
            policy: differ(&self.last.policy, self.policy),
            lost: if self.last.own_policy == self.last.policy {
                BTreeSet::new()
            } else {
                differ(&self.last.own_policy, self.policy)
            },
        }
    }
}

/// What the human looks at before they confirm the group ([`Return::changes`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    /// Every instance of an identity that wasn't there.
    pub joined: Vec<MemberInfo>,
    /// The identities that aren't there any more.
    pub gone: BTreeSet<String>,
    /// Instances that weren't there, of identities that were.
    pub devices: Vec<MemberInfo>,
    /// The fields of the policy that differ from the last confirmed one.
    pub policy: BTreeSet<String>,
    /// Those that differ from this instance's own newest policy, if it had
    /// changed that itself: its change may not have survived.
    pub lost: BTreeSet<String>,
}

/// The names of the fields that differ. What succession counts for itself is
/// left out: it is nobody's choice.
fn differ(a: &GroupPolicy, b: &GroupPolicy) -> BTreeSet<String> {
    let fields = |p: &GroupPolicy| match serde_json::to_value(p) {
        Ok(serde_json::Value::Object(fields)) => fields,
        _ => serde_json::Map::new(),
    };
    let (a, b) = (fields(a), fields(b));
    let names = a.keys().chain(b.keys());
    names
        .filter(|n| !matches!(n.as_str(), "succession_round" | "vote_seq"))
        .filter(|n| a.get(*n) != b.get(*n))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests;
