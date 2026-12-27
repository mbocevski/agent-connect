//! Which instances of a group count as verified (SPEC §11.5).
//!
//! "Verified" belongs to an instance and its signing key, not to the
//! identity: every instance holds the identity key, so whoever copies that
//! key can make another one. An instance is confirmed by a comparison of
//! short codes made with it, or by an instance of the same identity that was
//! confirmed when it let this one in. It is unconfirmed when it is removed,
//! when it comes back by a re-sync, and when an instance that it was let in
//! by, directly or through others, is removed.
//!
//! There is one [`Admission`] for each time an instance was let in, not one
//! for each instance. An instance that leaves and joins again through someone
//! else would otherwise cut the chain from what it had let in to those who
//! had let it in before.
//!
//! [`Admissions::settle`] decides everything a commit changes, from its
//! summary alone and with no I/O. The caller stores the outcome in the
//! transaction of the commit, before anything of an instance is delivered.

use std::collections::{BTreeMap, BTreeSet};

/// How many admissions of instances that are gone are kept for each identity,
/// for those in the group that they vouch for.
pub const MAX_GONE: usize = 64;
/// How many more are kept for the whole group, for the question who let whom
/// in ([`Admissions::let_in_by`]). They have a limit of their own, so nobody
/// can push out what somebody else's instances count as verified by.
pub const MAX_GONE_OTHERS: usize = 256;

/// One instance: the `instance_id` alone says nothing, since whoever holds
/// the identity key can choose it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instance {
    /// Its identity (`ac:v0:...`).
    pub identity: String,
    /// Its `instance_id`, in hex.
    pub instance_id: String,
    /// Its mailbox id, which is a hash of its signing key (SPEC §2).
    pub mailbox_id: String,
}

/// One time that an instance was let in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    /// Greater than that of every admission before it.
    pub id: i64,
    /// Who was let in.
    pub instance: Instance,
    /// Whether it counts as verified.
    pub confirmed: bool,
    /// How it got in. An instance that came back keeps how it got in first.
    pub origin: Origin,
    /// Whether it is in the group.
    pub in_group: bool,
    /// The epoch since which its leaf is there: that of the commit that let
    /// it in, or brought it back.
    pub since: i64,
}

/// How an instance got into the group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// It was there before this instance joined, or before the update that
    /// began to keep this.
    Before,
    /// The admission of the instance that let it in, of any identity. Always
    /// a smaller id, so no chain is a circle.
    By(i64),
    /// It came later, and who let it in isn't known (any more).
    Unknown,
}

/// Whether some instances let another one in, directly or through others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LetIn {
    /// One of them did.
    Yes,
    /// None of them did, as far as this instance saw.
    No,
    /// The record doesn't say.
    Unknown,
}

/// The limits of what is kept ([`MAX_GONE`], [`MAX_GONE_OTHERS`]).
#[derive(Clone, Copy, Debug)]
struct Limits {
    gone: usize,
    others: usize,
}

const LIMITS: Limits = Limits {
    gone: MAX_GONE,
    others: MAX_GONE_OTHERS,
};

/// What a commit did to the group's instances.
#[derive(Clone, Copy, Debug)]
pub struct Change<'a> {
    /// The epoch it began.
    pub epoch: i64,
    /// Who made it.
    pub committer: &'a Instance,
    /// Whom it added.
    pub added: &'a [Instance],
    /// Whom it removed, those that left included.
    pub removed: &'a [Instance],
    /// Those of `removed` that left by themselves.
    pub left: &'a [Instance],
    /// Whose leaf a re-sync replaced. One that is in both `removed` and
    /// `added` counts as one of these, whatever the commit was for.
    pub returned: &'a [Instance],
}

/// A group's admissions, oldest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Admissions(Vec<Admission>);

impl Admissions {
    /// Those stored, in the order of their ids.
    #[must_use]
    pub fn new(mut stored: Vec<Admission>) -> Self {
        stored.sort_by_key(|a| a.id);
        Self(stored)
    }

    /// All of them, oldest first.
    #[must_use]
    pub fn all(&self) -> &[Admission] {
        &self.0
    }

    /// Whether `instance` is in the group and counts as verified.
    #[must_use]
    pub fn confirmed(&self, instance: &Instance) -> bool {
        self.present(instance).is_some_and(|a| a.confirmed)
    }

    /// Whether `instance` isn't confirmed, but another one of its identity in
    /// the group is: the short codes were compared with somebody, and nobody
    /// has said yet whether this one is theirs. `None` for one that is gone,
    /// with which nobody can compare any more.
    #[must_use]
    pub fn unconfirmed_beside(&self, instance: &Instance) -> Option<bool> {
        let another = self.0.iter().any(|a| {
            a.in_group
                && a.confirmed
                && a.instance.identity == instance.identity
                && a.instance != *instance
        });
        match self.present(instance) {
            Some(a) => Some(another && !a.confirmed),
            None if another => None,
            None => Some(false),
        }
    }

    /// Whether `instance` is in the group.
    #[must_use]
    pub fn in_group(&self, instance: &Instance) -> bool {
        self.present(instance).is_some()
    }

    /// Who added `instance`, which is in the group, if this instance saw it.
    #[must_use]
    pub fn added_by(&self, instance: &Instance) -> Option<&Instance> {
        match self.present(instance)?.origin {
            Origin::By(id) => self.get(id).map(|a| &a.instance),
            Origin::Before | Origin::Unknown => None,
        }
    }

    /// Whether one of `barred` let `instance` in, directly or through others
    /// of any identity. `instance` is in the group; one of `barred` itself
    /// counts as let in by them.
    ///
    /// Nobody can say who let in those that were there when this instance
    /// joined ([`Origin::Before`]). So a chain that begins with one of the
    /// identity of one of `barred` is unknown. One of another identity ends the
    /// chain as let in by none of them: nearly every chain would be unknown
    /// otherwise.
    #[must_use]
    pub fn let_in_by(&self, instance: &Instance, barred: &[Instance]) -> LetIn {
        let mut at = self.present(instance);
        while let Some(a) = at {
            if barred.contains(&a.instance) {
                return LetIn::Yes;
            }
            at = match a.origin {
                Origin::By(id) => self.get(id),
                Origin::Unknown => None,
                Origin::Before => {
                    let same = |b: &Instance| b.identity == a.instance.identity;
                    return if barred.iter().any(same) {
                        LetIn::Unknown
                    } else {
                        LetIn::No
                    };
                }
            };
        }
        LetIn::Unknown
    }

    /// Whether `identity` has an instance in the group, and all of those it
    /// has are confirmed.
    #[must_use]
    pub fn all_confirmed(&self, identity: &str) -> bool {
        let mut own = self
            .0
            .iter()
            .filter(|a| a.in_group && a.instance.identity == identity)
            .peekable();
        own.peek().is_some() && own.all(|a| a.confirmed)
    }

    /// Starts again from the members a Welcome shows. This instance knows
    /// nothing of what happened before it, so nobody but `me` is confirmed.
    #[must_use]
    pub fn welcomed(members: &[Instance], me: &Instance, epoch: i64) -> Self {
        let mut new = Self::default();
        for instance in members {
            new.admit(instance, instance == me, Origin::Before, epoch);
        }
        new
    }

    /// What `change` does. Removals count before Adds.
    pub fn settle(&mut self, change: &Change<'_>, me: &Instance) {
        self.settle_within(change, me, LIMITS);
    }

    fn settle_within(&mut self, change: &Change<'_>, me: &Instance, limits: Limits) {
        let returned: BTreeSet<&Instance> = change
            .removed
            .iter()
            .filter(|i| change.added.contains(i))
            .chain(change.returned)
            .collect();
        for instance in change.removed.iter().filter(|i| !returned.contains(i)) {
            if change.left.contains(instance) {
                self.unconfirm(instance);
            } else {
                self.distrust(instance);
            }
            for a in &mut self.0 {
                a.in_group &= a.instance != *instance;
            }
        }
        for instance in &returned {
            self.unconfirm(instance);
            if self.present(instance).is_none() {
                self.admit(instance, false, Origin::Unknown, change.epoch);
            }
            for a in &mut self.0 {
                if a.in_group && a.instance == **instance {
                    a.since = change.epoch;
                }
            }
        }
        // This instance is never in doubt about itself.
        self.confirm(me);
        let by = self
            .present(change.committer)
            .map(|a| (a.id, a.confirmed && returned.is_empty()));
        for instance in change.added.iter().filter(|i| !returned.contains(i)) {
            if self.present(instance).is_some() {
                continue; // a group's first entries were made from its leaves
            }
            let vouched = by.is_some_and(|(_, vouches)| vouches)
                && instance.identity == change.committer.identity;
            let origin = by.map_or(Origin::Unknown, |(id, _)| Origin::By(id));
            self.admit(instance, vouched, origin, change.epoch);
        }
        self.confirm(me);
        self.forget(limits);
    }

    /// Who was confirmed in `before` and is still in the group, and isn't
    /// confirmed any more, for the human to hear why.
    #[must_use]
    pub fn lost_since(&self, before: &Self) -> Vec<&Instance> {
        let was = |a: &&Admission| before.confirmed(&a.instance);
        self.0
            .iter()
            .filter(|a| a.in_group && !a.confirmed)
            .filter(was)
            .map(|a| &a.instance)
            .collect()
    }

    /// Takes back what is known of the instances of `identity` that use
    /// `instance_id`, in the group or gone ([`Admissions::distrust`]).
    /// Whether the record has one other than `me`, whom nothing here changes.
    pub fn distrust_id(&mut self, identity: &str, instance_id: &str, me: &Instance) -> bool {
        let named = |i: &Instance| i.identity == identity && i.instance_id == instance_id;
        let of: Vec<Instance> = self
            .0
            .iter()
            .map(|a| &a.instance)
            .filter(|i| named(i) && *i != me)
            .cloned()
            .collect();
        for instance in &of {
            self.distrust(instance);
        }
        self.confirm(me);
        !of.is_empty()
    }

    /// Confirms `instance`, as a comparison made with it does; whether it is
    /// in the group. No other instance of its identity changes.
    pub fn confirm(&mut self, instance: &Instance) -> bool {
        let found = self
            .0
            .iter_mut()
            .find(|a| a.in_group && a.instance == *instance);
        if let Some(a) = found {
            a.confirmed = true;
            return true;
        }
        false
    }

    /// The instance that a comparison in `epoch` was made with, going by the
    /// `instance_id` that its code names: `None` if it is gone, if its leaf is
    /// a later one, or if several instances of `identity` have that id.
    #[must_use]
    pub fn compared(&self, identity: &str, instance_id: &str, epoch: i64) -> Option<&Instance> {
        let mut found = self.0.iter().filter(|a| {
            a.in_group && a.instance.identity == identity && a.instance.instance_id == instance_id
        });
        match (found.next(), found.next()) {
            (Some(a), None) if a.since <= epoch => Some(&a.instance),
            _ => None,
        }
    }

    /// Takes back what is known of `instance`, in the group or gone: neither
    /// it nor any instance of the same identity that it ever let in, directly
    /// or through others of that identity, is confirmed any more.
    pub fn distrust(&mut self, instance: &Instance) {
        let of: BTreeSet<i64> = self
            .0
            .iter()
            .filter(|a| a.instance == *instance)
            .map(|a| a.id)
            .collect();
        self.distrust_from(of);
    }

    /// Codes that differ: somebody is in between, and nobody knows on which
    /// instance of `identity`, so none of them is confirmed.
    pub fn mismatch(&mut self, identity: &str) {
        for a in &mut self.0 {
            a.confirmed &= a.instance.identity != identity;
        }
    }

    fn present(&self, instance: &Instance) -> Option<&Admission> {
        self.0
            .iter()
            .find(|a| a.in_group && a.instance == *instance)
    }

    fn unconfirm(&mut self, instance: &Instance) {
        for a in &mut self.0 {
            a.confirmed &= a.instance != *instance;
        }
    }

    /// The admission `id`. They are in the order of their ids.
    fn get(&self, id: i64) -> Option<&Admission> {
        let at = self.0.binary_search_by_key(&id, |a| a.id).ok()?;
        self.0.get(at)
    }

    /// The admission that vouches for `a`: the one that let it in, if it is
    /// of the same identity.
    fn vouching(&self, a: &Admission) -> Option<i64> {
        let Origin::By(id) = a.origin else {
            return None;
        };
        let by = self.get(id)?;
        (by.instance.identity == a.instance.identity).then_some(id)
    }

    /// Unconfirms the admissions `of` and all that they vouch for. One pass
    /// is enough: whoever was let in has a greater id than whoever let it in.
    fn distrust_from(&mut self, mut of: BTreeSet<i64>) {
        for at in 0..self.0.len() {
            let a = &self.0[at];
            if self.vouching(a).is_some_and(|by| of.contains(&by)) {
                of.insert(a.id);
            }
            let a = &mut self.0[at];
            a.confirmed &= !of.contains(&a.id);
        }
    }

    fn admit(&mut self, instance: &Instance, confirmed: bool, origin: Origin, since: i64) {
        let id = self.0.last().map_or(1, |a| a.id + 1);
        self.0.push(Admission {
            id,
            instance: instance.clone(),
            confirmed,
            origin,
            in_group: true,
            since,
        });
    }

    /// The admissions of those in the group, and all that `parent` leads to
    /// from them.
    fn reached(&self, parent: impl Fn(&Admission) -> Option<i64>) -> BTreeSet<i64> {
        let mut found = BTreeSet::new();
        for a in self.0.iter().rev() {
            if a.in_group || found.contains(&a.id) {
                found.insert(a.id);
                found.extend(parent(a));
            }
        }
        found
    }

    /// Drops the admissions of those that are gone and that nobody in the
    /// group leads to. Beyond a limit the oldest go too: whatever they vouch
    /// for is unconfirmed, and who let it in isn't known any more. Those of
    /// [`Origin::Before`] always stay. There are never more of them than the
    /// group had members when this instance joined.
    fn forget(&mut self, limits: Limits) {
        let vouching = self.reached(|a| self.vouching(a));
        let mut gone: BTreeMap<&str, Vec<i64>> = BTreeMap::new();
        for a in &self.0 {
            if !a.in_group && vouching.contains(&a.id) {
                gone.entry(&a.instance.identity).or_default().push(a.id);
            }
        }
        let over: BTreeSet<i64> = gone
            .values()
            .flat_map(|ids| &ids[..ids.len().saturating_sub(limits.gone)])
            .copied()
            .collect();
        self.distrust_from(over.clone());
        self.cut(&over);

        let vouching = self.reached(|a| self.vouching(a));
        let leading = self.reached(|a| match a.origin {
            Origin::By(id) => Some(id),
            Origin::Before | Origin::Unknown => None,
        });
        self.0
            .retain(|a| a.origin == Origin::Before || leading.contains(&a.id));
        let others: Vec<i64> = self
            .0
            .iter()
            .filter(|a| a.origin != Origin::Before && !vouching.contains(&a.id))
            .map(|a| a.id)
            .collect();
        let over = &others[..others.len().saturating_sub(limits.others)];
        self.cut(&over.iter().copied().collect());
    }

    /// Drops the admissions `over`, or only what they lead to if they are of
    /// [`Origin::Before`].
    fn cut(&mut self, over: &BTreeSet<i64>) {
        if over.is_empty() {
            return;
        }
        for a in &mut self.0 {
            if matches!(a.origin, Origin::By(id) if over.contains(&id)) {
                a.origin = Origin::Unknown;
            }
        }
        self.0
            .retain(|a| a.origin == Origin::Before || !over.contains(&a.id));
    }
}

#[cfg(test)]
mod tests;
