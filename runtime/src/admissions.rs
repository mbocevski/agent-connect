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

use std::collections::BTreeSet;

/// How many admissions of instances that are gone are kept for each identity.
/// They are kept only while one that is in the group leads to them.
pub const MAX_GONE: usize = 64;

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
    /// Who added it, for the human to see: `None` if this instance didn't
    /// see the commit. An instance that came back keeps who added it first.
    pub added_by: Option<Instance>,
    /// The admission of the instance that let it in, if that is one of the
    /// same identity. Always a smaller id, so no chain is a circle.
    pub let_in_by: Option<i64>,
    /// Whether it is in the group.
    pub in_group: bool,
    /// The epoch since which its leaf is there: that of the commit that let
    /// it in, or brought it back.
    pub since: i64,
}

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
        self.present(instance)?.added_by.as_ref()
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
            new.admit(instance, instance == me, None, None, epoch);
        }
        new
    }

    /// What `change` does. Removals count before Adds.
    pub fn settle(&mut self, change: &Change<'_>, me: &Instance) {
        self.settle_within(change, me, MAX_GONE);
    }

    fn settle_within(&mut self, change: &Change<'_>, me: &Instance, max_gone: usize) {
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
                self.admit(instance, false, None, None, change.epoch);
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
            let same = instance.identity == change.committer.identity;
            let by = by.filter(|_| same);
            if self.present(instance).is_some() {
                continue; // a group's first entries were made from its leaves
            }
            let (by, vouched) = by.unzip();
            self.admit(
                instance,
                vouched == Some(true),
                by,
                Some(change.committer),
                change.epoch,
            );
        }
        self.confirm(me);
        self.forget(max_gone);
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
    /// it nor anything it ever let in, directly or through others, is
    /// confirmed any more.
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

    /// Unconfirms the admissions `of` and all that lead to them. One pass is
    /// enough: whoever was let in has a greater id than whoever let it in.
    fn distrust_from(&mut self, mut of: BTreeSet<i64>) {
        for a in &mut self.0 {
            if a.let_in_by.is_some_and(|by| of.contains(&by)) {
                of.insert(a.id);
            }
            a.confirmed &= !of.contains(&a.id);
        }
    }

    fn admit(
        &mut self,
        instance: &Instance,
        confirmed: bool,
        let_in_by: Option<i64>,
        added_by: Option<&Instance>,
        since: i64,
    ) {
        let id = self.0.last().map_or(1, |a| a.id + 1);
        self.0.push(Admission {
            id,
            instance: instance.clone(),
            confirmed,
            added_by: added_by.cloned(),
            let_in_by,
            in_group: true,
            since,
        });
    }

    /// Drops the admissions of those that are gone and that nobody in the
    /// group leads to. Over `max_gone` of an identity its oldest goes too,
    /// and whatever hung on it is unconfirmed.
    fn forget(&mut self, max_gone: usize) {
        let mut needed = BTreeSet::new();
        for a in self.0.iter().rev() {
            if a.in_group || needed.contains(&a.id) {
                needed.insert(a.id);
                needed.extend(a.let_in_by);
            }
        }
        self.0.retain(|a| needed.contains(&a.id));
        let identities: BTreeSet<String> =
            self.0.iter().map(|a| a.instance.identity.clone()).collect();
        for identity in identities {
            let gone: Vec<i64> = self
                .0
                .iter()
                .filter(|a| !a.in_group && a.instance.identity == identity)
                .map(|a| a.id)
                .collect();
            let over: BTreeSet<i64> = gone[..gone.len().saturating_sub(max_gone)]
                .iter()
                .copied()
                .collect();
            if !over.is_empty() {
                self.distrust_from(over.clone());
                self.0.retain(|a| !over.contains(&a.id));
            }
        }
        // The one left without its own is a beginning, like one a Welcome
        // showed.
        let kept: BTreeSet<i64> = self.0.iter().map(|a| a.id).collect();
        for a in &mut self.0 {
            a.let_in_by = a.let_in_by.filter(|by| kept.contains(by));
        }
    }
}

#[cfg(test)]
mod tests;
