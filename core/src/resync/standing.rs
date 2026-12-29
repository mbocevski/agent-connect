//! Where an instance stands in a group, for the day it falls behind
//! (ADR-014): the last epoch it shared with another member and who was in it,
//! the latest one it sent in, whom it tried to remove, and, after a return
//! that isn't confirmed yet, what it last knew for sure.
//!
//! One record for each group, written in the transactions of the changes it
//! follows from. Members are compared by their `signature_key` or its hash,
//! the mailbox. An `instance_id` alone says little: whoever has an identity's
//! key can certify another key under it.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::group::MemberInfo;
use crate::policy::GroupPolicy;
use crate::provider::Store;
use crate::records::{group_key, load, save};

const RECORD: &str = "resync-standing";

/// The group as it was in one epoch of the instance's own view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct View {
    pub epoch: u64,
    pub members: Vec<MemberInfo>,
    pub policy: GroupPolicy,
    /// The members whose leaves don't list `ac_resync`.
    pub without_resync: Vec<MemberInfo>,
}

/// A removal the instance asked for and hasn't seen to land.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Removal {
    identity: String,
    /// The one instance to go, by its mailbox; `None` for all of them.
    mailbox: Option<String>,
    /// Of all of them, those that this instance added again since.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    except: Vec<String>,
}

impl Removal {
    fn is_of(&self, member: &MemberInfo) -> bool {
        self.identity == member.identity
            && match &self.mailbox {
                Some(mailbox) => *mailbox == member.mailbox_id,
                None => !self.except.contains(&member.mailbox_id),
            }
    }
}

/// What the instance knew for sure before it came back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Before {
    /// The last epoch it shared with another member.
    pub view: View,
    /// The policy of the newest epoch in its own view, which own commits may
    /// have led to that nobody else saw.
    pub own_policy: GroupPolicy,
}

/// The last return by a Welcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Return {
    /// The SHA-256 of the request it answered: no two returns have the same.
    pub request: [u8; 32],
    /// The epoch of the Welcome.
    pub epoch: u64,
    /// Who answered.
    pub by: MemberInfo,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Standing {
    /// The last epoch shared with another member of the group as it is held.
    pub shared: u64,
    /// The latest epoch the instance sealed something in.
    pub last_sent: u64,
    /// The shared epoch's view and that of the epoch before the current one,
    /// if they aren't the current one.
    views: Vec<View>,
    removals: Vec<Removal>,
    pub returned: Option<Return>,
    /// Set while the group is unconfirmed.
    pub before: Option<Before>,
}

impl Standing {
    /// A group that begins with `epoch`: created or joined in it, or first
    /// seen in it by a version that keeps this.
    pub fn begin(epoch: u64) -> Self {
        Self {
            shared: epoch,
            last_sent: 0,
            views: Vec::new(),
            removals: Vec::new(),
            returned: None,
            before: None,
        }
    }

    pub fn load<S: Store>(store: &S, group_id: &[u8]) -> Result<Option<Self>> {
        load(store, &group_key(RECORD, group_id))
    }

    pub fn save<S: Store>(&self, store: &S, group_id: &[u8]) -> Result<()> {
        save(store, &group_key(RECORD, group_id), self)
    }

    pub fn delete<S: Store>(store: &S, group_id: &[u8]) -> Result<()> {
        store.put_record(&group_key(RECORD, group_id), None)
    }

    /// An own commit led from `view` to the next epoch, which nobody else may
    /// be in.
    pub fn went_on_alone(&mut self, view: View) {
        let (shared, last) = (self.shared, view.epoch);
        self.views.retain(|v| v.epoch == shared && v.epoch != last);
        self.views.push(view);
    }

    /// Another member was in `epoch` of this instance's view, a later one than
    /// the last shared. `now` is the view of the current epoch.
    pub fn share(&mut self, epoch: u64, now: &View) {
        self.shared = epoch;
        self.views.retain(|v| v.epoch >= epoch);
        if self.before.is_none() {
            self.forget_landed(now);
        }
    }

    /// The view of the last shared epoch, given that of the current one.
    pub fn shared_view<'a>(&'a self, now: &'a View) -> Option<&'a View> {
        let mut all = self.views.iter().chain([now]);
        all.find(|v| v.epoch == self.shared)
    }

    /// The last confirmed view: what a request and its answer go by.
    pub fn confirmed_view<'a>(&'a self, now: &'a View) -> Option<&'a View> {
        match &self.before {
            Some(before) => Some(&before.view),
            None => self.shared_view(now),
        }
    }

    /// The views kept besides the current epoch's: each is the last confirmed
    /// one, or may be once a member is heard in its epoch.
    pub fn views_kept(&self) -> impl Iterator<Item = &View> {
        let before = self.before.iter().map(|b| &b.view);
        before.chain(&self.views)
    }

    /// [`Self::confirmed_view`] of a group this instance is out of.
    pub fn confirmed_view_kept(&self) -> Option<&View> {
        let mut all = self.views.iter();
        match &self.before {
            Some(before) => Some(&before.view),
            None => all.find(|v| v.epoch == self.shared),
        }
    }

    /// Its epoch.
    pub fn confirmed_epoch(&self) -> u64 {
        self.before.as_ref().map_or(self.shared, |b| b.view.epoch)
    }

    /// Notes that the instances of `identity` with these mailboxes are to go,
    /// or with `None` all but `except`.
    pub fn note_removal(
        &mut self,
        identity: &str,
        mailboxes: Option<&[String]>,
        except: &[String],
    ) {
        self.withdraw_removal(identity, mailboxes);
        let mut note = |mailbox: Option<String>, except: &[String]| {
            self.removals.push(Removal {
                identity: identity.to_owned(),
                mailbox,
                except: except.to_vec(),
            });
        };
        match mailboxes {
            None => note(None, except),
            Some(mailboxes) => {
                for mailbox in BTreeSet::from_iter(mailboxes) {
                    note(Some(mailbox.clone()), &[]);
                }
            }
        }
    }

    /// The removal noted with the same arguments isn't wanted any more.
    pub fn withdraw_removal(&mut self, identity: &str, mailboxes: Option<&[String]>) {
        self.removals.retain(|r| {
            let same = match (&r.mailbox, mailboxes) {
                (None, None) => true,
                (Some(one), Some(mailboxes)) => mailboxes.contains(one),
                _ => false,
            };
            r.identity != identity || !same
        });
    }

    /// The removals noted, by identity: one mailbox, or `None` for all.
    pub fn removals(&self) -> impl Iterator<Item = (&str, Option<&str>)> {
        let all = self.removals.iter();
        all.map(|r| (r.identity.as_str(), r.mailbox.as_deref()))
    }

    /// This instance added `member` again.
    pub fn added_again(&mut self, member: &MemberInfo) {
        let mailbox = &member.mailbox_id;
        self.removals
            .retain(|r| r.identity != member.identity || r.mailbox.as_ref() != Some(mailbox));
        for r in &mut self.removals {
            if r.is_of(member) {
                r.except.push(mailbox.clone());
            }
        }
    }

    /// Whether the instance tried to remove `member`.
    pub fn bars(&self, member: &MemberInfo) -> bool {
        self.removals.iter().any(|r| r.is_of(member))
    }

    /// Drops the removals of instances that neither the last shared epoch nor
    /// the current one has.
    fn forget_landed(&mut self, now: &View) {
        let mut removals = std::mem::take(&mut self.removals);
        let shared = self.shared_view(now).map_or(&[][..], |v| &v.members);
        let there: Vec<&MemberInfo> = shared.iter().chain(&now.members).collect();
        removals.retain(|r| there.iter().any(|m| r.is_of(m)));
        self.removals = removals;
    }

    /// The instance came back. What was last confirmed stays if it hasn't
    /// been confirmed since. So does `last_sent`, whatever group that was in:
    /// members refuse a request of a leaf they heard later than it says.
    pub fn come_back(&mut self, before: Before, returned: Return) {
        self.before.get_or_insert(before);
        self.shared = returned.epoch;
        self.returned = Some(returned);
        self.views.clear();
    }

    /// The group the instance came back to is the right one. Whether it was
    /// unconfirmed until now.
    pub fn confirm(&mut self, now: &View) -> bool {
        let unconfirmed = self.before.take().is_some();
        if unconfirmed {
            self.forget_landed(now);
        }
        unconfirmed
    }
}
