//! The private keys of the leaves a group may hold for this instance.
//!
//! An instance that fell out of sync can only come back with the private key
//! of the leaf the group's tree holds for it. After an own commit the relay
//! can leave it unsure which one that is: it can refuse a commit and deliver
//! it, or accept one and deliver it to nobody. So the core keeps the key of
//! each leaf an own commit replaced, and of the new leaf of each own commit
//! that was dropped, until enough other members have shown that they are in a
//! later epoch of this instance's view (ADR-014).
//!
//! OpenMLS has no public call for its key pairs. The current ones are read
//! through the storage provider's own trait, those of a pending commit from
//! the commit's serialised form. Both are the serialised form of OpenMLS's
//! private types: the tests fail if an upgrade changes it.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Write};

use openmls::group::{MlsGroup, StagedCommit};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _, VLBytes};
use openmls::prelude::{KeyPackageRef, LeafNode};
use openmls_traits::OpenMlsProvider as _;
use openmls_traits::storage::{CURRENT_VERSION, Entity, StorageProvider as _, traits};
use openmls_traits::types::HpkePrivateKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result, storage};
use crate::group::MemberInfo;
use crate::mls::leaf_key_hash;
use crate::provider::{Provider, Store};
use crate::resync::MAX_LEAVES;

/// How many old keys are kept at most: a request to come back names each of
/// their leaves and the current one.
const MAX_KEPT: usize = MAX_LEAVES - 1;

/// This instance's own changes that the other members haven't been seen to
/// follow ([`crate::Group::changes_unseen`]).
///
/// It says what isn't known, not that something is wrong: members that send
/// nothing look the same as members that don't get the changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangesUnseen {
    /// How many: own commits that the relay accepted and that gave this
    /// instance a new leaf key. With [`MAX_LEAVES`] keys, at least so many.
    pub count: usize,
    /// When the first of them was merged here (unix seconds, by this
    /// instance's clock).
    pub since: u64,
    /// The epoch that one made. It stays while the first stays unseen.
    pub first_epoch: u64,
    /// How many leaf keys this instance has for the group, the current one
    /// and those of refused commits included.
    pub leaf_keys: usize,
    /// Who hasn't been heard since the first of them, and would count as a
    /// sign that the group followed it: only instances that were there
    /// before, and none of an identity that another instance spoke for.
    pub not_heard: Vec<MemberInfo>,
}

/// The first byte of the stored form.
const FORM: u8 = 1;

const CORRUPT: &str = "corrupt leaf keys";

#[derive(Serialize, Deserialize)]
struct PublicPart {
    key: VLBytes,
}

#[derive(Serialize, Deserialize)]
struct PrivatePart {
    key: HpkePrivateKey,
}

/// OpenMLS's `EncryptionKeyPair`, by its serialised form.
#[derive(Serialize, Deserialize)]
struct Pair {
    public_key: PublicPart,
    private_key: PrivatePart,
}

/// OpenMLS's `KeyPackageBundle`, as far as it is read here.
#[derive(Serialize, Deserialize)]
struct Bundle {
    private_encryption_key: PrivatePart,
}

impl Entity<CURRENT_VERSION> for Bundle {}
impl traits::KeyPackage<CURRENT_VERSION> for Bundle {}

impl Entity<CURRENT_VERSION> for Pair {}
impl traits::HpkeKeyPair<CURRENT_VERSION> for Pair {}

/// What a staged commit's serialised form is read for.
#[derive(Deserialize)]
struct Staged {
    state: StagedState,
}

#[derive(Deserialize)]
enum StagedState {
    GroupMember(StagedKeys),
}

#[derive(Deserialize)]
struct StagedKeys {
    new_keypairs: Vec<Pair>,
    new_leaf_keypair_option: Option<Pair>,
}

/// Notes `epoch` for `member` in `marks`; whether it is later than before.
fn note(marks: &mut Vec<Mark>, member: &MemberInfo, epoch: u64) -> bool {
    match marks.iter_mut().find(|mark| mark.is_of(member)) {
        Some(mark) if mark.epoch >= epoch => return false,
        Some(mark) => mark.epoch = epoch,
        None => marks.push(Mark {
            identity: member.identity.clone(),
            instance_id: member.instance_id,
            epoch,
        }),
    }
    true
}

/// Whether `m` has a mark in `epoch` or later.
fn since(marks: &[Mark], m: &MemberInfo, epoch: u64) -> bool {
    marks
        .iter()
        .any(|mark| mark.is_of(m) && mark.epoch >= epoch)
}

/// What the others showed of a leaf that this instance's view no longer has.
struct Signs<'a> {
    /// How many voices there are, and how many of them were heard without it.
    all: usize,
    followed: usize,
    /// The instances of the voices that weren't.
    not_heard: Vec<&'a MemberInfo>,
}

/// The private key of one leaf, named by the SHA-256 of the leaf's
/// `encryption_key`.
#[derive(Clone)]
pub(crate) struct LeafKey {
    pub hash: [u8; 32],
    pub private: HpkePrivateKey,
}

impl fmt::Debug for LeafKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LeafKey")
    }
}

/// The bytes of a leaf's `encryption_key`.
pub(crate) fn public_of(leaf: &LeafNode) -> Result<Vec<u8>> {
    let raw = leaf
        .encryption_key()
        .tls_serialize_detached()
        .map_err(|_| Error::Internal("leaf key encoding"))?;
    let key =
        VLBytes::tls_deserialize_exact(&raw).map_err(|_| Error::Internal("leaf key encoding"))?;
    Ok(key.as_slice().to_vec())
}

fn find(pairs: impl IntoIterator<Item = Pair>, leaf: &LeafNode) -> Result<LeafKey> {
    let public = public_of(leaf)?;
    let hash = leaf_key_hash(leaf)?;
    pairs
        .into_iter()
        .find(|p| p.public_key.key.as_slice() == public)
        .map(|p| LeafKey {
            hash,
            private: p.private_key.key,
        })
        .ok_or(Error::Internal("the leaf's private key is missing"))
}

/// The key of the leaf this instance has in `mls` now.
pub(crate) fn current<S: Store>(provider: &Provider<S>, mls: &MlsGroup) -> Result<LeafKey> {
    let leaf = mls
        .own_leaf_node()
        .ok_or(Error::Internal("own leaf missing"))?;
    let pairs: Vec<Pair> = provider
        .storage()
        .encryption_epoch_key_pairs(mls.group_id(), &mls.epoch(), mls.own_leaf_index().u32())
        .map_err(storage)?;
    find(pairs, leaf)
}

/// The private key of the leaf in a KeyPackage this instance made, if the
/// store still has it.
pub(crate) fn of_key_package<S: Store>(
    provider: &Provider<S>,
    kp_ref: &KeyPackageRef,
) -> Result<Option<HpkePrivateKey>> {
    let bundle: Option<Bundle> = provider.storage().key_package(kp_ref).map_err(storage)?;
    Ok(bundle.map(|b| b.private_encryption_key.key))
}

/// Counts what is written to it.
struct Count(usize);

impl Write for Count {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `value` as JSON. Its size is counted first, so that the buffer never grows:
/// growing would leave copies of the keys in it behind.
fn exact_json<T: Serialize>(value: &T) -> serde_json::Result<Zeroizing<Vec<u8>>> {
    let mut size = Count(0);
    serde_json::to_writer(&mut size, value)?;
    let mut json = Zeroizing::new(Vec::with_capacity(size.0));
    serde_json::to_writer(&mut *json, value)?;
    Ok(json)
}

/// The key of the leaf an own commit gives this instance; `None` if the
/// commit has no update path, and so leaves the key as it is.
pub(crate) fn of_commit(staged: &StagedCommit) -> Result<Option<LeafKey>> {
    let Some(leaf) = staged.update_path_leaf_node() else {
        return Ok(None);
    };
    let unread = |_| Error::Internal("staged commit encoding");
    let read: Staged =
        serde_json::from_slice(&exact_json(staged).map_err(unread)?).map_err(unread)?;
    let StagedState::GroupMember(keys) = read.state;
    find(
        keys.new_keypairs
            .into_iter()
            .chain(keys.new_leaf_keypair_option),
        leaf,
    )
    .map(Some)
}

/// A key kept for a leaf that this instance's view no longer has.
#[derive(Clone)]
struct Kept {
    key: LeafKey,
    /// The first epoch of this instance's view without the leaf: a member
    /// heard there or later isn't on a branch that has it.
    until: u64,
    /// When this instance merged the own commit that replaced the leaf, or
    /// came back with a new one (unix seconds, its own clock). `None` if the leaf never was this instance's
    /// in its own view: the new one of a commit that was dropped.
    replaced: Option<u64>,
}

/// One other instance, and an epoch that says something about it.
#[derive(Clone)]
struct Mark {
    identity: String,
    instance_id: u64,
    epoch: u64,
}

impl Mark {
    fn is_of(&self, member: &MemberInfo) -> bool {
        self.identity == member.identity && self.instance_id == member.instance_id
    }
}

/// A group's kept keys, oldest first, and what is known of the others since.
#[derive(Clone, Default)]
pub(crate) struct KeptKeys {
    keys: Vec<Kept>,
    /// The latest epoch in which each sealed something.
    heard: Vec<Mark>,
    /// The first epoch of each that was added while a key was kept. It began
    /// in this instance's view, so it says nothing about the changes before.
    joined: Vec<Mark>,
}

impl KeptKeys {
    /// Keeps `key`, whose leaf isn't in this instance's view from epoch
    /// `until` on. A key kept already stays as it is.
    ///
    /// With more than [`MAX_KEPT`], the oldest leaf this instance held stays,
    /// since it is the last one the group was seen to have, and of the others
    /// the newest.
    pub fn keep(&mut self, key: LeafKey, until: u64, replaced: Option<u64>) {
        if self.keys.iter().any(|k| k.key.hash == key.hash) {
            return;
        }
        self.keys.push(Kept {
            key,
            until,
            replaced,
        });
        if self.keys.len() > MAX_KEPT {
            let seen = self.keys.iter().position(|k| k.replaced.is_some());
            self.keys.remove(usize::from(seen == Some(0)));
        }
    }

    /// How many are kept.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Notes that `member` sealed something in `epoch`; whether that is news
    /// for a key kept here.
    pub fn hear(&mut self, member: &MemberInfo, epoch: u64) -> bool {
        if !self.keys.iter().any(|k| k.until <= epoch) {
            return false;
        }
        note(&mut self.heard, member, epoch)
    }

    /// Notes that `epoch` is the first one of `member`, whom the commit that
    /// made it added.
    pub fn join(&mut self, member: &MemberInfo, epoch: u64) {
        if self.keys.iter().any(|k| k.until <= epoch) {
            note(&mut self.joined, member, epoch);
        }
    }

    /// Who of `members` was heard in the epoch `until` or later, from where on
    /// this instance's view is without a leaf. Each other identity is one
    /// voice. With no other identity the other instances of `me` are.
    ///
    /// Only instances that were in the group while it had the leaf count: one
    /// added since never was on a branch with it.
    fn signs<'a>(&self, until: u64, me: &MemberInfo, members: &'a [MemberInfo]) -> Signs<'a> {
        let there: Vec<&MemberInfo> = members
            .iter()
            .filter(|m| m.leaf_index != me.leaf_index && !since(&self.joined, m, until))
            .collect();
        let alone = there.iter().all(|m| m.identity == me.identity);
        let voice = |m: &MemberInfo| {
            if alone {
                Some((m.identity.clone(), m.instance_id))
            } else {
                // Its replicas are one voice, this instance's own none.
                (m.identity != me.identity).then(|| (m.identity.clone(), 0))
            }
        };
        let all: BTreeSet<_> = there.iter().filter_map(|m| voice(m)).collect();
        let followed: BTreeSet<_> = there
            .iter()
            .filter(|m| since(&self.heard, m, until))
            .filter_map(|m| voice(m))
            .collect();
        Signs {
            all: all.len(),
            followed: followed.len(),
            not_heard: there
                .into_iter()
                .filter(|m| voice(m).is_some_and(|v| !followed.contains(&v)))
                .collect(),
        }
    }

    /// Erases each key that the group is seen not to need: `k` of the voices
    /// among `members`, or all of them if there are fewer, were heard in an
    /// epoch without its leaf. Alone nobody is waited for.
    pub fn erase_followed(&mut self, me: &MemberInfo, members: &[MemberInfo], k: usize) {
        let mut keys = std::mem::take(&mut self.keys);
        keys.retain(|key| {
            let signs = self.signs(key.until, me, members);
            signs.followed < k.min(signs.all)
        });
        self.keys = keys;
        for marks in [&mut self.heard, &mut self.joined] {
            marks.retain(|mark| {
                members
                    .iter()
                    .any(|m| m.leaf_index != me.leaf_index && mark.is_of(m))
                    && self.keys.iter().any(|k| k.until <= mark.epoch)
            });
        }
    }

    /// Drops what is noted of instances that aren't among `members`: they don't
    /// count any more, whatever becomes of the keys.
    pub fn forget_gone(&mut self, members: &[MemberInfo]) {
        for marks in [&mut self.heard, &mut self.joined] {
            marks.retain(|mark| members.iter().any(|m| mark.is_of(m)));
        }
    }

    /// The instance came back in `epoch`: that is the first one of its view
    /// without any of these leaves. Who was heard or joined before may have
    /// done so on another branch, with the same numbers.
    pub fn come_back(&mut self, epoch: u64) {
        self.heard.clear();
        self.joined.clear();
        for k in &mut self.keys {
            k.until = epoch;
        }
    }

    /// The SHA-256 of each leaf's `encryption_key`, oldest first.
    pub fn hashes(&self) -> impl Iterator<Item = [u8; 32]> {
        self.keys.iter().map(|k| k.key.hash)
    }

    /// The own commits that were merged here and that the group isn't seen to
    /// have followed. One the relay refused isn't among them.
    pub fn unseen(&self, me: &MemberInfo, members: &[MemberInfo]) -> Option<ChangesUnseen> {
        let mut merged = self
            .keys
            .iter()
            .filter_map(|k| Some((k.until, k.replaced?)));
        let (first_epoch, since) = merged.next()?;
        Some(ChangesUnseen {
            count: 1 + merged.count(),
            since,
            first_epoch,
            leaf_keys: self.keys.len() + 1,
            not_heard: self
                .signs(first_epoch, me, members)
                .not_heard
                .into_iter()
                .cloned()
                .collect(),
        })
    }

    /// Whether nothing is kept.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The kept keys, oldest first.
    pub fn into_keys(self) -> impl Iterator<Item = LeafKey> {
        self.keys.into_iter().map(|k| k.key)
    }

    /// The stored form. It holds private keys, so it is written into one
    /// buffer of the right size, which is zeroized.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let too_long = |_| Error::Internal("leaf key encoding");
        let size = 13
            + self
                .keys
                .iter()
                .map(|k| {
                    let replaced = k.replaced.map_or(0, |_| 8);
                    32 + 8 + 1 + replaced + 4 + k.key.private.len()
                })
                .sum::<usize>()
            + self
                .heard
                .iter()
                .chain(&self.joined)
                .map(|mark| 8 + 8 + 4 + mark.identity.len())
                .sum::<usize>();
        let mut out = Zeroizing::new(Vec::with_capacity(size));
        let part = |out: &mut Vec<u8>, bytes: &[u8]| {
            out.extend(u32::try_from(bytes.len()).map_err(too_long)?.to_be_bytes());
            out.extend(bytes);
            Ok::<_, Error>(())
        };
        out.push(FORM);
        out.extend(
            u32::try_from(self.keys.len())
                .map_err(too_long)?
                .to_be_bytes(),
        );
        for k in &self.keys {
            out.extend(k.key.hash);
            out.extend(k.until.to_be_bytes());
            out.push(u8::from(k.replaced.is_some()));
            if let Some(at) = k.replaced {
                out.extend(at.to_be_bytes());
            }
            part(&mut out, &k.key.private)?;
        }
        for marks in [&self.heard, &self.joined] {
            out.extend(u32::try_from(marks.len()).map_err(too_long)?.to_be_bytes());
            for mark in marks {
                out.extend(mark.instance_id.to_be_bytes());
                out.extend(mark.epoch.to_be_bytes());
                part(&mut out, mark.identity.as_bytes())?;
            }
        }
        Ok(out)
    }

    /// Reads [`KeptKeys::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        if r.array::<1>()? != [FORM] {
            return Err(corrupt());
        }
        let mut out = Self::default();
        for _ in 0..r.u32()? {
            let hash = r.array()?;
            let until = r.u64()?;
            let replaced = match r.array::<1>()? {
                [0] => None,
                [1] => Some(r.u64()?),
                _ => return Err(corrupt()),
            };
            let private = r.part()?.into();
            out.keys.push(Kept {
                key: LeafKey { hash, private },
                until,
                replaced,
            });
        }
        for marks in [&mut out.heard, &mut out.joined] {
            for _ in 0..r.u32()? {
                marks.push(Mark {
                    instance_id: r.u64()?,
                    epoch: r.u64()?,
                    identity: String::from_utf8(r.part()?.to_vec()).map_err(|_| corrupt())?,
                });
            }
        }
        if r.0.is_empty() {
            Ok(out)
        } else {
            Err(corrupt())
        }
    }
}

fn corrupt() -> Error {
    Error::Storage(CORRUPT.into())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>().ok_or_else(corrupt)?;
        self.0 = rest;
        Ok(*head)
    }

    fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_be_bytes)
    }

    fn part(&mut self) -> Result<&'a [u8]> {
        let len = usize::try_from(self.u32()?).map_err(|_| corrupt())?;
        let (head, rest) = self.0.split_at_checked(len).ok_or_else(corrupt)?;
        self.0 = rest;
        Ok(head)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::Rng;

    fn key(n: usize) -> LeafKey {
        let seed = Rng::for_test(&format!("kept-key-{n}"));
        LeafKey {
            hash: seed.array().unwrap(),
            private: seed.array::<32>().unwrap().to_vec().into(),
        }
    }

    fn member(leaf_index: u32, identity: &str) -> MemberInfo {
        MemberInfo {
            leaf_index,
            identity: identity.into(),
            instance_id: u64::from(leaf_index) + 7,
            mailbox_id: String::new(),
            signature_key: Vec::new(),
        }
    }

    fn hashes(kept: KeptKeys) -> Vec<[u8; 32]> {
        kept.into_keys().map(|k| k.hash).collect()
    }

    /// Each key with whether it was held, then `MAX_KEPT` more.
    fn overflow(first: &[bool]) -> Vec<[u8; 32]> {
        let mut kept = KeptKeys::default();
        let held = first
            .iter()
            .copied()
            .chain(std::iter::repeat_n(true, MAX_KEPT))
            .map(|held| held.then_some(7));
        for (n, held) in held.enumerate() {
            kept.keep(key(n), 1, held);
            assert_eq!(kept.keys.len(), (n + 1).min(MAX_KEPT));
        }
        hashes(kept)
    }

    #[test]
    fn beyond_the_limit_the_oldest_held_key_and_the_newest_stay() {
        // One more than fit: the second goes.
        let left = overflow(&[true]);
        assert_eq!(left[0], key(0).hash);
        assert_eq!(left[1], key(2).hash);
        assert_eq!(left[MAX_KEPT - 1], key(MAX_KEPT).hash);
        // Keys of dropped commits before it go first.
        let left = overflow(&[false, false, true]);
        assert_eq!(left[0], key(2).hash);
        assert_eq!(left[1], key(4).hash);
        assert_eq!(left[MAX_KEPT - 1], key(MAX_KEPT + 2).hash);
    }

    #[test]
    fn a_key_is_kept_once() {
        let mut kept = KeptKeys::default();
        kept.keep(key(1), 3, Some(7));
        kept.keep(key(1), 9, None);
        assert_eq!((kept.keys.len(), kept.keys[0].until), (1, 3));
    }

    #[test]
    fn only_what_a_kept_key_waits_for_is_news() {
        let b = member(1, "b");
        let mut kept = KeptKeys::default();
        assert!(!kept.hear(&b, 9), "nothing is kept");
        kept.keep(key(1), 3, Some(7));
        assert!(!kept.hear(&b, 2));
        assert!(kept.hear(&b, 3));
        assert!(!kept.hear(&b, 3));
        assert!(kept.hear(&b, 4));
        assert!(!kept.hear(&b, 3), "an older epoch changes nothing");
        assert_eq!(kept.heard.len(), 1);
        assert_eq!(kept.heard[0].epoch, 4);
    }

    #[test]
    fn who_left_is_forgotten() {
        let members = [
            member(0, "a"),
            member(1, "b"),
            member(2, "c"),
            member(3, "d"),
        ];
        let mut kept = KeptKeys::default();
        kept.keep(key(1), 3, Some(7));
        kept.hear(&members[1], 3);
        kept.erase_followed(&members[0], &members, 2);
        assert_eq!((kept.keys.len(), kept.heard.len()), (1, 1));
        // Another instance of who left stays, and wasn't heard.
        let replica = member(4, "b");
        let left = [members[0].clone(), members[2].clone(), replica];
        kept.erase_followed(&members[0], &left, 2);
        assert_eq!((kept.keys.len(), kept.heard.len()), (1, 0));
    }

    /// On the other branch the epochs had the same numbers.
    #[test]
    fn who_was_heard_before_the_return_hasnt_followed_it() {
        let members = [member(0, "a"), member(1, "b"), member(2, "c")];
        let mut kept = KeptKeys::default();
        kept.keep(key(1), 20, Some(0));
        kept.hear(&members[1], 30);
        kept.come_back(9);
        kept.hear(&members[2], 9);
        kept.erase_followed(&members[0], &members, 2);
        assert_eq!(kept.keys.len(), 1);
        // The numbers go from the epoch it came back in.
        kept.hear(&members[1], 10);
        kept.erase_followed(&members[0], &members, 2);
        assert_eq!(kept.keys.len(), 0);
    }

    /// Nor did an epoch of the other branch in which somebody joined.
    #[test]
    fn who_joined_before_the_return_was_there_at_it() {
        let members = [member(0, "a"), member(1, "b"), member(2, "c")];
        let mut kept = KeptKeys::default();
        kept.keep(key(1), 20, Some(0));
        kept.join(&members[2], 22);
        kept.come_back(9);
        kept.hear(&members[1], 9);
        kept.erase_followed(&members[0], &members, 2);
        assert_eq!(kept.keys.len(), 1, "the other one hasn't followed");
        kept.hear(&members[2], 9);
        kept.erase_followed(&members[0], &members, 2);
        assert_eq!(kept.keys.len(), 0);
    }

    #[test]
    fn who_is_gone_is_forgotten_and_the_keys_stay() {
        let all = [member(0, "a"), member(1, "b"), member(2, "c")];
        let mut kept = KeptKeys::default();
        kept.keep(key(1), 3, Some(0));
        for m in &all[1..] {
            kept.join(m, 3);
            kept.hear(m, 4);
        }
        kept.forget_gone(&all[..2]);
        for marks in [&kept.heard, &kept.joined] {
            assert_eq!(marks.len(), 1);
            assert!(marks[0].is_of(&all[1]));
        }
        assert_eq!(kept.keys.len(), 1);
    }

    #[test]
    fn only_own_merged_changes_are_counted_and_dated() {
        let unseen = |kept: &KeptKeys| {
            let u = kept.unseen(&member(0, "a"), &[])?;
            Some((u.count, u.since, u.first_epoch, u.leaf_keys))
        };
        let mut kept = KeptKeys::default();
        assert_eq!(unseen(&kept), None);
        kept.keep(key(1), 3, None);
        assert_eq!(unseen(&kept), None, "a refused commit is none");
        kept.keep(key(2), 4, Some(50));
        kept.keep(key(3), 5, None);
        kept.keep(key(4), 6, Some(70));
        assert_eq!(unseen(&kept), Some((2, 50, 4, 5)));
        // The first is followed: the date is the next one's.
        let members = [member(0, "a"), member(1, "b")];
        kept.hear(&members[1], 5);
        kept.erase_followed(&members[0], &members, 2);
        assert_eq!(unseen(&kept), Some((1, 70, 6, 2)));
    }

    #[test]
    fn at_the_limit_the_first_change_keeps_its_date() {
        let mut kept = KeptKeys::default();
        for n in 0..MAX_KEPT + 5 {
            kept.keep(key(n), n as u64 + 1, Some(n as u64 + 100));
        }
        let unseen = kept.unseen(&member(0, "a"), &[]).unwrap();
        assert_eq!((unseen.since, unseen.first_epoch), (100, 1));
        assert_eq!((unseen.count, unseen.leaf_keys), (MAX_KEPT, MAX_LEAVES));
    }

    #[test]
    fn whoever_joined_since_is_neither_waited_for_nor_a_sign() {
        let all = [
            member(0, "a"),
            member(1, "b"),
            member(2, "c"),
            member(3, "d"),
            member(4, "e"),
        ];
        let mut kept = KeptKeys::default();
        kept.join(&all[1], 2);
        assert!(kept.joined.is_empty(), "nothing is kept");
        kept.keep(key(1), 3, Some(7));
        // D came with the commit that replaced the first leaf, E later.
        kept.join(&all[3], 3);
        kept.join(&all[4], 4);
        kept.keep(key(2), 5, Some(8));
        for m in &all[3..] {
            kept.hear(m, 5);
        }
        kept.erase_followed(&all[0], &all, 2);
        let epochs = |kept: &KeptKeys| kept.keys.iter().map(|k| k.until).collect::<Vec<_>>();
        assert_eq!(epochs(&kept), [3], "both were there for the second");
        // Of those who were there for the first, B is the only one left.
        let left = [all[0].clone(), all[1].clone(), all[3].clone()];
        kept.erase_followed(&all[0], &left, 2);
        assert_eq!((epochs(&kept), kept.joined.len()), (vec![3], 1));
        kept.hear(&all[1], 5);
        kept.erase_followed(&all[0], &left, 2);
        assert!(kept.keys.is_empty() && kept.heard.is_empty() && kept.joined.is_empty());
    }

    fn sample() -> KeptKeys {
        let mut kept = KeptKeys::default();
        kept.keep(key(1), 3, Some(1_700_000_000));
        kept.keep(key(2), 4, None);
        kept.hear(&member(1, "b"), 3);
        kept.hear(&member(2, "identity-c"), 5);
        kept.join(&member(3, "d"), 4);
        kept
    }

    #[test]
    fn the_stored_form_reads_back_and_never_grows() {
        let raw = sample().to_bytes().unwrap();
        assert_eq!(raw.len(), raw.capacity());
        let read = KeptKeys::from_bytes(&raw).unwrap();
        assert_eq!(*read.to_bytes().unwrap(), *raw);
        let of = |k: &Kept| (k.key.hash, k.key.private.to_vec(), k.until, k.replaced);
        assert_eq!(
            read.keys.iter().map(of).collect::<Vec<_>>(),
            sample().keys.iter().map(of).collect::<Vec<_>>()
        );
        let of = |marks: &[Mark]| {
            let of = |mark: &Mark| (mark.identity.clone(), mark.instance_id, mark.epoch);
            marks.iter().map(of).collect::<Vec<_>>()
        };
        assert_eq!(
            of(&read.heard),
            [("b".into(), 8, 3), ("identity-c".into(), 9, 5)]
        );
        assert_eq!(of(&read.joined), [("d".into(), 10, 4)]);
        assert!(KeptKeys::default().is_empty() && !read.is_empty());
    }

    #[test]
    fn the_json_buffer_never_grows() {
        let value = vec!["twelve bytes"; 100];
        let json = exact_json(&value).unwrap();
        assert_eq!(*json, serde_json::to_vec(&value).unwrap());
        assert_eq!(json.capacity(), json.len());
    }

    #[test]
    fn a_damaged_record_is_a_storage_error() {
        let raw = sample().to_bytes().unwrap();
        let fails = |bytes: &[u8]| {
            assert_eq!(KeptKeys::from_bytes(bytes).err(), Some(corrupt()));
        };
        for cut in 0..raw.len() {
            fails(&raw[..cut]);
        }
        fails(&[&raw[..], &[0]].concat());
        let changed = |at: usize, to: u8| {
            let mut bytes = raw.to_vec();
            bytes[at] = to;
            bytes
        };
        fails(&changed(0, FORM + 1));
        // Whether the first leaf was held, after the form, the count, hash and epoch.
        fails(&changed(1 + 4 + 32 + 8, 2));
        // The last byte is the end of an identity: no longer UTF-8.
        fails(&changed(raw.len() - 1, 0xff));
    }

    #[test]
    fn debug_shows_no_key() {
        assert_eq!(format!("{:?}", key(1)), "LeafKey");
    }
}
