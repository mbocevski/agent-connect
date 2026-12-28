//! Which leaf keys an instance keeps, and until when (ADR-014): whatever a
//! relay says about an own commit, the key of the leaf the group really has
//! is there; and once the group is seen to have moved on, no old key is.
#![allow(clippy::many_single_char_names)]

use std::path::Path;
use std::time::Duration;

use openmls::prelude::{
    Capabilities, CredentialType, ExtensionType, KeyPackageIn, ProtocolVersion,
};

use super::*;
use crate::clock::FakeClock;
use crate::failpoint::Action;
use crate::identity::Identity;
use crate::mls::capabilities_of_0_2_0;
use crate::policy::Freshness;
use crate::provider::sealed::Backend as _;
use crate::provider::{DbKey, SqliteStore};

pub(super) type C = Client<SqliteStore>;

const INFO: &[u8] = b"leaf key test";

/// No column of any table.
const NOWHERE: [String; 0] = [];

pub(super) fn identity(label: &str) -> Identity {
    Identity::generate(&Rng::for_test(&format!("leaf-key-{label}-ik"))).unwrap()
}

/// The instance `label` of `id` over `store`; the same label is the same
/// instance, so that a store can be opened again as after a restart.
fn open(id: &Identity, label: &str, store: SqliteStore, clock: &Arc<FakeClock>) -> C {
    let instance = id
        .create_instance(&Rng::for_test(&format!("leaf-key-{label}")), clock.as_ref())
        .unwrap();
    let rng = Rng::for_test(&format!("leaf-key-{label}-client"));
    let mut c = Client::new(store, rng, instance, clock.clone()).unwrap();
    // No key is kept beside a leaf that doesn't list it.
    c.list_resync_for_testing();
    c.keep_leaf_keys_for_testing(true);
    c.keep_epoch_keys_for_testing(true);
    c
}

pub(super) fn client(label: &str, clock: &Arc<FakeClock>) -> C {
    let store = SqliteStore::open_in_memory().unwrap();
    open(&identity(label), label, store, clock)
}

/// The instance `label` over the store in the file `path`.
pub(super) fn opened(label: &str, path: &Path, db: &DbKey, clock: &Arc<FakeClock>) -> C {
    let store = SqliteStore::open(path, db).unwrap();
    open(&identity(label), label, store, clock)
}

/// The members of one group, each with its own store and view.
pub(super) struct World {
    pub cs: Vec<C>,
    pub gs: Vec<Group>,
}

impl World {
    pub fn new(owner: C, policy: Option<&GroupPolicy>) -> Self {
        let g = match policy {
            Some(p) => owner.create_group_with_policy("g", "p", p).unwrap(),
            None => owner.create_group("g", "p").unwrap(),
        };
        Self {
            cs: vec![owner],
            gs: vec![g],
        }
    }

    /// A group of these identities. Member 0 is the owner, and nothing is
    /// kept in its store.
    pub fn of(labels: &[&str]) -> Self {
        let clock = Arc::new(FakeClock::default());
        let mut w = Self::new(client(labels[0], &clock), None);
        for label in &labels[1..] {
            w.join(client(label, &clock));
        }
        w.all_heard();
        assert_eq!(w.kept(0), 0);
        w
    }

    /// Member 0 adds `label`, another instance of the identity of `of`.
    pub fn add_instance(&mut self, of: &str, label: &str) -> CommitOut {
        let clock = Arc::new(FakeClock::default());
        let store = SqliteStore::open_in_memory().unwrap();
        self.join(open(&identity(of), label, store, &clock))
    }

    /// [`World::of`] with the store of the last member in the file `path`.
    pub fn with_file(labels: &[&str], path: &Path, db: &DbKey) -> Self {
        let clock = Arc::new(FakeClock::default());
        let (last, others) = labels.split_last().unwrap();
        let mut w = Self::of(others);
        w.join(opened(last, path, db, &clock));
        w.all_heard();
        w
    }

    /// Member 0 adds a new instance of a new identity.
    pub fn add(&mut self, label: &str) -> CommitOut {
        let clock = Arc::new(FakeClock::default());
        self.join(client(label, &clock))
    }

    pub fn commit_add(&mut self, joiner: &C) -> (Invite, CommitOut) {
        let (c, g) = (&self.cs[0], &mut self.gs[0]);
        let minute = Duration::from_mins(1);
        let inv = Invite::create(c.rng(), c.clock(), "r.example", minute).unwrap();
        let req = joiner.create_join_request(inv.secret(), "j").unwrap();
        let v = c.verify_join_request(&req, &inv, &req.mailbox_id).unwrap();
        let out = g.add_member(c, &v, &inv, true).unwrap();
        (inv, out)
    }

    /// [`World::add`] with an Add that member 0 alone sees, of an instance
    /// that has no view here.
    pub fn add_unseen(&mut self, label: &str) -> CommitOut {
        let clock = Arc::new(FakeClock::default());
        let (_, out) = self.commit_add(&client(label, &clock));
        self.accept_alone(0, &out);
        out
    }

    pub fn join(&mut self, joiner: C) -> CommitOut {
        let (inv, out) = self.commit_add(&joiner);
        self.accept(0, &out);
        let g = joined(&joiner, &inv, &out);
        self.cs.push(joiner);
        self.gs.push(g);
        out
    }

    /// Member 0 adds `joiner`, which no other member sees. What the joiner
    /// says first.
    pub fn join_alone(&mut self, joiner: &C) -> Vec<u8> {
        let (inv, out) = self.commit_add(joiner);
        self.accept_alone(0, &out);
        let mut g = joined(joiner, &inv, &out);
        g.seal(joiner, hello(joiner).as_bytes()).unwrap()
    }

    pub fn update(&mut self, by: usize) -> CommitOut {
        self.gs[by].update(&self.cs[by]).unwrap()
    }

    /// The relay says `accepted` to `by` and delivers the commit to nobody.
    pub fn accept_alone(&mut self, by: usize, out: &CommitOut) {
        self.gs[by]
            .confirm_pending_commit(&self.cs[by], &out.msg_id)
            .unwrap();
    }

    /// The commit reaches everyone but `by`.
    pub fn deliver(&mut self, by: usize, out: &CommitOut) {
        for (i, g) in self.gs.iter_mut().enumerate() {
            if i != by && g.is_active() {
                g.process(&self.cs[i], &out.commit).unwrap();
            }
        }
    }

    pub fn accept(&mut self, by: usize, out: &CommitOut) {
        self.accept_alone(by, out);
        self.deliver(by, out);
    }

    pub fn discard(&mut self, by: usize) {
        self.gs[by].discard_pending_commit(&self.cs[by]).unwrap();
    }

    pub fn sealed(&mut self, from: usize) -> Vec<u8> {
        self.gs[from]
            .seal(&self.cs[from], hello(&self.cs[from]).as_bytes())
            .unwrap()
    }

    /// Member `to` hears from member `from`.
    pub fn hear(&mut self, to: usize, from: usize) {
        let ct = self.sealed(from);
        self.gs[to].process(&self.cs[to], &ct).unwrap();
    }

    pub fn all_heard(&mut self) {
        for from in 0..self.gs.len() {
            for to in 0..self.gs.len() {
                if from != to && self.gs[from].is_active() && self.gs[to].is_active() {
                    self.hear(to, from);
                }
            }
        }
    }

    /// Member 0 keeps `n` old keys, of leaves that nobody has, until others
    /// are heard in the present epoch.
    pub fn fill(&mut self, n: usize) {
        let (c, g) = (&self.cs[0], &self.gs[0]);
        let mut kept = KeptKeys::default();
        let rng = Rng::for_test("leaf-key-limit");
        for _ in 0..n {
            let key = leaf_keys::LeafKey {
                hash: rng.array().unwrap(),
                private: rng.array::<32>().unwrap().to_vec().into(),
            };
            kept.keep(key, g.epoch(), Some(7));
        }
        records::save_kept_leaf_keys(c.provider.records(), g.group_id(), &kept).unwrap();
    }

    /// How many keys `i` keeps besides that of its own leaf.
    pub fn kept(&self, i: usize) -> usize {
        self.gs[i].leaf_key_hashes(&self.cs[i]).unwrap().len() - 1
    }

    /// Whether `i` opens a box sealed to the leaf that member `in_view_of`
    /// has for it.
    pub fn opens(&self, i: usize, in_view_of: usize) -> bool {
        let public = self.public(i, in_view_of);
        opens(&self.cs[i], &self.gs[i], &public)
    }

    fn public(&self, i: usize, in_view_of: usize) -> Vec<u8> {
        let index = self.gs[i].mls.own_leaf_index();
        let leaf = self.gs[in_view_of].mls.public_group().leaf(index).unwrap();
        leaf_keys::public_of(leaf).unwrap()
    }
}

fn joined(joiner: &C, inv: &Invite, out: &CommitOut) -> Group {
    let meta = InviteMeta::expected(inv.secret().id(), "g", "p");
    let welcome = out.welcome.as_ref().unwrap();
    joiner
        .join_from_wrapped_welcome(inv.secret(), &meta, welcome)
        .unwrap()
}

fn hello(c: &C) -> String {
    let me = c.instance();
    let inner = serde_json::json!({
        "v": 0, "sender": me.identity(), "instance_id": format!("{:016x}", me.instance_id()),
    });
    inner.to_string()
}

fn opens(c: &C, g: &Group, public: &[u8]) -> bool {
    let sealed = c
        .provider
        .crypto()
        .hpke_seal(CS.hpke_config(), public, INFO, b"", b"welcome")
        .unwrap();
    let (enc, ct) = (sealed.kem_output.as_slice(), sealed.ciphertext.as_slice());
    let other_info = g.open_sealed_to_leaf(c, b"other", enc, ct);
    assert_eq!(other_info, Err(Error::WelcomeAuth));
    match g.open_sealed_to_leaf(c, INFO, enc, ct) {
        Ok(p) => {
            assert_eq!(&p[..], b"welcome");
            true
        }
        Err(e) => {
            assert_eq!(e, Error::WelcomeAuth);
            false
        }
    }
}

/// The private keys a store holds for the group, each to be looked for.
fn privates(c: &C, g: &Group) -> Vec<Zeroizing<Vec<u8>>> {
    g.leaf_keys(c)
        .unwrap()
        .map(|k| Zeroizing::new(k.private.to_vec()))
        .collect()
}

#[test]
fn a_commit_accepted_and_shown_to_nobody_leaves_the_key_of_the_leaf_the_group_has() {
    let mut w = World::of(&["a", "b", "c"]);
    let out = w.update(0);
    w.accept_alone(0, &out);
    assert_ne!(w.public(0, 0), w.public(0, 1));
    assert!(w.opens(0, 1), "the leaf the others have");
    assert!(w.opens(0, 0), "its own");
    assert_eq!(w.kept(0), 1);
}

#[test]
fn a_commit_refused_and_delivered_leaves_the_key_of_the_leaf_the_group_has() {
    let mut w = World::of(&["a", "b", "c"]);
    let out = w.update(0);
    w.discard(0);
    w.deliver(0, &out);
    assert_ne!(w.public(0, 0), w.public(0, 1));
    assert!(w.opens(0, 1), "the leaf the others have");
    assert!(w.opens(0, 0), "its own");
    // Neither lie is news for a member that sent no commit.
    assert_eq!((w.kept(0), w.kept(1)), (1, 0));
}

#[test]
fn the_keys_survive_a_restart_before_and_after_the_answer() {
    let clock = Arc::new(FakeClock::default());
    let dir = tempfile::tempdir().unwrap();
    let (path, id) = (dir.path().join("a.db"), identity("a"));
    let db = DbKey::generate(&Rng::for_test("leaf-key-db")).unwrap();
    let again = || open(&id, "a", SqliteStore::open(&path, &db).unwrap(), &clock);
    let mut w = World::new(again(), None);
    w.join(client("b", &clock));
    w.join(client("c", &clock));
    w.all_heard();
    let restart = |w: &mut World| {
        let gid = w.gs[0].group_id().to_vec();
        w.cs[0] = client("placeholder", &clock);
        w.cs[0] = again();
        w.gs[0] = w.cs[0].load_group(&gid).unwrap().unwrap();
    };
    let refused = w.update(0);
    restart(&mut w);
    w.discard(0);
    restart(&mut w);
    let accepted = w.update(0);
    restart(&mut w);
    let before = w.public(0, 0);
    w.accept_alone(0, &accepted);
    restart(&mut w);
    assert_eq!(w.kept(0), 2);
    assert!(w.opens(0, 1));
    assert!(opens(&w.cs[0], &w.gs[0], &before));
    w.deliver(0, &refused);
    assert!(w.opens(0, 1));
}

#[test]
fn a_winning_commit_saves_the_key_of_the_one_it_drops() {
    let mut w = World::of(&["a", "b", "c"]);
    let lost = w.update(0);
    let won = w.update(1);
    // C got A's commit; A is told that B's won.
    w.gs[2].process(&w.cs[2], &lost.commit).unwrap();
    w.gs[0].process(&w.cs[0], &won.commit).unwrap();
    assert!(!w.gs[0].has_pending_commit());
    assert!(w.opens(0, 2));
    assert_eq!(w.kept(0), 1);
}

#[test]
fn a_commit_that_loses_twice_keeps_both_keys() {
    let mut w = World::of(&["a", "b", "c"]);
    for n in 1..=2 {
        w.update(0);
        w.discard(0);
        assert_eq!(w.kept(0), n);
    }
}

#[test]
fn a_refused_add_keeps_the_key_it_would_have_brought() {
    let mut w = World::of(&["a", "b", "c"]);
    let (_, out) = w.commit_add(&client("d", &Arc::new(FakeClock::default())));
    w.discard(0);
    w.deliver(0, &out);
    assert_eq!(w.kept(0), 1);
    assert!(w.opens(0, 1));
}

/// An Add without a policy change renews the leaf too.
#[test]
fn each_commit_keeps_the_key_of_the_leaf_it_replaces() {
    let mut w = World::of(&["a", "b", "c"]);
    let clock = Arc::new(FakeClock::default());
    let public = w.public(0, 0);
    w.join(client("d", &clock));
    assert_eq!((w.public(0, 0) == public, w.kept(0)), (false, 1));
    let public = w.public(0, 0);
    let mut policy = w.gs[0].policy().unwrap();
    policy.admins = vec![w.cs[1].instance().identity().to_owned()];
    let out = w.gs[0].set_policy(&w.cs[0], &policy).unwrap();
    w.accept(0, &out);
    assert_eq!((w.public(0, 0) == public, w.kept(0)), (false, 2));
}

#[test]
fn two_other_identities_have_to_follow() {
    let mut w = World::of(&["a", "b", "c", "d"]);
    let out = w.update(0);
    // Sealed before the commit, heard after it: no sign of life.
    let early: Vec<_> = (1..4).map(|i| w.sealed(i)).collect();
    w.accept(0, &out);
    for ct in &early {
        w.gs[0].process(&w.cs[0], ct).unwrap();
    }
    assert_eq!(w.kept(0), 1);
    w.hear(0, 1);
    w.hear(0, 1);
    assert_eq!(w.kept(0), 1, "one identity is one voice");
    w.hear(0, 2);
    assert_eq!(w.kept(0), 0);
    assert!(w.opens(0, 1));
}

/// A commit is sealed in the epoch it ends, so it counts for that one.
#[test]
fn a_members_commit_counts_like_a_message() {
    let mut w = World::of(&["a", "b", "c"]);
    let out = w.update(0);
    w.accept(0, &out);
    w.hear(0, 1);
    let theirs = w.update(2);
    w.accept(2, &theirs);
    assert_eq!(w.kept(0), 0);
}

#[test]
fn a_leave_counts_like_a_message() {
    let mut w = World::of(&["a", "b", "c", "d"]);
    let out = w.update(0);
    w.accept(0, &out);
    w.hear(0, 1);
    let leave = w.gs[2].propose_leave(&w.cs[2]).unwrap();
    w.gs[0].process(&w.cs[0], &leave).unwrap();
    assert_eq!(w.kept(0), 0);
}

/// Each key goes once the group is seen past it, not all at once.
#[test]
fn a_newer_key_waits_for_a_newer_sign() {
    let mut w = World::of(&["a", "b", "c"]);
    let first = w.update(0);
    w.accept(0, &first);
    let late: Vec<_> = (1..3).map(|i| w.sealed(i)).collect();
    let before = w.public(0, 0);
    let second = w.update(0);
    w.accept_alone(0, &second);
    assert_eq!(w.kept(0), 2);
    for ct in &late {
        w.gs[0].process(&w.cs[0], ct).unwrap();
    }
    assert_eq!(w.kept(0), 1);
    assert!(opens(&w.cs[0], &w.gs[0], &before));
    assert!(w.opens(0, 1));
}

#[test]
fn a_key_of_a_refused_commit_goes_in_the_next_epoch() {
    let mut w = World::of(&["a", "b", "c", "d"]);
    let refused = w.update(0);
    w.discard(0);
    w.hear(0, 1);
    w.hear(0, 2);
    // Both are still where the refused commit could have been the next.
    assert_eq!(w.kept(0), 1);
    // D alone gets the refused one. The group went on without it.
    let theirs = w.update(1);
    w.gs[3].process(&w.cs[3], &refused.commit).unwrap();
    for i in [0, 2] {
        w.gs[i].process(&w.cs[i], &theirs.commit).unwrap();
    }
    w.accept_alone(1, &theirs);
    assert!(w.opens(0, 3));
    w.hear(0, 1);
    w.hear(0, 2);
    assert_eq!(w.kept(0), 0);
    assert!(!w.opens(0, 3));
}

#[test]
fn the_policy_says_how_many_identities_must_follow() {
    let clock = Arc::new(FakeClock::default());
    let owner = client("a", &clock);
    let mut w = World::new(owner, None);
    for label in ["b", "c", "d", "e"] {
        w.join(client(label, &clock));
    }
    let mut policy = w.gs[0].policy().unwrap();
    policy.freshness = Some(Freshness {
        interval: Some(3600),
        anchor: None,
        identities: 3,
    });
    let out = w.gs[0].set_policy(&w.cs[0], &policy).unwrap();
    w.accept(0, &out);
    w.hear(0, 1);
    w.hear(0, 2);
    assert_ne!(w.kept(0), 0);
    w.hear(0, 3);
    assert_eq!(w.kept(0), 0);
}

#[test]
fn a_pair_needs_the_other_one() {
    let mut w = World::of(&["a", "b"]);
    let out = w.update(0);
    w.accept(0, &out);
    assert_eq!(w.kept(0), 1);
    w.hear(0, 1);
    assert_eq!(w.kept(0), 0);
}

/// One peer and a second instance on either side: replicas are no further
/// voices, and the peer alone is enough.
#[test]
fn replicas_dont_make_a_group_wait_for_a_second_identity() {
    let clock = Arc::new(FakeClock::default());
    let (a, b) = (identity("a"), identity("b"));
    let mem = || SqliteStore::open_in_memory().unwrap();
    let mut w = World::new(open(&a, "a", mem(), &clock), None);
    w.join(open(&a, "a2", mem(), &clock));
    w.join(open(&b, "b", mem(), &clock));
    w.join(open(&b, "b2", mem(), &clock));
    w.all_heard();
    let out = w.update(0);
    w.accept(0, &out);
    w.hear(0, 1);
    assert_eq!(w.kept(0), 1, "its own replica is no other identity");
    w.hear(0, 3);
    assert_eq!(w.kept(0), 0);
}

/// An Add without a policy change, which MLS would let leave the
/// committer's key as it is, renews it, for every member.
#[test]
fn an_add_renews_the_leaf_of_the_one_who_commits_it() {
    let mut w = World::of(&["a", "b", "c"]);
    let before = [w.public(0, 1), w.public(1, 1)];
    let policy = w.gs[1].policy().unwrap();
    w.add("d");
    assert_eq!(w.gs[1].policy().unwrap(), policy);
    assert_ne!(w.public(0, 1), before[0]);
    assert_eq!(w.public(1, 1), before[1], "nobody else's");
    for by in 0..w.gs.len() {
        assert_eq!(w.public(0, by), w.public(0, 1));
    }
}

/// Every commit this version builds carries an update path. One without, which
/// only a test builds, leaves the leaf as it is, so no old key is kept.
#[test]
fn an_own_commit_without_a_path_replaces_no_key() {
    let mut w = World::of(&["a", "b"]);
    w.cs[0].keep_leaf_keys_for_testing(true);
    let before = w.public(0, 0);
    // As `commit!` builds it, but without `force_self_update`.
    let (c, g) = (&w.cs[0], &mut w.gs[0]);
    let joiner = client("c", &Arc::new(FakeClock::default()));
    let inv = Invite::create(c.rng(), c.clock(), "r.example", Duration::from_mins(1)).unwrap();
    let request = joiner.create_join_request(inv.secret(), "j").unwrap();
    let added = KeyPackageIn::tls_deserialize_exact(request.key_package.as_slice())
        .unwrap()
        .validate(c.provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();
    g.handshake_padding(c).unwrap();
    g.mls
        .commit_builder()
        .propose_adds([added])
        .load_psks(c.provider.storage())
        .unwrap()
        .build(c.provider.rand(), c.provider.crypto(), &c.signer(), |_| {
            true
        })
        .unwrap()
        .stage_commit(&c.provider)
        .unwrap();
    let staged = g.mls.pending_commit().unwrap();
    assert!(staged.update_path_leaf_node().is_none());
    g.merge_own(c).unwrap();
    assert_eq!(w.public(0, 0), before);
    assert_eq!(w.kept(0), 0);
}

/// What an instance knows of its own leaf before it renews the key.
#[test]
fn an_instance_knows_its_own_leaf() {
    let mut w = World::of(&["a", "b"]);
    let own = |w: &World| w.gs[1].own_leaf(&w.cs[1]).unwrap();
    let before = own(&w);
    assert!(before.is_current && before.keeps_keys);
    assert_eq!(before.kept_keys, 0);
    let out = w.update(1);
    w.accept(1, &out);
    let after = own(&w);
    assert_ne!(after.key, before.key);
    assert_eq!(after.kept_keys, 1);
    w.cs[1].keep_leaf_keys_for_testing(false);
    assert!(!own(&w).keeps_keys);
}

/// After an upgrade the leaf lists what the older version did, until the
/// instance's own Update.
#[test]
fn a_leaf_from_before_an_upgrade_is_current_after_an_update() {
    let mut w = World::of(&["a"]);
    let clock = Arc::new(FakeClock::default());
    let mut older = client("b", &clock);
    older.list_as_0_2_0_for_testing();
    w.join(older);
    let current = |w: &World| w.gs[1].own_leaf(&w.cs[1]).unwrap().is_current;
    assert!(current(&w), "for that version");
    w.cs[1].list_as_now_for_testing();
    assert!(!current(&w));
    let out = w.update(1);
    w.accept(1, &out);
    assert!(current(&w));
}

/// One capability more than it needs doesn't stand in for the one it lacks.
#[test]
fn a_leaf_that_lists_another_capability_is_not_current() {
    let mut w = World::of(&["a"]);
    let mut other = client("b", &Arc::new(FakeClock::default()));
    let mut listed = capabilities_of_0_2_0().extensions().to_vec();
    listed.push(ExtensionType::Unknown(0xF0A5));
    other.capabilities = Capabilities::builder()
        .ciphersuites(vec![CS])
        .extensions(listed)
        .credentials(vec![CredentialType::Basic])
        .build();
    w.join(other);
    w.cs[1].list_as_now_for_testing();
    assert!(!w.gs[1].own_leaf(&w.cs[1]).unwrap().is_current);
}

/// The most one can take: nobody else has renewed a leaf, so the path is
/// encrypted to each of them. A relay takes 256 KiB (SPEC §8.3).
#[test]
fn an_add_to_a_full_group_fits() {
    let mut w = World::of(&["a"]);
    let added = (1..50).map(|i| w.add_unseen(&format!("m{i}")));
    let out = added.last().unwrap();
    assert_eq!(w.gs[0].members().unwrap().len(), 50);
    let welcome = out.welcome.unwrap();
    // Encrypted to 48 leaves, 1.1 KB each at least.
    assert!(out.commit.len() > 50_000);
    assert!(out.commit.len() < 256 << 10 && welcome.len() < 256 << 10);
}

#[test]
fn an_owner_with_only_its_replicas_waits_for_them() {
    let clock = Arc::new(FakeClock::default());
    let a = identity("a");
    let mem = || SqliteStore::open_in_memory().unwrap();
    let mut w = World::new(open(&a, "a", mem(), &clock), None);
    for label in ["a2", "a3", "a4"] {
        w.join(open(&a, label, mem(), &clock));
    }
    w.all_heard();
    let out = w.update(0);
    w.accept_alone(0, &out);
    assert_eq!(w.kept(0), 1);
    assert!(w.opens(0, 1));
    w.deliver(0, &out);
    w.hear(0, 1);
    assert_eq!(w.kept(0), 1);
    w.hear(0, 2);
    assert_eq!(w.kept(0), 0);
}

#[test]
fn alone_nothing_is_kept() {
    let clock = Arc::new(FakeClock::default());
    let mut w = World::new(client("a", &clock), None);
    let out = w.update(0);
    w.accept(0, &out);
    assert_eq!(w.kept(0), 0);
    assert!(w.opens(0, 0));
}

/// The relay shows a removal to nobody. Those the remover adds afterwards
/// begin in its view: their messages don't say that the others followed.
#[test]
fn whoever_joins_later_says_nothing_about_the_others() {
    let clock = Arc::new(FakeClock::default());
    let mem = || SqliteStore::open_in_memory().unwrap();
    let b = identity("b");
    let mut w = World::new(client("a", &clock), None);
    w.join(open(&b, "b", mem(), &clock));
    w.join(client("c", &clock));
    w.join(client("x", &clock));
    w.all_heard();
    let x = w.cs[3].instance().identity().to_owned();
    let out = w.gs[0].remove(&w.cs[0], &x).unwrap();
    w.accept_alone(0, &out);
    let removed = w.gs[0].epoch();
    // The commits that add them reach only those who are in A's view.
    let mut behind = World {
        cs: w.cs.split_off(1),
        gs: w.gs.split_off(1),
    };
    w.join(client("d", &clock));
    w.join(client("e", &clock));
    w.join(open(&b, "b2", mem(), &clock));
    for from in 1..4 {
        w.hear(0, from);
    }
    // Each Add is a change as well. B and C were there for all four and are
    // silent. Only the last Add has two others who were: D and E.
    assert_eq!(w.kept(0), 3);
    let unseen = w.gs[0].changes_unseen(&w.cs[0]).unwrap().unwrap();
    assert_eq!((unseen.count, unseen.first_epoch), (3, removed));
    // B is still where X reads along, and A has the key of its leaf there.
    let ct = behind.sealed(0);
    assert!(behind.gs[2].process(&behind.cs[2], &ct).is_ok());
    let index = w.gs[0].mls.own_leaf_index();
    let leaf = behind.gs[0].mls.public_group().leaf(index).unwrap();
    let public = leaf_keys::public_of(leaf).unwrap();
    assert!(opens(&w.cs[0], &w.gs[0], &public));
    // D and E were there for the next change, so they are signs for that one.
    let out = w.update(0);
    w.accept(0, &out);
    assert_eq!(w.kept(0), 4);
    w.hear(0, 1);
    w.hear(0, 2);
    assert_eq!(w.kept(0), 3);
}

/// A second instance of the only other member joins: it says nothing about
/// the first one, which is still waited for.
#[test]
fn a_new_replica_doesnt_speak_for_the_instance_that_was_there() {
    let clock = Arc::new(FakeClock::default());
    let mem = || SqliteStore::open_in_memory().unwrap();
    let b = identity("b");
    let mut w = World::new(client("a", &clock), None);
    w.join(open(&b, "b", mem(), &clock));
    w.all_heard();
    let out = w.update(0);
    w.accept(0, &out);
    w.join(open(&b, "b2", mem(), &clock));
    w.hear(0, 2);
    // The update, and the Add of the second instance.
    assert_eq!(w.kept(0), 2);
    w.hear(0, 1);
    assert_eq!(w.kept(0), 0);
}

/// Who left the group is no longer waited for.
#[test]
fn removing_the_silent_member_lets_the_keys_go() {
    let mut w = World::of(&["a", "b", "c"]);
    let silent = w.cs[2].instance().identity().to_owned();
    let out = w.gs[0].remove(&w.cs[0], &silent).unwrap();
    w.accept(0, &out);
    assert_eq!(w.kept(0), 1);
    w.hear(0, 1);
    assert_eq!(w.kept(0), 0);
}

#[test]
fn no_table_holds_an_erased_key() {
    let mut w = World::of(&["a", "b", "c"]);
    let old = privates(&w.cs[0], &w.gs[0]);
    let refused = {
        w.update(0);
        w.discard(0);
        privates(&w.cs[0], &w.gs[0]).pop().unwrap()
    };
    let out = w.update(0);
    w.accept(0, &out);
    let store = w.cs[0].store();
    let kept = vec!["agentconnect_records.value".to_owned()];
    assert_eq!(store.holders_for_testing(&old[0]), kept);
    assert_eq!(store.holders_for_testing(&refused), kept);
    w.hear(0, 1);
    w.hear(0, 2);
    let now = privates(&w.cs[0], &w.gs[0]);
    let store = w.cs[0].store();
    assert_eq!(store.holders_for_testing(&old[0]), NOWHERE);
    assert_eq!(store.holders_for_testing(&refused), NOWHERE);
    // The search finds a key that is there.
    assert_eq!(now.len(), 1);
    assert_ne!(store.holders_for_testing(&now[0]), NOWHERE);
}

#[test]
fn a_removed_member_and_a_deleted_group_leave_no_key() {
    for removed in [true, false] {
        let mut w = World::of(&["a", "b", "c"]);
        let out = w.update(1);
        w.accept_alone(1, &out);
        w.deliver(1, &out);
        let keys = privates(&w.cs[1], &w.gs[1]);
        assert_eq!(keys.len(), 2);
        if removed {
            let id = w.cs[1].instance().identity().to_owned();
            let out = w.gs[0].remove(&w.cs[0], &id).unwrap();
            w.accept(0, &out);
            let store = w.cs[1].store();
            assert_eq!(store.holders_for_testing(&keys[1]), NOWHERE);
        }
        w.gs.remove(1).delete(&w.cs[1]).unwrap();
        for key in &keys {
            assert_eq!(w.cs[1].store().holders_for_testing(key), NOWHERE);
        }
    }
}

/// A crash before the transaction commits leaves the state before it: the
/// key is the leaf's still, and nothing is kept twice after the retry.
#[test]
fn the_key_is_kept_in_the_commits_own_transaction() {
    let mut w = World::of(&["a", "b", "c"]);
    let out = w.update(0);
    let before = w.public(0, 0);
    w.cs[0]
        .failpoints()
        .arm("confirm.after_merge", Action::Error, 1)
        .unwrap();
    w.gs[0]
        .confirm_pending_commit(&w.cs[0], &out.msg_id)
        .unwrap_err();
    assert_eq!((w.kept(0), w.public(0, 0) == before), (0, true));
    w.accept_alone(0, &out);
    assert_eq!(w.kept(0), 1);
    assert!(opens(&w.cs[0], &w.gs[0], &before));

    let mut w = World::of(&["a", "b", "c"]);
    let lost = w.update(0);
    let won = w.update(1);
    w.cs[0]
        .failpoints()
        .arm("process.after_merge", Action::Error, 1)
        .unwrap();
    w.gs[0].process(&w.cs[0], &won.commit).unwrap_err();
    assert_eq!((w.kept(0), w.gs[0].has_pending_commit()), (0, true));
    w.gs[0].process(&w.cs[0], &won.commit).unwrap();
    w.gs[2].process(&w.cs[2], &lost.commit).unwrap();
    assert!(w.opens(0, 2));
}

/// An old commit of its own that comes back while another is pending drops
/// that one: its key is kept like any other.
#[test]
fn a_lost_own_commit_keeps_the_pending_ones_key() {
    let mut w = World::of(&["a", "b", "c"]);
    let lost = w.update(0);
    w.discard(0);
    w.update(0);
    assert_eq!(
        w.gs[0].process(&w.cs[0], &lost.commit),
        Err(Error::OwnCommitLost)
    );
    assert_eq!(w.kept(0), 2);
}

#[test]
fn a_box_with_a_short_kem_output_is_refused() {
    let w = World::of(&["a", "b"]);
    assert_eq!(
        w.gs[0].open_sealed_to_leaf(&w.cs[0], INFO, &[0; KEM_CIPHERTEXT_LEN - 1], &[0; 32]),
        Err(Error::KemOutputLength)
    );
}

/// Until re-sync can use them no old key is kept, and the record isn't read:
/// a damaged one stops nothing.
#[test]
fn a_client_keeps_no_old_key_unless_it_is_told_to() {
    let instance =
        identity("a").create_instance(&Rng::for_test("leaf-key-off"), &FakeClock::default());
    let store = SqliteStore::open_in_memory().unwrap();
    let rng = Rng::for_test("leaf-key-off-client");
    let clock = Arc::new(FakeClock::default());
    let a = Client::new(store, rng, instance.unwrap(), clock.clone()).unwrap();
    let mut w = World::new(a, None);
    w.join(client("b", &clock));
    w.join(client("c", &clock));
    let old = privates(&w.cs[0], &w.gs[0]);

    let out = w.update(0);
    w.accept(0, &out);
    w.update(0);
    w.discard(0);
    w.update(0);
    let theirs = w.update(1);
    w.accept(1, &theirs);
    assert_eq!(w.kept(0), 0);
    assert_eq!(w.cs[0].store().holders_for_testing(&old[0]), NOWHERE);

    let key = [b"agentconnect/v0/leaf-keys/", w.gs[0].group_id()].concat();
    w.cs[0].store().put_record(&key, Some(b"damaged")).unwrap();
    w.hear(0, 1);
    w.update(0);
    w.discard(0);
    let out = w.update(0);
    w.accept(0, &out);
    let theirs = w.update(1);
    w.accept(1, &theirs);
}

/// Switched off again, it still erases what it has when it is removed.
#[test]
fn keys_kept_before_go_with_the_membership() {
    let mut w = World::of(&["a", "b", "c"]);
    let out = w.update(1);
    w.accept(1, &out);
    let keys = privates(&w.cs[1], &w.gs[1]);
    assert_eq!(keys.len(), 2);
    w.cs[1].keep_leaf_keys_for_testing(false);
    let id = w.cs[1].instance().identity().to_owned();
    let out = w.gs[0].remove(&w.cs[0], &id).unwrap();
    w.accept(0, &out);
    assert!(!w.gs[1].is_active());
    assert_eq!(w.cs[1].store().holders_for_testing(&keys[1]), NOWHERE);
}

/// What the human is shown: only what the relay accepted, from the first one
/// on, until the others are seen to follow; also after a restart, as it is
/// read from the store.
#[test]
fn own_changes_are_unseen_until_the_others_follow() {
    let clock = Arc::new(FakeClock::default());
    let mut w = World::new(client("a", &clock), None);
    w.join(client("b", &clock));
    w.join(client("c", &clock));
    w.all_heard();
    let unseen = |w: &World| {
        let u = w.gs[0].changes_unseen(&w.cs[0]).unwrap()?;
        Some((u.count, u.since, u.first_epoch, u.leaf_keys))
    };
    assert_eq!(unseen(&w), None);
    w.update(0);
    w.discard(0);
    assert_eq!(unseen(&w), None, "the relay refused it");

    let first = clock.unix_millis() / 1000;
    let out = w.update(0);
    w.accept(0, &out);
    let epoch = w.gs[0].epoch();
    clock.advance(Duration::from_hours(24));
    let c = w.cs[2].instance().identity().to_owned();
    let out = w.gs[0].remove(&w.cs[0], &c).unwrap();
    w.accept(0, &out);
    assert_eq!(unseen(&w), Some((2, first, epoch, 4)));
    let again = w.cs[0].load_group(w.gs[0].group_id()).unwrap().unwrap();
    let read = again.changes_unseen(&w.cs[0]).unwrap().unwrap();
    assert_eq!((read.count, read.since), (2, first));

    // A client that keeps no keys can't tell.
    w.cs[0].keep_leaf_keys_for_testing(false);
    assert_eq!(unseen(&w), None);
    w.cs[0].keep_leaf_keys_for_testing(true);

    w.hear(0, 1);
    assert_eq!(unseen(&w), None);
}

/// Who hasn't been heard since the first unseen change: whoever's sign counts.
/// One who joined since isn't among them, nor another instance of an identity
/// that was heard, nor this instance's own.
#[test]
fn the_silent_members_are_those_whose_sign_would_count() {
    let mut w = World::of(&["a", "b", "c", "d"]);
    w.add_instance("a", "a2");
    w.add_instance("b", "b2");
    w.all_heard();
    let id = |w: &World, i: usize| w.cs[i].instance().instance_id();
    let silent = |w: &World| {
        let unseen = w.gs[0].changes_unseen(&w.cs[0]).unwrap()?;
        let ids = unseen.not_heard.iter().map(|m| m.instance_id);
        Some(ids.collect::<BTreeSet<_>>())
    };
    assert_eq!(silent(&w), None);
    let out = w.update(0);
    w.accept(0, &out);
    let (b, c, d, b2) = (id(&w, 1), id(&w, 2), id(&w, 3), id(&w, 5));
    assert_eq!(silent(&w), Some([b, c, d, b2].into()));
    w.add("e");
    assert_eq!(silent(&w), Some([b, c, d, b2].into()), "E joined after it");
    w.hear(0, 4);
    assert_eq!(silent(&w), Some([b, c, d, b2].into()), "A's own instance");
    w.hear(0, 5);
    assert_eq!(silent(&w), Some([c, d].into()), "B2 speaks for B");
    let left = w.cs[3].instance().identity().to_owned();
    let out = w.gs[0].remove(&w.cs[0], &left).unwrap();
    w.accept(0, &out);
    assert_eq!(silent(&w), Some([c].into()), "D is gone");
    w.hear(0, 2);
    // Two followed the first change. For the removal, C and nobody else did.
    let since: BTreeSet<_> = [b, b2, id(&w, 6)].into();
    assert_eq!(silent(&w), Some(since));
}

/// Among one identity's own instances, each one's sign counts.
#[test]
fn a_silent_instance_of_ones_own_is_named_where_there_is_nobody_else() {
    let mut w = World::of(&["a"]);
    w.add_instance("a", "a2");
    w.add_instance("a", "a3");
    w.all_heard();
    let out = w.update(0);
    w.accept(0, &out);
    w.hear(0, 1);
    let unseen = w.gs[0].changes_unseen(&w.cs[0]).unwrap().unwrap();
    let ids: Vec<_> = unseen.not_heard.iter().map(|m| m.instance_id).collect();
    assert_eq!(ids, [w.cs[2].instance().instance_id()]);
}

/// A request to come back names every leaf there is a key for, and may name
/// 256: at the limit the current one has to fit in, and the request is still
/// one that the others read.
#[test]
fn at_the_limit_a_request_can_still_name_every_leaf() {
    let mut w = World::of(&["a", "b", "c"]);
    w.fill(300);
    let named = |w: &World| {
        let leaves = w.gs[0].leaf_key_hashes(&w.cs[0]).unwrap();
        let request = crate::resync::tests::setup("leaf-key-limit").with(|f| f.leaves = leaves);
        let read = crate::resync::ResyncRequest::from_json(&request.to_json()).unwrap();
        assert_eq!(read, request);
        read.leaves.len()
    };
    assert_eq!(named(&w), 256);
    let out = w.update(0);
    w.accept_alone(0, &out);
    assert_eq!(named(&w), 256);
    assert!(w.opens(0, 0) && w.opens(0, 1));
}

/// From 64 keys on, the current one counted, an Add goes without an update path and adds no key. The
/// others take it, and the group works on, also for the one who joined.
#[test]
fn an_add_renews_the_leaf_until_there_are_64_keys() {
    for (before, renews) in [(62, true), (63, false), (64, false)] {
        let mut w = World::of(&["a", "b", "c"]);
        w.fill(before);
        let public = w.public(0, 0);
        let (_, out) = w.commit_add(&client("d", &Arc::new(FakeClock::default())));
        let own = w.gs[0].confirm_pending_commit(&w.cs[0], &out.msg_id);
        assert_eq!(own.unwrap().leaf_kept, !renews, "{before}");
        for by in 1..w.gs.len() {
            let Event::Commit(seen) = w.gs[by].process(&w.cs[by], &out.commit).unwrap() else {
                panic!("not a commit");
            };
            assert_eq!(seen.leaf_kept, !renews, "{before}");
        }
        assert_eq!(w.public(0, 0) != public, renews, "{before}");
        assert_eq!(w.kept(0), before + usize::from(renews));
        for by in 1..w.gs.len() {
            assert_eq!(w.public(0, by), w.public(0, 0));
        }
        w.all_heard();
        assert_eq!(w.kept(0), 0, "the others followed");
        // So the next Add renews it again.
        let public = w.public(0, 0);
        w.add("e");
        assert_ne!(w.public(0, 0), public);
        assert_eq!(w.kept(0), 1);
    }
}

/// Whatever a relay makes of such an Add, it costs no key.
#[test]
fn a_refused_add_adds_no_key_once_there_are_64() {
    let mut w = World::of(&["a", "b", "c"]);
    w.fill(63);
    for label in ["d", "e"] {
        w.commit_add(&client(label, &Arc::new(FakeClock::default())));
        w.discard(0);
        assert_eq!(w.kept(0), 63);
    }
}

/// What MLS asks an update path for has one at any number of keys, and nothing
/// is refused: a removal, a policy change, and an Add with either.
#[test]
fn other_commits_are_made_and_renew_the_leaf_at_any_number_of_keys() {
    type Change = fn(&mut World) -> CommitOut;
    let changes: [(&str, Change); 5] = [
        ("update", |w| w.update(0)),
        ("removal", |w| {
            let who = w.cs[2].instance().identity().to_owned();
            w.gs[0].remove(&w.cs[0], &who).unwrap()
        }),
        ("policy", |w| {
            let mut policy = w.gs[0].policy().unwrap();
            policy.admins = vec![w.cs[1].instance().identity().to_owned()];
            w.gs[0].set_policy(&w.cs[0], &policy).unwrap()
        }),
        ("an Add with a leave", |w| {
            let leave = w.gs[2].propose_leave(&w.cs[2]).unwrap();
            for i in 0..2 {
                w.gs[i].process(&w.cs[i], &leave).unwrap();
            }
            let clock = Arc::new(FakeClock::default());
            w.commit_add(&client("d", &clock)).1
        }),
        ("an Add with a policy change", |w| {
            // The third identity: the floor changes with it.
            let clock = Arc::new(FakeClock::default());
            let out = w.commit_add(&client("d", &clock)).1;
            let staged = w.gs[0].mls.pending_commit().unwrap();
            assert!(
                !staged
                    .group_context()
                    .extensions()
                    .eq(w.gs[0].mls.extensions())
            );
            out
        }),
    ];
    for (name, change) in changes {
        for before in [63, 255] {
            let switches = name == "an Add with a policy change";
            let labels = if switches {
                &["a", "b"][..]
            } else {
                &["a", "b", "c"]
            };
            let mut w = World::of(labels);
            w.fill(before);
            let public = w.public(0, 0);
            let out = change(&mut w);
            w.accept(0, &out);
            assert_ne!(w.public(0, 0), public, "{name}");
            assert_eq!(w.public(0, 1), w.public(0, 0), "{name}");
            assert_eq!(w.kept(0), (before + 1).min(255), "{name}");
        }
    }
}

/// While nothing is kept, what an earlier version stored changes no Add.
#[test]
fn an_add_renews_the_leaf_while_keeping_is_switched_off() {
    let mut w = World::of(&["a", "b", "c"]);
    w.fill(63);
    w.cs[0].keep_leaf_keys_for_testing(false);
    let public = w.public(0, 0);
    w.add("d");
    assert_ne!(w.public(0, 0), public);
}
