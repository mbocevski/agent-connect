//! The commit that lets an instance back in (SPEC §9.6): who may make it,
//! what every member checks, and what it shows.

use openmls::key_packages::Lifetime;

use super::leaf_key_tests::{C, World};
use super::*;
use crate::mls::{leaf_key_hash, resync_aad, validate_key_package_with};
use crate::resync::seal::{Outer, seal_for_commit, seal_request};
use crate::resync::{ReplacedLeaf, RequestFields};

const DAY: u64 = 24 * 3600;
/// How far the request's clock may be ahead.
const FUTURE: u64 = 300;
/// OpenMLS checks an Add against the machine's clock as it is built.
pub(super) const FAR: u64 = 1 << 40;

const REFUSED: Error = Error::Unauthorized("re-sync commit");
const ONE_LEAF: Error = Error::Unauthorized("a re-sync commit replaces one leaf and nothing else");

/// A group whose leaves all list `ac_resync`.
pub(super) fn world(labels: &[&str]) -> World {
    let mut w = World::of(labels);
    for i in 0..labels.len() {
        list(&mut w, i);
    }
    w
}

pub(super) fn list(w: &mut World, i: usize) {
    w.cs[i].list_resync_for_testing();
    w.cs[i].end_resync_at_for_testing(FAR);
    let out = w.update(i);
    w.accept(i, &out);
}

/// Everyone but `stale` merges an own commit of `by`.
pub(super) fn missed_by(w: &mut World, stale: usize, by: usize) {
    let out = w.update(by);
    w.accept_alone(by, &out);
    deliver(w, &out, &[by, stale]);
}

pub(super) fn deliver(w: &mut World, out: &CommitOut, but: &[usize]) -> Vec<CommitSummary> {
    let mut seen = Vec::new();
    for i in (0..w.gs.len()).filter(|i| !but.contains(i)) {
        let Event::Commit(s) = w.gs[i].process(&w.cs[i], &out.commit).unwrap() else {
            panic!("not a commit");
        };
        seen.push(s);
    }
    seen
}

fn key_package(c: &C, start: u64) -> Vec<u8> {
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(c.capabilities.clone())
        .leaf_node_extensions(leaf_extensions(c.instance.cert()).unwrap())
        .key_package_lifetime(Lifetime::init(start, FAR))
        .build(CS, &c.provider, &c.signer(), c.credential())
        .unwrap();
    bundle.key_package().tls_serialize_detached().unwrap()
}

fn fields(w: &World, i: usize) -> RequestFields {
    let (c, g) = (&w.cs[i], &w.gs[i]);
    let now = c.now();
    RequestFields {
        group_id: *g.group_id_16().unwrap(),
        epoch: g.resync_epochs(c).unwrap()[0],
        last_sent: 0,
        leaves: g.leaf_key_hashes(c).unwrap(),
        key_package: key_package(c, now - 3600),
        issued_at: now,
        lifetime_secs: 7 * DAY,
    }
}

fn request(w: &World, i: usize) -> ResyncRequest {
    ResyncRequest::sign(&w.cs[i].instance, fields(w, i)).unwrap()
}

pub(super) fn mailbox(w: &World, i: usize) -> String {
    crate::identity::mailbox_id(&w.cs[i].instance.public_key())
}

/// `request` as member `i` sends it.
fn sent(w: &World, i: usize, request: &ResyncRequest) -> Vec<u8> {
    let (c, g) = (&w.cs[i], &w.gs[i]);
    let sender = mailbox(w, i);
    let outer = Outer {
        group_id: &request.group_id,
        epoch: request.epoch,
        sender: &sender,
    };
    let keys: Vec<_> = g
        .resync_epochs(c)
        .unwrap()
        .into_iter()
        .map(|e| (e, g.resync_key(c, e).unwrap().unwrap()))
        .collect();
    seal_request(c.rng(), &outer, &keys, request).unwrap()
}

pub(super) fn opened(w: &World, by: usize, from: usize, request: &ResyncRequest) -> OpenedResync {
    let ct = sent(w, from, request);
    w.gs[by]
        .open_resync(&w.cs[by], &mailbox(w, from), request.epoch, &ct)
        .unwrap()
        .unwrap()
}

pub(super) fn answer(w: &mut World, by: usize, opened: &OpenedResync) -> Result<CommitOut> {
    w.gs[by].answer_resync(&w.cs[by], opened)
}

/// Member `by` lets `stale` back in, and the others see it.
fn let_back_in(labels: &[&str], stale: usize, by: usize) {
    let mut w = world(labels);
    let other = (0..labels.len()).find(|i| *i != stale).unwrap();
    missed_by(&mut w, stale, other);
    let before = w.gs[by].members().unwrap();
    let asked = request(&w, stale);
    let opened = opened(&w, by, stale, &asked);
    assert_eq!(opened.member().mailbox_id, mailbox(&w, stale));
    assert_eq!(opened.request(), &asked);
    let out = answer(&mut w, by, &opened).unwrap();
    let who = vec![mailbox(&w, stale)];
    let routing = Routing {
        add: who.clone(),
        remove: who,
    };
    assert_eq!(out.routing, routing);

    let own = w.gs[by]
        .confirm_pending_commit(&w.cs[by], &out.msg_id)
        .unwrap();
    let mut seen = deliver(&mut w, &out, &[by, stale]);
    seen.push(own);
    for s in seen {
        assert_eq!(s.routing(), routing);
        assert!(s.added.is_empty() && s.removed.is_empty() && s.left.is_empty());
        assert_eq!(s.committer.mailbox_id, mailbox(&w, by));
        let back = s.resynced.unwrap();
        assert_eq!(&back.member, opened.member());
        assert_eq!(back.request, asked.digest());
        assert_eq!(back.new_leaf_index, Some(back.member.leaf_index));
    }
    assert_eq!(w.gs[by].members().unwrap(), before);

    // The instance opens its Welcome with the leaf the group had for it.
    let info = [
        b"agentconnect/v0/resync-welcome".as_slice(),
        w.gs[by].group_id(),
        &asked.digest(),
    ]
    .concat();
    let sealed = out.welcome.unwrap();
    let (enc, ct) = sealed.split_at(KEM_CIPHERTEXT_LEN);
    let (c, g) = (&w.cs[stale], &w.gs[stale]);
    let welcome = g.open_sealed_to_leaf(c, &info, enc, ct).unwrap();
    parse_welcome(&welcome).unwrap();
    // Nobody else does, and it is for this request alone.
    let none = Err(Error::WelcomeAuth);
    assert_eq!(
        w.gs[by].open_sealed_to_leaf(&w.cs[by], &info, enc, ct),
        none
    );
    let mut another = info;
    *another.last_mut().unwrap() ^= 1;
    assert_eq!(g.open_sealed_to_leaf(c, &another, enc, ct), none);
}

#[test]
fn a_plain_member_lets_the_owners_only_instance_back_in() {
    let_back_in(&["ra-o", "ra-b", "ra-c"], 0, 1);
}

#[test]
fn a_plain_member_lets_another_back_in() {
    let_back_in(&["rb-o", "rb-b", "rb-c"], 2, 1);
}

#[test]
fn the_owner_lets_the_only_other_member_back_in() {
    let_back_in(&["rc-o", "rc-b"], 1, 0);
}

/// A group of four in which member 2 is out of sync, and its request as
/// member 1 opened it.
fn asked(label: &str) -> (World, OpenedResync) {
    let labels: Vec<String> = (0..4).map(|i| format!("{label}-{i}")).collect();
    let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
    let mut w = world(&labels);
    missed_by(&mut w, 2, 0);
    let request = request(&w, 2);
    let opened = opened(&w, 1, 2, &request);
    (w, opened)
}

/// Commits what no honest member does: `request` as the answered one, with
/// these adds, removals and policy.
pub(super) fn forged(
    w: &mut World,
    by: usize,
    request: &ResyncRequest,
    adds: &[Vec<u8>],
    removes: &[u32],
    policy: Option<&GroupPolicy>,
) -> CommitOut {
    let (c, g) = (&w.cs[by], &mut w.gs[by]);
    let key = g.derive_resync_key(c).unwrap();
    let gid = *g.group_id_16().unwrap();
    let sealed = seal_for_commit(c.rng(), &gid, g.epoch(), &key, request).unwrap();
    with_aad(w, by, &sealed, adds, removes, policy)
}

fn with_aad(
    w: &mut World,
    by: usize,
    sealed: &[u8],
    adds: &[Vec<u8>],
    removes: &[u32],
    policy: Option<&GroupPolicy>,
) -> CommitOut {
    let (c, g) = (&w.cs[by], &mut w.gs[by]);
    let adds: Vec<KeyPackage> = adds
        .iter()
        .map(|kp| {
            let skip = LeafNodeLifetimePolicy::Skip;
            validate_key_package_with(c.provider.crypto(), kp, skip)
                .unwrap()
                .0
        })
        .collect();
    let gce = policy.map(|p| g.context_extensions(p).unwrap());
    g.mls.set_aad(resync_aad(sealed).unwrap());
    let signer = c.signer();
    let b = g
        .mls
        .commit_builder()
        .propose_adds(adds)
        .propose_removals(removes.iter().map(|l| LeafNodeIndex::new(*l)));
    let b = match gce {
        Some(gce) => b.propose_group_context_extensions(gce).unwrap(),
        None => b,
    };
    let bundle = b
        .force_self_update(true)
        .leaf_node_parameters(c.renewed_leaf())
        .load_psks(c.provider.storage())
        .unwrap()
        .build(c.provider.rand(), c.provider.crypto(), &signer, |_| true)
        .unwrap()
        .stage_commit(&c.provider)
        .unwrap();
    let commit = wire(bundle.commit()).unwrap();
    g.mls.clear_pending_commit(c.provider.storage()).unwrap();
    CommitOut {
        commit,
        msg_id: String::new(),
        epoch: g.epoch(),
        routing: Routing::default(),
        welcome: None,
    }
}

#[track_caller]
fn all_refuse(w: &mut World, by: usize, out: &CommitOut, why: &Error) {
    for i in (0..w.gs.len()).filter(|i| *i != by && *i != 2) {
        let epoch = w.gs[i].epoch();
        assert_eq!(&w.gs[i].process(&w.cs[i], &out.commit).unwrap_err(), why);
        assert_eq!(w.gs[i].epoch(), epoch);
    }
}

#[test]
fn a_forged_commit_that_changes_nothing_else_is_taken() {
    let (mut w, asked) = asked("rf-fine");
    let (request, leaf) = (asked.request().clone(), asked.member().leaf_index);
    let kp = request.key_package.clone();
    let out = forged(&mut w, 1, &request, &[kp], &[leaf], None);
    for s in deliver(&mut w, &out, &[1, 2]) {
        assert!(s.resynced.is_some());
    }
}

/// What a commit adds, removes and sets, and why it is refused.
type Case<'a> = (Vec<Vec<u8>>, Vec<u32>, Option<&'a GroupPolicy>, Error);

#[test]
fn a_commit_that_does_more_or_less_is_refused() {
    let (mut w, asked) = asked("rf-more");
    let (request, leaf) = (asked.request().clone(), asked.member().leaf_index);
    let kp = request.key_package.clone();
    let second = key_package(&w.cs[2], w.cs[2].now());
    let policy = w.gs[1].policy().unwrap();
    let raised = GroupPolicy {
        succession_round: policy.succession_round + 1,
        ..policy.clone()
    };
    let cases: [Case<'_>; 6] = [
        // Another member goes as well, or instead.
        (vec![kp.clone()], vec![leaf, 3], None, ONE_LEAF),
        (vec![], vec![3], None, ONE_LEAF),
        // The policy, unchanged and changed.
        (vec![kp.clone()], vec![leaf], Some(&policy), ONE_LEAF),
        (vec![kp], vec![leaf], Some(&raised), ONE_LEAF),
        // Only half of it, and a KeyPackage the request doesn't have.
        (vec![], vec![leaf], None, ONE_LEAF),
        (vec![second], vec![leaf], None, REFUSED),
    ];
    for (adds, removes, policy, why) in cases {
        let out = forged(&mut w, 1, &request, &adds, &removes, policy);
        all_refuse(&mut w, 1, &out, &why);
    }
}

#[test]
fn a_forged_request_is_refused() {
    let (mut w, asked) = asked("rf-request");
    let leaf = asked.member().leaf_index;
    let made = fields(&w, 2);
    let instance = &w.cs[2].instance;
    let sign = |edit: &dyn Fn(&mut RequestFields)| {
        let mut f = made.clone();
        edit(&mut f);
        ResyncRequest::sign(instance, f).unwrap()
    };
    let now = w.gs[1].epoch();
    let own = w.gs[1].leaf_key_hashes(&w.cs[1]).unwrap()[0];
    let mut forged_sig = sign(&|_| ());
    forged_sig.sig[0] ^= 1;
    let mut changed = sign(&|_| ());
    changed.last_sent += 1;
    let bad = [
        sign(&|f| f.group_id[0] ^= 1),
        sign(&|f| f.epoch = now),
        sign(&|f| f.leaves = vec![own]),
        forged_sig,
        changed,
    ];
    for request in &bad {
        let kp = request.key_package.clone();
        let out = forged(&mut w, 1, request, &[kp], &[leaf], None);
        all_refuse(&mut w, 1, &out, &REFUSED);
    }
}

#[test]
fn a_commit_whose_seal_doesnt_open_is_refused() {
    let (mut w, asked) = asked("rf-seal");
    let (request, leaf) = (asked.request().clone(), asked.member().leaf_index);
    let kp = request.key_package.clone();
    let g = &w.gs[1];
    let gid = *g.group_id_16().unwrap();
    let key = g.derive_resync_key(&w.cs[1]).unwrap();
    let good = seal_for_commit(w.cs[1].rng(), &gid, g.epoch(), &key, &request).unwrap();
    let mut flipped = good.clone();
    *flipped.last_mut().unwrap() ^= 1;
    let before = g.epoch() - 1;
    let old = seal_for_commit(w.cs[1].rng(), &gid, before, &key, &request).unwrap();
    // As the envelope carries it: that seal isn't a commit's.
    let envelope = sent(&w, 2, &request);
    for sealed in [flipped, old, envelope, good[..100].to_vec(), Vec::new()] {
        let out = with_aad(&mut w, 1, &sealed, std::slice::from_ref(&kp), &[leaf], None);
        all_refuse(&mut w, 1, &out, &REFUSED);
    }
}

/// The key comes from the group, not from the kept ones.
#[test]
fn a_member_that_keeps_no_epoch_key_takes_the_commit() {
    let (mut w, asked) = asked("rf-no-key");
    w.cs[3].keep_epoch_keys_for_testing(false);
    keys::delete(w.cs[3].store(), w.gs[3].group_id()).unwrap();
    let out = answer(&mut w, 1, &asked).unwrap();
    deliver(&mut w, &out, &[1, 2]);
}

#[test]
fn no_member_is_let_back_in_while_one_doesnt_list_it() {
    let (mut w, asked) = asked("rf-old");
    let refused = Error::Unauthorized("a member can't take a re-sync");
    let (request, leaf) = (asked.request().clone(), asked.member().leaf_index);
    let kp = request.key_package.clone();
    // The committer's own new leaf counts, not the one it had.
    w.cs[1].list_as_now_for_testing();
    let out = forged(
        &mut w,
        1,
        &request,
        std::slice::from_ref(&kp),
        &[leaf],
        None,
    );
    all_refuse(&mut w, 1, &out, &refused);
    w.cs[1].list_resync_for_testing();

    w.cs[3].list_as_now_for_testing();
    missed_by(&mut w, 2, 3);
    assert_eq!(w.gs[1].members_without_resync().unwrap().len(), 1);
    let err = answer(&mut w, 1, &asked).unwrap_err();
    assert_eq!(err, Error::NotPermitted("a member can't take a re-sync"));
    let out = forged(&mut w, 1, &request, &[kp], &[leaf], None);
    all_refuse(&mut w, 1, &out, &refused);
    // It may answer all the same: its commit lists it again.
    w.cs[3].list_resync_for_testing();
    let out = forged(
        &mut w,
        3,
        &request,
        std::slice::from_ref(&request.key_package),
        &[leaf],
        None,
    );
    deliver(&mut w, &out, &[3, 2]);
}

/// A request is good for one return, for whoever saw it.
#[test]
fn a_request_is_answered_once() {
    let (mut w, asked) = asked("rf-twice");
    let out = answer(&mut w, 1, &asked).unwrap();
    w.accept_alone(1, &out);
    deliver(&mut w, &out, &[1, 2]);
    let err = answer(&mut w, 3, &asked).unwrap_err();
    assert_eq!(err, Error::InvalidResyncRequest("leaf not named"));
    let (request, leaf) = (asked.request().clone(), asked.member().leaf_index);
    let kp = request.key_package.clone();
    let out = forged(&mut w, 1, &request, &[kp], &[leaf], None);
    let used = Error::Unauthorized("key package already used");
    all_refuse(&mut w, 1, &out, &used);
}

#[test]
fn the_one_that_answers_goes_by_its_clock() {
    let (mut w, asked) = asked("rf-clock");
    let issued = asked.request().issued_at;
    let clock = Arc::new(crate::clock::FakeClock::default());
    w.cs[1].clock = clock.clone();
    let set = |secs| clock.set(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs));
    let err = |why| Err(Error::InvalidResyncRequest(why));
    set(issued - FUTURE - 1);
    let early = answer(&mut w, 1, &asked).map(|_| ());
    assert_eq!(early, err("issued in the future"));
    set(issued + 7 * DAY);
    assert_eq!(answer(&mut w, 1, &asked).map(|_| ()), err("expired"));
    set(issued - FUTURE);
    let out = answer(&mut w, 1, &asked).unwrap();
    // The others go by none.
    for (i, at) in [(0, 0), (3, issued + 100 * DAY)] {
        let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(at);
        w.cs[i].clock = Arc::new(crate::clock::FakeClock::new(
            at.duration_since(std::time::UNIX_EPOCH).unwrap(),
        ));
    }
    deliver(&mut w, &out, &[1, 2]);
}

#[test]
fn a_pending_leave_goes_first() {
    let (mut w, asked) = asked("rf-leave");
    let leave = w.gs[3].propose_leave(&w.cs[3]).unwrap();
    w.gs[1].process(&w.cs[1], &leave).unwrap();
    let err = answer(&mut w, 1, &asked).unwrap_err();
    assert_eq!(
        err,
        Error::NotPermitted("a leave is pending: commit it first")
    );
    let out = w.gs[1].commit_pending_proposals(&w.cs[1]).unwrap();
    w.accept_alone(1, &out);
    // The next commit carries nothing of the request.
    assert_eq!(w.gs[1].mls.aad(), b"");
    answer(&mut w, 1, &asked).unwrap();
}

#[test]
fn an_owners_answer_raises_the_round_under_succession() {
    let (mut w, asked) = asked("rf-round");
    let policy = w.gs[0].policy().unwrap();
    let admin = w.cs[1].instance.identity().to_owned();
    let on = GroupPolicy {
        succession: Some(crate::policy::Succession { quorum: 1 }),
        succession_round: policy.succession_round + 1,
        admins: vec![admin],
        ..policy
    };
    let out = w.gs[0].set_policy(&w.cs[0], &on).unwrap();
    w.accept_alone(0, &out);
    deliver(&mut w, &out, &[0, 2]);
    let (request, leaf) = (asked.request().clone(), asked.member().leaf_index);
    let kp = request.key_package.clone();
    // Not raised by the owner, and raised by another member.
    let out = forged(
        &mut w,
        0,
        &request,
        std::slice::from_ref(&kp),
        &[leaf],
        None,
    );
    all_refuse(&mut w, 0, &out, &ONE_LEAF);
    let raised = GroupPolicy {
        succession_round: on.succession_round + 1,
        ..on
    };
    let out = forged(&mut w, 1, &request, &[kp], &[leaf], Some(&raised));
    all_refuse(&mut w, 1, &out, &ONE_LEAF);

    let out = answer(&mut w, 0, &asked).unwrap();
    w.accept_alone(0, &out);
    for s in deliver(&mut w, &out, &[0, 2]) {
        assert!(s.resynced.is_some());
        assert_eq!(s.policy, Some(raised.clone()));
    }
}

/// An instance in step whose leaf is replaced is out of the group, and hears
/// why.
#[test]
fn the_one_replaced_hears_that_it_is_out() {
    let mut w = world(&["rs-o", "rs-b", "rs-c"]);
    let request = request(&w, 2);
    let ct = sent(&w, 2, &request);
    let out = w.update(0);
    w.accept(0, &out);
    let opened = w.gs[1].open_resync(&w.cs[1], &mailbox(&w, 2), request.epoch, &ct);
    let opened = opened.unwrap().unwrap();
    let out = answer(&mut w, 1, &opened).unwrap();
    let Event::Removed(s) = w.gs[2].process(&w.cs[2], &out.commit).unwrap() else {
        panic!("not out");
    };
    let back = s.resynced.unwrap();
    assert_eq!(back.member.mailbox_id, mailbox(&w, 2));
    assert_eq!(back.new_leaf_index, None);
    assert!(s.added.is_empty() && s.removed.is_empty());
    assert!(!w.gs[2].is_active());
}

const NOT_NAMED: Error = Error::InvalidResyncRequest("leaf not named");

/// The request is opened no more and answered no more, because of `why`, and
/// a commit with it that replaces `leaf` is `refused`.
#[track_caller]
fn is_over(w: &mut World, asked: &OpenedResync, why: &Error, leaf: u32, refused: &Error) {
    let request = asked.request().clone();
    let ct = sent(w, 2, &request);
    let sender = mailbox(w, 2);
    let again = w.gs[1].open_resync(&w.cs[1], &sender, request.epoch, &ct);
    assert_eq!(&again.map(|_| ()).unwrap_err(), why);
    assert_eq!(&answer(w, 1, asked).unwrap_err(), why);
    assert!(!w.gs[1].has_pending_commit());
    let kp = request.key_package.clone();
    let out = forged(w, 1, &request, &[kp], &[leaf], None);
    all_refuse(w, 1, &out, refused);
}

/// The owner removes member 2.
fn remove_2(w: &mut World) {
    let who = w.cs[2].instance().identity().to_owned();
    let out = w.gs[0].remove(&w.cs[0], &who).unwrap();
    w.accept_alone(0, &out);
    deliver(w, &out, &[0, 2]);
}

/// The leaf that a rejoin brought isn't named in a request from before it.
#[test]
fn a_request_from_before_a_rejoin_is_over() {
    let (mut w, asked) = asked("rf-rejoin");
    remove_2(&mut w);
    let (c, g) = (&w.cs[0], &mut w.gs[0]);
    let minute = std::time::Duration::from_mins(1);
    let invite = Invite::create(c.rng(), c.clock(), "r.example", minute).unwrap();
    let again = w.cs[2].create_join_request(invite.secret(), "c").unwrap();
    let again = c.verify_join_request(&again, &invite, &again.mailbox_id);
    let out = g.add_member(c, &again.unwrap(), &invite, true).unwrap();
    w.accept_alone(0, &out);
    deliver(&mut w, &out, &[0, 2]);
    let members = w.gs[1].members().unwrap();
    let now = members.iter().find(|m| m.mailbox_id == mailbox(&w, 2));
    let leaf = now.unwrap().leaf_index;
    is_over(&mut w, &asked, &NOT_NAMED, leaf, &REFUSED);
}

/// Nobody lets one back in that was removed since it asked, also not in
/// another member's place.
#[test]
fn a_removed_instances_request_is_over() {
    let (mut w, asked) = asked("rf-removed");
    remove_2(&mut w);
    is_over(&mut w, &asked, &Error::UnknownMember, 3, &ONE_LEAF);
}

/// Nor in the place of another instance of the same identity, which the policy
/// has nothing against: the request doesn't name that one's leaf.
#[test]
fn a_removed_instance_doesnt_take_its_siblings_place() {
    let mut w = world(&["rp-0", "rp-1", "rp-2"]);
    w.add_instance("rp-2", "rp-2b");
    list(&mut w, 3);
    w.all_heard();
    missed_by(&mut w, 2, 0);
    let made = request(&w, 2);
    let asked = opened(&w, 1, 2, &made);
    let gone = asked.member().leaf_index;
    let out = w.gs[0].remove_instances(&w.cs[0], &[gone]).unwrap();
    w.accept_alone(0, &out);
    deliver(&mut w, &out, &[0, 2]);
    let members = w.gs[1].members().unwrap();
    let sibling = members.iter().find(|m| m.mailbox_id == mailbox(&w, 3));
    let sibling = sibling.unwrap();
    assert_eq!(sibling.identity, asked.member().identity);
    is_over(
        &mut w,
        &asked,
        &Error::UnknownMember,
        sibling.leaf_index,
        &REFUSED,
    );
}

/// A committer that skipped the check of the KeyPackage in the request.
#[test]
fn a_commit_with_an_unfit_key_package_is_refused() {
    let (mut w, asked) = asked("rf-unfit");
    let leaf = asked.member().leaf_index;
    // The KeyPackage starts after the request, or ends too soon after it.
    let start = asked.request().issued_at;
    for (issued_at, why) in [
        (start - DAY, "key package starts too late"),
        (FAR - 7 * DAY, "key package ends too soon"),
    ] {
        let mut request = asked.request().clone();
        request.issued_at = issued_at;
        request.expires_at = issued_at + 7 * DAY;
        request.sig = w.cs[2].instance.sign(&request.signing_input());
        let replaced = w.gs[1].mls.public_group().leaf(LeafNodeIndex::new(leaf));
        let replaced = replaced.unwrap();
        let replaced = ReplacedLeaf {
            cert: instance_cert_bytes(replaced).unwrap(),
            sig_key: replaced.signature_key().as_slice().try_into().unwrap(),
            key_hash: &leaf_key_hash(replaced).unwrap(),
        };
        let checked = request.check(w.gs[1].group_id(), w.gs[1].epoch(), &replaced);
        assert_eq!(checked, Err(Error::InvalidResyncRequest(why)));
        let kp = request.key_package.clone();
        let out = forged(&mut w, 1, &request, &[kp], &[leaf], None);
        all_refuse(&mut w, 1, &out, &REFUSED);
    }
}

/// An instance can't answer its own request, and a commit in which the leaf's
/// holder is the committer is refused.
#[test]
fn the_holder_of_the_leaf_doesnt_answer() {
    let mut w = world(&["rh-0", "rh-1", "rh-2"]);
    let made = request(&w, 2);
    let ct = sent(&w, 2, &made);
    let out = w.update(0);
    w.accept(0, &out);
    let open = |w: &World, by: usize| {
        let opened = w.gs[by].open_resync(&w.cs[by], &mailbox(w, 2), made.epoch, &ct);
        opened.unwrap().unwrap()
    };
    let own = open(&w, 2);
    let refused = answer(&mut w, 2, &own).unwrap_err();
    assert_eq!(refused, Error::NotPermitted("this instance's own request"));
    assert!(!w.gs[2].has_pending_commit());

    // OpenMLS builds no commit that removes its committer's leaf, so another's
    // is checked as if the holder had made it.
    let opened = open(&w, 1);
    let out = answer(&mut w, 1, &opened).unwrap();
    let message = MlsMessageIn::tls_deserialize_exact(&out.commit).unwrap();
    let message = message.try_into_protocol_message().unwrap();
    let (c, g) = (&w.cs[0], &mut w.gs[0]);
    let read = g.mls.process_message(&c.provider, message).unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = read.into_content() else {
        panic!("not a commit");
    };
    let committer = |g: &Group, i: u32| g.member_info(LeafNodeIndex::new(i)).unwrap();
    let by = w.gs[1].own_leaf_index();
    let g = &w.gs[0];
    g.check_answer(&staged, &committer(g, by), &made).unwrap();
    let holder = committer(g, opened.member().leaf_index);
    assert_eq!(g.check_answer(&staged, &holder, &made), Err(REFUSED));
}

type Step<'a> = dyn Fn(&mut World) -> Result<Journaled<CommitSummary>> + 'a;

/// Who came back is journalled with the commit: a repeat after a crash says
/// the same, for the one that answered and for the others.
#[test]
fn a_repeat_after_a_crash_names_the_same_member() {
    use crate::failpoint::Action;
    let (mut w, asked) = asked("rf-journal");
    let out = answer(&mut w, 1, &asked).unwrap();
    let epoch = w.gs[1].epoch();
    let from = mailbox(&w, 1);
    let own =
        |w: &mut World| w.gs[1].confirm_pending_commit_journaled(&w.cs[1], &out.msg_id, "own", b"");
    let others = |w: &mut World| {
        let read = w.gs[3].process_journaled(&w.cs[3], "k", &from, b"", &out.commit)?;
        let Event::Commit(s) = read.value else {
            panic!("not a commit");
        };
        Ok(Journaled {
            value: s,
            replayed: read.replayed,
        })
    };
    let steps: [(usize, &str, &Step<'_>); 2] = [
        (1, "confirm.before_commit", &own),
        (3, "process.before_commit", &others),
    ];
    for (i, point, step) in steps {
        w.cs[i].failpoints().arm(point, Action::Error, 1).unwrap();
        assert!(step(&mut w).is_err());
        assert_eq!(w.gs[i].epoch(), epoch, "{point}");
        let first = step(&mut w).unwrap();
        // After a restart.
        let gid = w.gs[i].group_id().to_vec();
        w.gs[i] = w.cs[i].load_group(&gid).unwrap().unwrap();
        let again = step(&mut w).unwrap();
        assert_eq!((first.replayed, again.replayed), (false, true), "{point}");
        assert_eq!(first.value, again.value);
        let back = again.value.resynced.unwrap();
        assert_eq!(&back.member, asked.member());
        assert_eq!(back.request, asked.request().digest());
        assert_eq!(back.new_leaf_index, Some(back.member.leaf_index));
        assert!(!back.own_request);
    }
}

/// An entry from before `resynced` existed still reads, and names nobody.
#[test]
fn an_entry_journalled_before_reads_without_a_member_that_came_back() {
    use crate::journal::{Stored, encode};
    let (mut w, asked) = asked("rf-old-entry");
    let out = answer(&mut w, 1, &asked).unwrap();
    let mut seen = deliver(&mut w, &out, &[1, 2]);
    let summary = seen.pop().unwrap();
    let event = Event::Commit(summary.clone());
    let entry = encode(&Stored::Event { event }).unwrap();
    let mut entry: serde_json::Value = serde_json::from_slice(&entry).unwrap();
    let data = entry["event"]["data"].as_object_mut().unwrap();
    assert!(data.remove("resynced").is_some());
    let Stored::Event {
        event: Event::Commit(read),
    } = serde_json::from_value(entry).unwrap()
    else {
        panic!("not a commit");
    };
    let without = CommitSummary {
        resynced: None,
        ..summary
    };
    assert_eq!(read, without);
}
