//! An own commit the relay refused stays pending (SPEC §8.3, ADR-014):
//! messages go out beside it, but only once the relay has really refused it.

use super::leaf_key_tests::World;
use super::*;

fn refused(w: &mut World, by: usize, out: &CommitOut, refused: bool) -> Result<()> {
    w.gs[by].set_pending_refused(&w.cs[by], &out.msg_id, refused)
}

fn seal(w: &mut World, by: usize) -> Result<Vec<u8>> {
    let me = w.cs[by].instance();
    let inner = serde_json::json!({
        "v": 0, "sender": me.identity(),
        "instance_id": format!("{:016x}", me.instance_id()),
    });
    w.gs[by].seal(&w.cs[by], inner.to_string().as_bytes())
}

#[test]
fn a_message_goes_out_beside_a_refused_commit_only() {
    let mut w = World::of(&["a", "b", "c"]);
    let out = w.update(0);
    assert_eq!(seal(&mut w, 0), Err(Error::CommitPending));
    refused(&mut w, 0, &out, true).unwrap();
    let ct = seal(&mut w, 0).unwrap();
    assert!(matches!(
        w.gs[1].process(&w.cs[1], &ct),
        Ok(Event::Application(_))
    ));
    assert!(w.gs[0].has_pending_commit());
    // Sent again: the answer is open once more.
    refused(&mut w, 0, &out, false).unwrap();
    assert_eq!(seal(&mut w, 0), Err(Error::CommitPending));
}

#[test]
fn a_refusal_counts_after_a_reload_and_for_its_own_commit_only() {
    let mut w = World::of(&["a", "b"]);
    let out = w.update(0);
    refused(&mut w, 0, &out, true).unwrap();
    let gid = w.gs[0].group_id().to_vec();
    w.gs[0] = w.cs[0].load_group(&gid).unwrap().unwrap();
    seal(&mut w, 0).unwrap();

    w.discard(0);
    assert_eq!(refused(&mut w, 0, &out, true), Err(Error::NoPendingCommit));
    let next = w.update(0);
    assert_eq!(seal(&mut w, 0), Err(Error::CommitPending));
    assert_eq!(
        refused(&mut w, 0, &out, true),
        Err(Error::PendingCommitMismatch)
    );
    assert_eq!(seal(&mut w, 0), Err(Error::CommitPending));
    refused(&mut w, 0, &next, true).unwrap();
}

/// Only a message may go out: the group builds no second commit, and no
/// proposal, until the refused one is gone.
#[test]
fn a_refused_commit_still_blocks_another_commit_and_a_leave() {
    let mut w = World::of(&["a", "b"]);
    let out = w.update(1);
    refused(&mut w, 1, &out, true).unwrap();
    assert_eq!(w.gs[1].update(&w.cs[1]).err(), Some(Error::CommitPending));
    assert_eq!(
        w.gs[1].propose_leave(&w.cs[1]).err(),
        Some(Error::CommitPending)
    );
    w.discard(1);
    w.gs[1].propose_leave(&w.cs[1]).unwrap();
}

#[test]
fn a_refused_commit_that_is_delivered_after_all_is_confirmed_by_its_copy() {
    let mut w = World::of(&["a", "b", "c"]);
    let out = w.update(0);
    refused(&mut w, 0, &out, true).unwrap();
    seal(&mut w, 0).unwrap();
    w.deliver(0, &out);
    assert!(matches!(
        w.gs[0].process(&w.cs[0], &out.commit),
        Ok(Event::OwnCommitConfirmed(_))
    ));
    assert_eq!(w.gs[0].epoch(), w.gs[1].epoch());
    let ct = seal(&mut w, 0).unwrap();
    w.gs[1].process(&w.cs[1], &ct).unwrap();
}

/// The ordinary conflict: the winner drops the refused commit and keeps the
/// key of its leaf, in one transaction.
#[test]
fn another_members_commit_replaces_a_refused_one() {
    let mut w = World::of(&["a", "b", "c"]);
    let mine = w.update(0);
    let theirs = w.update(1);
    refused(&mut w, 0, &mine, true).unwrap();
    w.accept(1, &theirs);
    assert!(!w.gs[0].has_pending_commit());
    assert_eq!(w.kept(0), 1);
    seal(&mut w, 0).unwrap();
    w.update(0);
}
