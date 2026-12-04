//! The envelope's sender is the MLS sender's mailbox (SPEC §7.1): the relay
//! chooses the envelope, so a message it labels with another member's
//! mailbox is refused, and refusing it changes nothing. The same bytes under
//! their real sender are then processed as if the forgery never came.

mod common;

use agentconnect_core::ErrorKind;
use agentconnect_core::group::Event;
use common::{clock, group_of, inner};

#[test]
fn an_application_message_under_another_mailbox_is_refused_and_consumes_nothing() {
    let clock = clock();
    let (peers, mut groups) = group_of(3, &clock);
    let (a, b, c) = (&peers[0].client, &peers[1].client, &peers[2].client);
    let ct = groups[1].seal(b, &inner(&peers[1], "hi")).unwrap();
    let claimed = a.instance().mailbox_id();
    let err = groups[2]
        .process_journaled(c, &format!("{claimed}/m1"), &claimed, b"", &ct)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::SenderMismatch);
    assert!(
        c.journal_pending().unwrap().is_empty(),
        "nothing journalled"
    );
    // Its ratchet generation wasn't used up: the real delivery decrypts.
    let real = b.instance().mailbox_id();
    let got = groups[2]
        .process_journaled(c, &format!("{real}/m1"), &real, b"", &ct)
        .unwrap();
    let Event::Application(m) = got.value else {
        panic!("expected the message");
    };
    assert_eq!(m.sender.mailbox_id, real);
}

#[test]
fn a_commit_under_another_mailbox_is_refused_unmerged() {
    let clock = clock();
    let (peers, mut groups) = group_of(3, &clock);
    let (a, b, c) = (&peers[0].client, &peers[1].client, &peers[2].client);
    let out = groups[1].update(b).unwrap();
    groups[1].confirm_pending_commit(b, &out.msg_id).unwrap();
    let epoch = groups[2].epoch();
    let claimed = a.instance().mailbox_id();
    let err = groups[2]
        .process_journaled(c, &format!("{claimed}/c1"), &claimed, b"", &out.commit)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::SenderMismatch);
    assert_eq!(groups[2].epoch(), epoch, "not merged");
    assert!(c.journal_pending().unwrap().is_empty());
    let real = b.instance().mailbox_id();
    let got = groups[2]
        .process_journaled(c, &format!("{real}/c1"), &real, b"", &out.commit)
        .unwrap();
    assert!(matches!(got.value, Event::Commit(_)));
    assert_eq!(groups[2].epoch(), epoch + 1);
}

#[test]
fn a_leave_proposal_under_another_mailbox_is_refused() {
    let clock = clock();
    let (peers, mut groups) = group_of(3, &clock);
    let (a, b, c) = (&peers[0].client, &peers[1].client, &peers[2].client);
    let proposal = groups[1].propose_leave(b).unwrap();
    let claimed = a.instance().mailbox_id();
    let err = groups[2]
        .process_journaled(c, &format!("{claimed}/p1"), &claimed, b"", &proposal)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::SenderMismatch);
    let real = b.instance().mailbox_id();
    let got = groups[2]
        .process_journaled(c, &format!("{real}/p1"), &real, b"", &proposal)
        .unwrap();
    assert!(matches!(got.value, Event::LeaveProposed(m) if m.mailbox_id == real));
}

#[test]
fn an_own_echo_under_another_mailbox_is_refused() {
    let clock = clock();
    let (peers, mut groups) = group_of(2, &clock);
    let (a, b) = (&peers[0].client, &peers[1].client);
    let out = groups[0].update(a).unwrap();
    groups[0].confirm_pending_commit(a, &out.msg_id).unwrap();
    let claimed = b.instance().mailbox_id();
    let err = groups[0]
        .process_journaled(a, &format!("{claimed}/e1"), &claimed, b"", &out.commit)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::SenderMismatch);
    let own = a.instance().mailbox_id();
    let got = groups[0]
        .process_journaled(a, &format!("{own}/e1"), &own, b"", &out.commit)
        .unwrap();
    assert!(matches!(got.value, Event::OwnEcho));
}
