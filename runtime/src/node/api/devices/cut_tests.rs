//! A device whose way into the group is no longer on record, since more came
//! and went than is kept (SPEC §11.5).

use agentconnect_core::Rng;

use super::*;
use crate::admissions::{Change, MAX_GONE_OTHERS};
use crate::node::test_support::node;
use crate::tokens::HumanDigest;

/// `committer` adds `added` and removes `removed`.
fn commit(
    known: &mut Admissions,
    me: &Instance,
    by: &Instance,
    added: &[Instance],
    out: &[Instance],
) {
    let epoch = known.all().iter().map(|a| a.since).max().unwrap_or(0) + 1;
    let change = Change {
        epoch,
        committer: by,
        added,
        removed: out,
        left: &[],
        returned: &[],
    };
    known.settle(&change, me);
}

/// A device of the human's own lets a guest in and is removed. Guests let one
/// another in and go, and the last one lets in another device of the human's.
/// Whether the removed one stands behind it can't be told any more, so it isn't
/// verified, and the human's word is still enough for it. It stays so while
/// others come and go.
#[tokio::test(flavor = "current_thread")]
async fn the_human_can_confirm_a_device_whose_record_was_cut() {
    let (_dir, node, group) = node();
    let key = Rng::for_test("node/cut device").array::<32>().unwrap();
    let of = |identity: &str, id: &str, mailbox: String| Instance {
        identity: identity.into(),
        instance_id: id.into(),
        mailbox_id: mailbox,
    };
    let me = of(&node.me(), "0a", node.mailbox());
    let laptop = of(&node.me(), "0b", mailbox_id(&key));
    let tablet = of(&node.me(), "0d", "mb-tablet".into());
    let guest = |n: usize| of(&format!("guest-{n}"), "0c", format!("mb-{n}"));

    let mut known = Admissions::default();
    commit(&mut known, &me, &me, &[me.clone(), tablet.clone()], &[]);
    commit(&mut known, &me, &tablet, &[guest(0)], &[]);
    commit(&mut known, &me, &me, &[], std::slice::from_ref(&tablet));
    assert_eq!(
        known.let_in_by(&guest(0), std::slice::from_ref(&tablet)),
        LetIn::Yes
    );
    let last = MAX_GONE_OTHERS + 20;
    for n in 1..=last {
        commit(&mut known, &me, &guest(n - 1), &[guest(n)], &[]);
        commit(&mut known, &me, &me, &[], &[guest(n - 1)]);
    }
    commit(
        &mut known,
        &me,
        &guest(last),
        std::slice::from_ref(&laptop),
        &[],
    );
    commit(&mut known, &me, &me, &[], &[guest(last)]);
    assert!(!known.all().iter().any(|a| a.instance == guest(0)), "cut");
    assert_eq!(known.let_in_by(&laptop, &[tablet]), LetIn::Unknown);
    assert!(!known.confirmed(&laptop));
    let since = |known: &Admissions| {
        let one = known.all().iter().find(|a| a.instance == laptop);
        one.unwrap().since
    };
    let shown = Shown {
        key,
        since: since(&known),
    };
    node.tx(|tx| admissions::save(tx, &group, &known)).unwrap();

    let digest = HumanDigest::for_tests("t");
    let human = digest.admit("t").unwrap();
    let answer = node.confirm_own_device(&human, &group, &shown).unwrap();
    assert_eq!(answer, json_object! {"verified": true});
    let mut known = node.tx(|tx| admissions::load(tx, &group)).unwrap();
    assert!(known.confirmed(&laptop));

    commit(&mut known, &me, &me, &[guest(0)], &[]);
    for n in 1..=last {
        commit(&mut known, &me, &guest(n - 1), &[guest(n)], &[]);
        commit(&mut known, &me, &me, &[], &[guest(n - 1)]);
    }
    assert!(known.confirmed(&laptop));
    node.stop().await;
}
