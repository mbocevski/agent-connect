//! What a group that isn't confirmed yet can't do: it may be a false copy,
//! made by a member for the node alone.

use super::decided::{CONNECTIONS, ENDS, QUEUED, TOLD};
use super::*;

/// `who` answers what the node asked, in the group as `who` has it.
fn answer_of(who: &mut Member, w: &Trip, asked: &Live) -> Value {
    let epoch = u64::try_from(asked.epoch).unwrap();
    let opened = who
        .group
        .open_resync(&who.client, &w.node.mailbox(), epoch, &asked.ct)
        .unwrap()
        .unwrap();
    let out = who.group.answer_resync(&who.client, &opened).unwrap();
    who.group
        .confirm_pending_commit(&who.client, &out.msg_id)
        .unwrap();
    let id: [u8; 16] = who.client.rng().array().unwrap();
    json!({"v": 0, "kind": "welcome_wrapped", "msg_id": b64(&id), "group_id": w.group,
        "epoch": who.group.epoch(), "sender": who.client.instance().mailbox_id(),
        "ct": b64(&out.welcome.unwrap())})
}

/// `who` takes the member `identity` out, in a copy of the group that nobody
/// else follows. The policy needn't allow it.
fn takes_out(who: &mut Member, identity: &str) {
    let leaves: Vec<u32> = who
        .group
        .members()
        .unwrap()
        .iter()
        .filter(|m| m.identity == identity)
        .map(|m| m.leaf_index)
        .collect();
    assert_eq!(leaves.len(), 1);
    who.group
        .commit_unchecked(&who.client, &[], &leaves, None, None)
        .unwrap();
}

impl Trip {
    /// Dan joins too, and the node reads it.
    fn dan_joins(&mut self) -> Member {
        let client = member(&self.clock, "dan");
        let (group, commit) = let_in(&self.ann.client, &mut self.ann.group, &client);
        self.cat_reads(&commit);
        self.node_reads(&commit);
        Member { client, group }
    }
}

/// A false copy without Cat ends nothing that the person decided about her,
/// whoever made it: the owner, or a member who may remove nobody. Back in the
/// real group, a revoked connection is held and its removal queued, and one
/// with a time limit still has it.
#[tokio::test]
async fn a_false_copy_ends_no_connection() {
    for (by_owner, revoked) in [(true, true), (true, false), (false, true), (false, false)] {
        let what = format!("by the owner: {by_owner}, revoked: {revoked}");
        let mut w = trip();
        let mut dan = w.dan_joins();
        let me = w.node.me();
        let commit = w.both_read(|policy| policy.admins.push(me));
        dan.group.process(&dan.client, &commit).unwrap();
        let cat = w.ruled_cat();
        if revoked {
            w.revokes(&cat, false);
        }
        let commit = w.missed();
        dan.group.process(&dan.client, &commit).unwrap();
        let ending = if revoked { "revoked" } else { "-" };
        let live = [format!("{ending} {ENDS} 1")];
        let removals = usize::from(revoked);

        let asked = w.asks();
        let welcome = if by_owner {
            takes_out(&mut w.ann, &cat);
            let mut ann = std::mem::replace(&mut w.ann, dan);
            let welcome = answer_of(&mut ann, &w, &asked);
            dan = ann;
            welcome
        } else {
            takes_out(&mut dan, &cat);
            answer_of(&mut dan, &w, &asked)
        };
        w.node.on_welcome_env(&welcome).unwrap();
        assert_eq!(w.texts("SELECT out_of_sync FROM groups"), ["0"], "{what}");
        assert_eq!(w.texts(CONNECTIONS), live, "in the copy, {what}");
        assert_eq!(w.held(), revoked, "in the copy, {what}");

        w.clock.advance(Duration::from_hours(25));
        w.node
            .out_of_sync(&w.group, "queue_overflow", None, Vec::new())
            .unwrap();
        // `w.ann` is now the one who has the real group.
        w.returns();
        w.confirmed();
        assert_eq!(w.texts(CONNECTIONS), live, "back, {what}");
        assert_eq!(w.held(), revoked, "back, {what}");
        assert_eq!(w.texts(QUEUED).len(), removals, "back, {what}");
        // The node's own key update of the copy failed with it.
        let told = format!("{TOLD} AND COALESCE(json_extract(data, '$.intent'), '') != 'update'");
        assert_eq!(w.texts(&told), Vec::<String>::new(), "{what}");
    }
}

/// What the person decides in a false copy about somebody missing from it, or
/// had decided before with a time limit, isn't lost: she can't bring the node
/// back, and in the real group she is held and her removal is queued.
#[tokio::test]
async fn a_decision_about_somebody_missing_holds() {
    for how in ["revoked", "revoked with every device", "her time is up"] {
        let mut w = trip();
        let mut dan = w.dan_joins();
        let me = w.node.me();
        let commit = w.both_read(|policy| policy.admins.push(me));
        dan.group.process(&dan.client, &commit).unwrap();
        let cat = w.ruled_cat();
        let mailbox = w.cat.client.instance().mailbox_id();
        let commit = w.missed();
        dan.group.process(&dan.client, &commit).unwrap();
        let asked = w.asks();
        takes_out(&mut dan, &cat);
        let welcome = answer_of(&mut dan, &w, &asked);
        w.node.on_welcome_env(&welcome).unwrap();
        write(&w.node, "DELETE FROM events");

        match how {
            "revoked" => w.revokes(&cat, false),
            "revoked with every device" => w.revokes(&cat, true),
            _ => {
                let now = w.node.now_secs();
                write(
                    &w.node,
                    &format!("UPDATE auto_connections SET expires_at = {now}"),
                );
                let host = crate::node::knocks::NodeKnockHost::new(&w.node).unwrap();
                crate::knocks::owner::KnockOwnerHost::end_due(&host).unwrap();
            }
        }
        assert!(w.held(), "in the copy, {how}");
        assert_eq!(w.texts(TOLD), Vec::<String>::new(), "in the copy, {how}");
        let noted = {
            let gid = b64_decode(&w.group, "group_id").unwrap();
            let databases = w.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            let group = core.load_group(&gid).unwrap().unwrap();
            group.noted_removals(&core).unwrap()
        };
        let whole = how == "revoked with every device";
        assert!(
            noted
                .iter()
                .any(|n| n.identity == cat && n.mailbox == (!whole).then(|| mailbox.clone())),
            "{how}: {noted:?}"
        );

        w.clock.advance(Duration::from_hours(25));
        w.node
            .out_of_sync(&w.group, "queue_overflow", None, Vec::new())
            .unwrap();
        w.returns();
        w.confirmed();
        assert!(w.held(), "back, {how}");
        let removals = w.texts(QUEUED);
        assert_eq!(removals.len(), 1, "back, {how}: {removals:?}");
        assert_eq!(removals[0].contains("remove_instances"), !whole, "{how}");
        assert!(removals[0].contains(&cat), "{how}: {removals:?}");
    }
}
