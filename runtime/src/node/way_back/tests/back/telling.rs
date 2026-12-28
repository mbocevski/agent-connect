//! What the human and the agent hear of a return.

use super::*;
use agentconnect_core::policy::InvitePermission;

/// The events of a return, the first first, with their data.
fn told(w: &Trip) -> Vec<(String, Value)> {
    let rows = query(
        &w.node,
        "SELECT type, data FROM events WHERE type LIKE '%resynced' ORDER BY seq",
    );
    rows.into_iter()
        .map(|r| match &r[..] {
            [SqlValue::Text(kind), SqlValue::Text(data)] => {
                (kind.clone(), serde_json::from_str(data).unwrap())
            }
            other => panic!("{other:?}"),
        })
        .collect()
}

fn invite(w: &Trip, id: &str, requests: &[&str]) {
    let group = &w.group;
    write(
        &w.node,
        &format!(
            "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at) \
             VALUES ('{id}', '{group}', 4000000000, 5, 0)"
        ),
    );
    for (n, status) in requests.iter().enumerate() {
        write(
            &w.node,
            &format!(
                "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, \
                 display_name, mailbox_id, received_at, status) VALUES \
                 ('{id}-{n}', '{id}', '{group}', '{{}}', 'i', 'Eve', 'm', 0, '{status}')"
            ),
        );
    }
}

/// The human hears who let the instance in, who is new or gone, what of the
/// policy is different, which invites closed and how many requests ended with
/// them, and that the group waits to be confirmed. The agent hears only that it
/// came back.
#[tokio::test]
async fn the_human_hears_what_a_return_changed() {
    let mut w = trip();
    invite(&w, "empty", &[]);
    invite(&w, "used", &["pending", "approving", "rejected"]);
    let before = json!(w.ann.group.policy().unwrap().invite);
    w.missed();
    let dan = member(&w.clock, "dan");
    let (_, commit) = let_in(&w.ann.client, &mut w.ann.group, &dan);
    w.cat_reads(&commit);
    w.ann_sets(|policy| policy.invite = InvitePermission::Members);
    let cat = w.cat.client.instance().identity().to_owned();
    let out = w.ann.group.remove(&w.ann.client, &cat).unwrap();
    let ann = &mut w.ann;
    ann.group
        .confirm_pending_commit(&ann.client, &out.msg_id)
        .unwrap();
    w.cat_reads(&out.commit);
    w.returns();

    let told = told(&w);
    let kinds: Vec<&str> = told.iter().map(|(kind, _)| kind.as_str()).collect();
    assert_eq!(kinds, ["group_resynced", "resynced"]);
    assert_eq!(told[1].1, json!({}));
    let data = &told[0].1;
    let owner = w.ann.client.instance().identity();
    assert_eq!(data["answered_by"]["identity"], owner);
    assert_eq!(data["confirmed"], false);
    assert_ne!(data["ways"], json!([]));
    assert!(data["hint"].is_string());
    assert_eq!(data["owner_after"], owner);
    let changes = &data["changes"];
    assert_eq!(changes["owner_before"], owner);
    assert_eq!(changes["joined"].as_array().unwrap().len(), 1);
    assert_eq!(
        changes["joined"][0]["identity"],
        dan.instance().identity(),
        "{changes}"
    );
    assert_eq!(changes["gone"][0]["identity"], cat);
    assert_eq!(changes["policy"], json!(["invite"]));
    assert_eq!(data["policy_before"], json!({"invite": before}));
    assert_eq!(data["policy_after"], json!({"invite": "members"}));
    assert_eq!(
        data["invites_closed"],
        json!([{"invite_id": "empty", "requests": 0}, {"invite_id": "used", "requests": 2}])
    );
}

/// Alone with one other the group is confirmed at once, and the human still
/// hears who let the instance in. Nothing is said of invites if there was none.
#[tokio::test]
async fn a_return_that_is_confirmed_at_once_says_so() {
    let mut w = trip();
    let cat = w.cat.client.instance().identity().to_owned();
    let ann = &mut w.ann;
    let out = ann.group.remove(&ann.client, &cat).unwrap();
    ann.group
        .confirm_pending_commit(&ann.client, &out.msg_id)
        .unwrap();
    w.cat_reads(&out.commit);
    w.node_reads(&out.commit);
    w.missed();
    w.returns();
    let told = told(&w);
    let data = &told[0].1;
    let owner = w.ann.client.instance().identity();
    assert_eq!(data["answered_by"]["identity"], owner);
    assert_eq!(data["confirmed"], true);
    assert_eq!(data["ways"], json!([]));
    assert_eq!(data["hint"], Value::Null);
    assert_eq!(data["policy_after"], json!({}));
    assert_eq!(data["invites_closed"], json!([]));
}

/// Each return is told once, and the next again.
#[tokio::test]
async fn each_return_is_told() {
    let mut w = trip();
    for n in 1..=2 {
        w.missed();
        w.returns();
        assert_eq!(told(&w).len(), 2 * n);
    }
}
