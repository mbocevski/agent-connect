//! Who confirms the group that the node came back to, by the beacons that the
//! members send into it. The rules by themselves are tested in
//! [`crate::resync::confirm`].

use super::unconfirmed::answer_of;
use super::*;
use crate::node::sas::tests::shows_a_code;
use crate::tokens::HumanDigest;

const WAITS: &str = "SELECT key FROM kv WHERE key LIKE 'unconfirmed/%'";

/// A beacon of `who`'s, sealed now, as the relay delivers it.
fn beacon(who: &mut Member, group: &str) -> Value {
    let mut inner: Value = serde_json::from_slice(&saying(who.client.instance())).unwrap();
    let epoch = who.group.epoch();
    inner["kind"] = "control.beacon".into();
    inner["body"] = json!({"epoch": epoch, "at": NOW});
    let sealed = who.group.seal(&who.client, inner.to_string().as_bytes());
    let id: [u8; 16] = who.client.rng().array().unwrap();
    json!({"v": 0, "kind": "application", "msg_id": b64(&id), "group_id": group,
        "epoch": epoch, "sender": who.client.instance().mailbox_id(), "ct": b64(&sealed.unwrap())})
}

impl Trip {
    /// Whether the node goes by the group: the store and the core say the same.
    fn is_confirmed(&self) -> bool {
        let gid = b64_decode(&self.group, "group_id").unwrap();
        let databases = self.node.databases().unwrap();
        let open = {
            let core = databases.client().lock().unwrap();
            let group = core.load_group(&gid).unwrap().unwrap();
            group.unconfirmed(&core).unwrap().is_some()
        };
        assert_eq!(self.texts(WAITS).len(), usize::from(open));
        !open
    }

    async fn hears(&self, message: &Value) {
        self.node.route_env(message).await.unwrap();
        let state = format!(
            "SELECT state FROM inbox WHERE msg_id = '{}'",
            message["msg_id"].as_str().unwrap()
        );
        assert_eq!(self.texts(&state), ["done"]);
    }
}

/// A code that was shown before a return says nothing for the group that the
/// node is in after it, also if its epochs are lower: "same" is refused then,
/// and nobody counts as verified.
#[tokio::test]
async fn a_code_from_before_the_return_is_refused() {
    let proof = HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    let mut w = trip();
    let mut dan = w.dan_joins();
    let missed = w.missed();
    dan.group.process(&dan.client, &missed).unwrap();
    w.returns();
    for _ in 0..3 {
        w.both_read(|policy| policy.max_members -= 1);
    }
    let cat = w.cat.client.instance().identity().to_owned();
    let run = shows_a_code(&w.node, &w.group, &human, w.cat.client.instance());
    w.node
        .out_of_sync(&w.group, "queue_overflow", None, Vec::new())
        .unwrap();
    let asked = w.asks();
    let welcome = answer_of(&mut dan, &w, &asked);
    w.node.on_welcome_env(&welcome).unwrap();
    let same = |run: &str| {
        w.node
            .verify_member(&human, &w.group, &cat, true, (Some(run), None))
    };
    assert_eq!(same(&run).unwrap_err().code, "stale_epoch");
    let verified = "SELECT identity FROM members WHERE verified = 1 AND identity != ''";
    assert!(!w.texts(verified).contains(&cat));
    let run = shows_a_code(&w.node, &w.group, &human, w.cat.client.instance());
    eprintln!(
        "DBG {:?} {:?} {:?}",
        w.texts("SELECT identity || instances FROM members"),
        w.texts("SELECT identity||' '||instance_id||' '||in_group||' '||since FROM admissions"),
        w.texts("SELECT CAST(epoch AS TEXT) FROM groups")
    );
    same(&run).unwrap();
    assert!(w.texts(verified).contains(&cat));
}

/// Codes that matched after the return are kept for the person who confirms the
/// group, until they take it back or the node returns again. Not those of a
/// device that they had tried to remove.
#[tokio::test]
async fn matching_codes_are_kept_with_the_return() {
    const COMPARED: &str =
        "SELECT json_extract(value, '$.compared') FROM kv WHERE key LIKE 'unconfirmed/%'";
    let proof = HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    for barred in [false, true] {
        let mut w = trip();
        let cat = w.cat.client.instance().identity().to_owned();
        if barred {
            w.ruled_cat();
            w.revokes(&cat, false);
        }
        w.missed();
        w.returns();
        let run = shows_a_code(&w.node, &w.group, &human, w.cat.client.instance());
        let verify = |ok, run| {
            let said = w
                .node
                .verify_member(&human, &w.group, &cat, ok, (run, None));
            said.unwrap();
        };
        verify(true, Some(run.as_str()));
        let kept = if barred {
            "[]".to_owned()
        } else {
            format!("[\"{cat}\"]")
        };
        assert_eq!(w.texts(COMPARED), [kept], "barred: {barred}");
        assert!(!w.is_confirmed(), "the person confirms it, not a code");
        verify(false, None);
        assert_eq!(w.texts(COMPARED), ["[]"]);
    }
}

/// Once two people who were there before were heard, the group is confirmed. One
/// alone isn't enough, however often.
#[tokio::test]
async fn two_beacons_confirm_the_group() {
    let mut w = trip();
    w.missed();
    w.returns();
    assert!(!w.is_confirmed());
    for _ in 0..2 {
        let from_ann = beacon(&mut w.ann, &w.group);
        w.hears(&from_ann).await;
        assert!(!w.is_confirmed());
    }
    let from_cat = beacon(&mut w.cat, &w.group);
    w.hears(&from_cat).await;
    assert!(w.is_confirmed());
}

/// Whoever wasn't there before confirms nothing, and the person looks at it as
/// long as she is there.
#[tokio::test]
async fn somebody_new_confirms_nothing() {
    let mut w = trip();
    w.missed();
    let client = member(&w.clock, "dan");
    let (group, commit) = let_in(&w.ann.client, &mut w.ann.group, &client);
    w.cat_reads(&commit);
    let mut dan = Member { client, group };
    let asked = w.asks();
    let (commit, welcome) = w.answers(&asked);
    let commit = b64_decode(commit["ct"].as_str().unwrap(), "ct").unwrap();
    dan.group.process(&dan.client, &commit).unwrap();
    w.node.on_welcome_env(&welcome).unwrap();
    let heard = |w: &Trip| {
        w.texts("SELECT json_array_length(value, '$.heard') FROM kv WHERE key LIKE 'unconfirmed/%'")
    };
    let messages = [&mut dan, &mut w.ann, &mut w.cat].map(|from| beacon(from, &w.group));
    for (message, counted) in messages.iter().zip(["0", "1", "2"]) {
        w.node.route_env(message).await.unwrap();
        assert_eq!(heard(&w), [counted]);
        assert!(!w.is_confirmed());
    }
}

/// Two who are alone with each other need nobody else.
#[tokio::test]
async fn a_pair_is_confirmed_at_once() {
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
    assert!(w.is_confirmed());
}

/// What was heard before a second return says nothing for the group that the
/// node is in after it. Here Dan, who saw none of the later changes, leads it
/// into a copy with lower epochs, and a beacon that Cat sent into the first
/// group was opened before that and is only recorded after it.
#[tokio::test]
async fn each_return_is_confirmed_by_itself() {
    let mut w = trip();
    let mut dan = w.dan_joins();
    let missed = w.missed();
    dan.group.process(&dan.client, &missed).unwrap();
    w.returns();
    let from_ann = beacon(&mut w.ann, &w.group);
    w.hears(&from_ann).await;
    for _ in 0..3 {
        w.both_read(|policy| policy.max_members -= 1);
    }
    let from_cat = beacon(&mut w.cat, &w.group);
    let points = w.node.failpoints_for_tests();
    points.arm("receive.after_core", Action::Error, 1).unwrap();
    assert!(w.node.route_env(&from_cat).await.is_err());

    w.clock.advance(Duration::from_hours(25));
    w.node
        .out_of_sync(&w.group, "queue_overflow", None, Vec::new())
        .unwrap();
    let asked = w.asks();
    let welcome = answer_of(&mut dan, &w, &asked);
    assert!(welcome["epoch"].as_u64() < from_cat["epoch"].as_u64());
    w.node.on_welcome_env(&welcome).unwrap();
    w.node.replay().await.unwrap();
    let heard = "SELECT json_extract(value, '$.heard') FROM kv WHERE key LIKE 'unconfirmed/%'";
    assert_eq!(w.texts(heard), ["[]"]);
    let from_dan = beacon(&mut dan, &w.group);
    w.hears(&from_dan).await;
    assert!(!w.is_confirmed(), "two others spoke for another group");
}

/// A member whose version knows no re-sync may join while the group isn't
/// confirmed: it reads what the node says, and the group stays as it is.
#[tokio::test]
async fn an_older_member_may_join_meanwhile() {
    let mut w = trip();
    w.missed();
    w.returns();
    let rng = Rng::for_test("way-back/old");
    let identity = Identity::generate(&rng).unwrap();
    let instance = identity.create_instance(&rng, w.clock.as_ref()).unwrap();
    let old = Client::new(MemoryStore::new(), rng, instance, w.clock.clone()).unwrap();
    let (mut olds, commit) = let_in(&w.ann.client, &mut w.ann.group, &old);
    w.cat_reads(&commit);
    w.node_reads(&commit);
    assert_eq!(olds.members_without_resync().unwrap().len(), 1);
    assert!(!w.is_confirmed());
    let sealed = {
        let gid = b64_decode(&w.group, "group_id").unwrap();
        let databases = w.node.databases().unwrap();
        let core = databases.client().lock().unwrap();
        let mut group = core.load_group(&gid).unwrap().unwrap();
        group.seal(&core, &saying(w.node.instance())).unwrap()
    };
    olds.process(&old, &sealed).unwrap();
}
