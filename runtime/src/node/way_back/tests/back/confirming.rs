//! Who confirms the group that the node came back to, by the beacons that the
//! members send into it. The rules by themselves are tested in
//! [`crate::resync::confirm`].

use super::unconfirmed::{answer_of, back_online, goes_online, message, queues, sends, sends_all};
use super::*;
use crate::node::sas::tests::shows_a_code;
use crate::pyjson::{dumps, loads};
use crate::tokens::HumanDigest;
use agentconnect_core::Event;
use agentconnect_core::policy::InvitePermission;

const WAITS: &str = "SELECT key FROM kv WHERE key LIKE 'unconfirmed/%'";

/// A beacon of `who`'s, sealed now, as the relay delivers it.
pub(super) fn beacon(who: &mut Member, group: &str) -> Value {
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
    pub(super) fn is_confirmed(&self) -> bool {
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
    let run = shows_a_code(&w.node, &w.group, &human, w.cat.client.instance(), "first");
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
    let run = shows_a_code(&w.node, &w.group, &human, w.cat.client.instance(), "second");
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
        let run = shows_a_code(&w.node, &w.group, &human, w.cat.client.instance(), "once");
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

impl Trip {
    /// What the person sees of the group.
    pub(super) fn looks(&self) -> Value {
        let proof = HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let seen = self.node.resync_view(&human, &self.group).unwrap();
        serde_json::from_str(&dumps(&seen)).unwrap()
    }

    /// The person confirms what they were `shown`, with those `out`: nothing, or
    /// the code of the refusal.
    pub(super) fn confirms(&self, shown: &Value, out: &[&str]) -> Result<(), String> {
        let proof = HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let body = json!({"shown": shown["shown"], "out": out}).to_string();
        let body = loads(body.as_bytes(), 1 << 16).unwrap();
        let said = self.node.confirm_resync(&human, &self.group, &body);
        said.map(|_| ()).map_err(|e| e.code)
    }

    /// The person compares codes with `peer`, and they match.
    pub(super) fn compares(&self, peer: &Instance) {
        let proof = HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let run = shows_a_code(&self.node, &self.group, &human, peer, peer.identity());
        self.node
            .verify_member(
                &human,
                &self.group,
                peer.identity(),
                true,
                (Some(&run), None),
            )
            .unwrap();
    }
}

fn named(list: &Value) -> Vec<&str> {
    let all = list.as_array().unwrap().iter();
    all.map(|one| one["identity"].as_str().unwrap()).collect()
}

const SAID: &str = "SELECT sender || ' ' || reason FROM audit WHERE kind = 'resync' ORDER BY seq";

/// The person confirms the group themselves once somebody else than who let the
/// node in has the same code. What waited goes out then, once, and confirming
/// again changes nothing.
#[tokio::test]
async fn the_person_confirms_the_group_by_codes() {
    let mut w = trip();
    let mut peer = back_online(&mut w).await;
    let [ann, cat] = [&w.ann, &w.cat].map(|m| m.client.instance().identity().to_owned());
    queues(&w, &[message(&w, "a2a.message", "agent")]);
    assert_eq!(sends(&w, &mut peer).await, Vec::<String>::new());
    let shown = w.looks();
    assert_eq!(shown["status"], "unconfirmed");
    assert_eq!(shown["answered_by"]["identity"], *ann);
    assert_eq!(shown["needed"], 2);
    assert_eq!(
        shown["ways"],
        json!(["wait", "confirm", "ask_again", "leave"])
    );
    assert_eq!(named(&shown["any_of"]), [&cat]);
    let mut open = named(&shown["to_account_for"]);
    open.sort_unstable();
    let mut both = [ann.as_str(), cat.as_str()];
    both.sort_unstable();
    assert_eq!(open, both);
    assert_eq!(w.confirms(&shown, &[]).unwrap_err(), "resync_unaccounted");

    w.compares(w.ann.client.instance());
    let shown = w.looks();
    assert_eq!(named(&shown["to_account_for"]), [&cat]);
    assert_eq!(w.confirms(&shown, &[]).unwrap_err(), "resync_unaccounted");
    // She is in the group, so she can't have left it.
    assert_eq!(
        w.confirms(&shown, &[&cat]).unwrap_err(),
        "resync_unaccounted"
    );
    assert!(!w.is_confirmed());

    w.compares(w.cat.client.instance());
    let shown = w.looks();
    assert_eq!(named(&shown["to_account_for"]), Vec::<&str>::new());
    // The runs' own messages go out before: without them nobody could compare.
    assert_ne!(sends(&w, &mut peer).await, Vec::<String>::new());
    let waiting = "SELECT json_extract(payload, '$.msg_id') FROM outbox WHERE state = 'queued'";
    assert_eq!(w.texts(waiting), ["a2a.message/agent"]);
    w.confirms(&shown, &[]).unwrap();
    assert!(w.is_confirmed());
    assert_eq!(w.looks(), json!({"status": "confirmed"}));
    w.confirms(&shown, &[]).unwrap();
    assert_eq!(w.texts(SAID), ["human confirmed"]);
    // And the beacon.
    let went = sends(&w, &mut peer).await;
    assert_eq!((went.len(), went[0].as_str()), (2, "a2a.message/agent"));
    assert_eq!(w.texts(waiting), Vec::<String>::new());
}

/// A group that leaves somebody out isn't confirmed without their word, also if
/// the codes of who let the node in match: that one may have made a false copy.
/// The person sees who is gone, and the record keeps that they said so.
#[tokio::test]
async fn who_is_missing_has_to_say_so() {
    let mut w = trip();
    let cat = w.cat.client.instance().identity().to_owned();
    w.missed();
    w.cat_goes();
    w.returns();
    assert!(!w.is_confirmed());
    w.compares(w.ann.client.instance());
    let shown = w.looks();
    assert_eq!(shown["ways"], json!(["confirm", "ask_again", "leave"]));
    assert_eq!(named(&shown["changes"]["gone"]), [&cat]);
    let cat_short = crate::names::identity_short_id(&cat).unwrap();
    let open = json!([{"identity": cat, "short_id": cat_short, "display_name": null,
        "in_group": false, "answered": false, "codes_count": false}]);
    assert_eq!(shown["to_account_for"], open);
    assert_eq!(w.confirms(&shown, &[]).unwrap_err(), "resync_unaccounted");
    assert_eq!(w.texts(SAID), Vec::<String>::new());
    w.confirms(&shown, &[&cat]).unwrap();
    assert!(w.is_confirmed());
    assert_eq!(
        w.texts(SAID),
        [format!("{cat} said_out"), "human confirmed".into()]
    );
}

/// What the person was shown is confirmed, and nothing that came after it: not
/// the group after another change, nor another copy.
#[tokio::test]
async fn only_what_was_shown_is_confirmed() {
    let mut w = trip();
    w.missed();
    w.returns();
    w.compares(w.cat.client.instance());
    let shown = w.looks();
    w.both_read(|policy| policy.max_members -= 1);
    assert_eq!(w.confirms(&shown, &[]).unwrap_err(), "resync_changed");
    let shown = w.looks();
    assert_eq!(shown["changes"]["policy"], json!(["max_members"]));

    w.clock.advance(Duration::from_hours(25));
    w.node
        .out_of_sync(&w.group, "queue_overflow", None, Vec::new())
        .unwrap();
    w.returns();
    assert_eq!(w.confirms(&shown, &[]).unwrap_err(), "resync_changed");
    let shown = w.looks();
    assert_eq!(
        shown["compared"],
        json!([]),
        "a code from before that return"
    );
    assert_eq!(w.confirms(&shown, &[]).unwrap_err(), "resync_unaccounted");
    assert!(!w.is_confirmed());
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
    let new = dan.client.instance();
    let dan_short = crate::names::identity_short_id(new.identity()).unwrap();
    let new = json!([{"identity": new.identity(), "short_id": dan_short, "display_name": null,
        "instance_id": new.cert().instance_id_hex()}]);
    assert_eq!(w.looks()["changes"]["joined"], new);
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
/// group was opened before that and is only recorded after it. The same if the return can't be recorded.
#[tokio::test]
async fn each_return_is_confirmed_by_itself() {
    for fails in [false, true] {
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
        if fails {
            w.fails_to_return(&welcome, true).await;
        } else {
            w.node.on_welcome_env(&welcome).unwrap();
        }
        w.node.replay().await.unwrap();
        let heard = "SELECT json_extract(value, '$.heard') FROM kv WHERE key LIKE 'unconfirmed/%'";
        assert_eq!(w.texts(heard), ["[]"], "{fails}");
        if fails {
            continue;
        }
        let from_dan = beacon(&mut dan, &w.group);
        w.hears(&from_dan).await;
        assert!(!w.is_confirmed(), "two others spoke for another group");
    }
}

/// An instance whose group isn't confirmed sends no beacon, but the others needn't
/// keep their old keys for it: whatever it seals in an epoch shows that it has that
/// epoch's keys. Whether the group is the real one is another question.
#[tokio::test]
async fn the_others_hear_it_without_a_beacon() {
    let mut w = trip();
    let mut peer = back_online(&mut w).await;
    let me = w.node.instance().instance_id();
    let silent = |w: &Trip| {
        let unseen = w.ann.group.changes_unseen(&w.ann.client).unwrap();
        unseen.is_some_and(|u| u.not_heard.iter().any(|m| m.instance_id == me))
    };
    let from_cat = beacon(&mut w.cat, &w.group);
    let ct = b64_decode(from_cat["ct"].as_str().unwrap(), "ct").unwrap();
    w.ann.group.process(&w.ann.client, &ct).unwrap();
    for after_a_change in [false, true] {
        if after_a_change {
            w.both_read(|policy| policy.invite = InvitePermission::Members);
            assert!(silent(&w));
        }
        queues(&w, &[message(&w, "control.capabilities", "daemon")]);
        let sent = sends_all(&w, &mut peer).await;
        assert_eq!(sent.len(), 1);
        let ct = b64_decode(sent[0]["ct"].as_str().unwrap(), "ct").unwrap();
        let ann = &mut w.ann;
        let Event::Application(said) = ann.group.process(&ann.client, &ct).unwrap() else {
            panic!("a message");
        };
        let said: Value = serde_json::from_slice(&said.plaintext).unwrap();
        assert_eq!(said["kind"], "control.capabilities");
        assert!(!silent(&w));
    }
    assert!(!w.is_confirmed());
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

/// The person can take back that the codes matched after the member left the
/// group, too, by their identity or by the device: their word counts no longer.
#[tokio::test]
async fn a_comparison_is_taken_back_after_the_member_left() {
    let proof = HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    for by_device in [false, true] {
        let mut w = trip();
        let cat = w.cat.client.instance().identity().to_owned();
        let device = w.cat.client.instance().cert().instance_id_hex();
        w.missed();
        w.returns();
        w.compares(w.cat.client.instance());
        let ann = &mut w.ann;
        let out = ann.group.remove(&ann.client, &cat).unwrap();
        ann.group
            .confirm_pending_commit(&ann.client, &out.msg_id)
            .unwrap();
        w.node_reads(&out.commit);
        assert_eq!(w.looks()["compared"], json!([&cat]));
        let takes_back = || {
            let device = by_device.then_some(device.as_str());
            let said = w
                .node
                .verify_member(&human, &w.group, &cat, false, (None, device));
            said.map(|_| ()).map_err(|e| e.code)
        };
        assert_eq!(takes_back(), Ok(()), "by the device: {by_device}");
        let shown = w.looks();
        assert_eq!(shown["compared"], json!([]));
        assert!(named(&shown["to_account_for"]).contains(&cat.as_str()));
        let refused = w.confirms(&shown, &[]).unwrap_err();
        assert_eq!(refused, "resync_unaccounted");
    }
}

/// If nobody is left whose codes would count, the refusal says so, and names whom
/// it is about: the person was removing one device of Eve's, which had let in her
/// other one, and Ann let the node in.
#[tokio::test]
async fn codes_that_say_nothing_are_named_in_the_refusal() {
    let proof = HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    let mut w = trip();
    w.removes_members();
    w.both_read(|policy| policy.invite = InvitePermission::Members);
    let cat = w.cat.client.instance().identity().to_owned();
    let rng = Rng::for_test("way-back/eve");
    let identity = Identity::generate(&rng).unwrap();
    let [first, second] = ["first", "second"].map(|which| {
        let instance = identity.create_instance(&rng, w.clock.as_ref()).unwrap();
        let (store, rng) = (
            MemoryStore::new(),
            Rng::for_test(&format!("way-back/eves/{which}")),
        );
        let mut client = Client::new(store, rng, instance, w.clock.clone()).unwrap();
        keeping(&mut client);
        client
    });
    let (group, commit) = let_in(&w.ann.client, &mut w.ann.group, &first);
    w.cat_reads(&commit);
    w.node_reads(&commit);
    let device = first.instance().cert().instance_id_hex();
    let eve = first.instance().identity().to_owned();
    // What the node records of a join that the relay delivers.
    write(
        &w.node,
        &format!(
            "INSERT INTO admissions (group_id, id, identity, instance_id, mailbox_id, confirmed, \
             in_group, since, before) VALUES ('{}', 9, '{eve}', '{device}', '{}', 0, 1, {}, 0)",
            w.group,
            first.instance().mailbox_id(),
            group.epoch()
        ),
    );
    let mut first = Member {
        client: first,
        group,
    };
    let lets_in = w.lets_in(&mut first, &second);
    let commit = b64_decode(lets_in["ct"].as_str().unwrap(), "ct").unwrap();
    w.cat_reads(&commit);
    w.ann.group.process(&w.ann.client, &commit).unwrap();
    w.node.route_env(&lets_in).await.unwrap();

    let body = json!({"instances": [device]}).to_string();
    let body = loads(body.as_bytes(), 1 << 16).unwrap();
    w.node.remove_member(&human, &w.group, &eve, &body).unwrap();
    w.missed();
    w.cat_goes();
    w.returns();
    w.compares(w.ann.client.instance());
    let shown = w.looks();
    assert_eq!(named(&shown["removing"]), [&eve]);
    let body = json!({"shown": shown["shown"], "out": [cat]}).to_string();
    let body = loads(body.as_bytes(), 1 << 16).unwrap();
    let refused = w.node.confirm_resync(&human, &w.group, &body).unwrap_err();
    assert_eq!(refused.code, "resync_unaccounted");
    assert!(refused.message.contains("say nothing"));
    assert!(refused.message.contains(&eve));
}

/// While the core's database can't work, the person sees nothing of the group and
/// confirms nothing. Afterwards all is as it was.
#[tokio::test]
async fn a_core_that_cant_be_read_confirms_nothing() {
    let mut w = trip();
    w.missed();
    w.returns();
    w.compares(w.cat.client.instance());
    let shown = w.looks();
    let proof = HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    let databases = w.node.databases().unwrap();
    databases.core_faults().fail("", 11);
    let looked = w.node.resync_view(&human, &w.group).unwrap_err();
    assert_eq!((looked.status, looked.code.as_str()), (500, "internal"));
    assert_eq!(w.confirms(&shown, &[]).unwrap_err(), "internal");
    databases.core_faults().heal();
    assert!(!w.is_confirmed());
    assert_eq!(w.texts(SAID), Vec::<String>::new());
    assert_eq!(w.looks(), shown);
    w.confirms(&shown, &[]).unwrap();
    assert!(w.is_confirmed());
}

/// The core confirmed the group, and the store lost that. Whatever touches the
/// group next finishes it: a beacon, a matching code, or the person's look.
#[tokio::test]
async fn a_confirmation_that_the_store_lost_is_finished() {
    for how in ["a beacon", "a code", "a look"] {
        let mut w = trip();
        w.missed();
        w.returns();
        {
            let gid = b64_decode(&w.group, "group_id").unwrap();
            let databases = w.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            let mut group = core.load_group(&gid).unwrap().unwrap();
            let request = group.unconfirmed(&core).unwrap().unwrap().request;
            group.confirm_resync(&core, &request).unwrap();
        }
        assert_eq!(w.texts(WAITS).len(), 1);
        match how {
            "a beacon" => {
                let from_ann = beacon(&mut w.ann, &w.group);
                w.hears(&from_ann).await;
            }
            "a code" => w.compares(w.cat.client.instance()),
            _ => assert_eq!(w.looks(), json!({"status": "confirmed"})),
        }
        assert!(w.is_confirmed(), "{how}");
        assert_eq!(w.texts(WAITS), Vec::<String>::new(), "{how}");
    }
}

/// A group with an anchor is confirmed when the node looks at its anchor: if it
/// is fresh there, everybody is in it, and the anchor is confirmed itself.
#[tokio::test]
async fn an_anchor_confirms_its_group() {
    const ANCHOR: &str = "AAAAAAAAAAAAAAAAAAAAAA";
    for (anchor_confirmed, fresh, doubted) in [
        (true, true, false),
        (false, true, false),
        (true, false, false),
        (true, true, true),
    ] {
        let mut w = trip();
        w.both_read(|policy| {
            policy.freshness = Some(agentconnect_core::policy::Freshness {
                interval: None,
                anchor: Some(ANCHOR.into()),
                identities: 1,
            });
        });
        w.missed();
        w.returns();
        let id = w.group.clone();
        let settings = r#"{"freshness": {"interval": 3600, "identities": 1}}"#;
        write(
            &w.node,
            &format!(
                "INSERT INTO groups (group_id, name, purpose, policy, adapter, created_at, \
                 last_own_commit_at) SELECT '{ANCHOR}', 'Anchor', '', '{settings}', adapter, 0, 0 \
                 FROM groups WHERE group_id = '{id}'"
            ),
        );
        write(
            &w.node,
            &format!(
                "INSERT INTO members (group_id, identity, role, instances) \
                 SELECT '{ANCHOR}', identity, role, instances FROM members WHERE group_id = '{id}'"
            ),
        );
        let ann = w.ann.client.instance().identity();
        let until = w.node.now_secs() + if fresh { 3600 } else { -1 };
        let state = json!({"ahead": [], "countable": [ann], "credits": {ann: until},
            "entered": null, "members": [ann], "newcomers": {}, "stale": false, "turns": 1});
        write(
            &w.node,
            &format!("INSERT INTO kv (key, value) VALUES ('freshness/{ANCHOR}', '{state}')"),
        );
        if !anchor_confirmed {
            write(
                &w.node,
                &format!(
                    "INSERT INTO kv (key, value) SELECT 'unconfirmed/{ANCHOR}', value FROM kv \
                     WHERE key = 'unconfirmed/{id}'"
                ),
            );
        }
        if doubted {
            w.is_refused();
        }
        w.node.fresh_step().unwrap();
        let waits = format!("SELECT key FROM kv WHERE key = 'unconfirmed/{id}'");
        let confirmed = anchor_confirmed && fresh && !doubted;
        assert_eq!(
            w.texts(&waits).is_empty(),
            confirmed,
            "anchor confirmed: {anchor_confirmed}, fresh: {fresh}, doubted: {doubted}"
        );
    }
}

/// While the node is out of step with the group, nothing confirms it: the answer
/// may lead elsewhere. The members of a copy could otherwise confirm it after the
/// person had asked for another way back, which nothing would answer then.
#[tokio::test]
async fn nothing_confirms_a_group_that_the_node_is_asking_a_way_back_for() {
    for (what, falls, asks) in [
        ("the person asked", false, true),
        ("it fell out again", true, false),
        ("it fell out, and the person asked", true, true),
    ] {
        let mut w = trip();
        let mut dan = w.dan_joins();
        let missed = w.missed();
        // Dan is where the group really is; Ann and Cat hold another.
        dan.group.process(&dan.client, &missed).unwrap();
        w.returns();
        if falls {
            w.node
                .out_of_sync(&w.group, "queue_overflow", None, Vec::new())
                .unwrap();
        }
        let shown = w.looks();
        if asks {
            assert_eq!(w.asks_again().unwrap()["status"], "asking", "{what}");
        }
        let asked = w.asks();
        let group = w.group.clone();
        for beacon in [beacon(&mut w.ann, &group), beacon(&mut w.cat, &group)] {
            w.node.route_env(&beacon).await.unwrap();
        }
        let now = w.looks();
        assert_eq!(now["status"], "unconfirmed", "{what}");
        assert_eq!(now["ways"], json!(["ask_again", "leave"]), "{what}");
        assert_eq!(now["hint"], Value::Null, "{what}");
        // Nor does the person, who would shut out the answer.
        let refused = w.confirms(&shown, &[]);
        assert_eq!(refused, Err("out_of_sync".into()), "{what}");
        assert!(!w.is_confirmed(), "{what}");

        let welcome = answer_of(&mut dan, &w, &asked);
        w.node.on_welcome_env(&welcome).unwrap();
        assert_eq!(w.texts("SELECT out_of_sync FROM groups"), ["0"], "{what}");
        let by = w.looks()["answered_by"]["identity"].clone();
        assert_eq!(by, *dan.client.instance().identity(), "{what}");
    }
}

/// Where the relay sees to it that the node can't ask for another way back, the
/// members of a copy still don't confirm it once the person had asked: by leaving
/// a commit of the node without an answer, or by not naming the feature. Only the
/// person does, as if nobody had been heard, until the node came back once more.
#[tokio::test]
async fn a_refused_request_leaves_the_group_to_the_person() {
    for silent in [true, false] {
        for by_hand in [true, false] {
            let what = format!("silent: {silent}, by hand: {by_hand}");
            let mut w = trip();
            let mut dan = w.dan_joins();
            let missed = w.missed();
            dan.group.process(&dan.client, &missed).unwrap();
            w.returns();
            let code = if silent {
                let sent = json!({"intent": {"type": "update"}, "env": {"epoch": 1}});
                write(&w.node, "DELETE FROM outbox");
                queues(&w, &[("commit", sent)]);
                "change_in_flight"
            } else {
                goes_online(&mut w).await;
                "resync_unsupported"
            };
            for _ in 0..2 {
                let (said, text) = w.asks_again().unwrap_err();
                assert_eq!(said, code, "{what}");
                assert!(text.contains("Nobody but you can confirm"), "{what}");
                let group = w.group.clone();
                for beacon in [beacon(&mut w.ann, &group), beacon(&mut w.cat, &group)] {
                    w.node.route_env(&beacon).await.unwrap();
                }
                w.clock.advance(Duration::from_hours(24));
            }
            assert_eq!(w.texts("SELECT out_of_sync FROM groups"), ["0"], "{what}");
            let shown = w.looks();
            assert_eq!(
                shown["ways"],
                json!(["confirm", "ask_again", "leave"]),
                "{what}"
            );
            // The beacons account for nobody.
            let refused = w.confirms(&shown, &[]);
            assert_eq!(refused, Err("resync_unaccounted".into()), "{what}");
            assert!(!w.is_confirmed(), "{what}");

            if by_hand {
                w.compares(w.cat.client.instance());
                assert_eq!(w.confirms(&w.looks(), &[]), Ok(()), "{what}");
                assert!(w.is_confirmed(), "{what}");
                continue;
            }
            // The doubt comes along on another way back, and nothing else.
            write(&w.node, "DELETE FROM outbox");
            w.node
                .out_of_sync(&w.group, "queue_overflow", None, Vec::new())
                .unwrap();
            let asked = w.asks();
            let welcome = answer_of(&mut dan, &w, &asked);
            w.node.on_welcome_env(&welcome).unwrap();
            let shown = w.looks();
            assert_eq!(shown["ways"][0], "confirm", "{what}");
            assert_eq!(shown["heard"], json!([]), "{what}");
        }
    }
}
