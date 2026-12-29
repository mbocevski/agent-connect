//! What the human hears of the asking, and that it ends.

use super::*;
use crate::store::asking;

/// What the human was told, the first first: the event and its reason.
fn told(w: &World) -> Vec<(String, String)> {
    let rows = query(
        &w.node,
        "SELECT type, data FROM events WHERE type LIKE 'resync%' ORDER BY seq",
    );
    rows.into_iter()
        .map(|r| match &r[..] {
            [SqlValue::Text(kind), SqlValue::Text(data)] => {
                let data: Value = serde_json::from_str(data).unwrap();
                let reason = data["reason"].as_str().unwrap_or_default();
                (kind.clone(), reason.to_owned())
            }
            _ => panic!("another row"),
        })
        .collect()
}

fn unanswered(reason: &str) -> (String, String) {
    ("resync_unanswered".into(), reason.into())
}

fn requested() -> (String, String) {
    ("resync_requested".into(), String::new())
}

/// The runtime runs for `time`, which it counts.
fn runs(w: &World, time: Duration) {
    w.node.count_running();
    w.timer.advance(time);
    w.node.count_running();
}

/// The same as far as the count goes, without the clock: the connection would end.
fn counts(w: &World, time: Duration) {
    let secs = i64::try_from(time.as_secs()).unwrap();
    w.node.tx(|tx| asking::pass(tx, secs)).unwrap();
}

/// When the watch looks again, from now.
fn watch(w: &World) -> Option<i64> {
    let now = w.node.now_secs();
    w.node.look_at_asking(now).unwrap().map(|at| at - now)
}

/// The human hears once that the group was asked, however often it is.
#[tokio::test]
async fn the_human_hears_once_that_the_group_was_asked() {
    let mut w = world();
    assert_eq!(watch(&w), None);
    let mut peer = w.connect(taken()).await;
    let (_, sent) = w.pass(&mut peer, true, refused("rate_limited")).await;
    assert!(sent.is_some());
    assert_eq!(told(&w), [], "the relay didn't take it");
    w.pass(&mut peer, false, accepted).await;
    assert_eq!(told(&w), [requested()]);
    w.timer.advance(Duration::from_hours(6));
    let (_, sent) = w.pass(&mut peer, false, accepted).await;
    assert!(sent.is_some());
    assert_eq!(told(&w), [requested()]);
    assert_eq!(watch(&w), Some(24 * HOUR));
}

/// The time counts while the runtime runs, and outlasts a restart. A clock that
/// goes ahead, or a year in which it was off, isn't time in which somebody could
/// have answered.
#[tokio::test]
async fn only_the_time_that_it_runs_counts() {
    let mut w = world();
    let mut peer = w.connect(taken()).await;
    w.pass(&mut peer, true, accepted).await;
    runs(&w, Duration::from_hours(5));
    assert_eq!(watch(&w), Some(19 * HOUR));
    w.clock.advance(Duration::from_hours(24 * 365));
    w.node.forget_count();
    w.node.count_running();
    assert_eq!(watch(&w), Some(19 * HOUR));
    assert_eq!(told(&w), [requested()]);
}

/// After a day without an answer the human hears it once. After 30 days it asks
/// no more and what waited fails: nothing that the relay says begins them again.
#[tokio::test]
async fn it_stops_asking_after_thirty_days_of_running() {
    let mut w = world();
    let mut peer = w.connect(taken()).await;
    held_since_now(&w.node);
    w.clock.advance(Duration::from_secs(61));
    w.pass(&mut peer, true, accepted).await;
    write(&w.node, "DELETE FROM outbox");
    queue_message(&w);

    counts(&w, Duration::from_hours(24));
    assert_eq!(watch(&w), Some(29 * 24 * HOUR));
    assert_eq!(watch(&w), Some(29 * 24 * HOUR));
    assert_eq!(told(&w), [requested(), unanswered("no_answer")]);
    w.pass(&mut peer, false, accepted).await;
    assert!(w.node.may_return(&w.group));
    assert!(still_waits(&w).await);

    counts(&w, Duration::from_hours(29 * 24));
    assert_eq!(watch(&w), None);
    let all = [requested(), unanswered("no_answer"), unanswered("given_up")];
    assert_eq!(told(&w), all);
    assert!(!w.node.may_return(&w.group));
    assert!(!still_waits(&w).await, "it fails, and the agent hears it");

    // Asked nothing more, whatever comes.
    w.node.wake_asking(&w.group);
    let (due, sent) = w.pass(&mut peer, true, accepted).await;
    assert_eq!((due, sent), (Some(24 * HOUR), None));
    assert!(!w.node.may_return(&w.group));
    assert_eq!(told(&w), all);
}

/// By the relay this instance isn't in the group any more, or there is none:
/// the human hears that at once, and once.
#[tokio::test]
async fn the_human_hears_at_once_that_the_relay_knows_no_such_member() {
    let mut w = world();
    let mut peer = w.connect(taken()).await;
    for code in ["not_member", "unknown_group"] {
        let (_, sent) = w.pass(&mut peer, true, refused(code)).await;
        assert!(sent.is_some());
        assert_eq!(told(&w), [unanswered("not_member")]);
        w.timer.advance(Duration::from_hours(6));
    }
    // The relay was wrong, or lied: it is asked all the same.
    w.pass(&mut peer, true, accepted).await;
    assert_eq!(told(&w), [unanswered("not_member"), requested()]);
}

/// Those who can't take one back have to update first, and are named. If this
/// instance's own identity is among them, its own leaf may be why, and then
/// nobody else's update helps: only itself is named.
#[tokio::test]
async fn the_human_hears_who_has_to_update_if_that_helps() {
    let mut w = world();
    let (group, old) = (w.group.clone(), w.old.clone());
    write(
        &w.node,
        &format!("UPDATE groups SET group_id = '{old}' WHERE group_id = '{group}'"),
    );
    let mut peer = w.connect(taken()).await;
    w.pass(&mut peer, true, accepted).await;
    assert_eq!(told(&w), [unanswered("not_possible")]);
    let last = || {
        let sql = "SELECT data FROM events WHERE type LIKE 'resync%' ORDER BY seq DESC LIMIT 1";
        let rows = query(&w.node, sql);
        let [SqlValue::Text(data)] = &rows[0][..] else {
            panic!("another row")
        };
        serde_json::from_str::<Value>(data).unwrap()
    };
    let data = last();
    assert_eq!(data["members"], json!([w.node.me()]));
    assert_eq!(data["owner"], true);
    assert!(!w.node.may_return(&old));

    let bob = "ac:v0:bob".to_owned();
    for (later, who, reason, named) in [
        (1, vec![bob.clone()], "old_member", json!([bob])),
        (
            2,
            vec![bob.clone(), w.node.me()],
            "not_possible",
            json!([w.node.me()]),
        ),
    ] {
        // It lost track once more.
        let anew = |tx: &mut dyn crate::platform::Tx| {
            asking::forget(tx, &old)?;
            asking::begin(tx, &old, w.node.now_secs() + later)
        };
        w.node.tx(anew).unwrap();
        let why = CoreError::ResyncUnsupported(who);
        w.node
            .transact(None, |t| w.node.cannot_ask(t, &old, Unable::Core(why)))
            .unwrap();
        let data = last();
        assert_eq!(data["reason"], reason);
        assert_eq!(data["members"], named);
    }
}

/// The core doesn't know the group: the human hears that it isn't possible.
#[tokio::test]
async fn the_human_hears_that_no_request_can_be_made() {
    let mut w = world();
    write(&w.node, "UPDATE groups SET group_id = 'gone'");
    let mut peer = w.connect(taken()).await;
    let (_, sent) = w.pass(&mut peer, true, accepted).await;
    assert!(sent.is_none());
    assert_eq!(told(&w), [unanswered("not_possible")]);
    // Nothing is said of a group that isn't asked.
    let late = w
        .node
        .transact(None, |t| super::super::told::requested(t, "back"));
    late.unwrap();
    assert_eq!(told(&w), [unanswered("not_possible")]);
}

/// One that can't be read begins again, and holds up nothing.
#[tokio::test]
async fn a_damaged_count_begins_again() {
    for damaged in ["'x'", "x'ff'"] {
        let mut w = world();
        let mut peer = w.connect(taken()).await;
        w.pass(&mut peer, true, accepted).await;
        write(
            &w.node,
            &format!("UPDATE kv SET value = {damaged} WHERE key LIKE 'asking/%'"),
        );
        runs(&w, Duration::from_hours(1));
        assert_eq!(watch(&w), None);
        assert!(w.node.may_return(&w.group));
        w.timer.advance(Duration::from_hours(6));
        w.pass(&mut peer, false, accepted).await;
        assert_eq!(watch(&w), Some(24 * HOUR));
        let kept = w.node.tx(|tx| asking::get(tx, &w.group)).unwrap();
        assert_eq!(kept.unwrap().since, w.node.now_secs());
    }
}
