//! What the recorded steps (`node/sse/tests.rs`) don't reach: a resume
//! point past what an id can hold, a hub with no store, the purge timer's
//! interval, and what `Debug` shows.

use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::platform::FakeClock;

fn hub(retention: i64) -> SseHub {
    SseHub::new(
        false,
        Arc::new(FakeClock::new(Duration::from_secs(1_000))),
        retention,
    )
}

/// Only ASCII digits resume; a number past an `i64` resumes past every
/// item rather than failing.
#[test]
fn a_resume_point_is_ascii_digits_and_saturates() {
    assert_eq!(resume_point(None), None);
    assert_eq!(resume_point(Some("")), None);
    assert_eq!(resume_point(Some("12a")), None);
    assert_eq!(resume_point(Some("-1")), None);
    assert_eq!(resume_point(Some("\u{0661}")), None);
    assert_eq!(resume_point(Some("0")), Some(0));
    assert_eq!(resume_point(Some("42")), Some(42));
    assert_eq!(
        resume_point(Some("99999999999999999999999")),
        Some(i64::MAX)
    );
}

/// With no store bound, every call that needs the feed fails, and a
/// delivery or an event is retried, never acknowledged.
#[tokio::test(flavor = "current_thread")]
async fn a_hub_with_no_store_retries_and_fails() {
    let hub = hub(3600);
    assert!(hub.purge().is_err());
    assert!(hub.subscribe(None, None).is_err());
    let event = Event {
        kind: "member_joined".into(),
        group_id: None,
        data: Json::Null,
        event_id: "e1".into(),
    };
    assert_eq!(hub.on_event(None, &event).outcome.await, Outcome::Retry);
    // No subscriber: a delivery is retried before the store is asked.
    let view = Json::Object(vec![("group_id".into(), Json::String("g".into()))]);
    assert_eq!(
        hub.deliver(&view, &Json::Null).outcome.await,
        Outcome::Retry
    );
}

/// The purge timer runs every retention, at most every minute.
#[test]
fn the_purge_runs_every_retention_at_most_a_minute_apart() {
    assert_eq!(hub(30).purge_interval(), Duration::from_secs(30));
    assert_eq!(hub(3600).purge_interval(), MAX_PURGE_INTERVAL);
}

/// The hubs are named and placed as the Python's: the restricted tier's
/// is a restricted endpoint.
#[test]
fn the_hubs_are_named_as_the_pythons() {
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Duration::ZERO));
    let main = SseHub::new(false, Arc::clone(&clock), 60);
    let tier = SseHub::new(true, clock, 60);
    assert_eq!((main.name(), main.restricted()), (ADAPTER_NAME, false));
    assert_eq!((tier.name(), tier.restricted()), (RESTRICTED_NAME, true));
    assert!(format!("{main:?}").contains("sse"));
}

/// An item's `Debug` shows its place, never its payload: a peer's message.
#[test]
fn an_items_debug_hides_its_payload() {
    let item = Item {
        seq: 7,
        group_id: Some("g".into()),
        payload: Json::String("a secret plan".into()),
    };
    let shown = format!("{item:?}");
    assert!(shown.contains('7') && shown.contains('g'), "{shown}");
    assert!(!shown.contains("secret"), "{shown}");
    let sub = Subscription {
        group: None,
        cap: 1,
        unread: Mutex::new(VecDeque::from([item])),
        overflowed: AtomicBool::new(false),
        ready: Notify::new(),
    };
    assert!(!format!("{sub:?}").contains("secret"));
}
