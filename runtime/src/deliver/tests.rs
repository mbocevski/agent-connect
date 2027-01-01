//! What the contract vectors leave out: the backoff's durations (the
//! Python's jitter draws from another random source) and the cursors.

use std::collections::VecDeque;
use std::sync::Mutex;

use agentconnect_core::rng::Rng;

use super::*;

/// One group "g" with rows 1..=n pending for adapter "a"; the adapter
/// answers from `handed`, then acks.
struct Fake {
    rows: Vec<Row>,
    handed: Mutex<VecDeque<Handed>>,
    sleeps: Mutex<Vec<Duration>>,
    taken: Mutex<Vec<i64>>,
    cursors: Cursors,
    /// What `flags` answers.
    stored_flags: Option<Json>,
    /// What `hold_if_gone` answers.
    checked: Checked,
}

fn delivery(seq: i64) -> Json {
    let text = format!(
        r#"{{"group_id": "g", "msg_id": "m{seq}", "kind": "a2a.message", "body": {{}},
        "sender": {{"identity": "p", "instance_id": "00", "verified": false}}, "to": [],
        "addressed_to_me": false, "scope": "s", "trust_state": {{}}, "origin": "o",
        "hop": 0, "inner": {{}}}}"#
    );
    pyjson::loads(text.as_bytes(), 16).unwrap()
}

impl Fake {
    fn new(n: i64, handed: &[Handed]) -> Self {
        Self {
            rows: (1..=n)
                .map(|seq| Row {
                    seq,
                    sender: "mb-peer".into(),
                    msg_id: format!("m{seq}"),
                    group_id: Some("g".into()),
                    delivery: Some(delivery(seq)),
                })
                .collect(),
            handed: Mutex::new(handed.iter().copied().collect()),
            sleeps: Mutex::new(Vec::new()),
            taken: Mutex::new(Vec::new()),
            cursors: Cursors::default(),
            stored_flags: None,
            checked: Checked::Passes,
        }
    }
}

#[allow(clippy::unnecessary_wraps)] // the trait's answers
fn ok<T>(t: T) -> Result<T, Failure> {
    Ok(t)
}

impl Host for Fake {
    fn now(&self) -> i64 {
        0
    }
    fn me(&self) -> &'static str {
        "me"
    }
    fn cursors(&self) -> &Cursors {
        &self.cursors
    }
    fn pending_groups(&self) -> Result<Vec<String>, Failure> {
        ok(vec!["g".into()])
    }
    fn pending(
        &self,
        _: &str,
        limit: i64,
        _: Option<&str>,
        after: i64,
    ) -> Result<Vec<Row>, Failure> {
        let taken = self.taken.lock().unwrap();
        let rows = self
            .rows
            .iter()
            .filter(|r| r.seq > after && !taken.contains(&r.seq));
        ok(rows
            .take(usize::try_from(limit).unwrap())
            .cloned()
            .collect())
    }
    fn row_state(&self, _: i64) -> Result<Option<String>, Failure> {
        ok(Some("pending".into()))
    }
    fn pending_load(&self, _: &str) -> Result<(i64, Option<i64>), Failure> {
        ok((0, None))
    }
    fn delivered_to(&self, _: i64, _: &str) -> Result<bool, Failure> {
        ok(false)
    }
    fn take_unacked(&self, _: &str, _: bool) -> Result<Vec<String>, Failure> {
        ok(Vec::new())
    }
    fn settle(&self, _: &str, _: &[String]) -> Result<i64, Failure> {
        ok(0)
    }
    fn mark_delivered(&self, seq: i64, _: &str, _: &[String]) -> Result<bool, Failure> {
        self.taken.lock().unwrap().push(seq);
        ok(true)
    }
    fn flags(&self, _: &str) -> Result<Option<Json>, Failure> {
        ok(self.stored_flags.clone())
    }
    fn set_flags_and_record(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &Json,
    ) -> Result<Option<Json>, Failure> {
        ok(None)
    }
    fn drop_ending(
        &self,
        _: i64,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: usize,
    ) -> Result<(), Failure> {
        ok(())
    }
    fn hold_if_gone(&self, _: &str, _: &Row) -> Result<Checked, Failure> {
        ok(self.checked)
    }
    fn put_card(&self, _: &str, _: &Instance, _: i64, _: &Json) -> Result<bool, Failure> {
        ok(true)
    }
    fn set_display_name(&self, _: &str, _: &str, _: &str) -> Result<(), Failure> {
        ok(())
    }
    fn adapter_names(&self, _: &str) -> Result<Vec<String>, Failure> {
        ok(vec!["a".into()])
    }
    fn unavailable(&self, _: &str) -> Result<Option<Vec<String>>, Failure> {
        ok(None)
    }
    fn gated(&self, _: &str) -> Result<bool, Failure> {
        ok(false)
    }
    fn ending(&self, _: &str, _: &str, _: &str) -> Result<bool, Failure> {
        ok(false)
    }
    fn view(&self, _: &str) -> Result<Option<Json>, Failure> {
        ok(Some(Json::Null))
    }
    fn member(&self, _: &str, _: &crate::admissions::Instance) -> Result<Option<Member>, Failure> {
        ok(None)
    }
    fn trust_of(&self, _: &str, _: &str, _: bool) -> Result<(String, Option<String>), Failure> {
        ok(("unverified".into(), None))
    }
    fn trust_state(&self, _: &str) -> Result<Json, Failure> {
        ok(Json::Object(Vec::new()))
    }
    fn restricted(&self, _: &str) -> Result<bool, Failure> {
        ok(false)
    }
    fn triggered_adapter(&self, _: &str, _: &Json) -> Result<Option<String>, Failure> {
        ok(None)
    }
    fn hand_over<'a>(&'a self, _: &'a str, _: &'a Json, _: &'a Json) -> BoxFuture<'a, Handed> {
        let handed = self
            .handed
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Handed::Ack);
        Box::pin(async move { handed })
    }
    fn failed_report(&self, _: &str, _: &str) -> Option<i64> {
        None
    }
    fn failed_counted(&self, _: &str, _: &str, _: bool) {}
    fn emit<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a str,
        _: Json,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async { ok(()) })
    }
    fn ack<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async { ok(()) })
    }
    fn notify(&self, _: Vec<Json>) {}
    fn pulse(&self) {}
    fn sleep(&self, delay: Duration) -> BoxFuture<'_, ()> {
        self.sleeps.lock().unwrap().push(delay);
        Box::pin(async {})
    }
}

fn backoff() -> Backoff {
    // No jitter range to speak of: base 1 s, doubling, up to 300 s.
    Backoff::new(1.0, 300.0, 2.0, Rng::seeded([3; 32])).unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn retries_back_off_and_an_ack_resets_the_backoff() {
    use Handed::{Ack, Raised, Retry};
    let fake = Fake::new(2, &[Retry, Raised, Retry, Ack, Retry]);
    deliver_group(&fake, "g", "a", &mut backoff())
        .await
        .unwrap();
    let sleeps = fake.sleeps.lock().unwrap().clone();
    let ceilings = [1.0, 2.0, 4.0, 1.0];
    assert_eq!(sleeps.len(), ceilings.len(), "{sleeps:?}");
    for (slept, ceiling) in sleeps.iter().zip(ceilings) {
        let slept = slept.as_secs_f64();
        assert!(ceiling / 2.0 <= slept && slept <= ceiling, "{sleeps:?}");
    }
    // The fourth backoff is the first after the ack: reset, so below the
    // third's floor.
    assert!(sleeps[3] < sleeps[2], "{sleeps:?}");
    assert_eq!(*fake.taken.lock().unwrap(), [1, 2]);
    assert_eq!(fake.cursors.after("g", "a"), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn the_cursor_skips_what_the_adapter_took_and_a_rewind_reads_from_the_start() {
    let fake = Fake::new(3, &[]);
    assert!(fake.cursors.advance("g", "a", 2, 0));
    deliver_group(&fake, "g", "a", &mut backoff())
        .await
        .unwrap();
    assert_eq!(*fake.taken.lock().unwrap(), [3]);
    fake.cursors.rewind("g");
    assert_eq!(fake.cursors.after("g", "a"), 0);
    assert_eq!(fake.cursors.generation("g"), 1);
    deliver_group(&fake, "g", "a", &mut backoff())
        .await
        .unwrap();
    assert_eq!(*fake.taken.lock().unwrap(), [3, 1, 2]);
}

#[test]
fn a_rewind_leaves_other_groups_cursors() {
    let cursors = Cursors::default();
    assert!(cursors.advance("g", "a", 4, 0) && cursors.advance("h", "a", 7, 0));
    cursors.rewind("g");
    assert_eq!((cursors.after("g", "a"), cursors.after("h", "a")), (0, 7));
    assert_eq!((cursors.generation("g"), cursors.generation("h")), (1, 0));
}

/// A worker that read its rows before a rewind doesn't move its cursor past
/// the older row that turned pending, whichever thread the rewind ran on.
#[test]
fn a_row_read_before_a_rewind_moves_no_cursor() {
    let cursors = Cursors::default();
    let read = cursors.generation("g");
    cursors.rewind("g");
    assert!(!cursors.advance("g", "a", 4, read));
    assert_eq!(cursors.after("g", "a"), 0);
    assert!(cursors.advance("g", "a", 1, cursors.generation("g")));
    assert_eq!(cursors.after("g", "a"), 1);
}

/// A stored delivery whose fields aren't of the types both runtimes write
/// is refused, field by field (the module's known difference: the Python
/// coerces them).
#[test]
fn a_stored_delivery_of_another_shape_is_refused() {
    let good = delivery(1);
    assert!(Stored::read(&good).is_ok());
    let Json::Object(members) = good else {
        panic!("an object")
    };
    let with = |key: &str, value: Json| {
        let mut m = members.clone();
        put(&mut m, key, value);
        Json::Object(m)
    };
    let sender = |key: &str, value: Json| {
        let Some(Json::Object(mut s)) = members
            .iter()
            .find(|(k, _)| k == "sender")
            .map(|(_, v)| v.clone())
        else {
            panic!("a sender")
        };
        put(&mut s, key, value);
        with("sender", Json::Object(s))
    };
    let number = |n: f64| Json::Number(serde_json::Number::from_f64(n).unwrap());
    for bad in [
        with("body", Json::Array(Vec::new())),
        with("msg_id", number(1.0)),
        with("hop", number(1.5)),
        with("to", Json::Array(vec![Json::Null])),
        with("untrusted", Json::Null),
        with("sender", Json::Null),
        sender("verified", Json::String("yes".into())),
        sender("trust", Json::Null),
        sender("display_name", Json::Bool(true)),
        sender("new_since_verified", Json::String("no".into())),
    ] {
        assert!(Stored::read(&bad).is_err(), "{bad:?}");
    }
}

/// A row with no group (none a worker reads) is never dropped for an
/// ending connection; stored flags that aren't an object fail.
#[test]
fn a_row_without_a_group_isnt_dropped_and_odd_flags_fail() {
    let mut fake = Fake::new(1, &[]);
    let row = Row {
        group_id: None,
        ..fake.rows[0].clone()
    };
    let stored = Stored::read(row.delivery.as_ref().unwrap()).unwrap();
    assert!(!drop_if_ending(&fake, &row, &stored).unwrap());
    fake.stored_flags = Some(Json::Array(Vec::new()));
    assert!(flags(&fake, STALLED_KEY).is_err());
}

/// A message of which nobody can tell yet whether it may go out ends the
/// worker, as a gate does: it isn't handed over, and nothing waits on the
/// clock.
#[tokio::test]
async fn a_message_that_waits_ends_the_worker() {
    let mut fake = Fake::new(2, &[]);
    fake.checked = Checked::Waits;
    deliver_group(&fake, "g", "a", &mut backoff())
        .await
        .unwrap();
    assert!(fake.taken.lock().unwrap().is_empty());
    assert!(fake.sleeps.lock().unwrap().is_empty());
}
