use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::rng::Rng;

use super::*;
use crate::platform::ManualTimer;

/// A frame: its message key (if any) and its name.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Frame {
    name: &'static str,
    key: Option<&'static str>,
}

fn frame(name: &'static str) -> Frame {
    Frame {
        name,
        key: Some(name),
    }
}

/// What the fake engine was asked to do, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Call {
    Housekeeping,
    Dispatch(&'static str),
    FailFrame(&'static str, Cause),
    FailEntry(String),
    FailEntryBare(String),
    /// The message recorded failed with no report (`_fail_bare`).
    Bare(&'static str),
    GaveUp(Option<String>, String),
    SetAside(&'static str),
    Processed(&'static str),
}

/// An engine that answers each dispatch from a script (per frame; `Ok`
/// once the script runs out) and records every call.
#[derive(Default)]
struct FakeFrames {
    script: Mutex<HashMap<&'static str, VecDeque<Result<(), Failure>>>>,
    calls: Mutex<Vec<Call>>,
    /// The entry the next failing dispatch stops at, if any.
    stop_at: Mutex<Option<String>>,
    stopped: Mutex<Option<String>>,
    /// What `fail_entry` answers.
    entry_goes: Mutex<bool>,
    /// What `fail_entry_bare` answers.
    entry_bare_goes: Mutex<bool>,
    /// Recording a failure's report raises.
    report_fails: Mutex<bool>,
    /// Recording a bare failure raises too.
    bare_fails: Mutex<bool>,
    followups: Mutex<VecDeque<Frame>>,
    /// Its frames are tried apart.
    apart: Mutex<bool>,
}

impl FakeFrames {
    fn answer(&self, name: &'static str, answers: Vec<Result<(), Failure>>) {
        self.script.lock().unwrap().insert(name, answers.into());
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn record(&self, call: Call) {
        self.calls.lock().unwrap().push(call);
    }
}

fn failing(kind: Kind) -> Result<(), Failure> {
    Err(Failure {
        kind,
        group_id: Some("g".into()),
        reason: format!("{kind:?}"),
    })
}

impl Frames for FakeFrames {
    type Frame = Frame;
    type Entry = String;

    fn key(&self, frame: &Frame) -> Option<String> {
        frame.key.map(str::to_owned)
    }

    fn entry_key(&self, entry: &String) -> String {
        entry.clone()
    }

    fn dispatch<'a>(&'a self, frame: &'a Frame) -> BoxFuture<'a, Result<(), Failure>> {
        *self.stopped.lock().unwrap() = None;
        self.record(Call::Dispatch(frame.name));
        let answer = self
            .script
            .lock()
            .unwrap()
            .get_mut(frame.name)
            .and_then(VecDeque::pop_front)
            .unwrap_or(Ok(()));
        if answer.is_err() {
            *self.stopped.lock().unwrap() = self.stop_at.lock().unwrap().clone();
        }
        Box::pin(async move { answer })
    }

    fn stopped_at(&self) -> Option<String> {
        self.stopped.lock().unwrap().clone()
    }

    fn fail_frame<'a>(
        &'a self,
        frame: &'a Frame,
        cause: Cause,
        exhausted: bool,
    ) -> BoxFuture<'a, bool> {
        self.record(Call::FailFrame(frame.name, cause));
        let settled = if !*self.report_fails.lock().unwrap() {
            true
        } else if exhausted {
            self.record(Call::Bare(frame.name));
            !*self.bare_fails.lock().unwrap()
        } else {
            false
        };
        Box::pin(async move { settled })
    }

    fn fail_entry_bare<'a>(&'a self, entry: &'a String) -> BoxFuture<'a, bool> {
        self.record(Call::FailEntryBare(entry.clone()));
        let goes = *self.entry_bare_goes.lock().unwrap();
        if goes {
            *self.stop_at.lock().unwrap() = None;
        }
        Box::pin(async move { goes })
    }

    fn fail_entry<'a>(&'a self, entry: &'a String, _failure: Failure) -> BoxFuture<'a, bool> {
        self.record(Call::FailEntry(entry.clone()));
        let goes = *self.entry_goes.lock().unwrap();
        if goes {
            // The entry is consumed: the replay goes on past it.
            *self.stop_at.lock().unwrap() = None;
        }
        Box::pin(async move { goes })
    }

    fn gave_up<'a>(&'a self, failure: &'a Failure) -> BoxFuture<'a, ()> {
        self.record(Call::GaveUp(
            failure.group_id.clone(),
            failure.reason.clone(),
        ));
        Box::pin(async {})
    }

    fn set_aside(&self, frame: &Frame, _: &Failure) -> bool {
        let apart = self.tried_apart(frame);
        if apart {
            self.record(Call::SetAside(frame.name));
        }
        apart
    }

    fn tried_apart(&self, _: &Frame) -> bool {
        *self.apart.lock().unwrap()
    }

    fn next_try(&self) -> Option<SystemTime> {
        None
    }

    fn due(&self) -> Option<Frame> {
        None
    }

    fn housekeeping(&self) -> BoxFuture<'_, ()> {
        self.record(Call::Housekeeping);
        Box::pin(async {})
    }

    fn followup(&self) -> Option<Frame> {
        self.followups.lock().unwrap().pop_front()
    }

    fn processed(&self, frame: &Frame) {
        self.record(Call::Processed(frame.name));
    }
}

/// Counts in memory; `broken` makes every call fail.
#[derive(Default)]
struct FakeAttempts {
    counts: RefCell<HashMap<String, i64>>,
    broken: bool,
}

impl Attempts for FakeAttempts {
    fn attempt(&self, key: &str, _now: i64) -> Result<i64, String> {
        if self.broken {
            return Err("broken".into());
        }
        let mut counts = self.counts.borrow_mut();
        let n = counts.entry(key.to_owned()).or_insert(0);
        *n += 1;
        Ok(*n)
    }

    fn count(&self, key: &str) -> Result<i64, String> {
        if self.broken {
            return Err("broken".into());
        }
        Ok(self.counts.borrow().get(key).copied().unwrap_or(0))
    }

    fn clear(&self, key: &str) -> Result<(), String> {
        if self.broken {
            return Err("broken".into());
        }
        self.counts.borrow_mut().remove(key);
        Ok(())
    }
}

struct Setup {
    frames: FakeFrames,
    attempts: FakeAttempts,
    clock: Arc<FakeClock>,
    timer: Arc<ManualTimer>,
}

fn setup() -> Setup {
    let clock = Arc::new(FakeClock::default());
    Setup {
        frames: FakeFrames::default(),
        attempts: FakeAttempts::default(),
        timer: Arc::new(ManualTimer::new(clock.clone())),
        clock,
    }
}

fn backoff() -> Backoff {
    Backoff::new(
        1.0,
        300.0,
        Backoff::DEFAULT_FACTOR,
        Rng::for_test("inbound"),
    )
    .unwrap()
}

/// Run `take` for each frame, advancing the timer through every backoff.
async fn run(s: &Setup, frames: &[Frame]) {
    let counter = Counter::new(&s.attempts, &s.clock);
    let mut inbound = Inbound::new(&s.frames, &counter, &s.clock, &*s.timer, backoff());
    for f in frames {
        let take = inbound.take(f.clone());
        tokio::pin!(take);
        loop {
            tokio::select! {
                biased;
                () = &mut take => break,
                () = tokio::task::yield_now() => s.timer.advance(Duration::from_secs(300)),
            }
        }
    }
}

fn count(s: &Setup, key: &str) -> i64 {
    s.attempts.count(key).unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn a_handled_frame_is_uncounted_between_housekeeping_and_processed() {
    let s = setup();
    run(&s, &[frame("m1")]).await;
    assert_eq!(
        s.frames.calls(),
        [
            Call::Housekeeping,
            Call::Dispatch("m1"),
            Call::Processed("m1")
        ]
    );
    assert_eq!(count(&s, "m1"), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_failure_that_would_repeat_fails_the_message_alone_and_the_next_goes_on() {
    let s = setup();
    s.frames.answer("m1", vec![failing(Kind::Fails)]);
    run(&s, &[frame("m1"), frame("m2")]).await;
    let calls = s.frames.calls();
    assert_eq!(calls[1], Call::Dispatch("m1"));
    assert!(matches!(&calls[2], Call::FailFrame("m1", Cause::Failed(f)) if f.kind == Kind::Fails));
    assert!(calls.contains(&Call::Dispatch("m2")));
    assert_eq!(count(&s, "m1"), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_transient_failure_is_retried_in_place_and_counted_once() {
    let s = setup();
    s.frames.answer(
        "m1",
        vec![failing(Kind::Transient), failing(Kind::Transient)],
    );
    run(&s, &[frame("m1")]).await;
    let dispatched = s
        .frames
        .calls()
        .iter()
        .filter(|c| **c == Call::Dispatch("m1"))
        .count();
    assert_eq!(dispatched, 3);
    assert!(s.frames.calls().ends_with(&[Call::Processed("m1")]));
    assert_eq!(count(&s, "m1"), 0, "handled: the count goes");
}

#[tokio::test(flavor = "current_thread")]
async fn a_frame_that_keeps_failing_for_now_is_given_up_and_stays_counted() {
    let s = setup();
    s.frames.answer(
        "m1",
        vec![failing(Kind::Transient); MAX_TRANSIENT_RETRIES as usize],
    );
    run(&s, &[frame("m1")]).await;
    let calls = s.frames.calls();
    assert!(calls.contains(&Call::GaveUp(Some("g".into()), "Transient".into())));
    assert!(!calls.iter().any(|c| matches!(c, Call::FailFrame(..))));
    assert_eq!(count(&s, "m1"), 1, "one handling, counted for the next try");
}

#[tokio::test(flavor = "current_thread")]
async fn a_message_given_up_too_often_fails_alone() {
    let s = setup();
    s.attempts
        .counts
        .borrow_mut()
        .insert("m1".into(), MAX_ENTRY_ATTEMPTS - 1);
    s.frames.answer(
        "m1",
        vec![failing(Kind::Transient); MAX_TRANSIENT_RETRIES as usize],
    );
    run(&s, &[frame("m1")]).await;
    let calls = s.frames.calls();
    assert!(
        calls
            .iter()
            .any(|c| matches!(c, Call::FailFrame("m1", Cause::Failed(_))))
    );
    assert!(!calls.iter().any(|c| matches!(c, Call::GaveUp(..))));
    assert_eq!(count(&s, "m1"), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_message_past_its_handlings_fails_alone_without_another() {
    let s = setup();
    s.attempts
        .counts
        .borrow_mut()
        .insert("m1".into(), MAX_ENTRY_ATTEMPTS);
    run(&s, &[frame("m1")]).await;
    assert_eq!(
        s.frames.calls(),
        [
            Call::Housekeeping,
            Call::FailFrame("m1", Cause::Exhausted),
            Call::Processed("m1")
        ]
    );
    assert_eq!(count(&s, "m1"), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_locked_keystore_is_never_counted_and_never_fails_alone() {
    let s = setup();
    s.attempts
        .counts
        .borrow_mut()
        .insert("m1".into(), MAX_ENTRY_ATTEMPTS - 1);
    s.frames.answer(
        "m1",
        vec![failing(Kind::WaitsUnbounded); MAX_TRANSIENT_RETRIES as usize],
    );
    run(&s, &[frame("m1")]).await;
    let calls = s.frames.calls();
    assert!(calls.contains(&Call::GaveUp(Some("g".into()), "WaitsUnbounded".into())));
    assert!(!calls.iter().any(|c| matches!(c, Call::FailFrame(..))));
    assert_eq!(count(&s, "m1"), 0, "uncounted");
}

/// What nothing on the node serves is tried once and given up at once,
/// never counted and never failed alone, and the frame after it goes on:
/// retried in place, it would hold up every frame behind it.
#[tokio::test(flavor = "current_thread")]
async fn a_frame_nothing_serves_is_tried_once_and_the_next_goes_on() {
    let s = setup();
    s.attempts
        .counts
        .borrow_mut()
        .insert("m1".into(), MAX_ENTRY_ATTEMPTS - 1);
    s.frames.answer("m1", vec![failing(Kind::NotServed)]);
    run(&s, &[frame("m1"), frame("m2")]).await;
    let calls = s.frames.calls();
    let dispatched: Vec<_> = calls
        .iter()
        .filter(|c| matches!(c, Call::Dispatch(_)))
        .collect();
    assert_eq!(
        dispatched,
        [&Call::Dispatch("m1"), &Call::Dispatch("m2")],
        "tried once"
    );
    assert!(calls.contains(&Call::GaveUp(Some("g".into()), "NotServed".into())));
    assert!(!calls.iter().any(|c| matches!(c, Call::FailFrame(..))));
    assert!(calls.contains(&Call::Processed("m2")));
    assert_eq!(count(&s, "m1"), 0, "uncounted");
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_that_stops_counts_against_its_entry_and_the_entry_fails_alone() {
    let s = setup();
    let replay = Frame {
        name: "replay",
        key: None,
    };
    *s.frames.stop_at.lock().unwrap() = Some("entry".into());
    *s.frames.entry_goes.lock().unwrap() = true;
    s.attempts
        .counts
        .borrow_mut()
        .insert("entry".into(), MAX_ENTRY_ATTEMPTS - 1);
    s.frames.answer("replay", vec![failing(Kind::Kept)]);
    run(&s, &[replay]).await;
    let calls = s.frames.calls();
    assert!(calls.contains(&Call::FailEntry("entry".into())));
    // The rest of the replay goes on, and finishes.
    let dispatched = calls
        .iter()
        .filter(|c| **c == Call::Dispatch("replay"))
        .count();
    assert_eq!(dispatched, 2);
    assert!(!calls.iter().any(|c| matches!(c, Call::GaveUp(..))));
    assert_eq!(count(&s, "entry"), 0);
}

/// A frame that is tried apart is set aside after one try, whatever it fails
/// with. What nothing serves is never counted; another failure ends once the
/// handlings run out, and if even that can't be recorded, the frame isn't
/// dropped: it is set aside again.
#[tokio::test(flavor = "current_thread")]
async fn a_frame_tried_apart_is_set_aside_and_never_dropped() {
    let s = setup();
    let replay = Frame {
        name: "replay",
        key: None,
    };
    *s.frames.apart.lock().unwrap() = true;
    *s.frames.stop_at.lock().unwrap() = Some("entry".into());
    let tries: Vec<_> = (0..MAX_ENTRY_ATTEMPTS)
        .map(|_| failing(Kind::Transient))
        .collect();
    let served = [failing(Kind::NotServed), failing(Kind::WaitsUnbounded)];
    s.frames
        .answer("replay", served.into_iter().chain(tries).collect());
    run(&s, &vec![replay.clone(); 2]).await;
    assert_eq!(count(&s, "entry"), 0);
    run(&s, &vec![replay; 8]).await;
    assert_eq!(count(&s, "entry"), MAX_ENTRY_ATTEMPTS);
    let calls = s.frames.calls();
    let of = |call: &Call| calls.iter().filter(|c| *c == call).count();
    assert_eq!(of(&Call::Dispatch("replay")), 10, "one try each");
    assert_eq!(of(&Call::SetAside("replay")), 10);
    assert_eq!(
        of(&Call::FailEntry("entry".into())),
        1,
        "the handlings ran out"
    );
    assert_eq!(of(&Call::FailEntryBare("entry".into())), 1);
    assert!(!calls.iter().any(|c| matches!(c, Call::GaveUp(..))));
}

#[tokio::test(flavor = "current_thread")]
async fn an_entry_that_cant_be_failed_is_given_up_for_now() {
    let s = setup();
    let replay = Frame {
        name: "replay",
        key: None,
    };
    *s.frames.stop_at.lock().unwrap() = Some("entry".into());
    s.attempts
        .counts
        .borrow_mut()
        .insert("entry".into(), MAX_ENTRY_ATTEMPTS - 1);
    s.frames.answer("replay", vec![failing(Kind::Kept)]);
    run(&s, &[replay]).await;
    let calls = s.frames.calls();
    assert!(calls.contains(&Call::FailEntry("entry".into())));
    assert!(calls.contains(&Call::FailEntryBare("entry".into())));
    assert!(calls.contains(&Call::GaveUp(Some("g".into()), "Kept".into())));
    assert_eq!(count(&s, "entry"), MAX_ENTRY_ATTEMPTS, "still counted");
}

#[tokio::test(flavor = "current_thread")]
async fn an_entry_whose_report_cant_be_recorded_is_settled_bare() {
    let s = setup();
    let replay = Frame {
        name: "replay",
        key: None,
    };
    *s.frames.stop_at.lock().unwrap() = Some("entry".into());
    *s.frames.entry_bare_goes.lock().unwrap() = true;
    s.attempts
        .counts
        .borrow_mut()
        .insert("entry".into(), MAX_ENTRY_ATTEMPTS - 1);
    s.frames.answer("replay", vec![failing(Kind::Kept)]);
    run(&s, &[replay]).await;
    let calls = s.frames.calls();
    let at = calls
        .iter()
        .position(|c| *c == Call::FailEntry("entry".into()))
        .unwrap();
    assert_eq!(calls[at + 1], Call::FailEntryBare("entry".into()));
    // The rest of the replay goes on, and finishes.
    let dispatched = calls
        .iter()
        .filter(|c| **c == Call::Dispatch("replay"))
        .count();
    assert_eq!(dispatched, 2);
    assert!(!calls.iter().any(|c| matches!(c, Call::GaveUp(..))));
    assert_eq!(count(&s, "entry"), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_failure_that_cant_be_recorded_stays_counted_and_is_given_up_for_now() {
    let s = setup();
    *s.frames.report_fails.lock().unwrap() = true;
    s.frames.answer("m1", vec![failing(Kind::Fails)]);
    run(&s, &[frame("m1")]).await;
    let calls = s.frames.calls();
    assert!(calls.contains(&Call::FailFrame(
        "m1",
        Cause::Failed(failing(Kind::Fails).unwrap_err())
    )));
    assert!(
        !calls.contains(&Call::Bare("m1")),
        "not exhausted: no bare record yet"
    );
    assert!(calls.contains(&Call::GaveUp(None, "failure_unrecorded".into())));
    assert_eq!(count(&s, "m1"), 1, "still counted, so the attempts run out");
}

#[tokio::test(flavor = "current_thread")]
async fn a_message_past_its_handlings_is_settled_bare_when_its_report_cant_be_recorded() {
    let s = setup();
    *s.frames.report_fails.lock().unwrap() = true;
    s.attempts
        .counts
        .borrow_mut()
        .insert("m1".into(), MAX_ENTRY_ATTEMPTS);
    run(&s, &[frame("m1")]).await;
    assert_eq!(
        s.frames.calls(),
        [
            Call::Housekeeping,
            Call::FailFrame("m1", Cause::Exhausted),
            Call::Bare("m1"),
            Call::Processed("m1")
        ]
    );
    assert_eq!(count(&s, "m1"), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_message_given_up_too_often_is_settled_bare_when_its_report_cant_be_recorded() {
    let s = setup();
    *s.frames.report_fails.lock().unwrap() = true;
    s.attempts
        .counts
        .borrow_mut()
        .insert("m1".into(), MAX_ENTRY_ATTEMPTS - 1);
    s.frames.answer(
        "m1",
        vec![failing(Kind::Transient); MAX_TRANSIENT_RETRIES as usize],
    );
    run(&s, &[frame("m1")]).await;
    let calls = s.frames.calls();
    assert!(calls.contains(&Call::Bare("m1")));
    assert!(!calls.iter().any(|c| matches!(c, Call::GaveUp(..))));
    assert_eq!(count(&s, "m1"), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_message_that_cant_even_be_settled_bare_stays_counted() {
    let s = setup();
    *s.frames.report_fails.lock().unwrap() = true;
    *s.frames.bare_fails.lock().unwrap() = true;
    s.attempts
        .counts
        .borrow_mut()
        .insert("m1".into(), MAX_ENTRY_ATTEMPTS);
    run(&s, &[frame("m1")]).await;
    let calls = s.frames.calls();
    assert!(calls.contains(&Call::Bare("m1")));
    assert!(calls.contains(&Call::GaveUp(None, "failure_unrecorded".into())));
    assert_eq!(count(&s, "m1"), MAX_ENTRY_ATTEMPTS + 1, "still counted");
}

#[tokio::test(flavor = "current_thread")]
async fn followups_are_handled_before_the_frame_is_processed() {
    let s = setup();
    s.frames.followups.lock().unwrap().push_back(frame("f1"));
    run(&s, &[frame("m1")]).await;
    assert_eq!(
        s.frames.calls(),
        [
            Call::Housekeeping,
            Call::Dispatch("m1"),
            Call::Dispatch("f1"),
            Call::Processed("m1")
        ]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_count_that_cant_be_stored_is_zero_and_the_frame_is_handled() {
    let mut s = setup();
    s.attempts.broken = true;
    s.frames.answer("m1", vec![failing(Kind::Transient)]);
    run(&s, &[frame("m1")]).await;
    assert!(s.frames.calls().ends_with(&[Call::Processed("m1")]));
}

#[test]
fn which_failures_are_retried() {
    for (kind, retried) in [
        (Kind::Fails, false),
        (Kind::Transient, true),
        (Kind::WaitsUnbounded, true),
        (Kind::Kept, true),
    ] {
        let f = Failure {
            kind,
            group_id: None,
            reason: String::new(),
        };
        assert_eq!(f.retried(), retried, "{kind:?}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_frame_without_a_message_is_never_counted_and_only_given_up() {
    let s = setup();
    let other = Frame {
        name: "other",
        key: None,
    };
    s.frames.answer(
        "other",
        vec![failing(Kind::Transient); MAX_TRANSIENT_RETRIES as usize],
    );
    run(&s, &[other]).await;
    let calls = s.frames.calls();
    assert!(calls.contains(&Call::GaveUp(Some("g".into()), "Transient".into())));
    assert!(s.attempts.counts.borrow().is_empty());
}

#[test]
fn the_worker_prints_without_its_state() {
    let s = setup();
    let counter = Counter::new(&s.attempts, &s.clock);
    assert_eq!(format!("{counter:?}"), "Counter");
    let inbound = Inbound::new(&s.frames, &counter, &s.clock, &*s.timer, backoff());
    assert_eq!(format!("{inbound:?}"), "Inbound");
}

// -- what a failed frame logs --------------------------------------------------------

fn failed_frame_logs(t: &str) -> Vec<(String, String)> {
    use crate::log::{Collector, Record};
    let seen: Arc<Mutex<Vec<Record>>> = Arc::default();
    let sink = Arc::clone(&seen);
    let collector = Collector::new(tracing::Level::TRACE, move |r| sink.lock().unwrap().push(r));
    tracing::subscriber::with_default(collector, || log_failed(t, "boom"));
    let records = seen.lock().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].event, "inbound_failed");
    records[0]
        .fields
        .iter()
        .map(|(k, v)| (k.clone(), v.to_string()))
        .collect()
}

#[test]
fn a_failed_frame_logs_its_type_when_the_engine_knows_it() {
    for t in [
        "deliver",
        "queue_overflow",
        crate::relay::CAUGHT_UP,
        REPLAY_JOURNAL,
    ] {
        let fields = failed_frame_logs(t);
        assert!(
            fields
                .iter()
                .any(|(k, v)| k == "t" && v.trim_matches('"') == t),
            "{t}: {fields:?}"
        );
    }
}

#[test]
fn a_failed_frame_of_any_other_type_logs_no_part_of_it() {
    for t in [
        "s3cret-type",
        "DELIVER",
        "",
        "deliver ",
        "deliver\n{\"x\":1}",
    ] {
        let fields = failed_frame_logs(t);
        assert!(
            fields
                .iter()
                .any(|(k, v)| k == "t" && v.trim_matches('"') == "unknown"),
            "{fields:?}"
        );
        assert!(
            fields.iter().all(|(_, v)| !v.contains("s3cret")),
            "{fields:?}"
        );
    }
}

/// A full disk with an older count kept: no handling's count is stored, and
/// a later ask in the same handling, which reads the old count, doesn't
/// make it one that was. So no delivery is asked for that nothing would
/// end.
#[test]
fn a_count_that_wasnt_stored_leaves_no_attempts_on_a_later_ask() {
    struct Full;
    impl Attempts for Full {
        fn attempt(&self, _: &str, _: i64) -> Result<i64, String> {
            Err("full".into())
        }
        fn count(&self, _: &str) -> Result<i64, String> {
            Ok(3)
        }
        fn clear(&self, _: &str) -> Result<(), String> {
            Err("full".into())
        }
    }
    let clock = FakeClock::new(Duration::from_secs(1));
    let noted = Counted::default();
    let counter = Counter::sharing(&Full, &clock, Arc::clone(&noted));
    for _ in 0..2 {
        counter.begin();
        assert_eq!(counter.count(Some("m")), 0);
        assert!(!attempts_left(&noted));
        // What the caller decides on is still the count that is kept.
        assert_eq!(counter.count(Some("m")), 3);
        assert!(!attempts_left(&noted));
    }
}

/// An event carries a code; an error's own text, which could quote what it
/// handled, becomes what failed.
#[test]
fn a_reported_reason_is_a_code_never_an_errors_text() {
    for code in ["StorageError", "failure_unrecorded", "not_ported:holds"] {
        assert_eq!(super::reported(code), code);
    }
    for text in ["core: Malformed", "core refused: Malformed"] {
        assert_eq!(super::reported(text), "CoreError");
    }
    let long = "a".repeat(65);
    for text in ["", "near \"x\": syntax error", "/data/dir", long.as_str()] {
        assert_eq!(super::reported(text), "InternalError");
    }
}
