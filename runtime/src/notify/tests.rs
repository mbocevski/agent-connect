//! What the contract vectors leave out: the backoff's durations (the
//! Python's jitter draws from another random source).

use std::collections::VecDeque;
use std::sync::Mutex;

use std::sync::Arc;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::rng::Rng;

use super::*;
use crate::delivery::{Adapter, BoxFuture as Handing, Gate, Handover, Outcome, Settings, View};
use crate::platform::ManualTimer;

/// An adapter accepting events as `answers` says (`true`: accepted), then
/// accepting.
struct Scripted {
    answers: Mutex<VecDeque<bool>>,
}

impl Adapter for Scripted {
    fn name(&self) -> &'static str {
        "a"
    }
    fn deliver(&self, _: &View, _: &Json) -> Handover {
        unreachable!("no deliveries here")
    }
    fn on_event(&self, _: Option<&View>, _: &Event) -> Handover {
        let accepted = self.answers.lock().unwrap().pop_front().unwrap_or(true);
        let outcome = if accepted {
            Outcome::Ack
        } else {
            Outcome::Retry
        };
        Handover {
            outcome: Box::pin(async move { outcome }),
            stopped: Box::pin(async {}),
        }
    }
    /// Keeps nothing after its ack: nothing to give back.
    fn withdraw(
        &self,
        _: &str,
        _: &str,
        _: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<crate::delivery::Withdrawal, crate::delivery::WithdrawRefused> {
        Ok(crate::delivery::Withdrawal::none())
    }

    fn idle(&self) -> Handing<()> {
        Box::pin(async {})
    }
}

type FakeHandlers = Arc<Handlers<Arc<FakeClock>, Arc<ManualTimer>>>;

/// Group "g"'s events e1 and e2 for adapter "a", which answers from
/// `answers` (`true`: accepted), then accepts.
struct Fake {
    handlers: FakeHandlers,
    accepted: Mutex<Vec<String>>,
    sleeps: Mutex<Vec<Duration>>,
}

#[allow(clippy::unnecessary_wraps)] // the trait's answers
fn ok<T>(t: T) -> Result<T, Failure> {
    Ok(t)
}

impl Marks for Fake {
    fn mark_event(&self, event_id: &str, _: &str) -> Result<(), Failure> {
        self.accepted.lock().unwrap().push(event_id.to_owned());
        ok(())
    }
    fn event_marked(&self, _: &str, _: &str) -> Result<bool, Failure> {
        ok(true)
    }
    fn mark_notified(&self, _: &str) -> Result<(), Failure> {
        ok(())
    }
}

impl Notifying for Fake {
    type Clock = Arc<FakeClock>;
    type Timer = Arc<ManualTimer>;

    fn unnotified_groups(&self) -> Result<Vec<Option<String>>, Failure> {
        ok(vec![Some("g".into())])
    }
    fn adapter_names(&self, _: Option<&str>) -> Result<Vec<String>, Failure> {
        ok(vec!["a".into()])
    }
    fn unavailable(&self, _: Option<&str>) -> Result<Option<Vec<String>>, Failure> {
        ok(None)
    }
    fn settle_events(&self, _: Option<&str>, _: &[String]) -> Result<i64, Failure> {
        ok(0)
    }
    fn unnotified_for(&self, _: Option<&str>, _: &str) -> Result<Vec<Row>, Failure> {
        let accepted = self.accepted.lock().unwrap();
        ok(["e1", "e2"]
            .into_iter()
            .filter(|e| !accepted.iter().any(|a| a == e))
            .map(|e| Row {
                event_id: e.into(),
                kind: "member_joined".into(),
                group_id: Some("g".into()),
                data: Json::Object(Vec::new()),
            })
            .collect())
    }
    fn view(&self, _: &str) -> Result<Option<Json>, Failure> {
        ok(None)
    }
    fn handlers(&self, _: &str) -> Option<&Handlers<Arc<FakeClock>, Arc<ManualTimer>>> {
        Some(&self.handlers)
    }
    fn transaction(
        &self,
        body: &mut dyn FnMut(&dyn Marks) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        body(self)
    }
    fn pulse(&self) {}
    fn sleep(&self, delay: Duration) -> BoxFuture<'_, ()> {
        self.sleeps.lock().unwrap().push(delay);
        Box::pin(async {})
    }
}

#[tokio::test(flavor = "current_thread")]
async fn failures_back_off_and_an_accepted_event_resets_the_backoff() {
    let clock = Arc::new(FakeClock::default());
    let timer = Arc::new(ManualTimer::new(clock.clone()));
    let gate = Gate::new(clock, timer, Settings::default()).unwrap();
    let adapter: Arc<dyn Adapter> = Arc::new(Scripted {
        answers: Mutex::new([false, false, false, true, false].into()),
    });
    let fake = Fake {
        handlers: Handlers::new(adapter, gate),
        accepted: Mutex::new(Vec::new()),
        sleeps: Mutex::new(Vec::new()),
    };
    let mut backoff = Backoff::new(1.0, 300.0, 2.0, Rng::seeded([3; 32])).unwrap();
    notify_group(&fake, Some("g"), "a", &mut backoff)
        .await
        .unwrap();
    let sleeps = fake.sleeps.lock().unwrap().clone();
    let ceilings = [1.0, 2.0, 4.0, 1.0];
    assert_eq!(sleeps.len(), ceilings.len(), "{sleeps:?}");
    for (slept, ceiling) in sleeps.iter().zip(ceilings) {
        let slept = slept.as_secs_f64();
        assert!(ceiling / 2.0 <= slept && slept <= ceiling, "{sleeps:?}");
    }
    assert_eq!(*fake.accepted.lock().unwrap(), ["e1", "e2"]);
}
