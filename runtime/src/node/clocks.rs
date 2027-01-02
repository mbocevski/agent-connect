//! Asking the relay for its time: for the notice that its clock and this
//! computer's differ ([`clocks`]), and for retention, which waits for it after a
//! jump of the clock ([`trusted`](crate::store::trusted)).
//!
//! The relay is asked while the link is up, on each connect and about once an
//! hour, at a random time, so that not every daemon asks at the same moment. An
//! answer that says something else than the state is followed by one more
//! question soon. One that doesn't come is not asked for again: the next is the
//! next regular one.

use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::Notify;

use super::Node;
use crate::platform::{Timer, Transport};
use crate::store::clocks::{self, Clocks, Other, Says};

/// The shortest time to the next regular question; [`SPREAD`] at most is added.
const REGULAR: Duration = Duration::from_mins(30);
const SPREAD: Duration = Duration::from_hours(1);
/// The same for the question after an answer that says something else.
#[allow(clippy::cast_sign_loss, reason = "a positive constant")]
const SOON: Duration = Duration::from_secs(clocks::AGAIN_SECS as u64 + 5);
const SOON_SPREAD: Duration = Duration::from_mins(2);

/// What is kept between two answers.
#[derive(Default)]
pub(super) struct Asking {
    other: Mutex<Option<Other>>,
    /// Whether the next question comes soon, until the worker asks it.
    soon: Mutex<bool>,
    wake: Notify,
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Ask the relay for its time every now and then.
    pub(super) async fn clocks_worker(&self) {
        loop {
            let soon = *super::lock(&self.asking.soon);
            let (least, spread) = if soon {
                (SOON, SOON_SPREAD)
            } else {
                (REGULAR, SPREAD)
            };
            let due = self.clock.now() + least + self.at_random(spread);
            tokio::select! {
                () = self.timer.sleep_until(due) => {
                    // Only now: this question's own answer may wake the worker,
                    // which then comes round again before it waits.
                    *super::lock(&self.asking.soon) = false;
                    // While retention waits, its own hourly question serves both.
                    if soon || !self.retention_waits() {
                        self.ask_relay_time().await;
                    }
                }
                () = self.asking.wake.notified() => {}
            }
        }
    }

    /// A random time of less than `most`; none if there is no randomness, which
    /// this guards nothing with.
    fn at_random(&self, most: Duration) -> Duration {
        let drawn = self.backoff_rng.array().map_or(0, u32::from_be_bytes);
        most.mul_f64(f64::from(drawn) / (f64::from(u32::MAX) + 1.0))
    }

    /// Ask the relay for its time and compare. A relay on this computer has the
    /// same clock and isn't asked, and a browser doesn't show the answer's time.
    pub(super) async fn ask_relay_time(&self) {
        if cfg!(target_arch = "wasm32") || !self.link_connected() || self.rest.is_local() {
            return;
        }
        let waited = self.retention_waits();
        let before = self.reading();
        let Some(relay) = self.rest.time().await else {
            return;
        };
        let after = self.reading();
        // To the time of the answer; what it changes is stored by the next.
        self.count_running();
        if after.running.saturating_sub(before.running).as_secs()
            <= clocks::SLOW_SECS.unsigned_abs()
            && let Some(says) = Says::of(relay, before.now, after.now)
        {
            self.clocks_say(
                says,
                i64::try_from(after.running.as_secs()).unwrap_or(i64::MAX),
            );
        }
        if waited {
            self.retention_heard(relay).await;
        }
    }

    /// Take what an answer that came at `at` (running time) says of the clocks,
    /// and tell the human if it is time to. A failure is logged, and the answer
    /// then counts for nothing.
    fn clocks_say(&self, says: Says, at: i64) {
        let before = *super::lock(&self.asking.other);
        let done = self.transact(None, |t| {
            let was = t.stored(|tx| clocks::load(tx))?;
            let (now, other, tell) = was.heard(says, at, before);
            if now != was {
                t.stored(|tx| clocks::save(tx, now))?;
            }
            if tell {
                let data = crate::json_object! { "warning": clocks::WARNING };
                t.emit(None, "clock_differs", None, &data)?;
            }
            Ok((was, now, other))
        });
        let (was, now, other) = match done {
            Ok(done) => done,
            Err(failure) => {
                tracing::warn!(reason = %failure.reason, "clock_check_failed");
                return;
            }
        };
        *super::lock(&self.asking.other) = other;
        if other.is_some() && other != before {
            *super::lock(&self.asking.soon) = true;
            self.asking.wake.notify_one();
        }
        match (was.differ, now.differ) {
            (false, true) => tracing::warn!("clock_differs"),
            (true, false) => tracing::info!("clock_fits"),
            _ => {}
        }
    }

    /// What the human's status says of the clocks; nothing for a relay on this
    /// computer, which would never end what another one began.
    pub(super) fn clock_warning(&self, clocks: Clocks) -> Option<&'static str> {
        (clocks.differ && !self.rest.is_local()).then_some(clocks::WARNING)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
    use std::time::UNIX_EPOCH;

    use agentconnect_core::clock::FakeClock;
    use serde_json::{Value, json};
    use tokio::sync::mpsc::UnboundedReceiver;

    use super::*;
    use crate::node::api::Caller;
    use crate::node::housekeeping::tests::{elsewhere, idle, runs};
    use crate::node::outbox::tests::{Memory, incoming_peer};
    use crate::platform::{HttpResponse, ManualTimer, MemoryTransport, Peer, TransportError};
    use crate::tokens::HumanDigest;

    /// 2025-01-01 00:00:00 UTC.
    const START: Duration = Duration::from_hours(482_136);
    type Manual = Node<crate::platform::NativeTransport, ManualTimer>;
    const TOKEN: &str = "human";
    const HOUR: i64 = 3600;
    const DAY: i64 = 24 * HOUR;

    /// `at` as an HTTP date.
    fn http_date(at: i64) -> String {
        const MONTHS: [(&str, i64); 12] = [
            ("Jan", 31),
            ("Feb", 28),
            ("Mar", 31),
            ("Apr", 30),
            ("May", 31),
            ("Jun", 30),
            ("Jul", 31),
            ("Aug", 31),
            ("Sep", 30),
            ("Oct", 31),
            ("Nov", 30),
            ("Dec", 31),
        ];
        let (mut day, secs) = (at.div_euclid(DAY), at.rem_euclid(DAY));
        let weekday =
            ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][usize::try_from(day % 7).unwrap()];
        let leap = |y: i64| i64::from(y % 4 == 0);
        let mut year = 1970;
        while day >= 365 + leap(year) {
            day -= 365 + leap(year);
            year += 1;
        }
        let mut months = MONTHS.iter();
        let month = loop {
            let (name, days) = months.next().unwrap();
            let days = days + if *name == "Feb" { leap(year) } else { 0 };
            if day < days {
                break name;
            }
            day -= days;
        };
        let (h, m, s) = (secs / HOUR, secs / 60 % 60, secs % 60);
        format!(
            "{weekday}, {:02} {month} {year} {h:02}:{m:02}:{s:02} GMT",
            day + 1
        )
    }

    /// A node and the relay it asks, whose clock is `off` from the node's.
    struct World {
        _dir: tempfile::TempDir,
        node: Memory,
        timer: Arc<ManualTimer>,
        transport: Arc<MemoryTransport>,
        incoming: UnboundedReceiver<(String, Peer)>,
        /// How far the relay's clock is ahead of this computer's.
        off: Arc<AtomicI64>,
        /// Whether it answers at all.
        answers: Arc<AtomicBool>,
    }

    fn world() -> World {
        let clock = Arc::new(FakeClock::new(START));
        let off = Arc::new(AtomicI64::new(0));
        let answers = Arc::new(AtomicBool::new(true));
        let (theirs, says, ours) = (Arc::clone(&off), Arc::clone(&answers), Arc::clone(&clock));
        let (transport, incoming) = MemoryTransport::new(move |_| {
            if !says.load(Ordering::SeqCst) {
                return Err(TransportError::Request("no answer".into()));
            }
            let now = agentconnect_core::clock::Clock::now(ours.as_ref());
            let now = now.duration_since(UNIX_EPOCH).unwrap().as_secs();
            let at = i64::try_from(now).unwrap() + theirs.load(Ordering::SeqCst);
            Ok(HttpResponse {
                status: 400,
                headers: vec![("date".into(), http_date(at))],
                body: Vec::new(),
            })
        });
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let transport = Arc::new(transport.with_pings());
        let (dir, node, _group) = elsewhere(clock, Arc::clone(&timer), Arc::clone(&transport));
        node.believe_clock();
        World {
            _dir: dir,
            node,
            timer,
            transport,
            incoming,
            off,
            answers,
        }
    }

    impl World {
        fn off(&self, secs: i64) {
            self.off.store(secs, Ordering::SeqCst);
        }

        fn asked(&self) -> usize {
            self.transport.requests().len()
        }

        fn events(&self) -> usize {
            events(&self.node)
        }
    }

    fn events(node: &Memory) -> usize {
        let sql = "SELECT data FROM events WHERE type = 'clock_differs'";
        node.tx(|tx| tx.query(sql, &[])).unwrap().len()
    }

    /// What the status of `caller` says of the clocks.
    fn shown(node: &Memory, human: bool) -> Value {
        let proof = HumanDigest::for_tests(TOKEN);
        let caller = if human {
            Caller::Human(proof.admit(TOKEN).unwrap())
        } else {
            Caller::Agent
        };
        Value::from(&node.status(&caller).unwrap())["clock_warning"].clone()
    }

    /// The warning and its event come with the second answer that differs, in
    /// either direction, and the warning goes with the second that fits. Neither
    /// says how far the clocks are apart, and the agent gets none of it.
    #[tokio::test(flavor = "current_thread")]
    async fn the_human_is_told_and_the_agent_is_not() {
        for off in [301, -301, 400 * DAY, -400 * DAY] {
            let mut w = world();
            let mut relay = incoming_peer(&w.node, &mut w.incoming).await;
            w.off(off);
            w.node.ask_relay_time().await;
            assert_eq!((shown(&w.node, true), w.events()), (Value::Null, 0));
            idle(&w.timer, &mut relay, 600).await;
            w.node.ask_relay_time().await;
            assert_eq!(shown(&w.node, true), json!(clocks::WARNING), "{off}");
            assert_eq!(shown(&w.node, false), Value::Null, "the agent's");
            let sql = "SELECT group_id IS NULL, data FROM events WHERE type = 'clock_differs'";
            let told = w.node.tx(|tx| tx.query(sql, &[])).unwrap();
            let [row] = &told[..] else { panic!("{told:?}") };
            assert!(!format!("{row:?}").contains("301"), "{row:?}");
            assert!(crate::emit::human_only("clock_differs"));
            w.off(300 * off.signum());
            w.node.ask_relay_time().await;
            assert_eq!(shown(&w.node, true), json!(clocks::WARNING));
            idle(&w.timer, &mut relay, 600).await;
            w.node.ask_relay_time().await;
            assert_eq!((shown(&w.node, true), w.events()), (Value::Null, 1));
            w.node.stop().await;
        }
    }

    /// It is asked at a random time, half an hour to an hour and a half after the
    /// last, and only while connected. A question without an answer isn't asked
    /// again before that.
    #[tokio::test(flavor = "current_thread")]
    async fn it_asks_about_every_hour_and_not_again_after_a_failure() {
        let mut w = world();
        let mut worker = std::pin::pin!(w.node.clocks_worker());
        for _ in 0..2 {
            assert!(runs(worker.as_mut()));
            w.timer.advance(REGULAR + SPREAD);
        }
        assert!(runs(worker.as_mut()));
        assert_eq!(w.asked(), 0, "not connected");
        let mut relay = incoming_peer(&w.node, &mut w.incoming).await;
        w.answers.store(false, Ordering::SeqCst);
        let mut gaps = Vec::new();
        let mut last = UNIX_EPOCH + START;
        let mut asked = 0;
        while gaps.len() < 6 {
            idle(&w.timer, &mut relay, 60).await;
            assert!(runs(worker.as_mut()));
            if w.asked() > asked {
                asked += 1;
                assert_eq!(w.asked(), asked, "once at a time");
                let now = w.node.clock.now();
                gaps.push(now.duration_since(last).unwrap());
                last = now;
            }
        }
        gaps.remove(0);
        for gap in &gaps {
            assert!((REGULAR..=REGULAR + SPREAD + Duration::from_mins(2)).contains(gap));
        }
        gaps.dedup();
        assert!(gaps.len() > 1, "spread: {gaps:?}");
        assert_eq!((shown(&w.node, true), w.events()), (Value::Null, 0));
    }

    /// An answer that says something else is followed by another question soon,
    /// also if it came on a connect; if that one gets no answer, the next is a
    /// regular one.
    #[tokio::test(flavor = "current_thread")]
    async fn it_asks_again_soon_after_an_answer_that_differs() {
        for answers in [true, false] {
            let mut w = world();
            let mut relay = incoming_peer(&w.node, &mut w.incoming).await;
            let mut worker = std::pin::pin!(w.node.clocks_worker());
            assert!(runs(worker.as_mut()));
            w.off(HOUR);
            w.node.on_connected().await;
            w.answers.store(answers, Ordering::SeqCst);
            assert!(runs(worker.as_mut()));
            idle(&w.timer, &mut relay, 600).await;
            assert!(runs(worker.as_mut()));
            assert_eq!(w.asked(), 1, "not yet");
            idle(&w.timer, &mut relay, 130).await;
            assert!(runs(worker.as_mut()));
            assert_eq!((w.asked(), w.events()), (2, usize::from(answers)));
            idle(&w.timer, &mut relay, 1700).await;
            assert!(runs(worker.as_mut()));
            assert_eq!(w.asked(), 2, "the next is a regular one");
        }
    }

    /// So is the worker's own regular question, when an episode begins and when it
    /// ends.
    #[tokio::test(flavor = "current_thread")]
    async fn it_asks_again_soon_after_its_own_question_too() {
        let mut w = world();
        let mut relay = incoming_peer(&w.node, &mut w.incoming).await;
        let mut worker = std::pin::pin!(w.node.clocks_worker());
        assert!(runs(worker.as_mut()));
        for (off, shows) in [(HOUR, json!(clocks::WARNING)), (0, Value::Null)] {
            w.off(off);
            let asked = w.asked();
            let mut minutes = Vec::new();
            for minute in 0..200 {
                idle(&w.timer, &mut relay, 60).await;
                assert!(runs(worker.as_mut()));
                if w.asked() - asked > minutes.len() {
                    minutes.push(minute);
                }
                if minutes.len() == 2 {
                    break;
                }
            }
            assert!(
                (10..=13).contains(&(minutes[1] - minutes[0])),
                "{minutes:?}"
            );
            assert_eq!(shown(&w.node, true), shows);
        }
    }

    /// An episode, its event and the day until the next are kept over a restart,
    /// a first answer that differs isn't. A late event comes with an answer.
    #[tokio::test(flavor = "current_thread")]
    async fn an_episode_is_kept_over_a_restart() {
        let clock = Arc::new(FakeClock::new(START));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (dir, node, _group) =
            crate::node::test_support::node_on(Arc::clone(&clock), Arc::clone(&timer));
        let mut node = Some(node);
        let seed = std::cell::Cell::new(1);
        let restart = |n: &mut Option<_>| {
            drop(n.take());
            // Other random numbers each time: with the same ones, a new event
            // would have the id of an old one.
            seed.set(seed.get() + 1);
            let opened = crate::node::test_support::open_at_seed(
                dir.path(),
                Arc::clone(&clock),
                Arc::clone(&timer),
                Arc::new(crate::platform::MemoryKeyStore::new()),
                Arc::new(crate::platform::NativeTransport::new().unwrap()),
                |_| {},
                seed.get(),
            );
            *n = Some(opened.unwrap());
        };
        let state = |n: &Option<Manual>| {
            let n = n.as_ref().unwrap();
            let sql = "SELECT 1 FROM events WHERE type = 'clock_differs'";
            let told = n.tx(|tx| tx.query(sql, &[])).unwrap().len();
            (n.tx(|tx| clocks::load(tx)).unwrap().differ, told)
        };
        let say = |n: &Option<Manual>, after: i64, says| {
            let n = n.as_ref().unwrap();
            n.count_running();
            timer.advance(Duration::from_secs(u64::try_from(after).unwrap()));
            n.count_running();
            let at = i64::try_from(n.timer.running().as_secs()).unwrap();
            n.clocks_say(says, at);
        };
        say(&node, 0, Says::Ahead);
        restart(&mut node);
        say(&node, 600, Says::Ahead);
        assert_eq!(state(&node), (false, 0), "the first is forgotten");
        say(&node, 600, Says::Ahead);
        assert_eq!(state(&node), (true, 1));
        restart(&mut node);
        assert_eq!(state(&node), (true, 1));
        say(&node, 600, Says::Ahead);
        say(&node, 600, Says::Fits);
        say(&node, 600, Says::Fits);
        assert_eq!(state(&node), (false, 1));
        say(&node, 600, Says::Ahead);
        say(&node, 600, Says::Ahead);
        assert_eq!(state(&node), (true, 1), "within the day");
        // The time it is off doesn't count.
        timer.advance(Duration::from_hours(48));
        restart(&mut node);
        say(&node, DAY - 5 * 600 - 1, Says::Ahead);
        assert_eq!(state(&node), (true, 1));
        say(&node, 1, Says::Ahead);
        assert_eq!(state(&node), (true, 2), "late rather than never");
    }

    /// The state and the event are stored together or not at all, and the next
    /// answer makes up for it. A state that can't be read begins again.
    #[tokio::test(flavor = "current_thread")]
    async fn a_store_that_fails_loses_one_answer() {
        let w = world();
        let say = |at| w.node.clocks_say(Says::Behind, at);
        say(0);
        let sql = |sql: &str| w.node.tx(|tx| tx.execute(sql, &[])).unwrap();
        sql("CREATE TRIGGER full BEFORE INSERT ON events \
             BEGIN SELECT RAISE(ABORT, 'full'); END");
        say(600);
        sql("DROP TRIGGER full");
        assert_eq!((shown(&w.node, true), w.events()), (Value::Null, 0));
        say(601);
        assert_eq!(
            (shown(&w.node, true), w.events()),
            (json!(clocks::WARNING), 1)
        );
        sql("UPDATE kv SET value = 'x' WHERE key = 'clocks-differ'");
        assert_eq!(shown(&w.node, true), Value::Null);
    }

    /// A false time of the relay's changes nothing but the notice: after two
    /// answers, the database is the same as without them but for the event and
    /// the notice's own state, and retention's time is the clock's.
    #[tokio::test(flavor = "current_thread")]
    async fn a_false_time_changes_nothing_else() {
        let mut stores = Vec::new();
        for off in [0, 400 * DAY, -400 * DAY] {
            let mut w = world();
            let mut relay = incoming_peer(&w.node, &mut w.incoming).await;
            w.off(off);
            for _ in 0..3 {
                w.node.ask_relay_time().await;
                assert_eq!(w.node.retention_now(), w.node.now_secs());
                idle(&w.timer, &mut relay, 600).await;
            }
            assert_eq!(w.events(), usize::from(off != 0));
            stores.push(rest_of_the_store(&w.node));
            w.node.stop().await;
        }
        assert!(stores[0].len() > 10);
        assert_eq!(stores[0], stores[1]);
        assert_eq!(stores[0], stores[2]);
    }

    /// Every table's row count, and the names in `kv`, without the notice's own.
    fn rest_of_the_store(node: &Memory) -> Vec<String> {
        let sql = "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name";
        let tables = node.tx(|tx| tx.query(sql, &[])).unwrap();
        let mut out = Vec::new();
        for table in tables {
            let crate::platform::SqlValue::Text(table) = &table[0] else {
                continue;
            };
            let sql = match table.as_str() {
                "kv" => "SELECT key FROM kv WHERE key <> 'clocks-differ' ORDER BY key".into(),
                "events" => "SELECT type FROM events WHERE type <> 'clock_differs'".into(),
                // The counters of events.
                "sqlite_sequence" => continue,
                other => format!("SELECT COUNT(*) FROM \"{other}\""),
            };
            let rows = node.tx(|tx| tx.query(&sql, &[])).unwrap();
            out.push(format!("{table}: {rows:?}"));
        }
        out
    }

    /// An answer from a cache has an old time and counts for nothing.
    #[tokio::test(flavor = "current_thread")]
    async fn an_answer_from_a_cache_counts_for_nothing() {
        let clock = Arc::new(FakeClock::new(START));
        let (transport, mut incoming) = MemoryTransport::new(|_| {
            Ok(HttpResponse {
                status: 400,
                headers: vec![
                    ("date".into(), "Tue, 31 Dec 2024 00:00:00 GMT".into()),
                    ("age".into(), "86400".into()),
                ],
                body: Vec::new(),
            })
        });
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let transport = Arc::new(transport.with_pings());
        let (_dir, node, _group) = elsewhere(clock, Arc::clone(&timer), Arc::clone(&transport));
        let mut relay = incoming_peer(&node, &mut incoming).await;
        for asked in 1..=3 {
            node.ask_relay_time().await;
            assert_eq!(transport.requests().len(), asked);
            idle(&timer, &mut relay, 600).await;
        }
        assert_eq!(shown(&node, true), Value::Null);
        node.stop().await;
    }
}
