//! Comparisons in random orders: what the two humans, the peer, the relay,
//! the clock and a store that fails now and then do to a node's runs. Whatever
//! the order, this instance never both reveals and cancels one nonce, and a
//! reveal that was sealed ends in a code, a warning, the human's own give-up or
//! a restart.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use agentconnect_core::commit_check::{COMMIT_LOST, COMMIT_UNREADABLE};
use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::rng::{Rng, test_seed};
use agentconnect_core::sas as core_sas;

use super::tests::{joined_member, with_member};
use super::*;
use crate::node::outbox::tests::{Memory, held_since_now, incoming_peer, next, say, turn, write};
use crate::node::test_support::{node_over, open_at_seed};
use crate::platform::{
    FakeClock, KeyStore, ManualTimer, MemoryKeyStore, MemoryTransport, Peer, SqlValue,
    Storage as _, TransportError,
};
use crate::sas::run::RunError;
use crate::sas::{SAS_CANCEL, SAS_COMMIT, SAS_PAIR, SAS_REVEAL};
use crate::tokens::{Human, HumanDigest};

/// Steps of one walk.
const STEPS: usize = 90;
/// SQLite's result for a disk that fails.
const IOERR: i32 = 10;

/// Numbers from the run's seed.
struct Dice(Rng);

impl Dice {
    fn below(&self, n: u64) -> u64 {
        u64::from_le_bytes(self.0.array().unwrap()) % n
    }
}

/// The rows of `sql`. This may be the call that a failure was meant for.
fn query(node: &Memory, sql: &str) -> Vec<Vec<SqlValue>> {
    let databases = node.databases().unwrap();
    let ask = || databases.store().transaction(|tx| tx.query(sql, &[]));
    ask().or_else(|_| ask()).unwrap()
}

/// What the relay saw of this instance's comparisons.
#[derive(Default)]
struct Seen {
    /// The last commitment it sent, for the peer to answer.
    ours: Option<String>,
    /// The commitment that each run's sealed reveal opens, by run.
    revealed: BTreeMap<String, String>,
    /// The commitments it cancelled.
    cancelled: BTreeSet<String>,
}

impl Seen {
    /// Read the ceremony messages that `of` selects from the outbox.
    fn read(&mut self, walk: &Pair, node: &Memory, of: &str) {
        let rows = query(
            node,
            &format!(
                "SELECT json_extract(payload, '$.sas.run'), json_extract(payload, '$.sas.kind'), \
                 json_extract(payload, '$.inner.body') FROM outbox \
                 WHERE json_extract(payload, '$.sas.kind') IS NOT NULL AND {of}"
            ),
        );
        for row in rows {
            let [
                SqlValue::Text(run),
                SqlValue::Text(kind),
                SqlValue::Text(body),
            ] = &row[..]
            else {
                panic!("a ceremony message: {row:?}")
            };
            let body: Value = serde_json::from_str(body).unwrap();
            let named = || body["commitment"].as_str().unwrap().to_owned();
            match kind.as_str() {
                SAS_COMMIT => self.ours = Some(named()),
                SAS_CANCEL => drop(self.cancelled.insert(named())),
                SAS_REVEAL => {
                    let nonce = b64_decode(body["nonce"].as_str().unwrap(), "nonce").unwrap();
                    let opens = core_sas::commitment(
                        &walk.gid,
                        1,
                        &node.me(),
                        node.instance().instance_id(),
                        &walk.them,
                        &nonce.try_into().unwrap(),
                    );
                    self.revealed.insert(run.clone(), b64(&opens));
                }
                _ => {}
            }
        }
    }
}

/// The group and the member this instance compares with.
struct Pair {
    group: String,
    gid: Vec<u8>,
    them: String,
    instance: u64,
}

struct Walk {
    dir: tempfile::TempDir,
    /// `None` only while it is opened again.
    open: Option<Memory>,
    relay: Peer,
    clock: Arc<FakeClock>,
    timer: Arc<ManualTimer>,
    keys: Arc<MemoryKeyStore>,
    /// How often it was opened again.
    opened: u64,
    dice: Dice,
    pair: Pair,
    seen: Seen,
    /// The peer's current nonce.
    theirs: Option<[u8; 32]>,
    /// The message that an honest peer would send next.
    theirs_next: &'static str,
    /// The peer's messages that this instance has yet to handle.
    coming: VecDeque<(&'static str, Value)>,
    /// What fails now: a table, or (empty) one call of the store.
    broken: Option<&'static str>,
    /// The runs whose reveal was sealed when a restart ended them.
    restarted: BTreeSet<String>,
    /// What happened, for a walk that fails.
    story: Vec<String>,
}

impl Walk {
    async fn new(label: &str) -> Self {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let keys = Arc::new(MemoryKeyStore::new());
        let (transport, mut incoming) =
            MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
        let (dir, node, group) = node_over(
            Arc::clone(&clock),
            Arc::clone(&timer),
            Arc::clone(&keys) as Arc<dyn KeyStore>,
            Arc::new(transport),
        );
        let relay = incoming_peer(&node, &mut incoming).await;
        write(&node, "DELETE FROM outbox");
        let gid = b64_decode(&group, "group_id").unwrap();
        let (them, instance) = joined_member(&node, &gid);
        with_member(&node, &group, &them, &format!("{instance:016x}"));
        let walk = Self {
            dir,
            open: Some(node),
            relay,
            clock,
            timer,
            keys,
            opened: 0,
            dice: Dice(Rng::for_test(label)),
            pair: Pair {
                group,
                gid,
                them,
                instance,
            },
            seen: Seen::default(),
            theirs: None,
            theirs_next: SAS_COMMIT,
            coming: VecDeque::new(),
            broken: None,
            restarted: BTreeSet::new(),
            story: vec![format!("seed {}, {label}", test_seed())],
        };
        walk.connected();
        walk
    }

    fn node(&self) -> &Memory {
        self.open.as_ref().unwrap()
    }

    /// Past the wait that a connection starts with.
    fn connected(&self) {
        held_since_now(self.node());
        self.clock.advance(Duration::from_secs(61));
    }

    /// The human's own step on the runs, which a failing store refuses.
    fn human(
        &self,
        op: impl FnOnce(&Human<'_>, &mut dyn Host, &mut Runs) -> Result<Json, RunError>,
    ) {
        let token = "human token";
        let human = HumanDigest::for_tests(token);
        let human = human.admit(token).unwrap();
        let done = self.node().transact(None, |t| {
            self.node().with_runs(t, Some(&self.pair.group), |h, runs| {
                match op(&human, h, runs) {
                    Ok(_) | Err(RunError::Refused(_)) => Ok(()),
                    Err(RunError::Failed(e)) => Err(e),
                }
            })
        });
        assert!(done.is_ok() || self.broken.is_some(), "{done:?}");
    }

    fn start(&self) {
        let (group, them) = (&self.pair.group, &self.pair.them);
        self.human(|human, h, runs| run::start(human, h, runs, group, them, None, false));
    }

    /// The human gives the last run up.
    fn give_up(&self) {
        let Some(run) = self.last_run() else { return };
        let group = &self.pair.group;
        self.human(|human, h, runs| run::cancel(human, h, runs, group, &run));
    }

    fn last_run(&self) -> Option<String> {
        let runs = self.node().sas_runs().lock().unwrap();
        runs.last_id_for_tests()
    }

    /// The peer starts: a commitment that answers this instance's last one,
    /// or none.
    fn they_commit(&mut self) {
        let theirs = self.dice.0.array::<32>().unwrap();
        self.theirs = Some(theirs);
        let answers = match self.dice.below(3) {
            0 => Value::Null,
            _ => json!(self.seen.ours),
        };
        let body = json!({"answers": answers, "commitment": self.their_commitment(),
            "epoch": 1, "peer": self.node().me()});
        self.coming.push_back((SAS_COMMIT, body));
    }

    fn their_commitment(&self) -> String {
        let pair = &self.pair;
        let theirs = self.theirs.as_ref().unwrap();
        let (me, them) = (self.node().me(), &pair.them);
        b64(&core_sas::commitment(
            &pair.gid,
            1,
            them,
            pair.instance,
            &me,
            theirs,
        ))
    }

    /// The peer does what an honest one would do next.
    fn they_take_their_turn(&mut self) {
        let next = match self.theirs_next {
            SAS_COMMIT => {
                self.they_commit();
                SAS_PAIR
            }
            kind if self.seen.ours.is_none() => kind,
            SAS_PAIR => {
                self.they_go_on(SAS_PAIR);
                SAS_REVEAL
            }
            _ => {
                self.they_go_on(SAS_REVEAL);
                SAS_COMMIT
            }
        };
        self.theirs_next = next;
    }

    /// The peer names this instance's commitment, reveals its own nonce (now
    /// and then a wrong one) or gives up.
    fn they_go_on(&mut self, kind: &'static str) {
        let (Some(theirs), Some(ours)) = (self.theirs, self.seen.ours.clone()) else {
            return;
        };
        let body = match kind {
            SAS_PAIR => json!({"answers": ours, "commitment": self.their_commitment(), "epoch": 1}),
            SAS_REVEAL => {
                let nonce = match self.dice.below(12) {
                    0 => self.dice.0.array::<32>().unwrap(),
                    _ => theirs,
                };
                json!({"answers": ours, "epoch": 1, "nonce": b64(&nonce)})
            }
            _ => json!({"commitment": self.their_commitment(), "epoch": 1}),
        };
        self.coming.push_back((kind, body));
    }

    /// The next of the peer's messages is handled. One that a failing store
    /// refuses comes again.
    fn deliver(&mut self) {
        let Some((kind, body)) = self.coming.front() else {
            return;
        };
        let (them, instance) = (&self.pair.them, format!("{:016x}", self.pair.instance));
        let inner = json!({"v": 0, "seq": 1, "sender": them, "instance_id": instance,
            "to": [self.node().me()], "hop": 0, "origin": "human", "kind": kind, "body": body});
        let event = json!({"type": "application", "epoch": 1,
            "sender": {"identity": them, "instance_id_hex": instance}});
        let handled = self.node().transact(None, |t| {
            let inner = inner.as_object().unwrap();
            self.node().sas_message(t, &self.pair.group, &event, inner)
        });
        assert!(handled.is_ok() || self.broken.is_some(), "{handled:?}");
        if handled.is_ok() {
            self.coming.pop_front();
        }
    }

    /// The outbox goes on. The relay answers each message: it takes it, or,
    /// one time in `one_in` (never for 0), refuses it.
    async fn outbox(&mut self, one_in: u64) {
        let Self {
            open,
            relay,
            dice,
            pair,
            seen,
            ..
        } = self;
        let node = open.as_ref().unwrap();
        let quiet = std::cell::Cell::new(0);
        let answers = async {
            loop {
                let frame = next(relay).await;
                if frame["t"] != "send" {
                    continue;
                }
                let id = frame["env"]["msg_id"].as_str().unwrap();
                if node.databases().unwrap().store().faults().ended() {
                    // Its seal is stored, and what followed ended the node:
                    // it is read once the node is opened again.
                    return;
                }
                seen.read(
                    pair,
                    node,
                    &format!("json_extract(payload, '$.msg_id') = '{id}'"),
                );
                let takes_it = one_in == 0 || dice.below(one_in) > 0;
                let answer = if takes_it {
                    json!({"t": "accepted", "msg_id": id})
                } else {
                    let code = ["epoch_conflict", "rate_limited", "bad_request"]
                        [usize::try_from(dice.below(3)).unwrap()];
                    json!({"t": "error", "msg_id": id, "code": code, "detail": "",
                        "current_epoch": 1})
                };
                say(relay, &answer);
                quiet.set(0);
            }
        };
        tokio::select! {
            _ = turn(node) => {}
            () = answers => {}
            // With nothing to send now, it waits for something new.
            () = async {
                while quiet.replace(quiet.get() + 1) < 200 {
                    tokio::task::yield_now().await;
                }
            } => {}
        }
        // The step after the seal may have failed.
        if !self.node().outcome_unknown() {
            self.sealed();
        }
    }

    /// The store starts to fail: a table for some time, one call, or a commit
    /// of which nobody can tell whether it was saved.
    fn breaks(&mut self) {
        let any = |n: u64| usize::try_from(self.dice.below(n)).unwrap();
        let databases = self.node().databases().unwrap();
        let faults = databases.store().faults();
        let table = match any(8) {
            0..4 => {
                let tables = ["events", "sas_sent", "sas_answered", "sas_warnings"];
                let table = tables[any(4)];
                write(
                    self.node(),
                    &format!("ALTER TABLE {table} RENAME TO {table}_off"),
                );
                table
            }
            4..7 => {
                faults.fail_some("", IOERR, any(60), 1);
                ""
            }
            _ => {
                faults.ask_after_commits();
                let commit = [COMMIT_LOST, COMMIT_UNREADABLE][any(2)];
                faults.fail_some(commit, IOERR, any(6), 1);
                ""
            }
        };
        self.story.push(format!("breaks {table:?}"));
        self.broken = Some(table);
    }

    fn heals(&mut self) {
        let Some(table) = self.broken.take() else {
            return;
        };
        self.node().databases().unwrap().store().faults().heal();
        if !table.is_empty() {
            write(
                self.node(),
                &format!("ALTER TABLE {table}_off RENAME TO {table}"),
            );
        }
    }

    /// The runs whose sealed reveal has no end yet that the human would hear
    /// of.
    fn unended(&self) -> Vec<String> {
        let ended = query(
            self.node(),
            "SELECT json_extract(data, '$.run') FROM events WHERE type = 'sas_code' \
             OR (type = 'sas_aborted' AND (json_extract(data, '$.warning') \
                 OR json_extract(data, '$.reason') = 'cancelled'))",
        );
        let ended: BTreeSet<_> = ended
            .into_iter()
            .map(|row| match &row[0] {
                SqlValue::Text(run) => run.clone(),
                other => panic!("{other:?}"),
            })
            .collect();
        let sealed = self.seen.revealed.keys();
        sealed
            .filter(|run| !ended.contains(*run) && !self.restarted.contains(*run))
            .cloned()
            .collect()
    }

    /// The node stops and is opened again, with nothing left in memory.
    async fn restarts(&mut self) {
        self.heals();
        let ended = self.open.take().unwrap();
        {
            let mut stopping = std::pin::pin!(ended.stop());
            loop {
                tokio::select! {
                    biased;
                    () = &mut stopping => break,
                    () = tokio::task::yield_now() => self.timer.advance(Duration::from_secs(1)),
                }
            }
        }
        drop(ended);
        self.opened += 1;
        let (transport, mut incoming) =
            MemoryTransport::new(|_| Err(TransportError::Request("none".into())));
        let node = open_at_seed(
            self.dir.path(),
            Arc::clone(&self.clock),
            Arc::clone(&self.timer),
            Arc::clone(&self.keys) as Arc<dyn KeyStore>,
            Arc::new(transport),
            |_| {},
            test_seed() ^ (self.opened << 32),
        )
        .unwrap();
        self.open = Some(node);
        // What it ended with may be a seal that nobody saw.
        self.sealed();
        self.restarted.extend(self.unended());
        self.node().sas_recover().unwrap();
        self.relay = incoming_peer(self.node(), &mut incoming).await;
        self.connected();
    }

    /// Sealed, whether it was sent or not.
    fn sealed(&mut self) {
        let (seen, node) = (&mut self.seen, self.open.as_ref().unwrap());
        let of = "json_extract(payload, '$.env') IS NOT NULL";
        seen.read(&self.pair, node, of);
    }

    async fn step(&mut self) {
        let (choice, name) = match self.dice.below(100) {
            0..8 => (0, "start"),
            8..28 => (12, "they go on"),
            28..30 => (1, "they commit"),
            30..32 => (2, "they name"),
            32..35 => (3, "they reveal"),
            35..37 => (4, "they give up"),
            37..59 => (5, "deliver"),
            59..81 => (6, "outbox"),
            81..83 => (7, "give up"),
            83..87 => (8, "time passes"),
            87..92 => (9, "break"),
            92..98 => (10, "heal"),
            _ => (11, "restart"),
        };
        self.story.push(name.into());
        match choice {
            0 => self.start(),
            1 => self.they_commit(),
            2 => self.they_go_on(SAS_PAIR),
            3 => self.they_go_on(SAS_REVEAL),
            4 => self.they_go_on(SAS_CANCEL),
            5 => self.deliver(),
            6 => self.outbox(12).await,
            7 => self.give_up(),
            8 => {
                self.clock
                    .advance(Duration::from_secs(1 + self.dice.below(90)));
                let stepped = self.node().sas_step();
                assert!(stepped.is_ok() || self.broken.is_some(), "{stepped:?}");
            }
            9 if self.broken.is_none() => self.breaks(),
            10 => self.heals(),
            11 => self.restarts().await,
            12 => self.they_take_their_turn(),
            _ => {}
        }
        if self.node().outcome_unknown() {
            // Its host opens it again.
            self.story.push("ended".into());
            self.restarts().await;
        }
        self.holds();
    }

    fn holds(&self) {
        for (run, commitment) in &self.seen.revealed {
            assert!(
                !self.seen.cancelled.contains(commitment),
                "{run} is revealed and cancelled: {:?}",
                self.story
            );
        }
    }

    /// The store works again, and every message is handled: then the runs
    /// time out.
    async fn ends(&mut self) {
        self.heals();
        while !self.coming.is_empty() {
            self.deliver();
        }
        for _ in 0..12 {
            self.outbox(0).await;
            self.clock.advance(Duration::from_secs(60));
            self.node().sas_step().unwrap();
        }
        self.holds();
        let unended = self.unended();
        assert!(unended.is_empty(), "{unended:?}: {:?}", self.story);
    }
}

/// `PROPTEST_CASES` is how many walks to take, by default one for each of these
/// tests, which share them.
macro_rules! a_sealed_reveal_always_has_an_end {
    ($($name:ident: $first:literal,)*) => {
        const SHARES: usize = [$($first),*].len();

        $(#[tokio::test]
        async fn $name() {
            let walks = std::env::var("PROPTEST_CASES").ok();
            let walks = walks.and_then(|n| n.parse().ok()).unwrap_or(SHARES);
            for round in ($first..walks).step_by(SHARES) {
                takes_a_walk(round).await;
            }
        })*
    };
}

a_sealed_reveal_always_has_an_end! {
    a_sealed_reveal_always_has_an_end_0: 0,
    a_sealed_reveal_always_has_an_end_1: 1,
    a_sealed_reveal_always_has_an_end_2: 2,
    a_sealed_reveal_always_has_an_end_3: 3,
}

async fn takes_a_walk(round: usize) {
    let mut walk = Walk::new(&format!("node/sas/walk/{round}")).await;
    // Shown if the walk fails or is stopped for taking too long.
    eprintln!("seed {}, walk {round}", test_seed());
    for _ in 0..STEPS {
        walk.step().await;
    }
    walk.ends().await;
    let events = |of: &str| {
        let sql = format!("SELECT 1 FROM events WHERE type = {of}");
        query(walk.node(), &sql).len()
    };
    eprintln!(
        "{} reveals, {} codes, {} warnings, {} ended by a restart, {} cancels",
        walk.seen.revealed.len(),
        events("'sas_code'"),
        events("'sas_aborted' AND json_extract(data, '$.warning')"),
        walk.restarted.len(),
        walk.seen.cancelled.len(),
    );
}
