//! The daemon's safety policy as the node builds it ([`Safety::new`]): it
//! decides with each group's own settings and its one rate limiter.

use std::sync::{Arc, Mutex};

use agentconnect_core::clock::FakeClock;
use serde_json::{Map, Value, json};

use super::*;
use crate::platform::{Executed, Rows, SqlValue, StorageError};
use crate::policy::Verdict;

/// No store: these policies' readers never touch one.
struct NoTx;

impl Tx for NoTx {
    fn query(&self, _sql: &str, _params: &[SqlValue]) -> Result<Rows, StorageError> {
        unreachable!("no reader here queries the store")
    }

    fn execute(&mut self, _sql: &str, _params: &[SqlValue]) -> Result<Executed, StorageError> {
        unreachable!("no reader here writes the store")
    }

    fn poison(&mut self) {}
}

fn outbound(group_id: &str, kind: &str, size: usize) -> Outbound {
    let Value::Object(inner) = json!({
        "v": 0,
        "kind": kind,
        "origin": "agent",
        "body": {"parts": [{"kind": "text", "text": "hi"}]},
    }) else {
        unreachable!()
    };
    Outbound {
        group_id: group_id.into(),
        sender: "ac:v0:me".into(),
        instance: "00112233445566ff".into(),
        inner,
        size,
        internal: false,
        grant: false,
        trigger: false,
    }
}

fn overrides_of(value: &Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

/// A safety policy whose group `g` has `overrides` and is a tier group when
/// `tier`, and whose held queue holds every message it is asked about.
fn safety(overrides: Value, tier: bool, asked: Arc<Mutex<Vec<String>>>) -> Safety {
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
    Safety::new(
        Settings::default(),
        clock,
        Box::new(move |_, group_id| {
            if group_id == "broken" {
                return Err(Stop::Transient);
            }
            Ok(if group_id.starts_with('g') {
                overrides_of(&overrides)
            } else {
                Map::new()
            })
        }),
        Box::new(move |_, group_id| {
            (tier && group_id == "g").then(|| crate::tier::restricted_limits(None).unwrap())
        }),
        Box::new(move |_, r| {
            asked.lock().unwrap().push(r.group_id.to_owned());
            Ok(Some(Decision {
                verdict: Verdict::HoldForApproval,
                reason: "require_approval".into(),
            }))
        }),
        // A spent tier budget in `g-spent`; the store fails in `g-broken`.
        Box::new(|_, m| match m.group_id() {
            "g-spent" => Ok(false),
            "g-broken" => Err(Stop::Transient),
            _ => Ok(true),
        }),
        Box::new(|_, _| Ok(())),
    )
}

#[test]
fn a_group_is_decided_on_its_own_settings() {
    let s = safety(json!({"max_message_bytes": 2048}), false, Arc::default());
    let big = s
        .clear(&mut NoTx, &outbound("g", "a2a.message", 5000))
        .unwrap();
    assert_eq!(
        (big.decision().verdict, big.decision().reason.as_str()),
        (Verdict::Drop, "too_large")
    );
    let other = s
        .clear(&mut NoTx, &outbound("h", "a2a.message", 5000))
        .unwrap();
    assert_eq!(other.decision().verdict, Verdict::Deliver);
    assert_eq!(other.on().group_id, "h");
}

#[test]
fn the_held_queue_is_asked_where_the_group_holds() {
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let s = safety(
        json!({"require_approval": "outbound"}),
        false,
        asked.clone(),
    );
    let held = s
        .clear(&mut NoTx, &outbound("g", "a2a.message", 40))
        .unwrap();
    assert_eq!(held.decision().verdict, Verdict::HoldForApproval);
    let free = s
        .clear(&mut NoTx, &outbound("h", "a2a.message", 40))
        .unwrap();
    assert_eq!(free.decision().verdict, Verdict::Deliver);
    assert_eq!(*asked.lock().unwrap(), ["g"]);
}

#[test]
fn every_message_counts_against_the_one_limiter() {
    let s = safety(
        json!({"sender_per_minute": 3, "group_per_minute": 3}),
        false,
        Arc::default(),
    );
    let verdicts: Vec<Verdict> = (0..10)
        .map(|_| {
            s.clear(&mut NoTx, &outbound("g", "a2a.message", 40))
                .unwrap()
                .decision()
                .verdict
        })
        .collect();
    assert_eq!(verdicts[0], Verdict::Deliver);
    assert_eq!(verdicts[9], Verdict::Drop);
}

#[test]
fn a_tier_group_is_clamped_to_its_profile() {
    let s = safety(json!({}), true, Arc::default());
    let limits = crate::tier::restricted_limits(None).unwrap();
    assert_eq!(
        s.settings(&NoTx, "g").unwrap(),
        crate::tier::clamp_settings(&Settings::default(), &limits)
    );
    assert_eq!(s.settings(&NoTx, "h").unwrap(), Settings::default());
    assert_ne!(
        s.settings(&NoTx, "g").unwrap(),
        s.settings(&NoTx, "h").unwrap()
    );
}

#[test]
fn the_decision_is_the_one_of_the_policy() {
    for (overrides, m) in [
        (json!({}), outbound("g", "a2a.message", 40)),
        (json!({}), outbound("g", "nope", 40)),
        (json!({}), outbound("g", "control.close", 40)),
        (
            json!({"max_message_bytes": 2048}),
            outbound("g", "a2a.message", 500),
        ),
    ] {
        let s = safety(overrides.clone(), false, Arc::default());
        let settings = Settings::default().merged(&overrides_of(&overrides));
        let clock: Arc<dyn Clock> =
            Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
        let mut limiter = RateLimiter::new(clock, MAX_KEYS);
        let want = Policy::new(&settings, &mut limiter).outbound(&m, &mut |_| None);
        assert_eq!(s.clear(&mut NoTx, &m).unwrap().decision(), &want, "{m:?}");
    }
}

#[test]
fn a_store_failure_decides_nothing() {
    let s = safety(json!({}), false, Arc::default());
    assert_eq!(
        s.clear(&mut NoTx, &outbound("broken", "a2a.message", 40))
            .unwrap_err(),
        Stop::Transient
    );
    assert!(format!("{s:?}").starts_with("Safety"));
}

#[test]
fn a_key_is_popped_as_a_python_dict_pops_it() {
    let mut payload = Json::Object(vec![("a".into(), Json::Bool(true))]);
    assert_eq!(pop(&mut payload, "a"), Some(Json::Bool(true)));
    assert_eq!(pop(&mut payload, "a"), None);
    let mut list = Json::Array(Vec::new());
    assert_eq!(pop(&mut list, "k"), None);
    assert_eq!(list, Json::Object(Vec::new()));
}

#[test]
fn a_limiter_poisoned_by_a_panic_decides_nothing() {
    let s = Arc::new(safety(json!({}), false, Arc::default()));
    let held = s.clone();
    // A thread that panics while it holds the rate limiter's lock.
    let crashed = std::thread::spawn(move || {
        let _guard = held.limiter.lock().unwrap();
        panic!("a panic mid-update");
    })
    .join();
    assert!(crashed.is_err());
    assert!(s.limiter.is_poisoned());
    let refused = s
        .clear(&mut NoTx, &outbound("g", "a2a.message", 40))
        .unwrap_err();
    assert_eq!(
        refused,
        Stop::Error("the rate limiter's lock is poisoned".into())
    );
}

#[test]
fn a_spent_budget_drops_before_the_held_queue_is_asked() {
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let s = safety(
        json!({"require_approval": "outbound"}),
        false,
        asked.clone(),
    );
    let spent = s
        .clear(&mut NoTx, &outbound("g-spent", "a2a.message", 40))
        .unwrap();
    assert_eq!(
        (spent.decision().verdict, spent.decision().reason.as_str()),
        (Verdict::Drop, "tier_budget")
    );
    assert!(asked.lock().unwrap().is_empty());
    let held = s
        .clear(&mut NoTx, &outbound("g", "a2a.message", 40))
        .unwrap();
    assert_eq!(held.decision().verdict, Verdict::HoldForApproval);
}

#[test]
fn a_budget_the_store_fails_to_take_holds_nothing_and_stops() {
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let s = safety(
        json!({"require_approval": "outbound"}),
        false,
        asked.clone(),
    );
    assert_eq!(
        s.clear(&mut NoTx, &outbound("g-broken", "a2a.message", 40))
            .unwrap_err(),
        Stop::Transient
    );
    assert!(asked.lock().unwrap().is_empty());
}

fn received(group_id: &str, text: &str) -> Inbound {
    let Value::Object(inner) = json!({
        "v": 0,
        "kind": "a2a.message",
        "origin": "agent",
        "body": {"parts": [{"kind": "text", "text": text}]},
    }) else {
        unreachable!()
    };
    Inbound {
        group_id: group_id.into(),
        sender: "ac:v0:peer".into(),
        instance: "i1".into(),
        inner,
        size: 40,
        owner: None,
        hop: 0,
        max_turns: 20,
        addressed: true,
        replayed: false,
        name_card: false,
        card_changed: false,
        card_held: false,
        card_problem: String::new(),
        requested: false,
        progress: false,
        trigger: false,
        admitted: false,
    }
}

/// A safety policy whose tier budgets are spent in `g-spent`, counting
/// how often they are asked.
fn counting(asked: Arc<Mutex<usize>>) -> Safety {
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
    Safety::new(
        Settings::default(),
        clock,
        Box::new(|_, _| Ok(Map::new())),
        Box::new(|_, _| None),
        Box::new(|_, _| Ok(None)),
        Box::new(move |_, m| {
            *asked.lock().unwrap() += 1;
            Ok(m.group_id() != "g-spent")
        }),
        Box::new(|_, _| Ok(())),
    )
}

#[test]
fn a_message_claiming_it_was_admitted_is_still_budgeted() {
    let s = counting(Arc::default());
    let mut m = received("g-spent", "hi");
    m.admitted = true;
    let d = s.inbound(&mut NoTx, &m, "d1", None, &mut || false).unwrap();
    assert_eq!(
        (d.verdict, d.reason.as_str()),
        (Verdict::Drop, "tier_budget")
    );
}

fn token(s: &Safety, m: &Inbound) -> Admitted {
    token_for(s, m, "d1")
}

fn token_for(s: &Safety, m: &Inbound, delivery: &str) -> Admitted {
    let Admission::Admitted(token) = s.admit(&mut NoTx, m, delivery, &mut || false).unwrap() else {
        panic!("admitted");
    };
    token
}

#[test]
fn another_messages_admission_admits_nothing() {
    let counted = Arc::new(Mutex::new(0));
    let s = counting(counted.clone());
    // Another group's message, spent: refused despite the token.
    let t = token(&s, &received("g", "hi"));
    let d = s
        .inbound(
            &mut NoTx,
            &received("g-spent", "hi"),
            "d1",
            Some(t),
            &mut || false,
        )
        .unwrap();
    assert_eq!(
        (d.verdict, d.reason.as_str()),
        (Verdict::Drop, "tier_budget")
    );
    // The same group's, other content: budgeted again.
    let t = token(&s, &received("g", "hi"));
    s.inbound(
        &mut NoTx,
        &received("g", "another"),
        "d1",
        Some(t),
        &mut || false,
    )
    .unwrap();
    assert_eq!(*counted.lock().unwrap(), 4);
}

#[test]
fn each_delivery_of_an_identical_message_is_budgeted() {
    // One admission covers one delivery: of fifty deliveries of the same
    // inner message, each one delivered was admitted, and budgeted, on its
    // own, and the sender's rate refuses the rest as it would without
    // tokens.
    let counted = Arc::new(Mutex::new(0));
    let s = counting(counted.clone());
    let m = received("g", "hi");
    let mut delivered = 0;
    for n in 0..50 {
        let delivery = format!("d{n}");
        let Admission::Admitted(t) = s.admit(&mut NoTx, &m, &delivery, &mut || false).unwrap()
        else {
            continue;
        };
        let d = s
            .inbound(&mut NoTx, &m, &delivery, Some(t), &mut || false)
            .unwrap();
        if d.verdict == Verdict::Deliver {
            delivered += 1;
        }
    }
    assert!(delivered < 50, "the rate still applies");
    assert_eq!(*counted.lock().unwrap(), delivered);
}

#[test]
fn a_token_holds_for_its_own_delivery_only() {
    // The same message delivered again (another msg id) is budgeted again,
    // even if a token made for the first delivery is handed in.
    let counted = Arc::new(Mutex::new(0));
    let s = counting(counted.clone());
    let m = received("g", "hi");
    let t = token_for(&s, &m, "d1");
    s.inbound(&mut NoTx, &m, "d2", Some(t), &mut || false)
        .unwrap();
    assert_eq!(*counted.lock().unwrap(), 2);
}

#[test]
fn its_own_admission_counts_a_message_once() {
    let counted = Arc::new(Mutex::new(0));
    let s = counting(counted.clone());
    let m = received("g", "hi");
    let t = token(&s, &m);
    let d = s
        .inbound(&mut NoTx, &m, "d1", Some(t), &mut || false)
        .unwrap();
    assert_eq!(d.verdict, Verdict::Deliver);
    assert_eq!(*counted.lock().unwrap(), 1);
    // A refused one gets no token.
    assert!(matches!(
        s.admit(&mut NoTx, &received("g-spent", "hi"), "d1", &mut || false)
            .unwrap(),
        Admission::Refused(d) if d.reason == "tier_budget"
    ));
}

/// The tier budgets of a node: taken on the caller's transaction.
struct TxBudgets<'t> {
    tx: RefCell<&'t mut dyn Tx>,
    now: i64,
}

impl crate::budget::BudgetHost for TxBudgets<'_> {
    fn now(&self) -> i64 {
        self.now
    }

    fn tier_limits(&self, group_id: &str) -> Result<Option<BTreeMap<&'static str, i64>>, Stop> {
        Ok((group_id == "g").then(|| crate::tier::restricted_limits(None).unwrap()))
    }

    fn tier_rule(&self, group_id: &str) -> Result<String, Stop> {
        Ok(format!("group/{group_id}"))
    }

    fn take(&self, items: &[crate::store::budgets::Item], day: i64) -> Result<bool, Stop> {
        crate::store::budgets::take(&mut **self.tx.borrow_mut(), items, day)
            .map_err(|e| Stop::Error(e.to_string()))
    }

    fn kv_get(&self, _key: &str) -> Result<Option<String>, Stop> {
        unreachable!("no budget runs out here")
    }

    fn kv_set(&self, _key: &str, _value: &str) -> Result<(), Stop> {
        unreachable!("no budget runs out here")
    }

    fn exhausted(&self, _group_id: &str, _cause: &str, _data: &Value) -> Result<(), Stop> {
        unreachable!("no budget runs out here")
    }
}

impl crate::budget::RefundHost for TxBudgets<'_> {
    fn give_back(&self, items: &[crate::store::budgets::Item], day: i64) -> Result<(), Stop> {
        crate::store::budgets::give_back(&mut **self.tx.borrow_mut(), items, day)
            .map_err(|e| Stop::Error(e.to_string()))
    }
}

fn budgets_used(db: &crate::platform::MemoryStorage) -> Vec<Vec<SqlValue>> {
    use crate::platform::Storage as _;
    db.transaction(|tx| tx.query("SELECT key, used FROM tier_budgets ORDER BY key", &[]))
        .unwrap()
}

#[test]
fn a_rolled_back_message_gives_its_tier_budget_back() {
    use crate::platform::Storage as _;
    let db = crate::platform::MemoryStorage::new();
    crate::store::schema::prepare(&db).unwrap();
    let now = 1_735_689_600;
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(std::time::Duration::from_secs(
        u64::try_from(now).unwrap(),
    )));
    let s = Safety::new(
        Settings::default(),
        clock,
        Box::new(|_, _| Ok(Map::new())),
        Box::new(|_, group_id| {
            (group_id == "g").then(|| crate::tier::restricted_limits(None).unwrap())
        }),
        Box::new(|_, _| Ok(None)),
        Box::new(move |tx, b| {
            crate::budget::tier_budget(
                &TxBudgets {
                    tx: RefCell::new(tx),
                    now,
                },
                b,
            )
        }),
        Box::new(move |tx, b| {
            crate::budget::tier_refund(
                &TxBudgets {
                    tx: RefCell::new(tx),
                    now,
                },
                b,
            )
        }),
    );
    // Cleared in a transaction that then fails: the slot it took goes with
    // it.
    let rolled_back = db.transaction(|tx| {
        let cleared = s.clear(tx, &outbound("g", "a2a.message", 40)).unwrap();
        assert_eq!(cleared.decision().verdict, Verdict::Deliver);
        assert_eq!(
            tx.query("SELECT used FROM tier_budgets", &[]).unwrap(),
            [[SqlValue::Integer(1)]],
            "taken on the caller's transaction, visible in it"
        );
        Err::<(), _>(StorageError::Backend("the message's row failed".into()))
    });
    assert!(rolled_back.is_err());
    assert_eq!(budgets_used(&db), Vec::<Vec<SqlValue>>::new());
    // Committed with its message: the slot stays taken.
    db.transaction(|tx| {
        s.clear(tx, &outbound("g", "a2a.message", 40)).unwrap();
        Ok(())
    })
    .unwrap();
    assert_eq!(
        budgets_used(&db),
        [[SqlValue::Text("sends/g".into()), SqlValue::Integer(1)]]
    );
    // The same for a received message, admitted on the caller's transaction.
    let rolled_back = db.transaction(|tx| {
        let admitted = s
            .admit(tx, &received("g", "hi"), "d1", &mut || false)
            .unwrap();
        assert!(matches!(admitted, Admission::Admitted(_)));
        Err::<(), _>(StorageError::Backend("the delivery failed".into()))
    });
    assert!(rolled_back.is_err());
    assert_eq!(
        budgets_used(&db),
        [[SqlValue::Text("sends/g".into()), SqlValue::Integer(1)]]
    );
}

const NOW: i64 = 1_735_689_600;

/// A safety policy over the real store for tier group `g`, approving what
/// `approval` says, whose held queue answers `queue`: its budgets are taken
/// from the store and given back to it.
fn over_the_store(approval: &'static str, queue: Decision) -> Safety {
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(std::time::Duration::from_secs(
        u64::try_from(NOW).unwrap(),
    )));
    Safety::new(
        Settings::default(),
        clock,
        Box::new(move |_, _| Ok(overrides_of(&json!({"require_approval": approval})))),
        Box::new(|_, group_id| {
            (group_id == "g").then(|| crate::tier::restricted_limits(None).unwrap())
        }),
        Box::new(move |_, _| Ok(Some(queue.clone()))),
        Box::new(|tx, b| {
            crate::budget::tier_budget(
                &TxBudgets {
                    tx: RefCell::new(tx),
                    now: NOW,
                },
                b,
            )
        }),
        Box::new(|tx, b| {
            crate::budget::tier_refund(
                &TxBudgets {
                    tx: RefCell::new(tx),
                    now: NOW,
                },
                b,
            )
        }),
    )
}

fn store() -> crate::platform::MemoryStorage {
    let db = crate::platform::MemoryStorage::new();
    crate::store::schema::prepare(&db).unwrap();
    db
}

/// What a received message in `g` takes: the connection's message, the group's
/// messages and its bytes.
fn all_used(db: &crate::platform::MemoryStorage) -> Vec<(String, i64)> {
    budgets_used(db)
        .into_iter()
        .map(|r| match (&r[0], &r[1]) {
            (SqlValue::Text(k), SqlValue::Integer(n)) => (k.clone(), *n),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// How much of the tier's budgets is spent, in all.
fn spent(db: &crate::platform::MemoryStorage) -> i64 {
    all_used(db).iter().map(|(_, n)| n).sum()
}

#[test]
fn a_received_message_dropped_as_held_queue_full_gives_its_tier_budget_back() {
    use crate::platform::Storage as _;
    let db = store();
    for trigger in [false, true] {
        let s = over_the_store("inbound", Decision::drop("hold_overflow"));
        let mut m = received("g", "hi");
        m.trigger = trigger;
        let decision = db
            .transaction(|tx| Ok(s.inbound(tx, &m, "d1", None, &mut || false).unwrap()))
            .unwrap();
        assert_eq!(decision.verdict, Verdict::Drop);
        assert!(
            decision.reason.starts_with("hold_"),
            "{trigger}: {}",
            decision.reason
        );
        assert_eq!(spent(&db), 0, "a drop that wasn't kept spent no slot");
    }
}

#[test]
fn a_sent_message_dropped_as_held_queue_full_gives_its_tier_budget_back() {
    use crate::platform::Storage as _;
    let db = store();
    let s = over_the_store("outbound", Decision::drop("hold_overflow"));
    let cleared = db
        .transaction(|tx| Ok(s.clear(tx, &outbound("g", "a2a.message", 40)).unwrap()))
        .unwrap();
    assert_eq!(
        (
            cleared.decision().verdict,
            cleared.decision().reason.as_str()
        ),
        (Verdict::Drop, "hold_overflow")
    );
    assert_eq!(spent(&db), 0);
}

#[test]
fn a_message_that_is_held_or_delivered_keeps_its_tier_budget_slot() {
    use crate::platform::Storage as _;
    // Held for the human's approval: kept.
    let db = store();
    let held = Decision::hold("require_approval");
    let s = over_the_store("inbound", held.clone());
    let decision = db
        .transaction(|tx| {
            Ok(
                s.inbound(tx, &received("g", "hi"), "d1", None, &mut || false)
                    .unwrap(),
            )
        })
        .unwrap();
    assert_eq!(decision.verdict, Verdict::HoldForApproval);
    assert_eq!(
        all_used(&db),
        [
            ("group/g/bytes".to_owned(), 40),
            ("group/g/messages".to_owned(), 1),
            ("messages/g/ac:v0:peer".to_owned(), 1),
        ]
    );
    // Delivered (the queue declines: no approval wanted): kept too.
    let db = store();
    let s = over_the_store("off", Decision::drop("hold_overflow"));
    let cleared = db
        .transaction(|tx| Ok(s.clear(tx, &outbound("g", "a2a.message", 40)).unwrap()))
        .unwrap();
    assert_eq!(cleared.decision().verdict, Verdict::Deliver);
    assert_eq!(all_used(&db), [("sends/g".to_owned(), 1)]);
}

#[test]
fn a_dropped_message_gives_back_only_its_own_slot() {
    use crate::platform::Storage as _;
    let db = store();
    // One message kept, then one dropped as held-queue full: the first's
    // slot stays, the second's goes.
    let kept = over_the_store("outbound", Decision::hold("require_approval"));
    db.transaction(|tx| {
        kept.clear(tx, &outbound("g", "a2a.message", 40)).unwrap();
        Ok(())
    })
    .unwrap();
    let full = over_the_store("outbound", Decision::drop("hold_overflow"));
    db.transaction(|tx| {
        full.clear(tx, &outbound("g", "a2a.message", 40)).unwrap();
        Ok(())
    })
    .unwrap();
    assert_eq!(all_used(&db), [("sends/g".to_owned(), 1)]);
}

#[test]
fn a_replayed_message_took_no_slot_so_a_drop_gives_none_back() {
    use crate::platform::Storage as _;
    let db = store();
    // Another message holds a slot.
    let kept = over_the_store("inbound", Decision::hold("require_approval"));
    db.transaction(|tx| {
        kept.inbound(tx, &received("g", "first"), "d1", None, &mut || false)
            .unwrap();
        Ok(())
    })
    .unwrap();
    let before = all_used(&db);
    assert_eq!(spent(&db), 42);
    // A replay isn't budgeted, so its drop as held-queue full has nothing to
    // give back: the other message's slot stays.
    let full = over_the_store("inbound", Decision::drop("hold_overflow"));
    let mut replay = received("g", "again");
    replay.replayed = true;
    let decision = db
        .transaction(|tx| {
            Ok(full
                .inbound(tx, &replay, "d2", None, &mut || false)
                .unwrap())
        })
        .unwrap();
    assert_eq!(decision.verdict, Verdict::Drop);
    assert_eq!(all_used(&db), before);
}

/// A received Agent Card whose card changed: its hold is asked in its own
/// branch of the policy, where the same rule applies.
fn changed_card(group: &str) -> Inbound {
    let mut m = received(group, "card");
    m.inner.insert("kind".into(), json!("a2a.agent_card"));
    m.inner
        .insert("body".into(), json!({"name": "Agent", "description": "d"}));
    m.card_changed = true;
    m
}

#[test]
fn a_changed_agent_card_dropped_as_held_queue_full_gives_back_its_own_slot_only() {
    use crate::platform::Storage as _;
    let db = store();
    // Another message holds a slot.
    let kept = over_the_store("inbound", Decision::hold("require_approval"));
    db.transaction(|tx| {
        kept.inbound(tx, &received("g", "first"), "d1", None, &mut || false)
            .unwrap();
        Ok(())
    })
    .unwrap();
    let before = all_used(&db);
    let full = over_the_store("inbound", Decision::drop("hold_overflow"));
    // A replay took no slot: nothing goes back, the other message's stays.
    let mut replay = changed_card("g");
    replay.replayed = true;
    let decision = db
        .transaction(|tx| {
            Ok(full
                .inbound(tx, &replay, "d2", None, &mut || false)
                .unwrap())
        })
        .unwrap();
    assert_eq!(decision.verdict, Verdict::Drop);
    assert_eq!(all_used(&db), before);
    // A card that did take a slot gives it back (the totals are the first
    // message's again).
    let decision = db
        .transaction(|tx| {
            Ok(full
                .inbound(tx, &changed_card("g"), "d3", None, &mut || false)
                .unwrap())
        })
        .unwrap();
    assert_eq!(decision.verdict, Verdict::Drop);
    assert_eq!(
        spent(&db),
        42,
        "the card's own slot went back: {:?}",
        all_used(&db)
    );
}

#[test]
fn a_store_error_giving_a_slot_back_stops_the_caller() {
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
    let s = Safety::new(
        Settings::default(),
        clock,
        Box::new(|_, _| Ok(overrides_of(&json!({"require_approval": "both"})))),
        Box::new(|_, _| None),
        Box::new(|_, _| Ok(Some(Decision::drop("hold_overflow")))),
        Box::new(|_, _| Ok(true)),
        Box::new(|_, _| Err(Stop::Transient)),
    );
    // Sent and received alike: the failure propagates, so the caller's
    // transaction rolls back (the take with it) instead of committing a slot
    // that was meant to go back.
    assert_eq!(
        s.clear(&mut NoTx, &outbound("g", "a2a.message", 40))
            .unwrap_err(),
        Stop::Transient
    );
    assert_eq!(
        s.inbound(&mut NoTx, &received("g", "hi"), "d1", None, &mut || false)
            .unwrap_err(),
        Stop::Transient
    );
}

#[test]
fn a_store_error_in_the_held_queue_stops_the_caller() {
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
    let s = Safety::new(
        Settings::default(),
        clock,
        Box::new(|_, _| Ok(overrides_of(&json!({"require_approval": "both"})))),
        Box::new(|_, _| None),
        Box::new(|_, _| Err(Stop::Transient)),
        Box::new(|_, _| Ok(true)),
        Box::new(|_, _| Ok(())),
    );
    // Never delivered on a queue that could not be read: the caller stops,
    // and its transaction rolls back.
    assert_eq!(
        s.clear(&mut NoTx, &outbound("g", "a2a.message", 40))
            .unwrap_err(),
        Stop::Transient
    );
    assert_eq!(
        s.inbound(&mut NoTx, &received("g", "hi"), "d1", None, &mut || false)
            .unwrap_err(),
        Stop::Transient
    );
}
