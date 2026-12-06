//! The daemon's safety policy as the node builds it ([`Safety::new`]): it
//! decides with each group's own settings and its one rate limiter.

use std::sync::{Arc, Mutex};

use agentconnect_core::clock::FakeClock;
use serde_json::{Map, Value, json};

use super::*;
use crate::policy::Verdict;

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
        Box::new(move |group_id| {
            if group_id == "broken" {
                return Err(Stop::Transient);
            }
            Ok(if group_id.starts_with('g') {
                overrides_of(&overrides)
            } else {
                Map::new()
            })
        }),
        Box::new(move |group_id| {
            (tier && group_id == "g").then(|| crate::tier::restricted_limits(None).unwrap())
        }),
        Box::new(move |r| {
            asked.lock().unwrap().push(r.group_id.to_owned());
            Some(Decision {
                verdict: Verdict::HoldForApproval,
                reason: "require_approval".into(),
            })
        }),
        // A spent tier budget in `g-spent`; the store fails in `g-broken`.
        Box::new(|m| match m.group_id() {
            "g-spent" => Ok(false),
            "g-broken" => Err(Stop::Transient),
            _ => Ok(true),
        }),
    )
}

#[test]
fn a_group_is_decided_on_its_own_settings() {
    let s = safety(json!({"max_message_bytes": 2048}), false, Arc::default());
    let big = s.clear(&outbound("g", "a2a.message", 5000)).unwrap();
    assert_eq!(
        (big.decision().verdict, big.decision().reason.as_str()),
        (Verdict::Drop, "too_large")
    );
    let other = s.clear(&outbound("h", "a2a.message", 5000)).unwrap();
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
    let held = s.clear(&outbound("g", "a2a.message", 40)).unwrap();
    assert_eq!(held.decision().verdict, Verdict::HoldForApproval);
    let free = s.clear(&outbound("h", "a2a.message", 40)).unwrap();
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
            s.clear(&outbound("g", "a2a.message", 40))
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
        s.settings("g").unwrap(),
        crate::tier::clamp_settings(&Settings::default(), &limits)
    );
    assert_eq!(s.settings("h").unwrap(), Settings::default());
    assert_ne!(s.settings("g").unwrap(), s.settings("h").unwrap());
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
        assert_eq!(s.clear(&m).unwrap().decision(), &want, "{m:?}");
    }
}

#[test]
fn a_store_failure_decides_nothing() {
    let s = safety(json!({}), false, Arc::default());
    assert_eq!(
        s.clear(&outbound("broken", "a2a.message", 40)).unwrap_err(),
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
    let refused = s.clear(&outbound("g", "a2a.message", 40)).unwrap_err();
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
    let spent = s.clear(&outbound("g-spent", "a2a.message", 40)).unwrap();
    assert_eq!(
        (spent.decision().verdict, spent.decision().reason.as_str()),
        (Verdict::Drop, "tier_budget")
    );
    assert!(asked.lock().unwrap().is_empty());
    let held = s.clear(&outbound("g", "a2a.message", 40)).unwrap();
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
        s.clear(&outbound("g-broken", "a2a.message", 40))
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
        card_changed: false,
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
        Box::new(|_| Ok(Map::new())),
        Box::new(|_| None),
        Box::new(|_| None),
        Box::new(move |m| {
            *asked.lock().unwrap() += 1;
            Ok(m.group_id() != "g-spent")
        }),
    )
}

#[test]
fn a_message_claiming_it_was_admitted_is_still_budgeted() {
    let s = counting(Arc::default());
    let mut m = received("g-spent", "hi");
    m.admitted = true;
    let d = s.inbound(&m, "d1", None, &mut || false).unwrap();
    assert_eq!(
        (d.verdict, d.reason.as_str()),
        (Verdict::Drop, "tier_budget")
    );
}

fn token(s: &Safety, m: &Inbound) -> Admitted {
    token_for(s, m, "d1")
}

fn token_for(s: &Safety, m: &Inbound, delivery: &str) -> Admitted {
    let Admission::Admitted(token) = s.admit(m, delivery, &mut || false).unwrap() else {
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
        .inbound(&received("g-spent", "hi"), "d1", Some(t), &mut || false)
        .unwrap();
    assert_eq!(
        (d.verdict, d.reason.as_str()),
        (Verdict::Drop, "tier_budget")
    );
    // The same group's, other content: budgeted again.
    let t = token(&s, &received("g", "hi"));
    s.inbound(&received("g", "another"), "d1", Some(t), &mut || false)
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
        let Admission::Admitted(t) = s.admit(&m, &delivery, &mut || false).unwrap() else {
            continue;
        };
        let d = s.inbound(&m, &delivery, Some(t), &mut || false).unwrap();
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
    s.inbound(&m, "d2", Some(t), &mut || false).unwrap();
    assert_eq!(*counted.lock().unwrap(), 2);
}

#[test]
fn its_own_admission_counts_a_message_once() {
    let counted = Arc::new(Mutex::new(0));
    let s = counting(counted.clone());
    let m = received("g", "hi");
    let t = token(&s, &m);
    let d = s.inbound(&m, "d1", Some(t), &mut || false).unwrap();
    assert_eq!(d.verdict, Verdict::Deliver);
    assert_eq!(*counted.lock().unwrap(), 1);
    // A refused one gets no token.
    assert!(matches!(
        s.admit(&received("g-spent", "hi"), "d1", &mut || false)
            .unwrap(),
        Admission::Refused(d) if d.reason == "tier_budget"
    ));
}
