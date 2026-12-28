//! Each limit, one second before it and at it.

use super::*;

const T: i64 = 1_800_000_000;
// Written out, not taken from the module: these are the times of ADR-014.
const MINUTE: i64 = 60;
const HOUR: i64 = 3600;
const DAY: i64 = 86_400;
const NEW: Step = Step::Make { early: false };
const EARLIER: Step = Step::Make { early: true };

/// A first request, made and sent at [`T`].
fn asked() -> Asked {
    Asked {
        made: 1,
        made_at: Some(T),
        sent_at: Some(T),
        ..Asked::default()
    }
}

#[test]
fn a_group_nobody_asked_for_is_asked_for_at_once() {
    assert_eq!(next(&Asked::default(), T, false), NEW);
}

/// A crash between making and sending it.
#[test]
fn a_request_that_never_went_out_goes_out() {
    let unsent = Asked {
        sent_at: None,
        ..asked()
    };
    assert_eq!(next(&unsent, T + 1, false), Step::Send);
}

#[test]
fn the_same_request_goes_again_every_six_hours() {
    let at = T + 6 * HOUR;
    assert_eq!(next(&asked(), at - 1, false), Step::Wait(at));
    assert_eq!(next(&asked(), at, false), Step::Send);
}

#[test]
fn on_connecting_it_goes_again_at_most_once_an_hour() {
    let at = T + HOUR;
    assert_eq!(next(&asked(), at - 1, true), Step::Wait(at));
    assert_eq!(next(&asked(), at, true), Step::Send);
    let later = Step::Wait(T + 6 * HOUR);
    assert_eq!(next(&asked(), at, false), later, "only on connecting");
}

#[test]
fn seven_are_made_a_day_apart_and_the_later_ones_a_week_apart() {
    for (made, days) in [(1, 1), (6, 1), (7, 7), (8, 7), (u32::MAX, 7)] {
        let at = T + days * DAY;
        let asked = Asked {
            made,
            sent_at: Some(at - 60),
            ..asked()
        };
        assert_eq!(next(&asked, at - 1, false), Step::Wait(at), "{made}");
        assert_eq!(next(&asked, at, false), NEW, "{made}");
    }
}

#[test]
fn an_answer_without_a_welcome_brings_a_new_request_after_ten_minutes() {
    let answered = Asked {
        replaced_at: Some(T + 60),
        ..asked()
    };
    let at = T + 60 + 10 * MINUTE;
    assert_eq!(next(&answered, at - 1, false), Step::Wait(at));
    assert_eq!(next(&answered, at, false), EARLIER);
}

/// A member that answers again and again and sends no Welcome gets two early
/// requests a day out of the instance. The next one that is due anyway comes
/// all the same, and the live one is sent again meanwhile: the commit may have
/// answered an earlier one.
#[test]
fn at_most_two_in_a_day_are_early() {
    let now = T + 8 * 3600;
    let answered = |early: &[i64]| Asked {
        replaced_at: Some(T),
        early: early.to_vec(),
        ..asked()
    };
    assert_eq!(next(&answered(&[T - 60]), now, false), EARLIER);
    let two = answered(&[T - 60, T - 3600]);
    let free = T - 3600 + DAY;
    assert_eq!(next(&two, now, false), Step::Send);
    let sent = |at: i64, asked: &Asked| Asked {
        sent_at: Some(at),
        ..asked.clone()
    };
    assert_eq!(next(&sent(now, &two), now, true), Step::Wait(now + 3600));
    assert_eq!(
        next(&sent(free - 1, &two), free - 1, false),
        Step::Wait(free)
    );
    assert_eq!(next(&two, free, false), EARLIER);
    let many = answered(&[T - 3600, T - 60, T - 90]);
    let late = T - 90 + DAY;
    assert_eq!(
        next(&sent(late - 1, &many), late - 1, false),
        Step::Wait(late)
    );
    assert_eq!(next(&many, T + DAY, false), NEW);
}

/// A member answers each request and never sends the Welcome. On each day the
/// instance makes two early requests, and the daily ones come when they would
/// have without them: seven a day apart, then one a week later.
#[test]
fn early_requests_leave_the_daily_rhythm_as_it_is() {
    let mut asked = Asked::default();
    let (mut daily, mut early) = (Vec::new(), Vec::new());
    let mut now = T;
    while now < T + 14 * DAY {
        match next(&asked, now, false) {
            Step::Make { early: is_early } => {
                asked.note_made(now, is_early);
                let made = if is_early { &mut early } else { &mut daily };
                made.push(now - T);
            }
            Step::Send => {
                asked.sent_at = Some(now);
                asked.replaced_at = Some(now);
            }
            Step::Wait(at) => {
                assert!(at > now);
                now = at;
            }
        }
    }
    let days = [0, 1, 2, 3, 4, 5, 6, 13].map(|d| d * DAY);
    assert_eq!(daily, days);
    for day in 0..14 {
        let on = |at: &&i64| **at / DAY == day;
        assert_eq!(early.iter().filter(on).count(), 2, "day {day}");
    }
    assert_eq!(asked.early.len(), 2, "no older ones are kept");
}

/// The clock was set back: nothing waits for a time that may be years ahead.
#[test]
fn a_time_ahead_of_the_clock_holds_nothing_up() {
    let made = Asked {
        made_at: Some(T + 1),
        ..asked()
    };
    assert_eq!(next(&made, T, false), NEW);
    let sent = Asked {
        sent_at: Some(T + 1),
        ..asked()
    };
    assert_eq!(next(&sent, T, false), Step::Send);
    let answered = Asked {
        replaced_at: Some(T + 1),
        early: vec![T + 1, T + 1],
        ..asked()
    };
    assert_eq!(next(&answered, T, false), EARLIER);
}

/// Before the group is confirmed go a leave, a new key of this instance's own and
/// a short-code run, and nothing that isn't known.
#[test]
fn only_these_go_before_the_group_is_confirmed() {
    use crate::json_object;
    let row = |kind: &str, payload: Json| OutboxRow {
        seq: 1,
        kind: kind.into(),
        group_id: Some("g".into()),
        payload,
        state: "queued".into(),
    };
    let intent = |kind: &str| json_object! {"intent": json_object! {"type": kind}};
    let message = |kind: &str| json_object! {"inner": json_object! {"kind": kind}};
    for (kind, payload, goes) in [
        ("proposal", json_object! {}, true),
        ("commit", intent("update"), true),
        ("commit", intent("remove"), false),
        ("commit", json_object! {}, false),
        ("app", json_object! {"sas": "run"}, true),
        ("app", message("a2a.message"), false),
        ("app", json_object! {}, false),
        ("frame", json_object! {}, false),
        ("unheard-of", json_object! {}, false),
    ] {
        let row = row(kind, payload);
        assert_eq!(goes_unconfirmed(&row), goes, "{kind}: {:?}", row.payload);
    }
}
