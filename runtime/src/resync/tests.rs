//! Each limit, one second before it and at it.

use super::*;

const T: i64 = 1_800_000_000;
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
    let at = T + RESEND_SECS;
    assert_eq!(next(&asked(), at - 1, false), Step::Wait(at));
    assert_eq!(next(&asked(), at, false), Step::Send);
}

#[test]
fn on_connecting_it_goes_again_at_most_once_an_hour() {
    let at = T + RECONNECT_SECS;
    assert_eq!(next(&asked(), at - 1, true), Step::Wait(at));
    assert_eq!(next(&asked(), at, true), Step::Send);
    let later = Step::Wait(T + RESEND_SECS);
    assert_eq!(next(&asked(), at, false), later, "only on connecting");
}

#[test]
fn seven_are_made_a_day_apart_and_the_later_ones_a_week_apart() {
    for (made, days) in [(1, 1), (6, 1), (7, 7), (8, 7), (u32::MAX, 7)] {
        let at = T + days * DAY_SECS;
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
    let at = T + 60 + WELCOME_SECS;
    assert_eq!(next(&answered, at - 1, false), Step::Wait(at));
    assert_eq!(next(&answered, at, false), EARLIER);
}

/// A member that answers again and again and sends no Welcome gets two early
/// requests a day out of the instance. The next one that is due anyway comes
/// all the same, and the answered one isn't sent again meanwhile.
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
    let free = T - 3600 + DAY_SECS;
    assert_eq!(next(&two, now, true), Step::Wait(free));
    assert_eq!(next(&two, free, false), EARLIER);
    let many = answered(&[T - 3600, T - 60, T - 90]);
    assert_eq!(next(&many, now, false), Step::Wait(T - 90 + DAY_SECS));
    assert_eq!(next(&many, T + DAY_SECS, false), NEW);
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
