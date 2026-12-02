//! Receiving a delivered envelope (SPEC §7.1, ADR-004): where each one goes
//! (`Engine._handle_env_inner`).
//!
//! [`route`] decides, from the envelope and three lookups, what handling an
//! envelope takes; the engine then does it. A malformed envelope is dropped
//! before the core sees it. One recorded already (a replay, or a redelivery
//! after a reconnect) is only settled and acked. A knock, a join request
//! and a Welcome have handlers of their own. A group message goes to its
//! group if this instance holds the group and it is active; one for a group
//! this instance may be about to join is parked until the Welcome arrives;
//! anything else is recorded as dropped and acked.

use serde_json::Value;

use crate::envelope;

/// Where a delivered envelope goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// Malformed (the reason): dropped before the core sees it.
    Malformed(&'static str),
    /// Recorded already, in this state: settled and acked.
    Recorded(String),
    /// A knock on one of this owner's doors.
    Knock,
    /// A join request for one of this instance's invites; acked after.
    JoinRequest,
    /// A Welcome.
    Welcome,
    /// For a group this instance may be about to join: held, unacked.
    Park(String),
    /// A message of an active group this instance holds.
    Group(String),
    /// Recorded as dropped and acked.
    Dropped,
}

/// What [`route`] asks the runtime.
pub trait Lookups {
    /// The inbox state of `sender`'s message `msg_id`, if recorded.
    fn inbox_state(&self, sender: &str, msg_id: &str) -> Option<String>;

    /// The status of the group `group_id`, if this instance holds it.
    fn group_status(&self, group_id: &str) -> Option<String>;

    /// Whether a join this instance started may still complete.
    fn may_join(&self) -> bool;
}

fn text<'a>(env: &'a Value, key: &str) -> Option<&'a str> {
    env.get(key).and_then(Value::as_str)
}

/// Where `env` goes (`_handle_env_inner`).
#[must_use]
pub fn route(env: &Value, lookups: &dyn Lookups) -> Route {
    if let Some(problem) = envelope::problem(env) {
        return Route::Malformed(problem);
    }
    // Well formed: the ids and the kind are strings.
    let (sender, msg_id) = (
        text(env, "sender").unwrap_or_default(),
        text(env, "msg_id").unwrap_or_default(),
    );
    if let Some(state) = lookups.inbox_state(sender, msg_id) {
        return Route::Recorded(state);
    }
    match text(env, "kind").unwrap_or_default() {
        "knock" => Route::Knock,
        "join_request" => Route::JoinRequest,
        "welcome_wrapped" => Route::Welcome,
        "application" | "commit" | "proposal" => {
            let group_id = text(env, "group_id").unwrap_or_default();
            match lookups.group_status(group_id) {
                Some(status) if status == "active" => Route::Group(group_id.to_owned()),
                None if lookups.may_join() => Route::Park(group_id.to_owned()),
                _ => Route::Dropped,
            }
        }
        _ => Route::Dropped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct None_;

    impl Lookups for None_ {
        fn inbox_state(&self, _: &str, _: &str) -> Option<String> {
            None
        }
        fn group_status(&self, _: &str) -> Option<String> {
            None
        }
        fn may_join(&self) -> bool {
            false
        }
    }

    #[test]
    fn a_group_message_for_a_group_not_held_and_no_join_is_dropped() {
        let env = serde_json::json!({"v": 0, "kind": "proposal", "msg_id": "m",
            "sender": "s", "ct": "", "group_id": "g", "epoch": 1});
        assert_eq!(route(&env, &None_), Route::Dropped);
    }
}
