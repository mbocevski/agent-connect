//! Contract vector `testdata/runtime-loop-episodes.json`: what a person's
//! `control.resume` leaves of the loop guard's memory (SPEC §10.3): which
//! messages and pauses belong to an episode that is over.

#[path = "common/replay.rs"]
mod replay;

use agentconnect_runtime::groups::{late, reset_loop_guard};
use agentconnect_runtime::platform::{MemoryStorage, Storage as _, Tx};
use agentconnect_runtime::store::{inbox, schema};
use serde_json::{Value, json};

const FILE: &str = "runtime-loop-episodes.json";
const GROUP: &str = "g";

fn known(tx: &mut dyn Tx, group: &str, message: &Value) {
    let (msg_id, hop) = (message[0].as_str().unwrap(), message[1].as_i64().unwrap());
    inbox::record_hop(tx, group, msg_id, hop, 0).unwrap();
}

#[test]
fn a_resume_ends_an_episode_as_recorded() {
    replay::check(FILE, &["hops", "pause_late", "message_late"], |case| {
        let store = MemoryStorage::new();
        schema::prepare(&store).unwrap();
        store
            .transaction(|tx| {
                for step in case["steps"].as_array().unwrap() {
                    if step["resume"] == true {
                        reset_loop_guard(tx, GROUP, &[])?;
                    } else if step["known"].is_array() {
                        known(tx, GROUP, &step["known"]);
                    } else {
                        known(tx, "elsewhere", &step["elsewhere"]);
                    }
                }
                let refs: Vec<&str> = case["refs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| r.as_str().unwrap())
                    .collect();
                Ok(json!({
                    "hops": inbox::hops(tx, GROUP, &refs)?,
                    "pause_late": inbox::only_from_before(tx, GROUP, &refs)?,
                    "message_late": late(tx, GROUP, &refs, case["max_turns"].as_u64().unwrap())?,
                }))
            })
            .unwrap()
    });
}

/// The rule by hand: an old message named is no excuse once a message since
/// the resume is at the limit of 20.
#[test]
fn an_old_name_hides_no_new_loop() {
    for (since, over) in [(19, true), (20, false), (21, false)] {
        let store = MemoryStorage::new();
        schema::prepare(&store).unwrap();
        let answer = store
            .transaction(|tx| {
                inbox::record_hop(tx, GROUP, "old", 21, 0)?;
                assert!(!late(tx, GROUP, &["old"], 20)?, "nobody resumed");
                reset_loop_guard(tx, GROUP, &[])?;
                inbox::record_hop(tx, GROUP, "new", since, 0)?;
                late(tx, GROUP, &["old"], 20)
            })
            .unwrap();
        assert_eq!(answer, over, "a message at {since} since the resume");
    }
}

/// The limit reached by a message whose id another one had since the resume
/// is reached, though what names the id counts from the first. The next resume
/// forgets it.
#[test]
fn a_reused_id_hides_no_new_loop() {
    for (again, over) in [(19, true), (20, false)] {
        let store = MemoryStorage::new();
        schema::prepare(&store).unwrap();
        store
            .transaction(|tx| {
                inbox::record_hop(tx, GROUP, "old", 21, 0)?;
                reset_loop_guard(tx, GROUP, &[])?;
                for hop in [1, again, 2] {
                    inbox::record_hop(tx, GROUP, "new", hop, 0)?;
                }
                assert_eq!(inbox::hops(tx, GROUP, &["new"])?, [1]);
                assert_eq!(late(tx, GROUP, &["old"], 20)?, over, "{again}");
                reset_loop_guard(tx, GROUP, &[])?;
                assert!(late(tx, GROUP, &["old"], 20)?);
                Ok(())
            })
            .unwrap();
    }
}
