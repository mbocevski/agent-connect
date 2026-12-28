//! Contract vector `testdata/relay-frames.json`: client frames the relay
//! parses, the `msg_id` its reply to each echoes, the malformed ones it
//! refuses, and its `ready` frame (SPEC §7.1, §8.2).

use agentconnect_relay::DEFAULT_FRAME_MAX;
use agentconnect_relay::proto::{FEATURES, ServerFrame, parse_client_frame};
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/relay-frames.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn group_delete_frames_parse_as_the_vectors_say() {
    parse_as_the_vectors_say(&vectors()["group_delete"]);
}

#[test]
fn resync_request_frames_parse_as_the_vectors_say() {
    parse_as_the_vectors_say(&vectors()["resync_request"]);
}

/// The question of a client that can't send a WebSocket ping, and its answer.
#[test]
fn ping_and_pong_are_as_the_vectors_say() {
    let v = &vectors()["ping"];
    parse_as_the_vectors_say(v);
    let answer: Value = serde_json::from_str(&ServerFrame::Pong.to_json()).unwrap();
    assert_eq!(answer, v["answer"]);
}

/// The relay writes the frame with features; one from an older relay reads
/// as having none.
#[test]
fn ready_frames_are_as_the_vectors_say() {
    let v = &vectors()["ready"];
    let ready = |features| ServerFrame::Ready {
        mailbox_id: v["with_features"]["mailbox_id"].as_str().unwrap().into(),
        features,
    };
    let written = ready(FEATURES.map(str::to_owned).to_vec()).to_json();
    assert_eq!(
        serde_json::from_str::<Value>(&written).unwrap(),
        v["with_features"]
    );
    let old: ServerFrame = serde_json::from_value(v["without_features"].clone()).unwrap();
    assert_eq!(old, ready(vec![]));
}

fn parse_as_the_vectors_say(cases: &Value) {
    for case in cases["valid"].as_array().unwrap() {
        let frame = parse_client_frame(&case["frame"].to_string(), DEFAULT_FRAME_MAX)
            .unwrap_or_else(|e| panic!("{}: {e:?}", case["name"]));
        assert_eq!(
            frame.correlation().as_deref(),
            case["correlation"].as_str(),
            "{}",
            case["name"]
        );
    }
    for case in cases["invalid"].as_array().unwrap() {
        let (code, _) = parse_client_frame(&case["frame"].to_string(), DEFAULT_FRAME_MAX)
            .expect_err(case["name"].as_str().unwrap());
        assert_eq!(
            Some(code.as_str()),
            case["code"].as_str(),
            "{}",
            case["name"]
        );
    }
}
