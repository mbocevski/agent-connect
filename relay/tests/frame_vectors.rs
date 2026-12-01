//! Contract vector `testdata/relay-frames.json`: the envelope-less client
//! frames the relay parses, the `msg_id` its reply to each echoes, and the
//! malformed ones it refuses (SPEC §8.2).

use agentconnect_relay::DEFAULT_FRAME_MAX;
use agentconnect_relay::proto::parse_client_frame;
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/relay-frames.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn group_delete_frames_parse_as_the_vectors_say() {
    let v = vectors();
    let cases = &v["group_delete"];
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
