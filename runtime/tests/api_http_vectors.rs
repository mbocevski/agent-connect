//! Contract vector `testdata/runtime-api-http.json`: what the local API's
//! server answers before any route runs, recorded from the Python server.
//! A `same` case is answered with the same bytes; a `rust_refuses` case,
//! one the Python reads leniently and routes, is refused here as malformed,
//! a deliberate difference. The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use agentconnect_runtime::api_server::gate::OpenGate;
use agentconnect_runtime::api_server::head::{Head, MAX_HEADER};
use agentconnect_runtime::api_server::{Answer, Conn, Routes, Server};
use agentconnect_runtime::platform::{FakeClock, ManualTimer};
use agentconnect_runtime::send::BoxFuture;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Refuses every route, as a route the Python refuses would be: these
/// cases never reach one, except one whose body is cut short after it.
struct Refusing;

impl Routes for Refusing {
    type Route = ();

    fn route(&self, _: &Head, _: &Conn) -> Result<(), Answer> {
        Err(Answer::error(
            405,
            "method_not_allowed",
            "method not allowed",
        ))
    }

    fn run(&self, (): (), _: Vec<u8>) -> BoxFuture<'_, Answer> {
        unreachable!("every route is refused")
    }
}

/// Bytes as the vectors keep them: latin-1 text.
fn latin1(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap())
        .collect()
}

async fn exchange(path: &Path, bytes: &[u8]) -> Vec<u8> {
    let mut s = UnixStream::connect(path).await.unwrap();
    s.write_all(bytes).await.unwrap();
    s.shutdown().await.unwrap();
    let mut answer = Vec::new();
    s.read_to_end(&mut answer).await.unwrap();
    answer
}

#[tokio::test]
async fn the_server_answers_before_routing_as_the_python_does() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-api-http.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(v["max_header"], MAX_HEADER);
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(FakeClock::new(Duration::from_hours(500_000)));
    let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
    let server = Server::start(
        &dir.path().join("s.sock"),
        Refusing,
        Arc::new(OpenGate),
        clock,
        timer,
    )
    .unwrap();
    let malformed = latin1(
        "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: 55\r\n\
         connection: close\r\n\r\n{\"code\": \"bad_request\", \"message\": \"malformed request\"}",
    );
    let (mut same, mut refused) = (0, 0);
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let answer = exchange(server.path(), &latin1(case["bytes"].as_str().unwrap())).await;
        let python = latin1(case["answer"].as_str().unwrap());
        match case["kind"].as_str().unwrap() {
            "same" => {
                same += 1;
                assert_eq!(
                    String::from_utf8_lossy(&answer),
                    String::from_utf8_lossy(&python),
                    "{name}"
                );
            }
            "rust_refuses" => {
                refused += 1;
                assert_eq!(answer, malformed, "{name}");
                assert_ne!(python, malformed, "{name}: the Python routes it");
            }
            other => panic!("{name}: {other}"),
        }
    }
    assert!(same >= 9 && refused >= 12, "{same} {refused}");
    server.stop().await;
}

/// A route's body is read as the Python's `_run` reads it: nothing is an
/// empty object; a repeated key keeps its first place and takes its last
/// value, at any depth and in either order; anything but an object is
/// refused with the Python's message.
#[test]
fn a_body_is_read_as_the_python_reads_it() {
    use agentconnect_runtime::api_server::router::read_body;
    use agentconnect_runtime::pyjson::{self, Json};
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-api-http.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let bodies = v["bodies"].as_array().unwrap();
    assert!(bodies.len() >= 10);
    for case in bodies {
        let body = latin1(case["body"].as_str().unwrap());
        match read_body(&body) {
            Ok(data) => assert_eq!(
                pyjson::dumps(&data),
                case["data"].as_str().unwrap(),
                "{case}"
            ),
            Err(answer) => {
                assert_eq!(answer.status, case["status"], "{case}");
                assert_eq!(
                    answer.payload.get("message"),
                    Some(&Json::String(case["message"].as_str().unwrap().into())),
                    "{case}"
                );
            }
        }
    }
}
