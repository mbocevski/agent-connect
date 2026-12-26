//! The relay client against the real relay (ADR-011, phase 1c): the relay's
//! own server on a loopback port, in this process, and the runtime's
//! [`NativeTransport`] over a real WebSocket and real HTTP. It authenticates,
//! has a frame accepted and another refused, and registers and reads an
//! invite.

use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::Identity;
use agentconnect_core::clock::{Clock, FakeClock};
use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_relay::{Limits, Quotas, Relay, Server, ServerLimits, SqliteStore};
use agentconnect_runtime::backoff::Backoff;
use agentconnect_runtime::platform::{NativeTransport, TokioTimer};
use agentconnect_runtime::relay::{RelayLink, RelayRest};
use serde_json::{Value, json};

/// The relay's host, as both sides sign it (SPEC §8.1.1).
const HOST: &str = "relay.test";

fn id16(rng: &Rng) -> String {
    let mut raw = [0u8; 16];
    rng.fill(&mut raw).unwrap();
    b64(&raw)
}

#[tokio::test]
async fn the_relay_client_talks_to_the_real_relay() {
    // Both sides on one clock near now: the relay checks REST `ts` against it.
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let clock = Arc::new(FakeClock::new(since_epoch));
    let store = SqliteStore::in_memory().await.unwrap();
    let relay =
        Relay::new(store, clock.clone(), HOST, Limits::default()).with_quotas(Quotas::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::new(Arc::new(relay), ServerLimits::default());
    tokio::spawn(server.serve(listener, std::future::pending()));

    let rng = Rng::for_test("relay-client-real");
    let instance = Arc::new(
        Identity::generate(&rng)
            .unwrap()
            .create_instance(&rng, clock.as_ref())
            .unwrap(),
    );
    let transport = Arc::new(NativeTransport::new().unwrap());
    let timer = Arc::new(TokioTimer);
    let (frames_tx, mut frames) = agentconnect_runtime::relay::frame_channel(
        agentconnect_runtime::relay::FRAME_QUEUE,
        agentconnect_runtime::relay::FRAME_QUEUE_BYTES,
    );
    let link = Arc::new(
        RelayLink::new(
            format!("ws://{addr}/v0/ws"),
            HOST,
            Arc::clone(&instance),
            clock.clone() as Arc<dyn Clock>,
            Arc::clone(&timer),
            Arc::clone(&transport),
            Backoff::new(0.1, 1.0, 2.0, Rng::for_test("relay-client-backoff")).unwrap(),
            frames_tx,
        )
        .unwrap(),
    );
    let runner = Arc::clone(&link);
    let running = tokio::spawn(async move { runner.run().await });
    tokio::time::timeout(Duration::from_secs(20), link.wait_connected())
        .await
        .expect("the link authenticates");

    // A fresh mailbox's drain is empty: the relay says so at once.
    let caught_up = tokio::time::timeout(Duration::from_secs(20), frames.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(caught_up, json!({"t": "_caught_up", "connection": 1}));
    assert!(!link.draining());

    // A frame the relay accepts, matched to its answer by msg_id.
    let group_id = id16(&rng);
    let msg_id = id16(&rng);
    let create = json!({"t": "group.create", "group_id": group_id, "epoch": 0, "msg_id": msg_id});
    let accepted = link.request(&create, &msg_id, || {}).await.unwrap();
    assert_eq!(accepted["t"], "accepted");
    // An unknown group can't be deleted: the relay's error, as a refusal.
    let again = id16(&rng);
    let delete = json!({"t": "group.delete", "group_id": id16(&rng), "msg_id": again});
    let refused = link.request(&delete, &again, || {}).await.unwrap_err();
    assert_eq!(refused.code(), "unknown_group", "{refused:?}");

    // REST: a signed invite registration, then its public metadata.
    let rest = RelayRest::new(
        &format!("http://{addr}"),
        HOST,
        Arc::clone(&instance),
        clock.clone() as Arc<dyn Clock>,
        timer,
        transport,
        0,
        None,
    )
    .unwrap();
    // Its HTTP server's clock, which is the computer's.
    let time = rest.time().await.unwrap();
    assert!(time.abs_diff(i64::try_from(since_epoch.as_secs()).unwrap()) < 600);
    let invite_id = id16(&rng);
    let expires = since_epoch.as_secs() + 3600;
    let meta = json!({
        "invite_id": invite_id,
        "group_name": "Ops",
        "inviter_name": "Alice",
        "purpose": "Coordinate deploys",
        "expires_at": expires,
        "max_uses": 2,
        "protocol": 0,
    });
    let Value::Object(meta) = meta else {
        unreachable!()
    };
    let created = rest.create_invite(meta).await.unwrap();
    assert_eq!(created["status"], "open");
    let read = rest.invite_meta(&invite_id).await.unwrap();
    assert_eq!(read["uses_left"], 2);
    assert_eq!(
        rest.invite_meta(&id16(&rng)).await.unwrap_err().code(),
        "invite_not_open"
    );

    link.stop();
    running.await.unwrap();
}

#[tokio::test]
async fn the_native_transport_reports_what_fails_and_skips_what_isnt_text() {
    use agentconnect_runtime::platform::{Connection, HttpRequest, Transport, TransportError};
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let transport = NativeTransport::new().unwrap();
    // Nobody listens on a port just released.
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    assert!(matches!(
        transport.connect(&format!("ws://{closed}/v0/ws")).await,
        Err(TransportError::Connection(_))
    ));
    let request = HttpRequest {
        method: "GET".into(),
        url: format!("http://{closed}/healthz"),
        headers: vec![],
        body: vec![],
    };
    assert!(matches!(
        transport.request(request).await,
        Err(TransportError::Request(_))
    ));

    // A server that pings, sends a binary frame, one text frame, then closes.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        ws.send(Message::Ping(vec![1].into())).await.unwrap();
        ws.send(Message::Binary(vec![2].into())).await.unwrap();
        ws.send(Message::text("hello")).await.unwrap();
        ws.close(None).await.unwrap();
        while ws.next().await.is_some() {}
    });
    let mut conn = transport.connect(&format!("ws://{addr}/")).await.unwrap();
    assert_eq!(conn.recv().await.unwrap().as_deref(), Some("hello"));
    assert_eq!(conn.recv().await.unwrap(), None);
    assert!(conn.send("late".into()).await.is_err());
}

#[tokio::test]
async fn the_native_transport_refuses_a_bad_request_a_huge_body_and_a_broken_stream() {
    use agentconnect_runtime::platform::{
        Connection, HttpRequest, MAX_BODY, Transport, TransportError,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let transport = NativeTransport::new().unwrap();
    // A header name the request builder refuses.
    let bad = HttpRequest {
        method: "GET".into(),
        url: "http://127.0.0.1:1/".into(),
        headers: vec![("bad header".into(), "x".into())],
        body: vec![],
    };
    assert!(matches!(
        transport.request(bad).await,
        Err(TransportError::Request(_))
    ));

    // A body past the cap is refused, not read into memory. The server reads
    // the request first: closing a socket with bytes unread resets the
    // connection, which can hide the cap, and macOS doesn't always tell the
    // client of the reset, so it would wait for ever.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        let _ = tcp.read(&mut request).await;
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        let _ = tcp.write_all(head.as_bytes()).await;
        let _ = tcp.write_all(&vec![b'x'; MAX_BODY + 1]).await;
    });
    let huge = HttpRequest {
        method: "GET".into(),
        url: format!("http://{addr}/"),
        headers: vec![],
        body: vec![],
    };
    let Err(TransportError::Request(refused)) = transport.request(huge).await else {
        panic!("a body past the cap was taken");
    };
    assert_eq!(refused, "length limit exceeded");

    // Bytes that are no WebSocket frame, after the handshake.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let _ = ws.get_mut().write_all(&[0xff; 16]).await;
        let _ = ws.get_mut().flush().await;
        std::future::pending::<()>().await;
    });
    let mut conn = transport.connect(&format!("ws://{addr}/")).await.unwrap();
    assert!(matches!(
        conn.recv().await,
        Err(TransportError::Connection(_))
    ));
}

/// A response's headers come back with lowercase names, in order, repeated
/// fields kept, and a value that isn't UTF-8 read as Latin-1.
#[tokio::test]
async fn the_native_transport_reads_the_response_headers() {
    use agentconnect_runtime::platform::{HttpRequest, Transport};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut head = [0u8; 1024];
        let _ = tcp.read(&mut head).await;
        let mut answer = b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n".to_vec();
        answer.extend_from_slice(b"X-Twice: one\r\nx-twice: two\r\nX-Byte: \xe9t\xe9\r\n");
        answer.extend_from_slice(b"Content-Length: 2\r\n\r\n{}");
        let _ = tcp.write_all(&answer).await;
    });
    let request = HttpRequest {
        method: "GET".into(),
        url: format!("http://{addr}/"),
        headers: vec![],
        body: vec![],
    };
    let response = NativeTransport::new()
        .unwrap()
        .request(request)
        .await
        .unwrap();
    assert_eq!(response.status, 201);
    assert_eq!(response.body, b"{}");
    assert_eq!(
        response.header("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(response.header("x-twice").as_deref(), Some("one, two"));
    assert_eq!(response.header("x-byte").as_deref(), Some("été"));
    assert_eq!(response.header("content-length").as_deref(), Some("2"));
    assert_eq!(response.header("missing"), None);
}

/// A message past the WebSocket cap is refused (an error, not 8 MiB read into
/// a string); one between the relay's frame limit and the cap is a frame, and
/// the one after it arrives on the same connection.
#[tokio::test]
async fn the_native_transport_reads_up_to_the_cap_and_refuses_a_frame_past_it() {
    use agentconnect_runtime::platform::{Connection, MAX_WS_MESSAGE, Transport, TransportError};
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        // One connection: 6 MiB (past the old 4 MiB cap), then a small frame.
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        ws.send(Message::text("x".repeat(6 << 20))).await.unwrap();
        ws.send(Message::text("next")).await.unwrap();
        // Another: one byte past the cap.
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let _ = ws.send(Message::text("x".repeat(MAX_WS_MESSAGE + 1))).await;
        std::future::pending::<()>().await;
    });
    let transport = NativeTransport::new().unwrap();
    let mut conn = transport.connect(&format!("ws://{addr}/")).await.unwrap();
    assert_eq!(conn.recv().await.unwrap().unwrap().len(), 6 << 20);
    assert_eq!(conn.recv().await.unwrap().as_deref(), Some("next"));
    let mut conn = transport.connect(&format!("ws://{addr}/")).await.unwrap();
    assert!(matches!(
        conn.recv().await,
        Err(TransportError::Connection(_))
    ));
}

/// The link over a real socket: a frame between the relay's limit and the
/// transport's cap is dropped and the connection stays up, so the frame after
/// it arrives; a frame past the cap closes the connection, and the link
/// reconnects (as documented on `MAX_WS_MESSAGE`).
#[tokio::test]
async fn a_long_frame_is_dropped_on_a_live_connection_and_one_past_the_cap_closes_it() {
    use agentconnect_runtime::platform::MAX_WS_MESSAGE;
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    // On the real clock, as the real-relay test: the link's timeouts count
    // from it (`TokioTimer`), so a clock in the past would fire them at once.
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let clock = Arc::new(FakeClock::new(since_epoch));
    let rng = Rng::for_test("relay-long-frame");
    let instance = Arc::new(
        Identity::generate(&rng)
            .unwrap()
            .create_instance(&rng, clock.as_ref())
            .unwrap(),
    );
    let mailbox = instance.mailbox_id();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Each connection the fake relay accepts, by its number.
    let (accepted, mut connections) = tokio::sync::mpsc::unbounded_channel::<usize>();
    tokio::spawn(async move {
        let mut n = 0;
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            n += 1;
            let _ = accepted.send(n);
            let mailbox = mailbox.clone();
            tokio::spawn(async move {
                let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                let nonce = b64(&[7_u8; 32]);
                ws.send(Message::text(
                    json!({"t": "challenge", "nonce": nonce}).to_string(),
                ))
                .await
                .unwrap();
                let _auth = ws.next().await;
                ws.send(Message::text(
                    json!({"t": "ready", "mailbox_id": mailbox}).to_string(),
                ))
                .await
                .unwrap();
                let pad = |len: usize| {
                    let head = r#"{"t":"deliver","seq":1,"env":""#;
                    format!("{head}{}\"}}", "a".repeat(len - head.len() - 2))
                };
                match n {
                    // 6 MiB, past the old 4 MiB cap and the link's limit: dropped, then a small one arrives.
                    1 => {
                        ws.send(Message::text(pad(6 << 20))).await.unwrap();
                        ws.send(Message::text(json!({"t": "deliver", "seq": 2}).to_string()))
                            .await
                            .unwrap();
                    }
                    // Past the cap: closes.
                    2 => {
                        let _ = ws.send(Message::text(pad(MAX_WS_MESSAGE + 1))).await;
                    }
                    _ => {}
                }
                std::future::pending::<()>().await;
            });
        }
    });
    let (frames_tx, mut frames) = agentconnect_runtime::relay::frame_channel(
        agentconnect_runtime::relay::FRAME_QUEUE,
        agentconnect_runtime::relay::FRAME_QUEUE_BYTES,
    );
    let link = Arc::new(
        RelayLink::new(
            format!("ws://{addr}/v0/ws"),
            HOST,
            Arc::clone(&instance),
            clock.clone() as Arc<dyn Clock>,
            Arc::new(TokioTimer),
            Arc::new(NativeTransport::new().unwrap()),
            Backoff::new(0.05, 0.2, 2.0, Rng::for_test("relay-long-backoff")).unwrap(),
            frames_tx,
        )
        .unwrap(),
    );
    let runner = Arc::clone(&link);
    let running = tokio::spawn(async move { runner.run().await });
    let wait = |secs| Duration::from_secs(secs);
    let first = tokio::time::timeout(wait(20), frames.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        first["seq"], 2,
        "the long frame is dropped, the next arrives"
    );
    assert_eq!(connections.recv().await, Some(1));
    assert!(
        connections.try_recv().is_err(),
        "the frame after the long one came on the same connection"
    );
    // Then a frame past the cap: the server's second connection.
    link.kick();
    // The second connection sends the frame past the cap, which closes it;
    // the link connects a third time. The timeout only guards a hang.
    tokio::time::timeout(wait(20), async {
        while let Some(n) = connections.recv().await {
            if n >= 3 {
                break;
            }
        }
    })
    .await
    .expect("a frame past the cap closes the connection and the link reconnects");
    link.stop();
    running.await.unwrap();
}

/// A failure says why, not only that it failed: the transport carries the
/// whole chain of causes, a TLS one included (both clients on ring).
#[tokio::test]
async fn the_native_transport_says_why_a_connection_failed() {
    use agentconnect_runtime::platform::{HttpRequest, Transport, TransportError};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let transport = NativeTransport::new().unwrap();
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let get = |url: String| HttpRequest {
        method: "GET".into(),
        url,
        headers: vec![],
        body: vec![],
    };
    let Err(TransportError::Request(refused)) =
        transport.request(get(format!("http://{closed}/"))).await
    else {
        panic!("connected to a closed port");
    };
    assert!(refused.to_lowercase().contains("refused"), "{refused}");

    // A server that answers TLS with plain text: a TLS error, with its cause.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
            // Read first, or the close may reset the connection.
            let mut hello = [0u8; 4096];
            let _ = tcp.read(&mut hello).await;
            let _ = tcp.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        }
    });
    let Err(TransportError::Request(tls)) =
        transport.request(get(format!("https://{addr}/"))).await
    else {
        panic!("TLS to a plain server succeeded");
    };
    assert!(
        tls.matches(": ").count() >= 1 && tls.len() > "client error (Connect)".len(),
        "{tls}"
    );
    let Err(TransportError::Connection(ws)) = transport.connect(&format!("wss://{addr}/")).await
    else {
        panic!("wss to a plain server succeeded");
    };
    assert!(ws.contains("InvalidContentType"), "{ws}");
}

/// A bound for an await that must not hang the suite: never a wait for
/// something to happen.
const HANG: Duration = Duration::from_secs(30);

/// A link over the native transport, its manual timer, its instance and
/// the frames it hands over.
type NativeLink = (
    Arc<RelayLink<NativeTransport, agentconnect_runtime::platform::ManualTimer>>,
    Arc<agentconnect_runtime::platform::ManualTimer>,
    Arc<agentconnect_core::Instance>,
    agentconnect_runtime::relay::FrameReceiver,
);

/// A link over the native transport to `addr`, its backoff on a manual
/// timer; the frames it hands over.
fn native_link(addr: std::net::SocketAddr, label: &str) -> NativeLink {
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let rng = Rng::for_test(label);
    let instance = Arc::new(
        Identity::generate(&rng)
            .unwrap()
            .create_instance(&rng, clock.as_ref())
            .unwrap(),
    );
    let timer = Arc::new(agentconnect_runtime::platform::ManualTimer::new(
        Arc::clone(&clock),
    ));
    let (frames_tx, frames) = agentconnect_runtime::relay::frame_channel(
        agentconnect_runtime::relay::FRAME_QUEUE,
        agentconnect_runtime::relay::FRAME_QUEUE_BYTES,
    );
    let link = Arc::new(
        RelayLink::new(
            format!("ws://{addr}/v0/ws"),
            HOST,
            Arc::clone(&instance),
            clock,
            Arc::clone(&timer),
            Arc::new(NativeTransport::new().unwrap()),
            Backoff::new(1.0, 8.0, 2.0, Rng::for_test("native-backoff")).unwrap(),
            frames_tx,
        )
        .unwrap(),
    );
    let runner = Arc::clone(&link);
    tokio::spawn(async move { runner.run().await });
    (link, timer, instance, frames)
}

/// The relay's side of SPEC 8.2 on an accepted socket: the challenge, the
/// link's answer read, then `ready` for its mailbox.
async fn handshake(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    instance: &agentconnect_core::Instance,
) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let nonce = b64(&Rng::for_test("native-nonce").array::<32>().unwrap());
    ws.send(Message::text(
        json!({"t": "challenge", "nonce": nonce}).to_string(),
    ))
    .await
    .unwrap();
    let auth = loop {
        if let Message::Text(t) = ws.next().await.unwrap().unwrap() {
            break serde_json::from_str::<Value>(t.as_str()).unwrap();
        }
    };
    assert_eq!(auth["t"], "auth");
    ws.send(Message::text(
        json!({"t": "ready", "mailbox_id": instance.mailbox_id()}).to_string(),
    ))
    .await
    .unwrap();
}

/// The relay pings every connection and closes one that stays silent. The
/// link answers its pings while the engine still holds an earlier frame:
/// only a full engine queue stops the socket's read, as only a full
/// receive buffer does in the Python runtime
/// (`test_link_answers_relay_pings_while_its_handler_is_busy`).
#[tokio::test]
async fn the_link_answers_pings_while_the_engine_holds_a_frame() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (link, _timer, instance, _frames) = native_link(addr, "native-ping");
    let (tcp, _) = tokio::time::timeout(HANG, listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
    handshake(&mut ws, &instance).await;
    tokio::time::timeout(HANG, link.wait_connected())
        .await
        .unwrap();
    // A frame the engine never takes: it holds it, as a busy handler does.
    ws.send(Message::text(json!({"t": "deliver", "seq": 1}).to_string()))
        .await
        .unwrap();
    for n in 0..3u8 {
        ws.send(Message::Ping(vec![n].into())).await.unwrap();
        let pong = tokio::time::timeout(HANG, async {
            loop {
                if let Message::Pong(p) = ws.next().await.unwrap().unwrap() {
                    break p;
                }
            }
        })
        .await
        .expect("the link answers the ping");
        assert_eq!(pong.as_ref(), [n]);
    }
    assert!(link.connected());
    link.stop();
}

/// A relay at its connection cap answers the upgrade with 503: the link
/// isn't up, waits out its backoff (on the manual timer, so no time
/// passes) and connects on the next try (the upgrade half of
/// `test_link_retries_after_the_relay_refuses_a_connection_at_a_cap`).
#[tokio::test]
async fn an_upgrade_refused_at_the_cap_is_tried_again_after_the_backoff() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (link, timer, instance, _frames) = native_link(addr, "native-503");
    let (mut tcp, _) = tokio::time::timeout(HANG, listener.accept())
        .await
        .unwrap()
        .unwrap();
    // The relay sees the link's upgrade request, and refuses it.
    let mut request = [0u8; 4096];
    let read = tcp.read(&mut request).await.unwrap();
    assert!(
        request[..read].starts_with(b"GET /v0/ws"),
        "an upgrade request: {:?}",
        String::from_utf8_lossy(&request[..read])
    );
    // The link may close its side as soon as it reads the refusal, so the
    // write can find the socket gone (EPIPE on some systems): the upgrade is
    // refused either way.
    let _ = tcp
        .write_all(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
    drop(tcp);
    // The link waits out its backoff before it tries again: it waits on the
    // manual timer, not connected and not connecting.
    let next = tokio::spawn(async move { listener.accept().await.unwrap() });
    tokio::time::timeout(HANG, async {
        while timer.waiting() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the link waits on its backoff");
    assert!(!next.is_finished(), "no new connection before the backoff");
    assert!(!link.connected());
    // The timer moves on in short steps until the link connects again: its
    // backoff (the first wait is at most a second) passes within a few, and
    // the steps stop as soon as the relay sees the connection, far inside
    // that connection's own ten-second open timeout.
    let (tcp, _) = tokio::time::timeout(HANG, async {
        while !next.is_finished() {
            assert!(!link.connected());
            timer.advance(Duration::from_millis(250));
            tokio::task::yield_now().await;
        }
        next.await.unwrap()
    })
    .await
    .expect("the link connects again after its backoff");
    let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
    handshake(&mut ws, &instance).await;
    tokio::time::timeout(HANG, link.wait_connected())
        .await
        .unwrap();
    assert_eq!(link.connections(), 1);
    link.stop();
}
