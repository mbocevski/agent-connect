//! What the native transport does about a network that went away: what the
//! relay link learns of a connection between two whole frames (the answer to
//! its ping, a message that is still arriving), and which connection a REST
//! call takes.

use std::time::Duration;

use agentconnect_runtime::platform::proxy::Env;
use agentconnect_runtime::platform::{Connection, HttpRequest, NativeTransport, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

/// The server's end of the next WebSocket, as raw bytes after the upgrade.
async fn upgraded(listener: &TcpListener) -> TcpStream {
    let (mut tcp, _) = listener.accept().await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    let key = head
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("sec-websocket-key")
                .then(|| value.trim())
        })
        .unwrap();
    let answer = format!(
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\
         sec-websocket-accept: {}\r\n\r\n",
        derive_accept_key(key.as_bytes())
    );
    tcp.write_all(answer.as_bytes()).await.unwrap();
    tcp
}

#[tokio::test]
async fn a_pong_and_part_of_a_message_show_in_the_traffic() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let transport = NativeTransport::for_relay(&url, Env::default()).unwrap();
    let (conn, mut server) = tokio::join!(transport.connect(&url), upgraded(&listener));
    let mut conn = conn.unwrap();
    let traffic = conn.traffic().expect("the native transport counts");
    // Reads until `bytes` more have come: no whole frame may.
    macro_rules! arrive {
        ($bytes:expr) => {{
            let all = traffic.received() + $bytes;
            tokio::select! {
                got = conn.recv() => panic!("a whole frame: {got:?}"),
                () = async {
                    while traffic.received() < all {
                        tokio::task::yield_now().await;
                    }
                } => {}
            }
        }};
    }

    let written = traffic.written();
    conn.ping().await.unwrap();
    assert!(traffic.written() > written);
    let mut ping = [0u8; 14];
    server.read_exact(&mut ping).await.unwrap();
    // FIN and opcode 9, masked, with eight bytes; its four-byte mask; and
    // under that the ping's number, which the answer brings back.
    assert_eq!(ping[..2], [0x89, 0x88]);
    let number: Vec<u8> = (6..14).map(|i| ping[i] ^ ping[2 + (i - 6) % 4]).collect();
    assert_eq!(number, 1u64.to_be_bytes());
    assert_eq!((traffic.pings(), traffic.answered()), (1, 0));
    // One for a ping that wasn't sent, or that holds something else, is a
    // sign of life and answers nothing.
    let mut unasked = vec![0x8a, 8];
    unasked.extend(2u64.to_be_bytes());
    unasked.extend([0x8a, 1, 1]);
    server.write_all(&unasked).await.unwrap();
    arrive!(13);
    assert_eq!(traffic.answered(), 0);
    let mut pong = vec![0x8a, 8];
    pong.extend(&number);
    server.write_all(&pong).await.unwrap();
    arrive!(10);
    tokio::select! {
        got = conn.recv() => panic!("a whole frame: {got:?}"),
        () = async {
            while traffic.answered() == 0 {
                tokio::task::yield_now().await;
            }
        } => {}
    }
    assert_eq!(traffic.answered(), 1);

    // A text frame of five bytes, in two parts.
    server.write_all(&[0x81, 5, b'h', b'e']).await.unwrap();
    arrive!(4);
    server.write_all(b"llo").await.unwrap();
    assert_eq!(conn.recv().await.unwrap().as_deref(), Some("hello"));
}

/// The network goes away between two REST calls and nothing closes the first
/// one's connection: the next call makes its own, and is answered at once.
#[tokio::test]
async fn a_request_never_waits_on_an_earlier_ones_dead_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v0/invites/x", listener.local_addr().unwrap());
    let transport = NativeTransport::for_relay(&url, Env::default()).unwrap();
    let ask = || {
        transport.request(HttpRequest {
            method: "GET".into(),
            url: url.clone(),
            headers: Vec::new(),
            body: Vec::new(),
        })
    };
    // Answers one request on a connection, and leaves it open and silent.
    let answer = async || {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(tcp.read_u8().await.unwrap());
        }
        tcp.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}")
            .await
            .unwrap();
        tcp
    };
    let (first, _dead) = tokio::join!(ask(), answer());
    assert_eq!(first.unwrap().status, 200);
    let again = async { tokio::join!(ask(), answer()) };
    let (second, _open) = tokio::time::timeout(Duration::from_secs(5), again)
        .await
        .expect("the call waits on a dead connection");
    assert_eq!(second.unwrap().status, 200);
}
