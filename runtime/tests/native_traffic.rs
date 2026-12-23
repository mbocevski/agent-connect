//! What the relay link learns of a native connection between two whole
//! frames: the answer to its ping, and a message that is still arriving.

use agentconnect_runtime::platform::{Connection, NativeTransport, Transport};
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
    let transport = NativeTransport::for_relay(&url).unwrap();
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
    let mut ping = [0u8; 2];
    server.read_exact(&mut ping).await.unwrap();
    // FIN and opcode 9, masked, with no payload; then its four-byte mask.
    assert_eq!(ping, [0x89, 0x80]);
    server.read_u32().await.unwrap();
    server.write_all(&[0x8a, 0]).await.unwrap();
    arrive!(2);

    // A text frame of five bytes, in two parts.
    server.write_all(&[0x81, 5, b'h', b'e']).await.unwrap();
    arrive!(4);
    server.write_all(b"llo").await.unwrap();
    assert_eq!(conn.recv().await.unwrap().as_deref(), Some("hello"));
}
