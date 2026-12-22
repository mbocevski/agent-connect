//! The native [`PinnedTransport`]: a request goes to the vetted address and
//! nowhere else, whatever the URL's host resolves to, and a name that
//! resolves only to this machine's own addresses is never dialled.

use std::collections::HashMap;
use std::net::IpAddr;

use agentconnect_runtime::ownerfile::public_addresses;
use agentconnect_runtime::platform::{
    HttpRequest, MemoryPinnedTransport, NativeTransport, PinnedTransport, Transport, TransportError,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Longer than any of these exchanges takes.
const LONG: std::time::Duration = std::time::Duration::from_secs(30);

/// A one-request server on `listener`: it answers `answer` and hands back
/// the request head it read.
fn serve(listener: TcpListener, answer: Vec<u8>) -> oneshot::Receiver<String> {
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut head = vec![0u8; 4096];
        let n = tcp.read(&mut head).await.unwrap();
        let _ = tx.send(String::from_utf8_lossy(&head[..n]).into_owned());
        let _ = tcp.write_all(&answer).await;
        let _ = tcp.shutdown().await;
    });
    rx
}

fn get(url: String) -> HttpRequest {
    HttpRequest {
        method: "GET".into(),
        url,
        headers: vec![("accept".into(), "application/json".into())],
        body: vec![],
    }
}

fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// `localhost` resolves to 127.0.0.1; the request goes to 127.0.0.2 on the
/// same port, the address it was pinned to, and names the URL's host.
#[tokio::test]
async fn a_request_goes_to_the_pinned_address_not_where_the_name_points() {
    let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = decoy.local_addr().unwrap().port();
    let Ok(pinned) = TcpListener::bind(("127.0.0.2", port)).await else {
        // Not every system routes all of 127/8 to loopback.
        return;
    };
    let mut decoy_heard = serve(decoy, ok("{\"decoy\":1}"));
    let heard = serve(pinned, ok("{}"));
    let address: IpAddr = "127.0.0.2".parse().unwrap();
    let response = NativeTransport::new()
        .unwrap()
        .request_to(
            get(format!("http://localhost:{port}/x")),
            address,
            1024,
            LONG,
        )
        .await
        .unwrap();
    assert_eq!(
        (response.status, response.body.as_slice()),
        (200, &b"{}"[..])
    );
    let head = heard.await.unwrap();
    assert!(head.starts_with("GET /x HTTP/1.1\r\n"), "{head}");
    assert!(
        head.to_lowercase()
            .contains(&format!("host: localhost:{port}\r\n")),
        "{head}"
    );
    assert!(decoy_heard.try_recv().is_err());
}

/// The URL's name is never looked up: one that resolves nowhere still
/// reaches the pinned address.
#[tokio::test]
async fn the_urls_name_is_not_resolved() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let heard = serve(listener, ok("{}"));
    let response = NativeTransport::new()
        .unwrap()
        .request_to(
            get(format!("http://no-such-host.invalid:{port}/")),
            "127.0.0.1".parse().unwrap(),
            1024,
            LONG,
        )
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    assert!(
        heard
            .await
            .unwrap()
            .to_lowercase()
            .contains("host: no-such-host.invalid")
    );
}

/// An IP literal in the URL is the address dialled: one that isn't the
/// pinned address is refused before anything is sent.
#[tokio::test]
async fn a_literal_in_the_url_must_be_the_pinned_address() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut heard = serve(listener, ok("{}"));
    let net = NativeTransport::new().unwrap();
    let other: IpAddr = "127.0.0.3".parse().unwrap();
    assert!(
        net.request_to(get(format!("http://127.0.0.1:{port}/")), other, 1024, LONG)
            .await
            .is_err()
    );
    assert!(
        net.request_to(get(format!("http://[::1]:{port}/")), other, 1024, LONG)
            .await
            .is_err()
    );
    assert!(heard.try_recv().is_err());
    let same = net
        .request_to(
            get(format!("http://127.0.0.1:{port}/")),
            "127.0.0.1".parse().unwrap(),
            1024,
            LONG,
        )
        .await
        .unwrap();
    assert_eq!(same.status, 200);
}

/// The same for an IPv6 literal, in brackets, with a server listening there.
#[tokio::test]
async fn a_bracketed_literal_must_be_the_pinned_address() {
    let Ok(listener) = TcpListener::bind("[::1]:0").await else {
        return; // no IPv6 loopback here
    };
    let port = listener.local_addr().unwrap().port();
    let mut heard = serve(listener, ok("{}"));
    let net = NativeTransport::new().unwrap();
    let url = format!("http://[::1]:{port}/");
    let other: IpAddr = "127.0.0.1".parse().unwrap();
    assert!(
        net.request_to(get(url.clone()), other, 1024, LONG)
            .await
            .is_err()
    );
    assert!(heard.try_recv().is_err());
    let same = net
        .request_to(get(url), "::1".parse().unwrap(), 1024, LONG)
        .await
        .unwrap();
    assert_eq!(same.status, 200);
}

/// A body is read to one byte past the cap, never whole: a server that
/// sends the start of a long body and then nothing more (holding the
/// connection open) gets an answer back at once.
#[tokio::test]
async fn a_body_is_cut_one_byte_past_the_cap() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut head = vec![0u8; 4096];
        let _ = tcp.read(&mut head).await.unwrap();
        let start = "HTTP/1.1 200 OK\r\ncontent-length: 1000000000\r\n\r\n";
        let _ = tcp.write_all(start.as_bytes()).await;
        let _ = tcp.write_all(&[b'x'; 65_536]).await;
        // The rest never comes; the connection stays open until the read
        // side goes.
        let _ = tcp.read(&mut head).await;
    });
    let net = NativeTransport::new().unwrap();
    let call = net.request_to(
        get(format!("http://127.0.0.1:{port}/")),
        "127.0.0.1".parse().unwrap(),
        10,
        LONG,
    );
    // A guard only: the answer comes after the first bytes of the body.
    let response = tokio::time::timeout(std::time::Duration::from_secs(10), call)
        .await
        .expect("the body was read past the cap")
        .unwrap();
    assert_eq!(response.body.len(), 11);
    assert_eq!(
        response.header("content-length").as_deref(),
        Some("1000000000")
    );
}

/// A body within the cap comes back whole; a bad URL or a refused
/// connection is an error.
#[tokio::test]
async fn a_body_within_the_cap_is_whole_and_failures_are_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _heard = serve(listener, ok("0123456789"));
    let net = NativeTransport::new().unwrap();
    let local: IpAddr = "127.0.0.1".parse().unwrap();
    let whole = net
        .request_to(get(format!("http://127.0.0.1:{port}/")), local, 10, LONG)
        .await
        .unwrap();
    assert_eq!(whole.body, b"0123456789");
    assert!(
        net.request_to(get("not a url".into()), local, 10, LONG)
            .await
            .is_err()
    );
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    assert!(
        net.request_to(
            get(format!("http://127.0.0.1:{closed_port}/")),
            local,
            10,
            LONG
        )
        .await
        .is_err()
    );
}

/// A chunked body's trailers are not body; a body that breaks off before
/// its declared length is an error.
#[tokio::test]
async fn trailers_are_skipped_and_a_broken_body_is_an_error() {
    let local: IpAddr = "127.0.0.1".parse().unwrap();
    let net = NativeTransport::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _heard = serve(
        listener,
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntrailer: x-t\r\n\r\n\
          3\r\nabc\r\n0\r\nx-t: 1\r\n\r\n"
            .to_vec(),
    );
    let mut request = get(format!("http://127.0.0.1:{port}/"));
    request.headers.push(("te".into(), "trailers".into()));
    let chunked = net.request_to(request, local, 1024, LONG).await.unwrap();
    assert_eq!(chunked.body, b"abc");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _heard = serve(
        listener,
        b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nshort".to_vec(),
    );
    assert!(
        net.request_to(get(format!("http://127.0.0.1:{port}/")), local, 1024, LONG)
            .await
            .is_err()
    );
}

/// A server that takes the request and then says nothing more, after
/// `sent` (nothing, or a head and the first byte of a long body), holding
/// the connection open.
async fn stalls(sent: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut head = vec![0u8; 4096];
        let _ = tcp.read(&mut head).await;
        let _ = tcp.write_all(sent).await;
        // Until the client goes.
        let _ = tcp.read(&mut head).await;
    });
    port
}

/// The deadline bounds the whole exchange: a server silent before its
/// answer's head, or partway through the body, ends the call when the
/// deadline passes, as a timeout.
#[tokio::test]
async fn a_server_that_stalls_is_given_up_at_the_deadline() {
    let net = NativeTransport::new().unwrap();
    let local: IpAddr = "127.0.0.1".parse().unwrap();
    let deadline = std::time::Duration::from_millis(200);
    let mid_body: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nx";
    for sent in [&b""[..], mid_body] {
        let port = stalls(sent).await;
        let started = std::time::Instant::now();
        // A guard only: the call ends at its own deadline.
        let got = tokio::time::timeout(
            LONG,
            net.request_to(
                get(format!("http://127.0.0.1:{port}/")),
                local,
                1024,
                deadline,
            ),
        )
        .await
        .expect("the call outlived its deadline");
        assert_eq!(got, Err(TransportError::TimedOut));
        assert!(started.elapsed() >= deadline);
    }
}

/// A name that resolves only to this machine's own addresses leaves nothing
/// to dial. The resolution is injected, so the test needs no resolver of the
/// host's: a stalled DNS stub can't fail it.
#[tokio::test]
async fn a_name_that_resolves_to_loopback_leaves_nothing_to_dial() {
    let loopback: Vec<IpAddr> = vec![
        "127.0.0.1".parse().unwrap(),
        "127.0.0.2".parse().unwrap(),
        "::1".parse().unwrap(),
    ];
    let names = HashMap::from([("localhost.".to_owned(), loopback.clone())]);
    let net = MemoryPinnedTransport::new(names, |_, _| Err(TransportError::Request("no".into())));
    assert_eq!(net.resolve("localhost.", 443).await.unwrap(), loopback);
    assert!(
        public_addresses(&net, "localhost", 443)
            .await
            .unwrap()
            .is_empty()
    );
    // The name is asked for absolute, once per call, on the port given.
    assert_eq!(
        net.lookups(),
        [
            ("localhost.".to_owned(), 443),
            ("localhost.".to_owned(), 443)
        ]
    );
    assert!(net.resolve("no-such-host.invalid.", 443).await.is_err());
    // Next to it, a name that also resolves to a public address keeps only that one.
    let public: IpAddr = "93.184.216.34".parse().unwrap();
    let mixed = MemoryPinnedTransport::new(
        HashMap::from([("mixed.example.".to_owned(), vec![loopback[0], public])]),
        |_, _| Err(TransportError::Request("no".into())),
    );
    assert_eq!(
        public_addresses(&mixed, "mixed.example", 443)
            .await
            .unwrap(),
        [public]
    );
}

/// The native resolver answers for an address literal, which no lookup is
/// needed for (the std resolver parses it): the test works with the host's
/// DNS unreachable.
#[tokio::test]
async fn the_native_resolver_answers_an_address_literal_without_a_lookup() {
    let net = NativeTransport::new().unwrap();
    assert_eq!(
        net.resolve("127.0.0.1", 443).await.unwrap(),
        ["127.0.0.1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        net.resolve("::1", 443).await.unwrap(),
        ["::1".parse::<IpAddr>().unwrap()]
    );
}

/// Without a root certificate to trust, nothing that needs TLS is dialled,
/// by any of the three ways, and the refusal says what to do; plain HTTP on
/// loopback goes on.
#[tokio::test]
async fn without_roots_a_tls_connection_is_refused_before_it_is_dialled() {
    let net = NativeTransport::with_roots(rustls::RootCertStore::empty());
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = silent.local_addr().unwrap();
    let localhost = at.ip();
    // An upper-case scheme is one too.
    for scheme in ["https", "HTTPS"] {
        let url = format!("{scheme}://{at}/");
        let direct = net.request(get(url.clone())).await;
        let pinned = net.request_to(get(url), localhost, 1024, LONG).await;
        assert_eq!(direct.unwrap_err(), TransportError::NoRoots);
        assert_eq!(pinned.unwrap_err(), TransportError::NoRoots);
    }
    let ws = net.connect(&format!("wss://{at}/")).await;
    assert_eq!(ws.map(|_| ()).unwrap_err(), TransportError::NoRoots);
    let dialled = tokio::time::timeout(std::time::Duration::from_millis(1), silent.accept()).await;
    assert!(dialled.is_err(), "nothing was dialled");

    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = plain.local_addr().unwrap().port();
    let _heard = serve(plain, ok("{}"));
    let answer = net
        .request(get(format!("http://127.0.0.1:{port}/")))
        .await
        .unwrap();
    assert_eq!(answer.status, 200);
}
