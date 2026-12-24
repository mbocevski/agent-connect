//! What a person is told when the relay's certificate is refused: a relay
//! in this process (no network) shows each kind of certificate the native
//! transport refuses, to the link's WebSocket and to a REST call.
#![cfg(feature = "native")]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::rng::Rng;
use agentconnect_core::{Identity, Instance};
use agentconnect_runtime::backoff::Backoff;
use agentconnect_runtime::log::Collector;
use agentconnect_runtime::platform::{ManualTimer, NativeTransport};
use agentconnect_runtime::relay::{
    FRAME_QUEUE, FRAME_QUEUE_BYTES, RelayLink, RelayRest, frame_channel,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    date_time_ymd,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tracing::Level;

/// The certificate a relay shows, its key, and the one the runtime trusts.
struct Shown {
    chain: Vec<CertificateDer<'static>>,
    key: KeyPair,
    trusted: CertificateDer<'static>,
}

/// A certificate for `name`, as `change` makes it, that is trusted itself.
fn own(name: &str, change: impl FnOnce(&mut CertificateParams)) -> Shown {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
    change(&mut params);
    let cert = params.self_signed(&key).unwrap().der().clone();
    Shown {
        chain: vec![cert.clone()],
        key,
        trusted: cert,
    }
}

/// A certificate for `name` from a private CA, which is trusted.
fn issued(name: &str) -> Shown {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let trusted = ca.self_signed(&ca_key).unwrap().der().clone();
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .signed_by(&key, &Issuer::new(ca, ca_key))
        .unwrap();
    Shown {
        chain: vec![cert.der().clone()],
        key,
        trusted,
    }
}

/// A relay on loopback that shows `shown` to every connection and then
/// closes it, and a transport that trusts what `shown` says to.
async fn relay(shown: Shown) -> (u16, Arc<NativeTransport>) {
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(shown.key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(shown.chain, der)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        while let Ok((tcp, _)) = listener.accept().await {
            let _ = acceptor.accept(tcp).await;
        }
    });
    let mut roots = RootCertStore::empty();
    roots.add(shown.trusted).unwrap();
    (port, Arc::new(NativeTransport::with_roots(roots)))
}

struct World {
    clock: Arc<FakeClock>,
    timer: Arc<ManualTimer>,
    instance: Arc<Instance>,
}

fn world(label: &str) -> World {
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    let rng = Rng::for_test(label);
    let identity = Identity::generate(&rng).unwrap();
    World {
        timer: Arc::new(ManualTimer::new(Arc::clone(&clock))),
        instance: Arc::new(identity.create_instance(&rng, clock.as_ref()).unwrap()),
        clock,
    }
}

fn rest(
    w: &World,
    port: u16,
    transport: &Arc<NativeTransport>,
) -> RelayRest<NativeTransport, ManualTimer> {
    RelayRest::new(
        &format!("https://127.0.0.1:{port}"),
        "127.0.0.1",
        Arc::clone(&w.instance),
        w.clock.clone(),
        Arc::clone(&w.timer),
        Arc::clone(transport),
        0,
        None,
    )
    .unwrap()
}

type Logged = Arc<Mutex<Vec<(Level, String, Value)>>>;

/// What this test's thread logs, from here until the guard goes.
fn logging() -> (tracing::subscriber::DefaultGuard, Logged) {
    let records = Logged::default();
    let sink = Arc::clone(&records);
    let guard = tracing::subscriber::set_default(Collector::new(Level::INFO, move |r| {
        let fields = Value::Object(r.fields.into_iter().collect());
        sink.lock().unwrap().push((r.level, r.event, fields));
    }));
    (guard, records)
}

/// The lines that name a refused certificate.
fn refusals(logged: &Logged) -> Vec<Value> {
    let logged = logged.lock().unwrap();
    logged
        .iter()
        .filter(|(_, event, _)| event == "relay_certificate_refused")
        .map(|(level, _, fields)| {
            assert_eq!(*level, Level::WARN);
            fields.clone()
        })
        .collect()
}

/// Each kind of certificate that is refused: the reason in the log, and the
/// words in a REST call's error.
fn refused() -> Vec<(&'static str, &'static str, Shown)> {
    let trusting = |trusted| Shown {
        trusted,
        ..issued("127.0.0.1")
    };
    let another = own("127.0.0.1", |p| {
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, "another");
    });
    vec![
        (
            "unknown_issuer",
            "issuer isn't trusted",
            trusting(another.trusted),
        ),
        // The trusted CA has the issuer's name and another key.
        (
            "unknown_issuer",
            "issuer isn't trusted",
            trusting(issued("127.0.0.1").trusted),
        ),
        (
            "expired",
            "it has expired",
            own("127.0.0.1", |p| p.not_after = date_time_ymd(2001, 1, 1)),
        ),
        (
            "not_valid_yet",
            "it isn't valid yet",
            own("127.0.0.1", |p| p.not_before = date_time_ymd(2999, 1, 1)),
        ),
        (
            "wrong_host",
            "it isn't for the relay's host name",
            own("other.example.org", |_| {}),
        ),
        // `CN` names the host, and there is no `subjectAltName`.
        (
            "wrong_host",
            "it isn't for the relay's host name",
            own("127.0.0.1", |p| {
                p.subject_alt_names.clear();
                p.distinguished_name.push(DnType::CommonName, "127.0.0.1");
            }),
        ),
        (
            "ca_as_server",
            "it is a CA's certificate",
            own("127.0.0.1", |p| {
                p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            }),
        ),
    ]
}

/// A REST call that fails over the certificate says so and why, and keeps
/// the code of a relay that gave no answer; the log has the reason once,
/// however often the call is made.
#[tokio::test]
async fn a_rest_call_says_why_the_certificate_was_refused() {
    for (reason, words, shown) in refused() {
        let (_guard, logged) = logging();
        let w = world("certificate-rest");
        let (port, transport) = relay(shown).await;
        let rest = rest(&w, port, &transport);
        for _ in 0..3 {
            let e = rest.invite_meta("i").await.unwrap_err();
            assert_eq!(e.code(), "relay_unreachable");
            let text = e.to_string();
            assert!(
                text.starts_with("the relay's certificate was refused: "),
                "{text}"
            );
            assert!(text.contains(words), "{reason}: {text}");
        }
        assert_eq!(
            refusals(&logged),
            [json!({"connection": "rest", "reason": reason})]
        );
    }
}

/// The link says so too: each failed try names the certificate as the
/// cause, and the reason is a warning of its own, once.
#[tokio::test]
async fn the_link_says_why_the_certificate_was_refused() {
    for (reason, _, shown) in refused() {
        let (_guard, logged) = logging();
        let w = world("certificate-link");
        let (port, transport) = relay(shown).await;
        let (frames, _incoming) = frame_channel(FRAME_QUEUE, FRAME_QUEUE_BYTES);
        let link = RelayLink::new(
            format!("wss://127.0.0.1:{port}/v0/ws"),
            "127.0.0.1",
            Arc::clone(&w.instance),
            w.clock.clone(),
            Arc::clone(&w.timer),
            transport,
            Backoff::new(1.0, 1.0, 2.0, Rng::for_test("certificate-backoff")).unwrap(),
            frames,
        )
        .unwrap();
        let tries = || {
            let logged = logged.lock().unwrap();
            let down = |e: &&(Level, String, Value)| e.1 == "relay_disconnected";
            let tries: Vec<Value> = logged.iter().filter(down).map(|e| e.2.clone()).collect();
            tries
        };
        tokio::select! {
            () = link.run() => panic!("the link stopped"),
            () = async {
                let mut moved = 0;
                while tries().len() < 3 {
                    // Once for each wait for the next try: the log still says
                    // the wait while the next connection opens, and that has a
                    // timeout on this timer too.
                    let waits = {
                        let logged = logged.lock().unwrap();
                        logged.iter().filter(|e| e.1 == "relay_reconnect_scheduled").count()
                    };
                    if waits > moved && w.timer.waiting() > 0 {
                        w.timer.advance(Duration::from_secs(1));
                        moved = waits;
                    }
                    tokio::task::yield_now().await;
                }
            } => {}
        }
        for down in tries() {
            assert_eq!(down, json!({"reason": "certificate_refused"}));
        }
        assert_eq!(
            refusals(&logged),
            [json!({"connection": "websocket", "reason": reason})]
        );
    }
}

/// The two setups the guide for operators describes get past the
/// certificate: one that is trusted itself and is no CA's, and one from a
/// private CA. (This relay then closes the connection.)
#[tokio::test]
async fn a_certificate_that_is_no_cas_own_is_accepted() {
    let not_ca = own("127.0.0.1", |p| p.is_ca = IsCa::ExplicitNoCa);
    for shown in [not_ca, issued("127.0.0.1")] {
        let (_guard, logged) = logging();
        let w = world("certificate-good");
        let (port, transport) = relay(shown).await;
        let e = rest(&w, port, &transport)
            .invite_meta("i")
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "the relay can't be reached");
        assert_eq!(refusals(&logged), Vec::<Value>::new());
    }
}
