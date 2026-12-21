//! Contract vector `testdata/runtime-api-tcp.json`: what the local API's
//! server answers on loopback TCP before any route runs, recorded from the
//! Python server over TLS with its pinned certificate. A `same` case, one
//! the Python refuses before routing (an `Origin`, a `Host` that doesn't
//! name the listener), is answered with the same bytes; a `routed` one
//! reaches the routes. The Python side is
//! `daemon/tests/test_runtime_vectors.py`.

use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::time::Duration;

use agentconnect_runtime::api_server::gate::OpenGate;
use agentconnect_runtime::api_server::head::Head;
use agentconnect_runtime::api_server::tls::FINGERPRINT_FILE;
use agentconnect_runtime::api_server::{Answer, Conn, Routes, Server, Watch};
use agentconnect_runtime::platform::{FakeClock, ManualTimer};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::send::BoxFuture;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Answers every route 418, so a routed case is told from a refused one.
struct Teapot;

impl Routes for Teapot {
    type Route = ();

    fn route(&self, _: &Head, _: &Conn) -> Result<(), Answer> {
        Ok(())
    }

    fn run(&self, (): (), _: Vec<u8>, _: Watch) -> BoxFuture<'_, Option<Answer>> {
        Box::pin(async {
            Some(Answer {
                status: 418,
                payload: Json::Null,
            })
        })
    }
}

fn provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// Trusts the one certificate whose SHA-256 is `pin`, as Python's
/// `check_peer` does.
#[derive(Debug)]
struct Pinned {
    pin: Vec<u8>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if Sha256::digest(end_entity.as_ref()).as_slice() == self.pin.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("not the pinned certificate".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Bytes as the vectors keep them: latin-1 text.
fn latin1(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap())
        .collect()
}

/// `bytes` sent on a new pinned TLS connection, its writing side closed,
/// and what is answered until the server closes it.
async fn exchange(port: u16, pin: &[u8], bytes: &[u8]) -> Vec<u8> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned { pin: pin.to_vec() }))
        .with_no_client_auth();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(bytes).await.unwrap();
    tls.shutdown().await.unwrap();
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    answer
}

#[tokio::test]
async fn the_tcp_listener_answers_before_routing_as_the_python_does() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-api-tcp.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let clock = Arc::new(FakeClock::new(Duration::from_hours(500_000)));
    let timer = Arc::new(ManualTimer::new(clock));
    let server = Server::start_tcp(0, dir.path(), Teapot, Arc::new(OpenGate), timer).unwrap();
    let port: u16 = server
        .address()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let text = std::fs::read_to_string(dir.path().join(FINGERPRINT_FILE)).unwrap();
    let text = text.trim();
    let pin: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect();
    let (mut same, mut routed) = (0, 0);
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let sent = case["bytes"]
            .as_str()
            .unwrap()
            .replace("{port}", &port.to_string());
        let answer = String::from_utf8(exchange(port, &pin, &latin1(&sent)).await).unwrap();
        let python = case["answer"].as_str().unwrap();
        match case["kind"].as_str().unwrap() {
            "same" => {
                same += 1;
                assert_eq!(answer, python, "{name}");
            }
            "routed" => {
                routed += 1;
                assert!(python.starts_with("HTTP/1.1 401 "), "{name}: {python}");
                assert!(answer.starts_with("HTTP/1.1 418 "), "{name}: {answer}");
            }
            other => panic!("{name}: {other}"),
        }
    }
    assert!(same >= 10 && routed >= 3, "{same} {routed}");
    server.stop().await;
}
