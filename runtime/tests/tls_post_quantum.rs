//! The native transport's TLS offers the post-quantum hybrid key exchange: a
//! handshake between two rustls endpoints that both support it negotiates
//! X25519MLKEM768, and one whose peer lacks it falls back to X25519. The
//! transport's own client configuration is the one under test, besides the
//! provider (`rustls::crypto::aws_lc_rs::default_provider`) it is built from.
#![cfg(feature = "native")]

use std::sync::Arc;

use agentconnect_runtime::platform::NativeTransport;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
};

const NAME: &str = "relay.example";

/// A server config with a certificate generated for this run, and the client
/// root store that trusts it.
fn identity(provider: CryptoProvider) -> (Arc<ServerConfig>, RootCertStore) {
    let key = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let cert = key.cert.der().clone();
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()));
    let server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], der)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    (Arc::new(server), roots)
}

/// Runs the handshake in memory and gives the group the client negotiated.
/// A client that doesn't trust the server's certificate (the transport's,
/// which has the system roots) still negotiates the group first: the ServerHello
/// is processed before the certificate is checked, so its error is expected.
fn handshake(client_config: Arc<ClientConfig>, server_config: Arc<ServerConfig>) -> NamedGroup {
    let mut client =
        ClientConnection::new(client_config, ServerName::try_from(NAME).unwrap()).unwrap();
    let mut server = ServerConnection::new(server_config).unwrap();
    while client.is_handshaking() || server.is_handshaking() {
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        server.read_tls(&mut wire.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        let mut wire = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut wire).unwrap();
        }
        client.read_tls(&mut wire.as_slice()).unwrap();
        if client.process_new_packets().is_err() {
            break;
        }
    }
    client.negotiated_key_exchange_group().unwrap().name()
}

fn trusting_client(provider: CryptoProvider, roots: RootCertStore) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

#[test]
fn both_sides_with_the_default_provider_negotiate_the_hybrid_group() {
    let (server, roots) = identity(aws_lc_rs::default_provider());
    let client = trusting_client(aws_lc_rs::default_provider(), roots);
    assert_eq!(handshake(client, server), NamedGroup::X25519MLKEM768);
}

#[test]
fn a_peer_without_the_hybrid_group_gets_x25519() {
    let mut classical = aws_lc_rs::default_provider();
    classical.kx_groups = vec![kx_group::X25519];
    let (server, roots) = identity(classical);
    let client = trusting_client(aws_lc_rs::default_provider(), roots);
    assert_eq!(handshake(client, server), NamedGroup::X25519);
}

#[test]
fn the_transports_own_client_config_negotiates_the_hybrid_group() {
    let transport = NativeTransport::new().unwrap();
    let (server, _roots) = identity(aws_lc_rs::default_provider());
    assert_eq!(
        handshake(transport.tls_config(), server),
        NamedGroup::X25519MLKEM768
    );
}
