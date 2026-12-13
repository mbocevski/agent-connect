//! The native transport's TLS provider offers the post-quantum hybrid key
//! exchange: a handshake between two rustls endpoints that both support it
//! negotiates X25519MLKEM768, and one whose peer lacks it falls back to
//! X25519. The transports build their configs from this provider
//! (`rustls::crypto::aws_lc_rs::default_provider`).
#![cfg(feature = "native")]

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
};

const NAME: &str = "relay.example";

/// A server config with a certificate generated for this run, and the client
/// root store that trusts it.
fn identity(provider: &Arc<CryptoProvider>) -> (Arc<ServerConfig>, RootCertStore) {
    let key = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let cert = key.cert.der().clone();
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()));
    let server = ServerConfig::builder_with_provider(Arc::clone(provider))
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
fn negotiated(client_provider: CryptoProvider, server_provider: CryptoProvider) -> NamedGroup {
    let server_provider = Arc::new(server_provider);
    let (server_config, roots) = identity(&server_provider);
    let client_config = ClientConfig::builder_with_provider(Arc::new(client_provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut client =
        ClientConnection::new(Arc::new(client_config), ServerName::try_from(NAME).unwrap())
            .unwrap();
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
        client.process_new_packets().unwrap();
    }
    client.negotiated_key_exchange_group().unwrap().name()
}

#[test]
fn both_sides_with_the_default_provider_negotiate_the_hybrid_group() {
    assert_eq!(
        negotiated(aws_lc_rs::default_provider(), aws_lc_rs::default_provider()),
        NamedGroup::X25519MLKEM768
    );
}

#[test]
fn a_peer_without_the_hybrid_group_gets_x25519() {
    let mut classical = aws_lc_rs::default_provider();
    classical.kx_groups = vec![kx_group::X25519];
    assert_eq!(
        negotiated(aws_lc_rs::default_provider(), classical),
        NamedGroup::X25519
    );
}
